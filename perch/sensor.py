"""Observe the first SSH messages only. No user authentication, key handling or shell."""
import asyncio
import os
import re
import sqlite3
import struct
import time

from .store import LABELS, Observation

HOST = "127.0.0.1"
BANNER = b"SSH-2.0-Perch_1.0\r\n"
MAX_PACKET = 35_000
MAX_PENDING = 64
MAX_ID = 255
FAMILIES = (
    (b"openssh", "OpenSSH"), (b"putty", "PuTTY"), (b"dropbear", "Dropbear"),
    (b"paramiko", "Paramiko"), (b"asyncssh", "AsyncSSH"), (b"libssh", "libssh"),
    (b"perchtest", "Perch test"), (b"go", "Go SSH"),
)


def classify(line):
    """Only fixed labels leave the parser. Never echo text supplied by a peer."""
    if not line:
        return Observation("closed")
    if line.startswith(b"\x16\x03"):
        return Observation("tls", "TLS")
    if line.startswith((b"GET ", b"HEAD ", b"POST ", b"OPTIONS ", b"PUT ", b"CONNECT ")):
        return Observation("http", "HTTP")
    if not line.startswith(b"SSH-"):
        return Observation("other")
    match = re.fullmatch(rb"SSH-(?:2\.0|1\.99)-([!-~]+)(?: [ -~]*)?\r?\n", line)
    if len(line) > MAX_ID or not match:
        return Observation("bad_id")
    software = match[1].lower()
    name = next((label for prefix, label in FAMILIES if software.startswith(prefix)), "Other SSH")
    return Observation("banner", name)


def proposal_count(body):
    """Shape-check a first SSH_MSG_KEXINIT and count advertised KEX list entries.

    This does not choose an algorithm or evaluate any cryptographic material.
    The four-byte length field has already been consumed.
    """
    if not 12 <= len(body) <= MAX_PACKET - 4 or (len(body) + 4) % 8:
        raise ValueError("bad length")
    padding = body[0]
    if padding < 4 or padding >= len(body) - 1:
        raise ValueError("bad padding")
    payload = body[1:-padding]
    if len(payload) < 62 or payload[0] != 20:
        raise ValueError("unexpected initial packet")
    pos = 17  # message type + 16-byte cookie
    count = 0
    for index in range(10):
        if pos + 4 > len(payload):
            raise ValueError("missing name-list size")
        size = int.from_bytes(payload[pos:pos + 4], "big")
        pos += 4
        if pos + size > len(payload) or (index < 8 and size == 0):
            raise ValueError("invalid name-list length")
        names = payload[pos:pos + size]
        if names and (not re.fullmatch(rb"[!-~]+", names) or names.startswith(b",")
                      or names.endswith(b",") or b",," in names):
            raise ValueError("invalid name-list")
        if index == 0:
            count = names.count(b",") + 1
        pos += size
    if len(payload) != pos + 5 or payload[-4:] != bytes(4):
        raise ValueError("unexpected trailer")
    return count


def disconnect():
    """Unencrypted SSH_MSG_DISCONNECT, reason SSH_DISCONNECT_BY_APPLICATION."""
    message = b"Local lab session complete"
    payload = struct.pack(">BII", 1, 11, len(message)) + message + bytes(4)
    pad = 4 + (-(5 + len(payload) + 4) % 8)
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)


async def observe(reader, writer, timeout=3):
    writer.write(BANNER)
    line = bytearray()
    try:
        async with asyncio.timeout(timeout):
            await writer.drain()
            while len(line) <= MAX_ID:
                byte = await reader.read(1)
                if not byte:
                    break
                line.extend(byte)
                if byte == b"\n" or line.startswith((b"\x16\x03", b"GET ", b"POST ", b"HEAD ")):
                    break
    except TimeoutError:
        if not line:
            return Observation("idle")
    if len(line) > MAX_ID:
        return Observation("bad_id")
    result = classify(bytes(line))
    if result.stage != "banner":
        return result
    try:
        async with asyncio.timeout(timeout):
            length = int.from_bytes(await reader.readexactly(4), "big")
            if not 12 <= length <= MAX_PACKET - 4 or (length + 4) % 8:
                raise ValueError("packet length out of range")
            count = proposal_count(await reader.readexactly(length))
            result = Observation("offer", result.client, count)
    except asyncio.IncompleteReadError as exc:
        if exc.partial or exc.expected != 4:
            result = Observation("bad_packet", result.client)
    except ValueError:
        result = Observation("bad_packet", result.client)
    except (TimeoutError, ConnectionError):
        pass
    try:
        writer.write(disconnect())
        await asyncio.wait_for(writer.drain(), 0.5)
    except (OSError, TimeoutError):
        pass
    return result


class Sensor:
    def __init__(self, history, timeout=3):
        self.history = history
        self.timeout = timeout
        self.active = 0
        self.dropped = 0
        self.errors = 0

    async def handle(self, reader, writer):
        if self.active >= MAX_PENDING:
            self.dropped += 1
            writer.close()
            return
        self.active += 1
        started = time.monotonic()
        source = writer.get_extra_info("peername")[0]
        try:
            try:
                result = await observe(reader, writer, self.timeout)
            except OSError:
                result = Observation("closed")
            duration = round((time.monotonic() - started) * 1000)
            try:
                alarm = self.history.add(source, result, duration)
                if alarm:
                    names = ", ".join(label for bit, label in LABELS.items() if alarm & bit)
                    print(f"[ALERT] {source} | {names}", flush=True)
            except sqlite3.Error:
                self.errors += 1
                print("[WARNING] Local event could not be saved.", flush=True)
        finally:
            writer.close()
            self.active -= 1
