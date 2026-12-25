import asyncio
import contextlib
import io
import os
import shutil
import unittest

from perch.sensor import (BANNER, HOST, MAX_PENDING, Sensor, classify, disconnect,
                          proposal_count)
from perch.store import History
from perch.web import local_test


def packet(entries=b"first,second", trailer=bytes(5)):
    """Build a dummy announcement with no real key material."""
    payload = bytes([20]) + bytes(16)
    for names in [entries] + [b"placeholder"] * 7 + [b"", b""]:
        payload += len(names).to_bytes(4, "big") + names
    payload += trailer
    padding = 4 + (-(9 + len(payload)) % 8)
    body = bytes([padding]) + payload + bytes(padding)
    return len(body).to_bytes(4, "big") + body


class ParserTests(unittest.TestCase):
    def test_client_labels_ignore_comments_and_unknown_software(self):
        self.assertEqual(classify(b"SSH-2.0-OpenSSH_9.9 private-comment\r\n").client, "OpenSSH")
        self.assertEqual(classify(b"SSH-1.99-PuTTY_Release_0.83\n").client, "PuTTY")
        self.assertEqual(classify(b"SSH-2.0-unknown_text\n").client, "Other SSH")

    def test_identification_limits(self):
        self.assertEqual(classify(b"SSH-2.0-" + b"x" * 245 + b"\r\n").stage, "banner")
        for line in [b"SSH-2.0-" + b"x" * 246 + b"\r\n", b"SSH-1.5-old\r\n",
                     b"SSH-2.0-\0text\n", b"SSH-2.0-\n", b"SSH-2.0-test"]:
            self.assertEqual(classify(line).stage, "bad_id")

    def test_protocol_hints(self):
        for data, stage in [(b"", "closed"), (b"other\n", "other"),
                            (b"GET /private HTTP/1.1\r\n", "http"), (b"\x16\x03", "tls")]:
            self.assertEqual(classify(data).stage, stage)

    def test_proposal_shape(self):
        self.assertEqual(proposal_count(packet()[4:]), 2)
        self.assertEqual(proposal_count(packet(b"x")[4:]), 1)
        for item in [packet(b"a,,b"), packet(b""), packet(b"\x00"),
                     packet(trailer=b"\0\0\0\0\1"), packet()[:-2]]:
            with self.assertRaises(ValueError):
                proposal_count(item[4:])

    def test_disconnect_has_application_reason(self):
        data = disconnect()
        self.assertEqual(len(data) % 8, 0)
        self.assertEqual(int.from_bytes(data[:4], "big"), len(data) - 4)
        self.assertEqual(data[5], 1)
        self.assertEqual(int.from_bytes(data[6:10], "big"), 11)


class SensorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.history = History()
        self.sensor = Sensor(self.history, timeout=1.5)
        self.server = await asyncio.start_server(self.sensor.handle, HOST, 0, limit=35000)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        self.history.close()

    async def send(self, parts):
        reader, writer = await asyncio.open_connection(HOST, self.port)
        try:
            self.assertEqual(await reader.readline(), BANNER)
            for part in parts:
                writer.write(part)
                await writer.drain()
                await asyncio.sleep(0)
            writer.write_eof()
            return await asyncio.wait_for(reader.read(), 3)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_fragmented_proposal_and_no_raw_text(self):
        p = packet(b"PrivateLabel,Second")
        data = await self.send([b"SSH-2.0-Open", b"SSH_1 PrivateComment\r\n", p[:2], p[2:]])
        self.assertEqual(data[5], 1)
        row = self.history.rows()[0]
        self.assertEqual((row["stage"], row["offers"]), ("offer", 2))
        self.assertNotIn("Private", str(row))

    async def test_truncated_and_oversized_packet(self):
        for part in [packet()[:18], b"\xff\xff\xff\xff", bytes(4)]:
            await self.send([b"SSH-2.0-Sample\r\n" + part])
            self.assertEqual(self.history.rows()[0]["stage"], "bad_packet")

    async def test_non_ssh_and_overlong_input(self):
        for data, stage in [(b"X" * 256, "bad_id"), (b"GET ", "http"), (b"\x16\x03", "tls")]:
            await self.send([data])
            self.assertEqual(self.history.rows()[0]["stage"], stage)

    async def test_idle_client_deadline(self):
        self.sensor.timeout = .05
        reader, writer = await asyncio.open_connection(HOST, self.port)
        try:
            self.assertEqual(await asyncio.wait_for(reader.read(), 2), BANNER)
            self.assertEqual(self.history.rows()[0]["stage"], "idle")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_parallel_local_contacts(self):
        with contextlib.redirect_stdout(io.StringIO()):
            await asyncio.gather(*(local_test(self.port) for _ in range(12)))
        self.assertEqual(len(self.history.rows()), 12)
        self.assertEqual(sum(r["alert"] for r in self.history.rows()), 1)
        self.assertEqual(self.sensor.active, 0)

    async def test_capacity_guard(self):
        self.sensor.active = MAX_PENDING
        reader, writer = await asyncio.open_connection(HOST, self.port)
        try:
            self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
            self.assertEqual(self.sensor.dropped, 1)
            self.assertEqual(self.history.rows(), [])
        finally:
            writer.close()
            await writer.wait_closed()

    @unittest.skipUnless(shutil.which("ssh"), "OpenSSH client is optional")
    async def test_real_openssh_stops_before_login(self):
        proc = await asyncio.create_subprocess_exec(
            "ssh", "-T", "-F", os.devnull, "-o", "BatchMode=yes", "-o", "ConnectTimeout=4",
            "-p", str(self.port), HOST,
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE)
        output, error = await asyncio.wait_for(proc.communicate(), 8)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"Local lab session complete", error)
        self.assertEqual(output, b"")
        row = self.history.rows()[0]
        self.assertEqual(row["client"], "OpenSSH")
        self.assertEqual(row["stage"], "offer")
        self.assertGreater(row["offers"], 0)
