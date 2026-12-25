"""Small, loopback-only dashboard with an allowlist of endpoints."""
import asyncio
import json
import secrets
import sqlite3
import time
from pathlib import Path

from .sensor import BANNER, HOST

STATIC = Path(__file__).with_name("static")
MAX_WEB = 16


def page(mode, port=None, nonce="offline"):
    data = dict(mode=mode, port=port)
    if mode != "live":
        from .sample import fixture
        data.update(fixture())
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    styles = ["style.css", "review.css"]
    html = html.replace("/*STYLE*/", "\n".join((STATIC / s).read_text(encoding="utf-8") for s in styles))
    scripts = ["dashboard.js", "investigate.js", "report.js", "app.js"]
    html = html.replace("/*SCRIPT*/", "\n".join((STATIC / s).read_text(encoding="utf-8") for s in scripts))
    config = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")
    return html.replace("__NONCE__", nonce).replace("/*CONFIG*/", config).encode("utf-8")


def parse_request(raw):
    lines = raw.decode("ascii").split("\r\n")
    method, path, version = lines[0].split(" ")
    if version != "HTTP/1.1":
        raise ValueError
    headers = {}
    for line in lines[1:]:
        if line:
            key, value = line.split(":", 1)
            key = key.lower()
            if key in headers or key != key.strip():
                raise ValueError
            headers[key] = value.strip()
    length = headers.get("content-length", "0")
    if "transfer-encoding" in headers or not length.isdecimal() or len(length) > 4:
        raise ValueError
    if int(length) and ((method, path) != ("POST", "/api/review") or int(length) > 2048):
        raise ValueError
    return method, path, headers


async def local_test(port):
    """Send one harmless synthetic ID, always to this process's loopback endpoint."""
    async with asyncio.timeout(2):
        reader, writer = await asyncio.open_connection(HOST, port)
        try:
            if await reader.readline() != BANNER:
                raise OSError("Unexpected listener")
            writer.write(b"SSH-2.0-PerchTest_1.0\r\n")
            await writer.drain()
            writer.write_eof()
            if not await reader.read(256):
                raise OSError("No disconnect received")
        finally:
            writer.close()
            await writer.wait_closed()


class Dashboard:
    def __init__(self, sensor, port):
        self.sensor = sensor
        self.port = port
        self.active = 0
        self.last_test = -10
        self.nonce = secrets.token_urlsafe(20)
        self.pages = {"/": page("live", port, self.nonce), "/demo": page("demo", port, self.nonce)}

    async def route(self, request, host, reader=None):
        method, path, headers = request
        if headers.get("host") != host or headers.get("origin", "http://" + host) != "http://" + host:
            return 403, b"Forbidden"
        if headers.get("sec-fetch-site") == "cross-site":
            return 403, b"Forbidden"
        if method == "GET" and path in self.pages:
            return 200, self.pages[path]
        if method == "GET" and path == "/favicon.ico":
            return 204, b""
        if method == "GET" and path == "/api/events":
            history = self.sensor.history
            state = dict(now=time.time_ns() // 1_000_000, dropped=self.sensor.dropped,
                         errors=self.sensor.errors, last=history.last_id(), revision=history.revision())
            if (headers.get("x-perch-last") != str(state["last"])
                    or headers.get("x-perch-revision", "0") != str(state["revision"])):
                state["rows"] = history.rows()
            return 200, json.dumps(state, separators=(",", ":")).encode()
        if method == "POST" and path == "/api/review":
            if (headers.get("origin") != "http://" + host
                    or headers.get("content-type") != "application/json"
                    or headers.get("x-perch-review") != "save"):
                return 403, b"Forbidden"
            raw = await asyncio.wait_for(reader.readexactly(int(headers.get("content-length", 0))), 2)
            try:
                data = json.loads(raw.decode("utf-8"))
            except RecursionError as exc:
                raise ValueError("Invalid review") from exc
            if not isinstance(data, dict) or set(data) != {"id", "reviewed", "note", "revision"}:
                return 400, b"Invalid review"
            if not self.sensor.history.review(data["id"], data["reviewed"], data["note"], data["revision"]):
                return 409, b"Event changed or unavailable"
            return 200, b'{"ok":true}'
        if method == "POST" and path == "/api/test":
            if headers.get("origin") != "http://" + host or headers.get("x-perch-test") != "one":
                return 403, b"Forbidden"
            if time.monotonic() - self.last_test < 0.6:
                return 429, b"Wait a moment"
            self.last_test = time.monotonic()
            errors = self.sensor.errors
            await local_test(self.port)
            if self.sensor.errors != errors:
                return 503, b"Storage unavailable"
            return 200, b'{"ok":true}'
        return 404, b"Not found"

    async def handle(self, reader, writer):
        if self.active >= MAX_WEB:
            writer.close()
            return
        self.active += 1
        try:
            host = f"{HOST}:{writer.get_extra_info('sockname')[1]}"
            path = ""
            try:
                raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
                request = parse_request(raw)
                path = request[1]
                code, body = await self.route(request, host, reader)
            except (ValueError, asyncio.LimitOverrunError, asyncio.IncompleteReadError):
                code, body = 400, b"Bad request"
            except (OSError, sqlite3.Error):
                code, body = 503, b"Unavailable"
            mime = "text/plain"
            if code == 200:
                mime = "text/html" if path in self.pages else "application/json"
            reasons = {200: "OK", 204: "No Content", 400: "Bad Request", 403: "Forbidden",
                       404: "Not Found", 409: "Conflict", 429: "Too Many Requests", 503: "Service Unavailable"}
            csp = (f"default-src 'none'; style-src 'nonce-{self.nonce}'; "
                   f"script-src 'nonce-{self.nonce}'; connect-src 'self'; img-src data:; "
                   "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            head = (f"HTTP/1.1 {code} {reasons[code]}\r\nContent-Type: {mime}; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\n"
                    f"Content-Security-Policy: {csp}\r\nX-Content-Type-Options: nosniff\r\n"
                    "Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n")
            writer.write(head.encode("ascii") + body)
            await asyncio.wait_for(writer.drain(), 4)
        except OSError:
            pass
        finally:
            self.active -= 1
            writer.close()
