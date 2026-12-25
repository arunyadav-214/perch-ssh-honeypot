import asyncio
import json
import unittest

from perch.sensor import HOST, Sensor
from perch.store import History
from perch.web import Dashboard, page, parse_request


class WebTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.history = History()
        sensor = Sensor(self.history)
        self.ssh = await asyncio.start_server(sensor.handle, HOST, 0)
        self.app = Dashboard(sensor, self.ssh.sockets[0].getsockname()[1])
        self.http = await asyncio.start_server(self.app.handle, HOST, 0, limit=8192)
        self.port = self.http.sockets[0].getsockname()[1]
        self.host = f"{HOST}:{self.port}"

    async def asyncTearDown(self):
        for server in (self.http, self.ssh):
            server.close()
            await server.wait_closed()
        self.history.close()

    async def request(self, path="/", method="GET", headers=None):
        reader, writer = await asyncio.open_connection(HOST, self.port)
        try:
            fields = {"Host": self.host, **(headers or {})}
            head = "".join(f"{k}: {v}\r\n" for k, v in fields.items())
            writer.write(f"{method} {path} HTTP/1.1\r\n{head}\r\n".encode())
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), 4)
            header, body = raw.split(b"\r\n\r\n", 1)
            return int(header.split()[1]), header, body
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_local_only_and_content_headers(self):
        for server in (self.http, self.ssh):
            self.assertEqual(server.sockets[0].getsockname()[0], "127.0.0.1")
        code, head, body = await self.request()
        self.assertEqual(code, 200)
        self.assertIn(b"Cache-Control: no-store", head)
        self.assertIn(b"frame-ancestors 'none'", head)
        self.assertIn(b'"mode":"live"', body)
        self.assertNotIn(b'"burst":[', body)

    async def test_demo_does_not_write_live_data(self):
        code, _, demo = await self.request("/demo")
        self.assertEqual(code, 200)
        self.assertIn(b'"mode":"demo"', demo)
        self.assertIn(b'"burst":[', demo)
        self.assertEqual(self.history.rows(), [])
        self.assertIn(b'"mode":"offline"', page("offline"))

    async def test_local_action_and_conditional_refresh(self):
        headers = {"X-Perch-Test": "one", "Origin": "http://" + self.host}
        code, _, _ = await self.request("/api/test", "POST", headers)
        self.assertEqual(code, 200)
        code, _, body = await self.request("/api/events")
        item = json.loads(body)["rows"][0]
        self.assertEqual(item["client"], "Perch test")
        self.assertEqual(item["source"], HOST)
        self.assertEqual(item["stage"], "banner")
        _, _, same = await self.request("/api/events", headers={"X-Perch-Last": "1"})
        self.assertNotIn("rows", json.loads(same))
        self.assertEqual(json.loads(same)["last"], 1)

    async def test_no_cross_origin_or_missing_marker(self):
        for override in ({"Origin": "http://example.invalid"}, {"Host": "example.invalid"},
                         {"X-Perch-Test": ""}, {"Origin": "null"}, {"Sec-Fetch-Site": "cross-site"}):
            headers = {"Origin": "http://" + self.host, "X-Perch-Test": "one", **override}
            code, _, _ = await self.request("/api/test", "POST", headers)
            self.assertEqual(code, 403)
        self.assertEqual(self.history.last_id(), 0)

    async def test_exact_routes_and_rate_limit(self):
        for path in ["/data/perch.sqlite3", "/api/test", "/api/test?port=2222", "/api/unknown"]:
            self.assertEqual((await self.request(path))[0], 404)
        self.app.last_test = float("inf")
        headers = {"Origin": "http://" + self.host, "X-Perch-Test": "one"}
        self.assertEqual((await self.request("/api/test", "POST", headers))[0], 429)
        self.assertEqual(self.history.last_id(), 0)

    def test_reject_ambiguous_requests(self):
        for fields in ("Host: a\r\nHost: b", "Host : a", "Content-Length: 20",
                       "Transfer-Encoding: chunked", "Invalid"):
            with self.assertRaises(ValueError):
                parse_request(f"GET / HTTP/1.1\r\n{fields}\r\n\r\n".encode())
