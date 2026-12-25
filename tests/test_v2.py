"""Regression tests for the v2 detection, migration and review workflow."""
import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from perch.__main__ import listen
from perch.sensor import HOST, Sensor
from perch.store import BURST, MALFORMED, MIXED, History, Observation
from perch.web import Dashboard, parse_request


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.h = History()
        self.addCleanup(self.h.close)

    def contact(self, stage, ts, source="192.0.2.18"):
        return self.h.add(source, Observation(stage), 1, ts=ts)

    def test_three_invalid_including_malformed_first_packet(self):
        self.assertFalse(self.contact("bad_packet", 1))
        self.assertFalse(self.contact("bad_id", 2))
        self.assertEqual(self.contact("bad_packet", 3), MALFORMED)
        self.assertFalse(self.contact("bad_id", 4))

    def test_mixed_requires_three_distinct_protocols_for_one_source(self):
        self.assertFalse(self.contact("http", 0))
        self.assertFalse(self.contact("tls", 1, "192.0.2.19"))
        self.assertFalse(self.contact("http", 2))
        self.assertFalse(self.contact("offer", 3))
        self.assertEqual(self.contact("tls", 4), MIXED)

    def test_rules_may_share_an_event(self):
        for i, stage in enumerate(("http", "tls", "bad_id", "bad_id")):
            self.assertFalse(self.contact(stage, i))
        self.assertEqual(self.contact("bad_packet", 5), BURST | MIXED | MALFORMED)
        self.assertEqual(self.h.rows()[0]["alert"], 7)
        self.assertFalse(self.contact("bad_packet", 6))

    def test_expired_observations_do_not_count(self):
        self.contact("http", 0)
        self.contact("tls", 10_000)
        self.assertFalse(self.contact("banner", 60_000))
        self.assertEqual(self.contact("http", 60_001), MIXED)

    def test_independent_cooldowns(self):
        matches = [self.contact(stage, i) for i, stage in enumerate(
            ["bad_id", "bad_id", "bad_id", "http", "tls", "offer", "bad_packet"])]
        self.assertEqual(matches, [0, 0, MALFORMED, 0, BURST, MIXED, 0])
        self.contact("bad_id", 60000)
        self.contact("bad_id", 60001)
        self.assertEqual(self.contact("bad_id", 60002), MALFORMED)

    def test_review_invalid_or_stale(self):
        for i in range(5):
            self.contact("banner", i)
        self.assertFalse(self.h.review(1, True, "", 0))
        self.assertTrue(self.h.review(5, True, "Local test", 0))
        self.assertFalse(self.h.review(5, False, "stale", 0))
        self.assertEqual(self.h.rows()[0]["note"], "Local test")
        self.assertTrue(self.h.review(5, False, "Reopened", 1))
        self.assertEqual(self.h.rows()[0]["reviewed"], 0)
        self.assertEqual(self.h.revision(), 2)

    def test_validation(self):
        for args in [(False, True, "", 0), (1, "yes", "", 0), (1, False, {}, 0),
                     (1, True, "x" * 241, 0), (1, True, "a\x00b", 0),
                     (1, True, "", -1), (2**80, True, "", 0)]:
            with self.assertRaises(ValueError):
                self.h.review(*args)

    def test_upgrade_old_events_and_reopen_notes(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "old.sqlite3"
            conn = sqlite3.connect(db)
            conn.executescript("""
              CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER,
                source TEXT, stage TEXT, client TEXT, offers INTEGER, duration INTEGER,
                recent INTEGER, alert INTEGER);
              INSERT INTO events VALUES (1,0,'127.0.0.1','banner','OpenSSH',NULL,4,5,1);
            """)
            conn.close()
            h = History(db)
            try:
                self.assertEqual(h.rows()[0]["alert"], BURST)
                self.assertTrue(h.review(1, True, "Saved note", 0))
            finally:
                h.close()
            h = History(db)
            try:
                self.assertEqual(h.rows()[0]["note"], "Saved note")
                self.assertEqual(h.rows()[0]["reviewed"], 1)
            finally:
                h.close()


class ReviewApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.history = History()
        for n in range(5):
            self.history.add(HOST, Observation("banner"), 1, ts=n)
        self.web = Dashboard(Sensor(self.history), 2222)
        self.server = await asyncio.start_server(self.web.handle, HOST, 0, limit=8192)
        self.port = self.server.sockets[0].getsockname()[1]
        self.address = f"{HOST}:{self.port}"
        self.payload = dict(id=5, reviewed=True, note="Investigated", revision=0)

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        self.history.close()

    async def post(self, overrides=None, payload=None):
        data = json.dumps(self.payload if payload is None else payload).encode()
        headers = {"Host": self.address, "Origin": "http://" + self.address,
                   "Content-Type": "application/json", "Content-Length": len(data),
                   "X-Perch-Review": "save", **(overrides or {})}
        fields = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        reader, writer = await asyncio.open_connection(HOST, self.port)
        try:
            writer.write(f"POST /api/review HTTP/1.1\r\n{fields}\r\n".encode() + data)
            await writer.drain()
            return int((await asyncio.wait_for(reader.read(), 3)).split()[1])
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_refresh_after_review_with_same_event_count(self):
        self.assertEqual(await self.post(), 200)
        self.assertEqual(await self.post(), 409)
        request = ("GET", "/api/events", {"host": self.address, "x-perch-last": "5",
                                           "x-perch-revision": "0"})
        _, data = await self.web.route(request, self.address)
        self.assertEqual(json.loads(data)["rows"][0]["note"], "Investigated")
        request[2]["x-perch-revision"] = "1"
        _, unchanged = await self.web.route(request, self.address)
        self.assertNotIn("rows", json.loads(unchanged))

    async def test_review_rejects_foreign_or_unmarked_request(self):
        for override in ({"Origin": "https://example.invalid"}, {"X-Perch-Review": ""},
                         {"Content-Type": "text/plain"}, {"Sec-Fetch-Site": "cross-site"}):
            self.assertEqual(await self.post(override), 403)
        self.assertEqual(self.history.revision(), 0)

    async def test_review_payload_limits(self):
        for payload in ([], {"id": 5}, {**self.payload, "note":"x"*241}):
            self.assertEqual(await self.post(payload=payload), 400)
        with self.assertRaises(ValueError):
            parse_request(b"POST /api/review HTTP/1.1\r\nContent-Length: 2049\r\n\r\n")

    async def test_occupied_default_uses_free_port(self):
        async with await listen(self.web.handle, None, self.port, 8192) as extra:
            self.assertEqual(extra.sockets[0].getsockname()[0], HOST)
            self.assertNotEqual(extra.sockets[0].getsockname()[1], self.port)

    async def test_explicit_port_is_respected(self):
        with self.assertRaises(OSError):
            await listen(self.web.handle, self.port, self.port, 8192)
