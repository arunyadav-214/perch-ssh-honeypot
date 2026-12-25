import tempfile
import unittest
from pathlib import Path

from perch.sample import fixture
from perch.store import History, Observation

A, B = "192.0.2.1", "192.0.2.2"
HELLO = Observation("banner", "OpenSSH")


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.history = History()
        self.addCleanup(self.history.close)

    def add(self, ts, ip=A):
        return self.history.add(ip, HELLO, 2, ts=ts)

    def test_fifth_contact_and_cooldown(self):
        alarms = [self.add(i * 1000) for i in range(10)]
        self.assertEqual(alarms, [False] * 4 + [True] + [False] * 5)
        self.assertEqual(self.history.rows()[0]["recent"], 10)
        self.assertFalse(self.add(63999))
        self.assertTrue(self.add(64000))

    def test_open_lower_bound(self):
        for ts in (0, 1000, 2000, 3000):
            self.add(ts)
        self.assertFalse(self.add(60000))
        self.assertEqual(self.history.rows()[0]["recent"], 4)
        self.assertTrue(self.add(60001))

    def test_separate_sources_and_same_millisecond(self):
        for _ in range(4):
            self.assertFalse(self.add(5, A))
            self.assertFalse(self.add(5, B))
        self.assertTrue(self.add(5, A))
        self.assertTrue(self.add(5, B))

    def test_different_observations_share_one_rule(self):
        for stage in ("http", "bad_id", "idle", "closed"):
            self.history.add(A, Observation(stage), 1, ts=100)
        self.assertTrue(self.add(101))
        self.assertFalse(self.add(100000))
        self.assertEqual(self.history.rows()[0]["recent"], 1)

    def test_retention_and_order(self):
        self.history.retention = 3
        for i in range(9):
            self.add(i)
        self.assertEqual([row["id"] for row in self.history.rows()], [9, 8, 7])

    def test_reopen_preserves_window(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "lab.sqlite3"
            initial = History(file)
            for n in range(4):
                initial.add(A, HELLO, 3, ts=n)
            initial.close()
            reopened = History(file)
            try:
                self.assertTrue(reopened.add(A, HELLO, 5, ts=6))
            finally:
                reopened.close()

    def test_fixture_is_reproducible_and_separate(self):
        sample = fixture()
        self.assertEqual(sample, fixture())
        self.assertEqual(self.history.last_id(), 0)
        self.assertEqual([e["alert"] for e in sample["burst"]], [0, 0, 4, 0, 1, 2])
        self.assertFalse(any(e["source"] == sample["burst"][0]["source"] for e in sample["rows"]))
