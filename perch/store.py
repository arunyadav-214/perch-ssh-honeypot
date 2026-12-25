"""Bounded local event history, per-source detections and analyst reviews."""
import sqlite3
import time
from dataclasses import dataclass

WINDOW_MS = 60_000
THRESHOLD = 5
RETENTION = 10_000
MAX_NOTE = 240

# Keep bit 1 compatible with the original burst-only event history.
BURST, MALFORMED, MIXED = 1, 2, 4
LABELS = {BURST: "Connection burst", MALFORMED: "Repeated malformed input",
          MIXED: "Mixed protocols"}


def rules_for_window(counts, stage):
    """Fire only on a contributing observation. Each rule has its own cooldown."""
    flags = 0
    if counts["total"] >= THRESHOLD and not counts["burst_alert"]:
        flags |= BURST
    if (stage in {"bad_id", "bad_packet"} and counts["invalid"] >= 3
            and not counts["malformed_alert"]):
        flags |= MALFORMED
    if (stage in {"offer", "banner", "bad_packet", "http", "tls"}
            and counts["ssh"] and counts["http"] and counts["tls"]
            and not counts["mixed_alert"]):
        flags |= MIXED
    return flags


@dataclass(frozen=True)
class Observation:
    stage: str
    client: str = "Unknown"
    offers: int | None = None


class History:
    def __init__(self, path=":memory:", *, retention=RETENTION):
        self.retention = retention
        self.db = sqlite3.connect(path, timeout=0.25)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                source TEXT NOT NULL,
                stage TEXT NOT NULL,
                client TEXT NOT NULL,
                offers INTEGER,
                duration INTEGER NOT NULL,
                recent INTEGER NOT NULL,
                alert INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS by_source ON events(source, ts);
        """)
        columns = {row["name"] for row in self.db.execute("PRAGMA table_info(events)")}
        with self.db:
            for name, spec in (("reviewed", "INTEGER NOT NULL DEFAULT 0"),
                               ("note", "TEXT NOT NULL DEFAULT ''"),
                               ("revision", "INTEGER NOT NULL DEFAULT 0")):
                if name not in columns:
                    self.db.execute(f"ALTER TABLE events ADD COLUMN {name} {spec}")

    def add(self, source, observation, duration, *, ts=None):
        """Count completed contacts in (now - 60s, now], including this one."""
        now = time.time_ns() // 1_000_000 if ts is None else ts
        with self.db:
            row = self.db.execute("""
                INSERT INTO events(ts, source, stage, client, offers, duration, recent, alert)
                VALUES (?, ?, ?, ?, ?, ?, 1, 0)
            """, (now, source, observation.stage, observation.client,
                  observation.offers, duration))
            counts = self.db.execute("""
                SELECT count(*) AS total,
                       sum(stage IN ('bad_id','bad_packet')) AS invalid,
                       max(stage IN ('offer','banner','bad_packet')) AS ssh,
                       max(stage='http') AS http, max(stage='tls') AS tls,
                       max(alert & 1) AS burst_alert, max(alert & 2) AS malformed_alert,
                       max(alert & 4) AS mixed_alert
                FROM events WHERE source = ? AND ts > ? AND ts <= ?
            """, (source, now - WINDOW_MS, now)).fetchone()
            alarm = rules_for_window(counts, observation.stage)
            self.db.execute("UPDATE events SET recent=?, alert=? WHERE id=?",
                            (counts["total"], alarm, row.lastrowid))
            self.db.execute("DELETE FROM events WHERE id <= ?", (row.lastrowid - self.retention,))
        return alarm

    def review(self, event_id, reviewed, note, revision):
        """Atomically update one alert. A stale browser must re-open the latest version."""
        if (type(event_id) is not int or not 0 < event_id < 2**63
                or type(revision) is not int or not 0 <= revision < 2**63
                or type(reviewed) is not bool or not isinstance(note, str)
                or len(note) > MAX_NOTE or "\x00" in note):
            raise ValueError("Invalid review")
        note.encode("utf-8")
        with self.db:
            cur = self.db.execute("""
                UPDATE events SET reviewed=?, note=?, revision=revision+1
                WHERE id=? AND alert!=0 AND revision=?
            """, (int(reviewed), note.strip(), event_id, revision))
        return cur.rowcount == 1

    def revision(self):
        return self.db.execute("SELECT coalesce(sum(revision),0) FROM events").fetchone()[0]

    def last_id(self):
        return self.db.execute("SELECT coalesce(max(id), 0) FROM events").fetchone()[0]

    def rows(self):
        return [dict(row) for row in self.db.execute("SELECT * FROM events ORDER BY id DESC")]

    def close(self):
        self.db.close()
