"""Reproducible, clearly labeled synthetic data for the portfolio walkthrough."""
import argparse
import random
from datetime import datetime, timezone
from pathlib import Path

from .store import History, Observation


def fixture():
    rng = random.Random(312)
    end = int(datetime(2026, 12, 1, 18, 0, tzinfo=timezone.utc).timestamp() * 1000)
    clients = ["OpenSSH", "PuTTY", "Dropbear", "Go SSH", "libssh", "Paramiko"]
    sources = [f"{rng.choice(['192.0.2', '198.51.100', '203.0.113'])}.{i}" for i in range(8, 36)]
    timeline = []

    def add(ts, source=None, stage=None, client=None):
        source = source or rng.choice(sources)
        stage = stage or rng.choices(
            ["offer", "banner", "http", "tls", "bad_id", "bad_packet", "idle", "closed"],
            weights=[46, 20, 10, 5, 6, 4, 5, 4])[0]
        if stage in {"offer", "banner", "bad_packet"}:
            client = client or rng.choice(clients)
        else:
            client = {"http": "HTTP", "tls": "TLS"}.get(stage, "Unknown")
        obs = Observation(stage, client, rng.randint(5, 14) if stage == "offer" else None)
        timeline.append((ts, source, obs, 3000 if stage == "idle" else rng.randint(2, 174)))

    for _ in range(480):
        add(end - rng.randrange(3_600_001, 86_400_000))
    volumes = [2, 4, 3, 6, 10, 7, 4, 5, 6, 3, 4, 9, 16, 10, 5, 8, 4, 3, 6, 7, 12, 8, 5, 4, 6, 10, 15, 7, 4, 1]
    for index, size in enumerate(volumes):
        for _ in range(size):
            add(end - (30 - index) * 120_000 + rng.randrange(1, 119_000))
    for offset, host in [(2550, "192.0.2.84"), (1320, "203.0.113.51")]:
        for n in range(8):
            add(end - (offset - n * 3) * 1000, host, "offer", "OpenSSH")
    for n, stage in enumerate(("http", "banner", "tls")):
        add(end - (422 - n * 8) * 1000, "198.51.100.72", stage)
    for n, stage in enumerate(("bad_id", "bad_packet", "bad_id")):
        add(end - (199 - n * 7) * 1000, "192.0.2.91", stage)
    for n in range(5):
        add(end - (42 - n * 6) * 1000, "203.0.113.43", "banner", "Paramiko")
    add(end - 12_000, "192.0.2.28", "http")
    add(end - 5_000, "198.51.100.16", "offer", "OpenSSH")
    history = History()
    try:
        for ts, source, obs, duration in sorted(timeline, key=lambda e: e[0]):
            history.add(source, obs, duration, ts=ts)
        baseline = history.rows()
        steps = [Observation("http", "HTTP"), Observation("tls", "TLS"),
                 Observation("offer", "OpenSSH", 9), Observation("bad_id"),
                 Observation("bad_packet", "OpenSSH"), Observation("bad_id")]
        for n, event in enumerate(steps):
            history.add("192.0.2.117", event, 11 + n, ts=end + (n + 1) * 1000)
        return dict(now=end, rows=baseline, burst=history.rows()[:6][::-1])
    finally:
        history.close()


if __name__ == "__main__":
    from .web import page
    parser = argparse.ArgumentParser(description="Build a stand-alone, offline dashboard demo")
    parser.add_argument("output", type=Path, nargs="?", default=Path("Perch-Demo-v2.html"))
    target = parser.parse_args().output
    target.write_bytes(page("offline"))
    print(f"Wrote {target}")
