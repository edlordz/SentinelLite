"""Phase 8D: deterministic tests of operational telemetry and safe UI views."""

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from dashboard.app import create_app
from dashboard.operations import read_operations

REFERENCE = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


class TestDashboardOperations(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "ops.db"
        with closing(sqlite3.connect(self.db_path)) as db:
            db.executescript("""
                CREATE TABLE events (
                    channel TEXT NOT NULL, record_id INTEGER NOT NULL,
                    timestamp_utc TEXT, process_guid TEXT, process_id TEXT,
                    image TEXT, parent_image TEXT, command_line TEXT, sha256 TEXT,
                    PRIMARY KEY (channel, record_id)
                );
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL, record_id INTEGER NOT NULL,
                    rule_id TEXT NOT NULL, severity TEXT NOT NULL,
                    title TEXT NOT NULL, evidence TEXT NOT NULL
                );
            """)
            for rid, ts in (
                (1, "2026-12-10 08:00:00"),  # outside rolling 7 days
                (2, "2026-12-17 11:59:59"),  # older than 24 hours
                (3, "2026-12-18 11:59:00"),  # within 24 hours
                (4, "2026-12-18 11:59:30"),
            ):
                db.execute(
                    "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)",
                    ("sysmon", rid, ts, f"{{{rid}}}", str(rid),
                     "test.exe", "parent.exe", "demo", None),
                )
            for rid, rule in ((1, "SL-001"), (3, "SL-003"), (4, "SL-003")):
                db.execute(
                    "INSERT INTO alerts (channel, record_id, rule_id, severity, title, evidence) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    ("sysmon", rid, rule, "LOW", "Lab test", "Synthetic"),
                )
            db.commit()
        self.client = TestClient(create_app(self.db_path))

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def snapshot(self):
        return read_operations(self.db_path, now=REFERENCE)

    def test_rolling_24hour_counts_exclude_old_events(self):
        snap = self.snapshot()
        self.assertEqual(snap["events_24h"], 2)
        self.assertEqual(snap["alerts_24h"], 2)
        self.assertEqual(snap["events_7d"], 3)
        self.assertEqual(snap["alerts_7d"], 2)

    def test_daily_buckets_are_chronological(self):
        snap = self.snapshot()
        days = snap["daily"]
        self.assertEqual(len(days), 7)
        self.assertEqual(days[0]["day"], "2026-12-12")
        self.assertEqual(days[-1]["day"], "2026-12-18")
        self.assertEqual(days[-1]["events"], 2)
        self.assertEqual(days[-1]["alerts"], 2)
        self.assertEqual(sum(day["events"] for day in days), 3)

    def test_rule_counts_are_all_time_and_stable(self):
        self.assertEqual(
            self.snapshot()["top_rules"],
            [{"rule_id": "SL-003", "total": 2}, {"rule_id": "SL-001", "total": 1}],
        )

    def test_recent_data_is_not_a_monitor_heartbeat(self):
        snap = self.snapshot()
        self.assertEqual(snap["freshness"], "recent")
        self.assertEqual(snap["monitor_status"], "unverified")
        self.assertEqual(snap["event_age_seconds"], 30)
        self.assertIn("2026-12-18 11:59:30", snap["last_event_utc"])

    def test_old_data_displays_historical_state(self):
        later = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
        snap = read_operations(self.db_path, now=later)
        self.assertEqual(snap["freshness"], "historical")
        self.assertEqual(snap["events_24h"], 0)
        self.assertEqual(snap["alerts_24h"], 0)

    def test_empty_database_has_no_fake_health(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("DELETE FROM alerts")
            db.execute("DELETE FROM events")
            db.commit()
        snap = self.snapshot()
        self.assertEqual(snap["freshness"], "empty")
        self.assertEqual(snap["monitor_status"], "unverified")
        self.assertIsNone(snap["last_event_utc"])
        self.assertEqual(snap["peak_events"], 1)
        self.assertEqual(sum(x["events"] for x in snap["daily"]), 0)

    def test_future_timestamps_report_clock_skew(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("UPDATE events SET timestamp_utc = '2026-12-19 12:00:00' WHERE record_id = 4")
            db.commit()
        snap = self.snapshot()
        self.assertEqual(snap["freshness"], "clock_skew")
        self.assertEqual(snap["events_24h"], 1)

    def test_html_view_is_read_only_and_no_monitor_claim(self):
        before = hashlib.sha256(self.db_path.read_bytes()).hexdigest()
        response = self.client.get("/operations")
        after = hashlib.sha256(self.db_path.read_bytes()).hexdigest()
        self.assertEqual(response.status_code, 200)
        self.assertIn("Operational visibility", response.text)
        self.assertIn("Unverified", response.text)
        self.assertIn("Database activity is not a monitor-process heartbeat", response.text)
        self.assertIn("Seven-day activity", response.text)
        self.assertEqual(before, after)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(self.client.get("/health").json()["mode"], "review_only")

    def test_missing_database_does_not_create_or_write_files(self):
        missing = Path(self.temp.name) / "missing.db"
        client = TestClient(create_app(missing))
        try:
            response = client.get("/operations")
            self.assertEqual(response.status_code, 503)
            self.assertIn("Database unavailable", response.text)
            self.assertFalse(missing.exists())
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
