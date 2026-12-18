"""Phase 8E: monitor sessions, identity verification and read-only dashboard."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
import os
import sqlite3
import sys
import tempfile
import types
import unittest

from agent.heartbeat import (
    MonitorAlreadyRunning,
    MonitorSessionLost,
    begin_session,
    finish_session,
    process_identity_matches,
    record_success,
)
from dashboard.monitor_health import read_monitor_health
from dashboard.operations import read_operations

BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    channel TEXT NOT NULL, record_id INTEGER NOT NULL, event_id INTEGER,
    timestamp_utc TEXT, process_guid TEXT, process_id TEXT,
    image TEXT, parent_image TEXT, command_line TEXT, sha256 TEXT,
    PRIMARY KEY (channel, record_id)
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, channel TEXT NOT NULL, record_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
    evidence TEXT NOT NULL
);
"""


class TestMonitorHealth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "health.db"
        # begin_session imports storage lazily. The fixture schema prevents
        # importing Windows Sysmon dependencies in the cross-platform tests.
        self.fake_storage = patch.dict(
            sys.modules, {"agent.storage": types.SimpleNamespace(SCHEMA=BASE_SCHEMA)}
        )
        self.fake_storage.start()

    def tearDown(self):
        self.fake_storage.stop()
        self.tmp.cleanup()

    def start(self):
        return begin_session(self.path, 5)

    def test_empty_db_can_initialize_session(self):
        sid = self.start()
        self.assertEqual(len(sid), 32)
        self.assertTrue(self.path.exists())
        health = read_monitor_health(self.path)
        self.assertEqual(health["status"], "starting")
        self.assertEqual(health["polls"], 0)
        finish_session(sid, self.path)

    def test_zero_event_success_counts_as_healthy(self):
        sid = self.start()
        record_success(sid, self.path, count=0, result={"events_saved": 0, "alerts_saved": 0})
        health = read_monitor_health(self.path)
        self.assertEqual(health["status"], "healthy")
        self.assertEqual(health["polls"], 1)
        self.assertEqual(health["events_read"], 0)
        finish_session(sid, self.path)

    def test_session_counters_and_clean_stop(self):
        sid = self.start()
        record_success(sid, self.path, count=4, result={"events_saved": 3, "alerts_saved": 2})
        record_success(sid, self.path, count=2, result={"events_saved": 1, "alerts_saved": 0})
        finish_session(sid, self.path)
        health = read_monitor_health(self.path)
        self.assertEqual(health["status"], "stopped")
        self.assertEqual(health["polls"], 2)
        self.assertEqual(health["events_read"], 6)
        self.assertEqual(health["events_saved"], 4)
        self.assertEqual(health["alerts_saved"], 2)

    def test_error_is_persisted_without_false_health(self):
        sid = self.start()
        finish_session(sid, self.path, error="Sysmon read failed")
        health = read_monitor_health(self.path)
        self.assertEqual(health["status"], "error")
        self.assertIn("Sysmon", health["last_error"])

    def test_second_live_monitor_is_rejected(self):
        sid = self.start()
        with self.assertRaises(MonitorAlreadyRunning):
            self.start()
        finish_session(sid, self.path)
        self.assertNotEqual(sid, self.start())

    def test_pid_reuse_or_crash_is_stale(self):
        self.start()
        with patch("dashboard.monitor_health.process_identity_matches", return_value=False):
            health = read_monitor_health(self.path)
        self.assertEqual(health["status"], "stale")

    def test_stale_when_heartbeat_expires_despite_live_process(self):
        sid = self.start()
        record_success(sid, self.path, count=0, result={"events_saved": 0, "alerts_saved": 0})
        with patch("dashboard.monitor_health.process_identity_matches", return_value=True):
            health = read_monitor_health(self.path, now=datetime.now(timezone.utc) + timedelta(minutes=2))
        self.assertEqual(health["status"], "stale")
        finish_session(sid, self.path)

    def test_unverified_when_process_cannot_be_inspected(self):
        sid = self.start()
        record_success(sid, self.path, count=0, result={"events_saved": 0, "alerts_saved": 0})
        with patch("dashboard.monitor_health.process_identity_matches", return_value=None):
            self.assertEqual(read_monitor_health(self.path)["status"], "unverified")
        finish_session(sid, self.path)

    def test_unknown_legacy_and_missing_db_do_not_write(self):
        self.assertEqual(read_monitor_health(self.path)["status"], "unverified")
        self.assertFalse(self.path.exists())
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(BASE_SCHEMA)
        before = self.path.read_bytes()
        self.assertEqual(read_monitor_health(self.path)["status"], "unverified")
        self.assertEqual(before, self.path.read_bytes())

    def test_bad_counts_rejected_and_finished_session_cannot_be_updated(self):
        sid = self.start()
        with self.assertRaises(ValueError):
            record_success(sid, self.path, count=-1, result={"events_saved": 0, "alerts_saved": 0})
        with self.assertRaises(ValueError):
            record_success(sid, self.path, count=0, result={"events_saved": 1.4, "alerts_saved": 0})
        finish_session(sid, self.path)
        with self.assertRaises(MonitorSessionLost):
            record_success(sid, self.path, count=0, result={"events_saved": 0, "alerts_saved": 0})

    def test_dashboard_operations_shows_health_and_does_not_write(self):
        sid = self.start()
        record_success(sid, self.path, count=0, result={"events_saved": 0, "alerts_saved": 0})
        before = self.path.read_bytes()
        snapshot = read_operations(self.path)
        after = self.path.read_bytes()
        self.assertEqual(snapshot["monitor_status"], "healthy")
        self.assertEqual(snapshot["monitor"]["polls"], 1)
        self.assertEqual(before, after)
        finish_session(sid, self.path)

    def test_missing_or_reused_pid_is_not_a_healthy_monitor(self):
        self.assertFalse(process_identity_matches(999999999, 0.0))
        sid = self.start()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("UPDATE monitor_sessions SET process_created=process_created-100 WHERE session_id=?", (sid,))
            db.commit()
        self.assertEqual(read_monitor_health(self.path)["status"], "stale")
        finish_session(sid, self.path)

    def test_future_heartbeat_is_clock_skew_not_healthy(self):
        sid = self.start()
        record_success(sid, self.path, count=0, result={"events_saved": 0, "alerts_saved": 0})
        future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("UPDATE monitor_sessions SET heartbeat_utc=? WHERE session_id=?", (future, sid))
            db.commit()
        self.assertEqual(read_monitor_health(self.path)["status"], "clock_skew")
        finish_session(sid, self.path)

    def test_operations_html_displays_verified_status_and_stop(self):
        from fastapi.testclient import TestClient
        from dashboard.app import create_app
        sid = self.start()
        record_success(sid, self.path, count=0, result={"events_saved": 0, "alerts_saved": 0})
        with TestClient(create_app(self.path)) as client:
            response = client.get("/operations")
            self.assertEqual(response.status_code, 200)
            self.assertIn("HEALTHY", response.text)
            self.assertIn("Recent successful polling", response.text)
            finish_session(sid, self.path)
            response = client.get("/operations")
            self.assertEqual(response.status_code, 200)
            self.assertIn("STOPPED", response.text)


if __name__ == "__main__":
    unittest.main()
