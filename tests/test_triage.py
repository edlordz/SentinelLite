"""Phase 7E-A: manual alert review tests (synthetic database only)."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from agent.triage import (
    TriageError,
    get_alert,
    get_review_history,
    list_alerts,
    review_alert,
)


class TestAlertTriage(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.database = Path(self.temporary.name) / "test.db"
        with closing(sqlite3.connect(self.database)) as db:
            db.executescript("""
                CREATE TABLE events (
                    channel TEXT NOT NULL,
                    record_id INTEGER NOT NULL,
                    timestamp_utc TEXT,
                    process_guid TEXT, process_id TEXT,
                    image TEXT, parent_image TEXT,
                    command_line TEXT, sha256 TEXT,
                    PRIMARY KEY (channel, record_id)
                );
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL,
                    record_id INTEGER NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    evidence TEXT NOT NULL
                );
            """)
            db.execute(
                """INSERT INTO events
                   (channel, record_id, timestamp_utc, process_guid, process_id,
                    image, parent_image, command_line, sha256)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("test-sysmon", 100, "2026-12-10 07:00:00", "{fake-guid}", "42",
                 r"C:\Lab\sample.exe", r"C:\Lab\parent.exe", "sample.exe", "FAKEHASH"),
            )
            db.execute(
                """INSERT INTO alerts
                   (channel, record_id, rule_id, severity, title, evidence)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                ("test-sysmon", 100, "SL-003", "LOW", "Temp execution", "Test evidence"),
            )
            db.commit()

    def tearDown(self):
        self.temporary.cleanup()

    def test_new_alert_listed(self):
        rows = list_alerts(self.database)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["review_status"], "new")
        self.assertEqual(rows[0]["rule_id"], "SL-003")

    def test_detail_shows_evidence(self):
        result = get_alert(1, self.database)
        self.assertEqual(result["evidence"], "Test evidence")
        self.assertEqual(result["sha256"], "FAKEHASH")

    def test_explicit_approval_required(self):
        with self.assertRaises(TriageError):
            review_alert(1, "benign", "Reviewed", db_path=self.database)
        self.assertEqual(get_alert(1, self.database)["review_status"], "new")

    def test_manual_review_and_audit_history(self):
        review_alert(1, "investigating", "Inspecting path", approved=True,
                     db_path=self.database)
        review_alert(1, "benign", "Recognized installer", approved=True,
                     db_path=self.database)
        self.assertEqual(get_alert(1, self.database)["review_status"], "benign")
        changes = get_review_history(1, self.database)
        self.assertEqual(len(changes), 2)
        self.assertEqual(changes[0]["previous_status"], "new")
        self.assertEqual(changes[1]["previous_status"], "investigating")
        self.assertEqual(changes[1]["new_status"], "benign")
        self.assertEqual(len(list_alerts(self.database, status="new")), 0)

    def test_invalid_status_and_blank_note_rejected(self):
        with self.assertRaises(ValueError):
            review_alert(1, "quarantined", "test", approved=True,
                         db_path=self.database)
        with self.assertRaises(ValueError):
            review_alert(1, "benign", "   ", approved=True,
                         db_path=self.database)

    def test_unknown_alert_rejected(self):
        with self.assertRaises(TriageError):
            review_alert(999, "benign", "Missing", approved=True,
                         db_path=self.database)

    def test_missing_db_is_not_created(self):
        missing = Path(self.temporary.name) / "missing.db"
        with self.assertRaises(TriageError):
            list_alerts(missing)
        self.assertFalse(missing.exists())

    def test_alert_evidence_is_unchanged_after_review(self):
        before = get_alert(1, self.database)
        review_alert(1, "escalated", "Needs further review", approved=True,
                     db_path=self.database)
        after = get_alert(1, self.database)
        for key in ("evidence", "image", "sha256", "process_guid", "rule_id"):
            self.assertEqual(before[key], after[key])


if __name__ == "__main__":
    unittest.main()
