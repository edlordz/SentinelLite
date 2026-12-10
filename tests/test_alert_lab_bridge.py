"""Test the separation between alert evidence and laboratory responses."""

from contextlib import closing
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent.triage import TriageError, get_alert, review_alert
from response.alert_lab_bridge import (
    AlertLabError,
    list_lab_demos,
    run_lab_demo,
)


class TestAlertLabBridge(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db = root / "alerts.db"
        self.lab = root / "samples"
        self.lab.mkdir()
        self.sample = self.lab / "harmless.txt"
        self.sample.write_text("Safe laboratory demonstration", encoding="utf-8")
        self.event = {
            "record_id": 100,
            "event_id": 1,
            "timestamp_utc": "2026-12-10 07:00:00.000",
            "process_guid": "{synthetic-guid}",
            "process_id": "7777",
            "image": r"C:\Users\Example\AppData\Local\Temp\demo.exe",
            "parent_image": r"C:\Windows\explorer.exe",
            "command_line": "demo.exe",
            "sha256": "SYNTHETIC",
        }
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.executescript("""
                CREATE TABLE events (
                    channel TEXT NOT NULL, record_id INTEGER NOT NULL,
                    event_id INTEGER NOT NULL, timestamp_utc TEXT,
                    process_guid TEXT, process_id TEXT, image TEXT,
                    parent_image TEXT, command_line TEXT, sha256 TEXT,
                    PRIMARY KEY (channel, record_id)
                );
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL, record_id INTEGER NOT NULL,
                    rule_id TEXT NOT NULL, severity TEXT NOT NULL,
                    title TEXT NOT NULL, evidence TEXT NOT NULL
                );
            """)
            conn.execute(
                """INSERT INTO events
                   (channel,record_id,event_id,timestamp_utc,process_guid,
                    process_id,image,parent_image,command_line,sha256)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                ("test-channel", 100, 1, self.event["timestamp_utc"],
                 self.event["process_guid"], self.event["process_id"],
                 self.event["image"], self.event["parent_image"],
                 self.event["command_line"], self.event["sha256"]),
            )
            conn.execute(
                """INSERT INTO alerts (channel,record_id,rule_id,severity,
                   title,evidence) VALUES (?,?,?,?,?,?)""",
                ("test-channel", 100, "SL-003", "LOW", "Test temp launch",
                 "Synthetic event only"),
            )
        self.alert_id = get_alert(1, self.db)["id"]

    def tearDown(self):
        self.temp.cleanup()

    def mark_investigating(self):
        review_alert(self.alert_id, "investigating", "Manual test review",
                     approved=True, db_path=self.db)

    def test_approval_required(self):
        self.mark_investigating()
        with patch("response.alert_lab_bridge.quarantine_with_lab_process") as run:
            with self.assertRaises(AlertLabError):
                run_lab_demo(self.alert_id, self.sample, db_path=self.db,
                             lab_root=self.lab)
            run.assert_not_called()

    def test_new_alert_cannot_trigger_demo(self):
        with patch("response.alert_lab_bridge.quarantine_with_lab_process") as run:
            with self.assertRaises(AlertLabError):
                run_lab_demo(self.alert_id, self.sample, approved=True,
                             db_path=self.db, lab_root=self.lab)
            run.assert_not_called()

    def test_benign_alert_cannot_trigger_demo(self):
        review_alert(self.alert_id, "benign", "Known installer",
                     approved=True, db_path=self.db)
        with patch("response.alert_lab_bridge.quarantine_with_lab_process") as run:
            with self.assertRaises(AlertLabError):
                run_lab_demo(self.alert_id, self.sample, approved=True,
                             db_path=self.db, lab_root=self.lab)
            run.assert_not_called()

    def test_outside_lab_refused_before_response(self):
        self.mark_investigating()
        outside = self.db.parent / "outside.txt"
        outside.write_text("untouched", encoding="utf-8")
        with patch("response.alert_lab_bridge.quarantine_with_lab_process") as run:
            with self.assertRaises(AlertLabError):
                run_lab_demo(self.alert_id, outside, approved=True,
                             db_path=self.db, lab_root=self.lab)
            run.assert_not_called()

    def test_success_writes_separate_audit_without_changing_evidence(self):
        self.mark_investigating()
        before = get_alert(self.alert_id, self.db)
        with patch("response.alert_lab_bridge.quarantine_with_lab_process",
                   return_value="a" * 32) as run:
            result = run_lab_demo(self.alert_id, self.sample, approved=True,
                                  db_path=self.db, lab_root=self.lab)
        run.assert_called_once()
        self.assertEqual(result["mode"], "LAB_DEMO_ONLY")
        self.assertFalse(result["alert_target_modified"])
        self.assertEqual(get_alert(self.alert_id, self.db), before)
        audit = list_lab_demos(self.db)
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["quarantine_item_id"], "a" * 32)
        self.assertEqual(audit[0]["alert_id"], self.alert_id)

    def test_response_failure_does_not_log_success(self):
        self.mark_investigating()
        with patch("response.alert_lab_bridge.quarantine_with_lab_process",
                   side_effect=RuntimeError("lab response failed")):
            with self.assertRaises(RuntimeError):
                run_lab_demo(self.alert_id, self.sample, approved=True,
                             db_path=self.db, lab_root=self.lab)
        self.assertEqual(list_lab_demos(self.db), [])

    def test_invalid_or_unknown_alert_rejected(self):
        self.mark_investigating()
        with patch("response.alert_lab_bridge.quarantine_with_lab_process") as run:
            with self.assertRaises(ValueError):
                run_lab_demo(0, self.sample, approved=True,
                             db_path=self.db, lab_root=self.lab)
            with self.assertRaises(TriageError):
                run_lab_demo(999, self.sample, approved=True,
                             db_path=self.db, lab_root=self.lab)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
