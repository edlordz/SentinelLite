from contextlib import closing
import sqlite3
import tempfile
import unittest
from pathlib import Path

from agent.storage import save_events


class TestStorage(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "test.db"

        self.event = {
            "event_id": 1,
            "record_id": 100,
            "timestamp_utc": "2026-11-27 12:00:00.000",
            "process_guid": "{test-guid}",
            "process_id": "1234",
            "image": r"C:\Windows\System32\cmd.exe",
            "parent_image": r"C:\Office\WINWORD.EXE",
            "command_line": "cmd.exe",
            "sha256": "TESTHASH",
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_event_and_alert_saved(self):
        result = save_events([self.event], self.db_path)

        self.assertEqual(result["events_saved"], 1)
        self.assertEqual(result["alerts_saved"], 1)

        with closing(sqlite3.connect(self.db_path)) as conn:
            event_count = conn.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]

            alert = conn.execute(
                "SELECT rule_id, severity FROM alerts"
            ).fetchone()

        self.assertEqual(event_count, 1)
        self.assertEqual(alert, ("SL-002", "HIGH"))

    def test_duplicate_event_ignored(self):
        save_events([self.event], self.db_path)
        result = save_events([self.event], self.db_path)

        self.assertEqual(result["events_saved"], 0)
        self.assertEqual(result["alerts_saved"], 0)

    def test_invalid_record_id_rejected(self):
        self.event["record_id"] = None

        with self.assertRaises(ValueError):
            save_events([self.event], self.db_path)


if __name__ == "__main__":
    unittest.main()

