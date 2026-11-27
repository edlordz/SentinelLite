
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

from agent.monitor import scan_once
from agent.storage import get_last_record_id, save_events


class TestMonitor(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "monitor.db"

        self.event = {
            "event_id": 1,
            "record_id": 100,
            "timestamp_utc": "2026-11-27 12:00:00.000",
            "process_guid": "{test-process}",
            "process_id": "1234",
            "image": r"C:\Windows\System32\notepad.exe",
            "parent_image": r"C:\Windows\explorer.exe",
            "command_line": "notepad.exe",
            "sha256": "TESTHASH",
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_checkpoint_persists(self):
        self.assertEqual(get_last_record_id(self.db), 0)

        save_events([self.event], self.db)

        self.assertEqual(get_last_record_id(self.db), 100)

    @patch("agent.monitor.get_recent_events")
    @patch("agent.monitor.get_events_after")
    def test_monitor_resumes(self, mock_query, mock_latest):
        mock_latest.return_value = [self.event]
        mock_query.side_effect = [[self.event], []]

        count, result = scan_once(self.db)
        self.assertEqual(count, 1)
        self.assertEqual(result["events_saved"], 1)

        count, result = scan_once(self.db)
        self.assertEqual(count, 0)
        self.assertEqual(result["events_saved"], 0)

        self.assertEqual(
            mock_query.call_args_list,
            [call(0, 100), call(100, 100)],
        )

    @patch("agent.monitor.get_recent_events")
    def test_log_reset_detected(self, mock_latest):
        save_events([self.event], self.db)
        mock_latest.return_value = [{"record_id": 10}]

        with self.assertRaises(RuntimeError):
            scan_once(self.db)


if __name__ == "__main__":
    unittest.main()
