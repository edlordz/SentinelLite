"""Phase 8A: six dashboard tests using a synthetic SQLite database.

No tests contact Sysmon or invoke endpoint response functionality.
"""

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient

from dashboard.app import create_app


class TestReadOnlyDashboard(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "sentinellite_test.db"
        with closing(sqlite3.connect(self.db_path)) as db:
            db.executescript("""
                CREATE TABLE events (
                    channel TEXT NOT NULL, record_id INTEGER NOT NULL,
                    timestamp_utc TEXT, process_guid TEXT, process_id TEXT,
                    image TEXT, parent_image TEXT, command_line TEXT, sha256 TEXT,
                    PRIMARY KEY(channel, record_id)
                );
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL, record_id INTEGER NOT NULL,
                    rule_id TEXT NOT NULL, severity TEXT NOT NULL,
                    title TEXT NOT NULL, evidence TEXT NOT NULL
                );
                CREATE TABLE alert_reviews (
                    alert_id INTEGER PRIMARY KEY, status TEXT NOT NULL,
                    note TEXT NOT NULL, reviewed_at TEXT NOT NULL
                );
                CREATE TABLE review_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id INTEGER NOT NULL, previous_status TEXT NOT NULL,
                    new_status TEXT NOT NULL, note TEXT NOT NULL, reviewed_at TEXT NOT NULL
                );
                CREATE TABLE lab_response_demos (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id INTEGER NOT NULL, quarantine_item_id TEXT NOT NULL,
                    lab_filename TEXT NOT NULL, result TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
            """)
            db.executemany(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    ("sysmon", 100, "2026-12-10 12:00:00", "{guid-one}", "1100",
                     r"C:\\Lab\\updater.exe", r"C:\\Windows\\parent.exe", "updater.exe /quiet", "ABCD"),
                    ("sysmon", 101, "2026-12-10 12:01:00", "{guid-two}", "1101",
                     "<script>alert('xss')</script>.exe", r"C:\\Windows\\parent.exe", "test", "EFGH"),
                ],
            )
            db.executemany(
                "INSERT INTO alerts (channel,record_id,rule_id,severity,title,evidence) VALUES (?,?,?,?,?,?)",
                [
                    ("sysmon", 100, "SL-003", "LOW", "Temp execution", "Evidence preserved"),
                    ("sysmon", 101, "SL-002", "HIGH", "Synthetic XSS test", "Evidence two"),
                ],
            )
            db.execute(
                "INSERT INTO alert_reviews VALUES (1, 'investigating', 'Checking parent process', '2026-12-10 12:02:00')"
            )
            db.execute(
                "INSERT INTO review_audit (alert_id,previous_status,new_status,note,reviewed_at) "
                "VALUES (1, 'new', 'investigating', 'Checking parent process', '2026-12-10 12:02:00')"
            )
            db.execute(
                "INSERT INTO lab_response_demos (alert_id,quarantine_item_id,lab_filename,result,created_at) "
                "VALUES (1, 'fake-item', 'harmless-demo.txt', 'quarantined', '2026-12-10 12:03:00')"
            )
            db.commit()
        self.client = TestClient(create_app(self.db_path))

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def test_overview_and_readonly_database(self):
        before = hashlib.sha256(self.db_path.read_bytes()).hexdigest()
        response = self.client.get("/")
        after = hashlib.sha256(self.db_path.read_bytes()).hexdigest()
        self.assertEqual(response.status_code, 200)
        self.assertIn("Security overview", response.text)
        self.assertIn("Temp execution", response.text)
        self.assertIn("harmless-demo.txt", response.text)
        self.assertEqual(before, after, "Dashboard must not mutate database")
        self.assertEqual(self.client.get("/health").json()["mode"], "review_only")

    def test_filtering_by_review_status(self):
        investigating = self.client.get("/?status=investigating")
        self.assertEqual(investigating.status_code, 200)
        self.assertIn("Temp execution", investigating.text)
        self.assertNotIn("Synthetic XSS test", investigating.text)
        unreviewed = self.client.get("/?status=new")
        self.assertIn("Synthetic XSS test", unreviewed.text)
        self.assertNotIn("Temp execution", unreviewed.text)

    def test_alert_evidence_and_review_history(self):
        response = self.client.get("/alerts/1")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Evidence preserved", response.text)
        self.assertIn("Checking parent process", response.text)
        self.assertIn("ABCD", response.text)
        self.assertIn("updater.exe /quiet", response.text)

    def test_missing_alert_and_invalid_filter(self):
        self.assertEqual(self.client.get("/alerts/999").status_code, 404)
        self.assertEqual(self.client.get("/?status=malicious").status_code, 400)
        self.assertEqual(self.client.get("/alerts/0").status_code, 404)

    def test_untrusted_event_text_is_html_escaped(self):
        response = self.client.get("/alerts/2")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("<script>alert('xss')</script>", response.text)
        self.assertIn("&lt;script&gt;", response.text)

    def test_missing_database_is_not_created(self):
        missing = Path(self.temp.name) / "not-present.db"
        client = TestClient(create_app(missing))
        try:
            response = client.get("/")
            self.assertEqual(response.status_code, 503)
            self.assertIn("Database unavailable", response.text)
            self.assertEqual(client.get("/health").status_code, 503)
            self.assertFalse(missing.exists())
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
