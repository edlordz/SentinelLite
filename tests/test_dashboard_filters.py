"""Phase 8B tests: read-only filtering, literal search and pagination.

Synthetic SQLite only; no Sysmon or endpoint response operations.
"""

import hashlib
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient

from dashboard.app import create_app


class TestDashboardFilters(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "filters.db"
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
                    new_status TEXT NOT NULL, note TEXT NOT NULL,
                    reviewed_at TEXT NOT NULL
                );
            """)
            for i in range(1, 28):
                if i == 26:
                    rule, severity, title, image = (
                        "SL-002", "HIGH", "Office spawning shell", r"C:\Cases\COMMAND.exe"
                    )
                elif i == 27:
                    rule, severity, title, image = (
                        "SL-003", "LOW", "Literal 100%_match", r"C:\Cases\literal.exe"
                    )
                else:
                    rule, severity, title, image = (
                        "SL-003", "LOW", f"Routine detection {i}",
                        fr"C:\Temp\Updater{i}.exe"
                    )
                db.execute(
                    "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)",
                    ("sysmon", i, "2026-12-10 12:00:00", f"{{guid-{i}}}",
                     str(1000 + i), image, r"C:\parent.exe", "demo", "ABCD"),
                )
                db.execute(
                    "INSERT INTO alerts (channel,record_id,rule_id,severity,title,evidence) "
                    "VALUES (?,?,?,?,?,?)",
                    ("sysmon", i, rule, severity, title, "Original evidence"),
                )
            db.execute(
                "INSERT INTO alert_reviews VALUES (26, 'investigating', 'Checking shell', '2026-12-10')"
            )
            db.commit()
        self.client = TestClient(create_app(self.db_path))

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def test_rule_and_severity_filters(self):
        high = self.client.get("/?severity=HIGH")
        self.assertEqual(high.status_code, 200)
        self.assertIn("Office spawning shell", high.text)
        self.assertNotIn("Routine detection 25", high.text)
        only_rule = self.client.get("/?rule=SL-002")
        self.assertEqual(only_rule.status_code, 200)
        self.assertIn("Office spawning shell", only_rule.text)
        self.assertNotIn("Literal 100%_match", only_rule.text)

    def test_case_insensitive_title_and_process_search(self):
        result = self.client.get("/", params={"q": "uPdAtEr13.eXe"})
        self.assertEqual(result.status_code, 200)
        self.assertIn("Routine detection 13", result.text)
        self.assertNotIn("Routine detection 12", result.text)
        title = self.client.get("/", params={"q": "OFFICE SPAWNING"})
        self.assertIn("Office spawning shell", title.text)

    def test_wildcards_in_search_are_literal(self):
        exact = self.client.get("/", params={"q": "100%_match"})
        self.assertEqual(exact.status_code, 200)
        self.assertIn("Literal 100%_match", exact.text)
        self.assertNotIn("Routine detection 25", exact.text)
        not_wildcard = self.client.get("/", params={"q": "%"})
        self.assertIn("Literal 100%_match", not_wildcard.text)
        self.assertNotIn("Routine detection 25", not_wildcard.text)

    def test_combined_filters(self):
        right = self.client.get("/", params={
            "status": "investigating", "severity": "HIGH",
            "rule": "SL-002", "q": "command.EXE",
        })
        self.assertEqual(right.status_code, 200)
        self.assertIn("Office spawning shell", right.text)
        wrong = self.client.get("/", params={
            "status": "new", "severity": "HIGH", "rule": "SL-002",
        })
        self.assertEqual(wrong.status_code, 200)
        self.assertIn("No alerts match", wrong.text)
        self.assertNotIn("Inspect alert 26", wrong.text)

    def test_pagination_and_persistent_query_links(self):
        first = self.client.get("/", params={"q": "routine"})
        self.assertEqual(len(re.findall('aria-label="Inspect alert ', first.text)), 20)
        self.assertIn("Page 1 / 2", first.text)
        second = self.client.get("/", params={
            "status": "new", "severity": "LOW", "rule": "SL-003",
            "q": "routine", "page": 2,
        })
        self.assertEqual(second.status_code, 200)
        self.assertEqual(len(re.findall('aria-label="Inspect alert ', second.text)), 5)
        self.assertIn("Page 2 / 2", second.text)
        self.assertIn("q=routine&amp;page=1", second.text)
        self.assertIn("Showing <strong>21–25</strong> of <strong>25</strong>", second.text)

    def test_invalid_inputs_return_client_errors(self):
        for params in (
            {"status": "unknown"}, {"severity": "VERYHIGH"},
            {"rule": "invalid rule"}, {"q": "a" * 121},
            {"page": -1}, {"page": 100001},
        ):
            with self.subTest(params=params):
                self.assertEqual(self.client.get("/", params=params).status_code, 400)
        self.assertEqual(self.client.get("/?page=not-a-number").status_code, 422)

    def test_user_search_html_escaped(self):
        response = self.client.get("/", params={"q": '<script>alert("xss")</script>'})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('<script>alert("xss")</script>', response.text)
        self.assertIn("&lt;script&gt;", response.text)

    def test_read_only_integrity_and_security_headers(self):
        before = hashlib.sha256(self.db_path.read_bytes()).hexdigest()
        response = self.client.get("/", params={"q": "routine", "page": 2})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(before, hashlib.sha256(self.db_path.read_bytes()).hexdigest())
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.headers["x-frame-options"], "DENY")
        self.assertEqual(self.client.get("/health").json()["mode"], "review_only")

    def test_missing_database_is_not_created(self):
        missing = Path(self.temp.name) / "missing.db"
        extra = TestClient(create_app(missing))
        try:
            response = extra.get("/", params={"q": "python"})
            self.assertEqual(response.status_code, 503)
            self.assertEqual(extra.get("/health").status_code, 503)
            self.assertFalse(missing.exists())
        finally:
            extra.close()


if __name__ == "__main__":
    unittest.main()
