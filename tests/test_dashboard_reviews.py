"""Phase 8C: browser reviews, CSRF, approval and evidence preservation.

Uses disposable SQLite databases; never operates on real endpoint processes.
"""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient

from agent.triage import REVIEW_SCHEMA
from dashboard.app import create_app


class TestDashboardReviews(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "reviews.db"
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
            db.executescript(REVIEW_SCHEMA)
            db.execute(
                "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)",
                ("sysmon", 1, "2026-12-11", "{process-guid}", "1234",
                 r"C:\Temp\demo.exe", r"C:\Windows\parent.exe", "demo", "ABCD"),
            )
            db.execute(
                "INSERT INTO alerts (channel,record_id,rule_id,severity,title,evidence) "
                "VALUES (?,?,?,?,?,?)",
                ("sysmon", 1, "SL-003", "LOW", "Lab detection", "Immutable evidence"),
            )
            db.commit()
        self.client = TestClient(create_app(self.db_path))

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def form(self, *, status="investigating", note="Reviewing parent process",
             confirmation="REVIEW 1", csrf=None):
        if csrf is None:
            import re
            page = self.client.get("/alerts/1")
            self.assertEqual(page.status_code, 200)
            match = re.search(r'name="csrf_token" value="([a-f0-9]{64})"', page.text)
            self.assertIsNotNone(match)
            csrf = match.group(1)
        return {
            "csrf_token": csrf, "status": status, "note": note,
            "confirmation": confirmation,
        }

    def counts(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            return (
                db.execute("SELECT COUNT(*) FROM alert_reviews").fetchone()[0],
                db.execute("SELECT COUNT(*) FROM review_audit").fetchone()[0],
            )

    def test_review_form_appears_once_after_evidence(self):
        """Template must not inject review markup into title or breadcrumb."""
        page = self.client.get("/alerts/1")
        self.assertEqual(page.status_code, 200)
        self.assertIn("<title>Alert #1 — SentinelLite</title>", page.text)
        self.assertEqual(page.text.count('action="/alerts/1/review"'), 1)
        self.assertEqual(page.text.count('name="csrf_token"'), 1)
        self.assertLess(
            page.text.index("IMMUTABLE EVIDENCE"),
            page.text.index('action="/alerts/1/review"'),
        )

    def test_review_form_token_cookie_security_headers(self):
        page = self.client.get("/alerts/1")
        self.assertEqual(page.status_code, 200)
        self.assertIn('action="/alerts/1/review"', page.text)
        self.assertIn('name="csrf_token"', page.text)
        self.assertIn('name="confirmation"', page.text)
        self.assertIn('HttpOnly', page.headers.get('set-cookie', ''))
        self.assertIn('samesite=strict', page.headers.get('set-cookie', '').lower())
        self.assertIn("script-src 'none'", page.headers['content-security-policy'])
        self.assertEqual(self.client.get("/health").json()["mode"], "review_only")
        self.assertEqual(self.counts(), (0, 0))

    def test_authorized_review_persists_and_preserves_evidence(self):
        response = self.client.post("/alerts/1/review", data=self.form(), follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/alerts/1?saved=1")
        self.assertEqual(self.counts(), (1, 1))
        with closing(sqlite3.connect(self.db_path)) as db:
            status = db.execute("SELECT status FROM alert_reviews WHERE alert_id=1").fetchone()[0]
            evidence = db.execute("SELECT evidence FROM alerts WHERE id=1").fetchone()[0]
        self.assertEqual(status, "investigating")
        self.assertEqual(evidence, "Immutable evidence")
        details = self.client.get(response.headers["location"])
        self.assertIn("Review saved", details.text)
        self.assertIn("Reviewing parent process", details.text)
        self.assertIn("new", details.text)
        self.assertIn("investigating", details.text)
        self.assertIn("Lab detection", self.client.get("/?status=investigating").text)

    def test_review_transitions_are_audited(self):
        self.client.post("/alerts/1/review", data=self.form())
        self.client.post("/alerts/1/review", data=self.form(status="benign", note="Verified installer"))
        self.assertEqual(self.counts(), (1, 2))
        with closing(sqlite3.connect(self.db_path)) as db:
            changes = db.execute(
                "SELECT previous_status,new_status FROM review_audit ORDER BY id"
            ).fetchall()
        self.assertEqual(changes, [("new", "investigating"), ("investigating", "benign")])

    def test_missing_cookie_and_wrong_token_blocked(self):
        form = self.form()
        self.client.cookies.clear()
        self.assertEqual(self.client.post("/alerts/1/review", data=form).status_code, 403)
        form = self.form()
        form["csrf_token"] = "0" * 64
        self.assertEqual(self.client.post("/alerts/1/review", data=form).status_code, 403)
        self.assertEqual(self.counts(), (0, 0))

    def test_wrong_confirmation_rejected(self):
        response = self.client.post(
            "/alerts/1/review", data=self.form(confirmation=" REVIEW 1")
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Type REVIEW 1 exactly", response.text)
        self.assertEqual(self.counts(), (0, 0))

    def test_invalid_status_and_note_rejected(self):
        for args in (
            {"status": "terminated"},
            {"note": ""},
            {"note": " "},
            {"note": "x" * 501},
        ):
            with self.subTest(args=args):
                response = self.client.post("/alerts/1/review", data=self.form(**args))
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.counts(), (0, 0))

    def test_bad_method_and_duplicate_fields_rejected(self):
        self.form()  # establish session
        response = self.client.post(
            "/alerts/1/review", content=b"status=benign", headers={"content-type": "application/json"},
        )
        self.assertEqual(response.status_code, 415)
        response = self.client.post(
            "/alerts/1/review", content="status=new&status=benign",
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/alerts/1/review").status_code, 405)
        self.assertEqual(self.counts(), (0, 0))

    def test_cross_origin_request_rejected(self):
        data = self.form()
        response = self.client.post(
            "/alerts/1/review", data=data, headers={"origin": "https://attacker.example"},
        )
        self.assertEqual(response.status_code, 403)
        response = self.client.post(
            "/alerts/1/review", data=data, headers={"sec-fetch-site": "cross-site"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.counts(), (0, 0))

    def test_note_is_escaped_on_detail_page(self):
        note = '<script>alert("evil")</script>'
        response = self.client.post("/alerts/1/review", data=self.form(note=note))
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(note, response.text)
        self.assertIn("&lt;script&gt;", response.text)
        self.assertEqual(self.counts(), (1, 1))

    def test_missing_alert_and_missing_db_are_safe(self):
        self.assertEqual(self.client.get("/alerts/999").status_code, 404)
        self.assertEqual(self.client.post("/alerts/999/review", data=self.form()).status_code, 403)
        missing = Path(self.temp.name) / "absent.db"
        client = TestClient(create_app(missing))
        try:
            self.assertEqual(client.get("/alerts/1").status_code, 503)
            self.assertFalse(missing.exists())
        finally:
            client.close()
        self.assertEqual(self.counts(), (0, 0))


if __name__ == "__main__":
    unittest.main()
