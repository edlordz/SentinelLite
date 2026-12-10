"""SentinelLite - Manual triage for stored Sysmon alerts.

Phase 7E-A: evidence review and audit history ONLY.
No process termination, file operations, or quarantine occurs here.
"""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[1] / "data" / "sentinellite.db"
VALID_STATUSES = ("new", "investigating", "benign", "escalated")


class TriageError(RuntimeError):
    """An alert review action could not be completed safely."""


REVIEW_SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_reviews (
    alert_id INTEGER PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('new', 'investigating', 'benign', 'escalated')),
    note TEXT NOT NULL,
    reviewed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (alert_id) REFERENCES alerts(id)
);
CREATE TABLE IF NOT EXISTS review_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    note TEXT NOT NULL,
    reviewed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (alert_id) REFERENCES alerts(id)
);
"""


def _connect(db_path):
    path = Path(db_path)
    if not path.is_file():
        raise TriageError(f"Alert database does not exist: {path}")
    connection = sqlite3.connect(path, timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _prepare(connection):
    connection.executescript(REVIEW_SCHEMA)


def list_alerts(db_path=DB_PATH, *, limit=20, status=None):
    """List stored alerts alongside their manual review status."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer between 1 and 100")
    if status is not None and status not in VALID_STATUSES:
        raise ValueError("Unknown review status")

    with closing(_connect(db_path)) as connection:
        _prepare(connection)
        statement = """
            SELECT a.id, a.rule_id, a.severity, a.title,
                   e.timestamp_utc, e.image,
                   COALESCE(r.status, 'new') AS review_status
            FROM alerts AS a
            JOIN events AS e
              ON a.channel = e.channel AND a.record_id = e.record_id
            LEFT JOIN alert_reviews AS r ON r.alert_id = a.id
        """
        args = []
        if status is not None:
            statement += " WHERE COALESCE(r.status, 'new') = ?"
            args.append(status)
        statement += " ORDER BY a.id DESC LIMIT ?"
        args.append(limit)
        return [dict(row) for row in connection.execute(statement, args)]


def get_alert(alert_id, db_path=DB_PATH):
    """Get evidence for one alert, without modifying endpoint state."""
    if type(alert_id) is not int or alert_id <= 0:
        raise ValueError("alert_id must be a positive integer")

    with closing(_connect(db_path)) as connection:
        _prepare(connection)
        row = connection.execute(
            """
            SELECT a.id, a.rule_id, a.severity, a.title, a.evidence,
                   e.timestamp_utc, e.process_guid, e.process_id,
                   e.image, e.parent_image, e.command_line, e.sha256,
                   COALESCE(r.status, 'new') AS review_status,
                   r.note AS review_note, r.reviewed_at
            FROM alerts AS a
            JOIN events AS e
              ON a.channel = e.channel AND a.record_id = e.record_id
            LEFT JOIN alert_reviews AS r ON r.alert_id = a.id
            WHERE a.id = ?
            """,
            (alert_id,),
        ).fetchone()
        if row is None:
            raise TriageError(f"Alert {alert_id} not found")
        return dict(row)


def review_alert(alert_id, status, note, *, approved=False, db_path=DB_PATH):
    """Record an explicitly approved human review with an audit entry.

    This records an assessment only. It never authorizes quarantine.
    """
    if approved is not True:
        raise TriageError("Explicit review approval required")
    if type(alert_id) is not int or alert_id <= 0:
        raise ValueError("alert_id must be a positive integer")
    if status not in VALID_STATUSES:
        raise ValueError("Invalid status")
    if not isinstance(note, str) or not note.strip() or len(note) > 500:
        raise ValueError("Review note must be 1-500 characters")

    with closing(_connect(db_path)) as connection:
        _prepare(connection)
        with connection:
            exists = connection.execute(
                "SELECT 1 FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if exists is None:
                raise TriageError(f"Alert {alert_id} not found")
            previous = connection.execute(
                "SELECT status FROM alert_reviews WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            previous_status = previous["status"] if previous else "new"
            connection.execute(
                """
                INSERT INTO alert_reviews (alert_id, status, note)
                VALUES (?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                  status = excluded.status,
                  note = excluded.note,
                  reviewed_at = CURRENT_TIMESTAMP
                """,
                (alert_id, status, note.strip()),
            )
            connection.execute(
                """
                INSERT INTO review_audit
                  (alert_id, previous_status, new_status, note)
                VALUES (?, ?, ?, ?)
                """,
                (alert_id, previous_status, status, note.strip()),
            )
    return {"alert_id": alert_id, "previous": previous_status, "current": status}


def get_review_history(alert_id, db_path=DB_PATH):
    if type(alert_id) is not int or alert_id <= 0:
        raise ValueError("alert_id must be a positive integer")
    with closing(_connect(db_path)) as connection:
        _prepare(connection)
        rows = connection.execute(
            """
            SELECT previous_status, new_status, note, reviewed_at
            FROM review_audit WHERE alert_id = ? ORDER BY id
            """,
            (alert_id,),
        )
        return [dict(row) for row in rows]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Review SentinelLite alerts (no endpoint response)"
    )
    parser.add_argument("--db", type=Path, default=DB_PATH,
                        help="SQLite database path (default: data/sentinellite.db)")
    commands = parser.add_subparsers(dest="action", required=True)
    recent = commands.add_parser("list", help="List alerts")
    recent.add_argument("--limit", type=int, default=20)
    recent.add_argument("--status", choices=VALID_STATUSES)
    details = commands.add_parser("show", help="Display evidence for an alert")
    details.add_argument("--id", type=int, required=True)
    audit = commands.add_parser("history", help="Show review changes")
    audit.add_argument("--id", type=int, required=True)
    review = commands.add_parser("review", help="Record a human assessment")
    review.add_argument("--id", type=int, required=True)
    review.add_argument("--status", choices=VALID_STATUSES, required=True)
    review.add_argument("--note", required=True)
    args = parser.parse_args(argv)

    try:
        if args.action == "list":
            result = list_alerts(args.db, limit=args.limit, status=args.status)
        elif args.action == "show":
            result = get_alert(args.id, args.db)
        elif args.action == "history":
            result = get_review_history(args.id, args.db)
        else:
            selected = get_alert(args.id, args.db)
            print(f"Alert #{args.id}: {selected['rule_id']} - {selected['title']}")
            print(f"Image: {selected['image']}")
            print(f"New review status: {args.status}")
            print("This records a review only. NO PROCESS OR FILE IS CHANGED.")
            confirmation = input(f"Type REVIEW {args.id} to confirm: ")
            if confirmation != f"REVIEW {args.id}":
                print("Cancelled. No review saved.")
                return 1
            result = review_alert(
                args.id, args.status, args.note, db_path=args.db, approved=True
            )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    except (TriageError, ValueError, sqlite3.Error, OSError) as exc:
        print(f"Review failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
