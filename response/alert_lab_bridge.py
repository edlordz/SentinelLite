"""SentinelLite - Link reviewed alerts to a *separate* lab-only response demo.

No process ID, executable path or command line from an alert is used as a
response target. This does not perform remediation of a detected threat.
"""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from agent.triage import DB_PATH, TriageError, get_alert
from response.lab_workflow import LabWorkflowError, quarantine_with_lab_process
from response.safety import LAB_ROOT, UnsafeTarget, inspect_candidate


class AlertLabError(RuntimeError):
    """The lab demonstration could not be completed safely."""


AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS lab_response_demos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    quarantine_item_id TEXT NOT NULL UNIQUE,
    lab_filename TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result = 'quarantined'),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (alert_id) REFERENCES alerts(id)
);
"""


def _prepare_audit(db_path):
    path = Path(db_path)
    if not path.is_file():
        raise AlertLabError("Alert database does not exist")
    with closing(sqlite3.connect(path, timeout=5)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(AUDIT_SCHEMA)


def run_lab_demo(alert_id, sample_file, *, approved=False, db_path=DB_PATH,
                 lab_root=LAB_ROOT):
    """Quarantine an unrelated lab sample while retaining alert context.

    This never targets any file or process from the alert. It only calls the
    existing restricted lab workflow after explicit approval and validation.
    """
    if approved is not True:
        raise AlertLabError("Explicit lab demonstration approval required")
    if type(alert_id) is not int or alert_id <= 0:
        raise ValueError("alert_id must be a positive integer")

    alert = get_alert(alert_id, db_path)
    if alert["review_status"] not in {"investigating", "escalated"}:
        raise AlertLabError(
            "An analyst must mark the alert investigating or escalated first"
        )

    # Preserve the original path for the safety checker so it can reject
    # linked lab roots before path resolution.
    root = Path(lab_root)
    try:
        candidate = inspect_candidate(sample_file, lab_root=root)
    except UnsafeTarget as exc:
        raise AlertLabError(f"Lab sample rejected: {exc}") from exc

    # quarantine_lab_file currently supports only files directly in lab root.
    if candidate.path.parent != root.resolve(strict=True):
        raise AlertLabError("Sample must be directly inside the lab directory")

    # Prepare the audit schema before any file operation; even a successful
    # preflight does not guarantee audit writes will always succeed afterward.
    _prepare_audit(db_path)

    item_id = quarantine_with_lab_process(
        candidate.path, approve=True, lab_root=root
    )

    try:
        with closing(sqlite3.connect(db_path, timeout=5)) as conn:
            conn.execute("PRAGMA foreign_keys = ON")
            with conn:
                conn.execute(
                    """INSERT INTO lab_response_demos
                       (alert_id, quarantine_item_id, lab_filename, result)
                       VALUES (?, ?, ?, 'quarantined')""",
                    (alert_id, item_id, candidate.path.name),
                )
    except sqlite3.Error as exc:
        # The item may already have been quarantined. Preserve the ID in the
        # error so the user can recover it rather than silently losing track.
        raise AlertLabError(
            f"Lab sample quarantined as {item_id}, but audit save failed. "
            "Retain this ID for manual restoration."
        ) from exc

    return {
        "alert_id": alert_id,
        "alert_rule": alert["rule_id"],
        "review_status": alert["review_status"],
        "quarantine_item_id": item_id,
        "lab_filename": candidate.path.name,
        "mode": "LAB_DEMO_ONLY",
        "alert_target_modified": False,
    }


def list_lab_demos(db_path=DB_PATH):
    """Return the lab demo audit trail (no endpoint changes)."""
    _prepare_audit(db_path)
    with closing(sqlite3.connect(db_path, timeout=5)) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(
            """SELECT id, alert_id, quarantine_item_id, lab_filename,
                      result, created_at
               FROM lab_response_demos ORDER BY id DESC"""
        )]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Associate a reviewed alert with a separate lab response demo"
    )
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("demo")
    run.add_argument("--id", type=int, required=True, help="Reviewed alert ID")
    run.add_argument("--file", type=Path, required=True, help="Harmless lab sample")
    sub.add_parser("history")
    args = parser.parse_args(argv)

    try:
        if args.action == "history":
            print(json.dumps(list_lab_demos(), indent=2))
            return 0

        selected = get_alert(args.id)
        print(f"Alert #{args.id}: {selected['rule_id']} ({selected['review_status']})")
        print(f"Historical alert image (NOT TARGETED): {selected['image']}")
        print(f"Unrelated lab sample: {args.file}")
        print("Only the disposable lab process and selected lab file can be affected.")
        confirmation = input(f"Type LAB DEMO {args.id} to authorize: ")
        if confirmation != f"LAB DEMO {args.id}":
            print("Cancelled. No demo executed.")
            return 1

        result = run_lab_demo(args.id, args.file, approved=True)
        print(json.dumps(result, indent=2))
        print("Restore using: python -m response.lab_workflow restore --id <item>")
        return 0
    except (AlertLabError, LabWorkflowError, TriageError, UnsafeTarget,
            ValueError, OSError, sqlite3.Error) as exc:
        print(f"Lab demo refused or failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
