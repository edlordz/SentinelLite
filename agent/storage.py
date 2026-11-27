
"""SentinelLite - Persistent event and alert storage."""

import sqlite3
from contextlib import closing
from pathlib import Path

from agent.collector import LOG_NAME
from agent.detection import detect

DB_PATH = Path(__file__).resolve().parents[1] / "data" / "sentinellite.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    channel TEXT NOT NULL,
    record_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    timestamp_utc TEXT,
    process_guid TEXT,
    process_id TEXT,
    image TEXT,
    parent_image TEXT,
    command_line TEXT,
    sha256 TEXT,
    PRIMARY KEY (channel, record_id)
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel TEXT NOT NULL,
    record_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (channel, record_id, rule_id),
    FOREIGN KEY (channel, record_id)
        REFERENCES events(channel, record_id)
);
"""


def save_events(events, db_path=DB_PATH):
    """Store events and their alerts without duplicates."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    saved_events = 0
    saved_alerts = 0

    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")

        with conn:
            conn.executescript(SCHEMA)

        with conn:
            for event in events:
                record_id = event.get("record_id")

                if type(record_id) is not int or record_id < 1:
                    raise ValueError("Event requires a valid record_id")

                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO events
                    (channel, record_id, event_id, timestamp_utc,
                     process_guid, process_id, image, parent_image,
                     command_line, sha256)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        LOG_NAME,
                        record_id,
                        event["event_id"],
                        event.get("timestamp_utc"),
                        event.get("process_guid"),
                        event.get("process_id"),
                        event.get("image"),
                        event.get("parent_image"),
                        event.get("command_line"),
                        event.get("sha256"),
                    ),
                )

                if cursor.rowcount == 0:
                    continue

                saved_events += 1

                for alert in detect(event):
                    result = conn.execute(
                        """
                        INSERT OR IGNORE INTO alerts
                        (channel, record_id, rule_id, severity,
                         title, evidence)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            LOG_NAME,
                            record_id,
                            alert["rule_id"],
                            alert["severity"],
                            alert["title"],
                            alert["evidence"],
                        ),
                    )
                    saved_alerts += result.rowcount

    return {
        "events_saved": saved_events,
        "alerts_saved": saved_alerts,
    }


def get_last_record_id(db_path=DB_PATH):
    """Return the newest stored Sysmon event record ID."""
    db_path = Path(db_path)

    if not db_path.exists():
        return 0

    with closing(sqlite3.connect(db_path)) as conn:
        row = conn.execute(
            "SELECT MAX(record_id) FROM events WHERE channel = ?",
            (LOG_NAME,),
        ).fetchone()

    return int(row[0]) if row[0] is not None else 0
