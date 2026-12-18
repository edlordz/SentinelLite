"""SentinelLite monitor sessions and health records (no endpoint actions).

One active writer is permitted per SQLite database. Monitor status combines a
recent successful heartbeat with PID + process creation time verification.
A heartbeat is monitoring evidence, not a guarantee the Sysmon event log is
lossless or that all events were successfully collected.
"""

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
import os
import sqlite3

import psutil

UTC = timezone.utc

SESSION_SCHEMA = """
CREATE TABLE IF NOT EXISTS monitor_sessions (
    session_id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    process_created REAL NOT NULL,
    started_utc TEXT NOT NULL,
    heartbeat_utc TEXT,
    last_success_utc TEXT,
    ended_utc TEXT,
    state TEXT NOT NULL CHECK (state IN ('running','stopped','error')),
    interval_seconds REAL NOT NULL,
    polls INTEGER NOT NULL DEFAULT 0,
    events_read INTEGER NOT NULL DEFAULT 0,
    events_saved INTEGER NOT NULL DEFAULT 0,
    alerts_saved INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_monitor_sessions_started
    ON monitor_sessions(started_utc DESC);
"""


class MonitorAlreadyRunning(RuntimeError):
    """A monitor with matching process identity is already registered."""


class MonitorSessionLost(RuntimeError):
    """The expected monitor session is no longer active."""


def _utc_now():
    return datetime.now(UTC).isoformat(timespec="microseconds")


def process_identity_matches(pid: int, created_at: float) -> bool | None:
    """True if same OS process; False if absent/reused; None if inaccessible."""
    try:
        proc = psutil.Process(pid)
        return bool(proc.is_running() and abs(proc.create_time() - created_at) < 0.05)
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return False
    except (psutil.AccessDenied, OSError):
        return None


def begin_session(db_path, interval_seconds: float) -> str:
    """Create a session and atomically reject a second live monitor.

    Creating the baseline event tables also supports an initially empty DB.
    Existing alert and event data are preserved. This module does not open
    or inspect the Sysmon event channel.
    """
    if not 1 <= interval_seconds <= 300:
        raise ValueError("interval_seconds must be 1 to 300")
    # Delayed import: reading heartbeat status in the dashboard must not import
    # Windows Sysmon collectors or require event-log privileges.
    from agent.storage import SCHEMA

    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pid = os.getpid()
    created = float(psutil.Process(pid).create_time())
    session_id = uuid4().hex
    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.executescript(SCHEMA)
        db.executescript(SESSION_SCHEMA)
        try:
            db.execute("BEGIN IMMEDIATE")
            for previous in db.execute(
                "SELECT pid, process_created FROM monitor_sessions WHERE state='running'"
            ):
                # Fail closed on inaccessible identity: do not create a competing
                # monitor just because its process cannot be inspected.
                matches = process_identity_matches(previous[0], previous[1])
                if matches is not False:
                    raise MonitorAlreadyRunning(
                        "Another monitor may still be running for this database. "
                        "Stop it before starting a second copy."
                    )
            db.execute(
                """INSERT INTO monitor_sessions
                   (session_id,pid,process_created,started_utc,state,interval_seconds)
                   VALUES (?,?,?,?, 'running', ?)""",
                (session_id, pid, created, _utc_now(), interval_seconds),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise
    return session_id


def record_success(session_id: str, db_path, *, count: int, result: dict):
    """Commit a heartbeat after a completed, successful Sysmon poll.

    Record heartbeats even when count == 0: idle is not the same as stopped.
    """
    if type(count) is not int or count < 0:
        raise ValueError("count must be a nonnegative integer")
    events_saved = result["events_saved"]
    alerts_saved = result["alerts_saved"]
    if any(type(x) is not int or x < 0 for x in (events_saved, alerts_saved)):
        raise ValueError("Invalid saved-event counts")
    now = _utc_now()
    with closing(sqlite3.connect(db_path, timeout=5)) as db:
        with db:
            cursor = db.execute(
                """UPDATE monitor_sessions SET
                   heartbeat_utc=?, last_success_utc=?, polls=polls+1,
                   events_read=events_read+?, events_saved=events_saved+?,
                   alerts_saved=alerts_saved+?, last_error=NULL
                   WHERE session_id=? AND state='running'""",
                (now, now, count, events_saved, alerts_saved, session_id),
            )
            if cursor.rowcount != 1:
                raise MonitorSessionLost("Monitor session is missing or no longer running")


def finish_session(session_id: str, db_path, *, error: str | None = None):
    """Mark a clean stop or a fatal error (not a force-kill/crash)."""
    ending = _utc_now()
    state = "error" if error is not None else "stopped"
    message = str(error)[:500] if error is not None else None
    with closing(sqlite3.connect(db_path, timeout=5)) as db:
        with db:
            cursor = db.execute(
                """UPDATE monitor_sessions SET ended_utc=?, state=?, last_error=?
                   WHERE session_id=? AND state='running'""",
                (ending, state, message, session_id),
            )
            if cursor.rowcount != 1:
                raise MonitorSessionLost("Monitor session is missing or no longer running")
