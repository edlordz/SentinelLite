"""Read-only process-verified monitor health from persistent SQLite sessions."""

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from agent.heartbeat import process_identity_matches

UTC = timezone.utc


def _parse_utc(value):
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)
    except (ValueError, TypeError):
        return None


def read_monitor_health(db_path: Path | str, *, now: datetime | None = None):
    """Never alter the DB. Healthy requires recent polls AND matching process.

    `unverified`: legacy DB has no sessions table or process check inaccessible.
    `unknown`: sessions table exists but no monitor has registered.
    `stale`: latest registered process died, or its polls stopped arriving.
    """
    moment = now or datetime.now(UTC)
    if moment.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    moment = moment.astimezone(UTC)
    baseline = {
        "status": "unverified",
        "detail": "No monitor heartbeat schema is installed.",
        "session_id": None,
        "pid": None,
        "interval_seconds": None,
        "age_seconds": None,
        "started_utc": None,
        "last_success_utc": None,
        "polls": 0,
        "events_read": 0,
        "events_saved": 0,
        "alerts_saved": 0,
        "last_error": None,
    }
    path = Path(db_path)
    if not path.is_file():
        return baseline
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=3)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='monitor_sessions'"
        ).fetchone():
            return baseline
        row = db.execute(
            """SELECT * FROM monitor_sessions
               ORDER BY started_utc DESC, rowid DESC LIMIT 1"""
        ).fetchone()
    if row is None:
        return {**baseline, "status": "unknown", "detail": "No monitoring session has started."}

    entry = dict(row)
    status = entry["state"]
    interval = float(entry["interval_seconds"])
    last_success = _parse_utc(entry["last_success_utc"])
    last_heartbeat = _parse_utc(entry["heartbeat_utc"])
    age = (moment - last_heartbeat).total_seconds() if last_heartbeat else None
    window = max(15, 3 * interval + 5)

    if status == "stopped":
        detail = "The monitor recorded a clean shutdown."
    elif status == "error":
        detail = "The monitor stopped after reporting an error."
    elif last_heartbeat and age < -60:
        status, detail = "clock_skew", "Heartbeat timestamp is in the future; verify the system clock."
    else:
        # Identity is checked even for fresh DB entries; an old PID can be reused.
        running = process_identity_matches(int(entry["pid"]), float(entry["process_created"]))
        if running is False:
            status, detail = "stale", "Monitor process is absent or its PID has been reused."
        elif running is None:
            status, detail = "unverified", "Monitor process identity cannot be inspected."
        elif last_heartbeat is None:
            started = _parse_utc(entry["started_utc"])
            if started is not None and (moment - started).total_seconds() <= window:
                status, detail = "starting", "Monitor is running but has not completed its first poll."
            else:
                status, detail = "stale", "Monitor has not completed an initial poll."
        elif age > window:
            status, detail = "stale", "Monitor process exists, but successful polling is overdue."
        elif last_success is None:
            status, detail = "unverified", "There is no recorded successful poll."
        else:
            status, detail = "healthy", "Recent successful polling and the matching monitor process were verified."

    return {
        "status": status,
        "detail": detail,
        "session_id": entry["session_id"],
        "pid": int(entry["pid"]),
        "interval_seconds": interval,
        "age_seconds": int(age) if age is not None else None,
        "started_utc": entry["started_utc"],
        "last_success_utc": entry["last_success_utc"],
        "polls": int(entry["polls"]),
        "events_read": int(entry["events_read"]),
        "events_saved": int(entry["events_saved"]),
        "alerts_saved": int(entry["alerts_saved"]),
        "last_error": entry["last_error"],
    }
