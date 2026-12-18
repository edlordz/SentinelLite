"""Read-only operational telemetry snapshot for SentinelLite.

A recent Sysmon event is evidence of stored telemetry, NOT proof that the
monitor process is running. No process checks or filesystem writes occur.
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

from dashboard.monitor_health import read_monitor_health

UTC = timezone.utc


def _connection(db_path: Path) -> sqlite3.Connection:
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError("SentinelLite database does not exist")
    db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=3)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only = ON")
        return db
    except BaseException:
        db.close()
        raise


def _as_utc(timestamp: str | None) -> datetime | None:
    if not timestamp:
        return None
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)  # Sysmon stored timestamps are UTC
        return parsed.astimezone(UTC)
    except ValueError:
        return None


def read_operations(
    db_path: Path | str, *, now: datetime | None = None,
) -> dict:
    """Provide a 7-day snapshot without creating or altering any tables.

    The monitoring *process* state cannot be verified from SQLite alone.
    Inject `now` for deterministic test cases. The application uses UTC.
    """
    moment = now or datetime.now(UTC)
    if moment.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    moment = moment.astimezone(UTC)
    start_24h = moment - timedelta(hours=24)
    start_7d = moment - timedelta(days=7)
    now_text = moment.isoformat()

    with closing(_connection(Path(db_path))) as db:
        tables = {
            row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if not {"events", "alerts"}.issubset(tables):
            raise sqlite3.OperationalError("Missing telemetry tables")

        last_event_raw = db.execute(
            "SELECT MAX(timestamp_utc) FROM events"
        ).fetchone()[0]
        last_alert_raw = db.execute(
            """SELECT MAX(e.timestamp_utc) FROM alerts a
               JOIN events e ON a.channel=e.channel AND a.record_id=e.record_id"""
        ).fetchone()[0]
        last_event = _as_utc(last_event_raw)
        age = int((moment - last_event).total_seconds()) if last_event else None
        if last_event is None:
            freshness = "unknown" if last_event_raw else "empty"
        elif age < -300:
            freshness = "clock_skew"
        elif age <= 600:
            freshness = "recent"
        elif age <= 3600:
            freshness = "aging"
        else:
            freshness = "historical"

        def count_since(table: str, start: datetime) -> int:
            if table == "events":
                sql = ("SELECT COUNT(*) FROM events WHERE "
                       "julianday(timestamp_utc) >= julianday(?) AND "
                       "julianday(timestamp_utc) <= julianday(?)")
            else:
                sql = ("SELECT COUNT(*) FROM alerts a JOIN events e "
                       "ON a.channel=e.channel AND a.record_id=e.record_id "
                       "WHERE julianday(e.timestamp_utc) >= julianday(?) AND "
                       "julianday(e.timestamp_utc) <= julianday(?)")
            return db.execute(sql, (start.isoformat(), now_text)).fetchone()[0]

        def day_counts(table: str) -> dict[str, int]:
            if table == "events":
                sql = ("SELECT date(timestamp_utc) AS day, COUNT(*) AS total "
                       "FROM events WHERE julianday(timestamp_utc) >= julianday(?) "
                       "AND julianday(timestamp_utc) <= julianday(?) "
                       "GROUP BY date(timestamp_utc)")
            else:
                sql = ("SELECT date(e.timestamp_utc) AS day, COUNT(*) AS total "
                       "FROM alerts a JOIN events e "
                       "ON a.channel=e.channel AND a.record_id=e.record_id "
                       "WHERE julianday(e.timestamp_utc) >= julianday(?) "
                       "AND julianday(e.timestamp_utc) <= julianday(?) "
                       "GROUP BY date(e.timestamp_utc)")
            first_day = (moment.date() - timedelta(days=6)).isoformat()
            return {
                row["day"]: row["total"]
                for row in db.execute(sql, (first_day, now_text))
                if row["day"] is not None
            }

        events_daily = day_counts("events")
        alerts_daily = day_counts("alerts")
        days = []
        for offset in range(6, -1, -1):
            day = (moment.date() - timedelta(days=offset)).isoformat()
            days.append({
                "day": day,
                "events": events_daily.get(day, 0),
                "alerts": alerts_daily.get(day, 0),
            })
        peak_events = max(1, *(day["events"] for day in days))
        top_rules = [
            dict(row) for row in db.execute(
                """SELECT rule_id, COUNT(*) AS total FROM alerts
                   GROUP BY rule_id ORDER BY total DESC, rule_id LIMIT 10"""
            )
        ]
        monitor = read_monitor_health(db_path, now=moment)
        return {
            "captured_at": moment.strftime("%Y-%m-%d %H:%M:%S"),
            "last_event_utc": last_event.isoformat(sep=" ", timespec="seconds") if last_event else last_event_raw,
            "last_alert_utc": (
                _as_utc(last_alert_raw).isoformat(sep=" ", timespec="seconds")
                if _as_utc(last_alert_raw) else last_alert_raw
            ),
            "event_age_seconds": age,
            "freshness": freshness,
            "monitor_status": monitor["status"],
            "monitor": monitor,
            "events_24h": count_since("events", start_24h),
            "alerts_24h": count_since("alerts", start_24h),
            "events_7d": count_since("events", start_7d),
            "alerts_7d": count_since("alerts", start_7d),
            "daily": days,
            "peak_events": peak_events,
            "top_rules": top_rules,
        }
