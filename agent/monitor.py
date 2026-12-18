"""SentinelLite - Continuous read-only endpoint monitor with health heartbeats."""

import argparse
import sqlite3
import sys
import time

import pywintypes

from agent.collector import (
    get_events_after,
    get_recent_events,
)
from agent.storage import (
    get_last_record_id,
    save_events,
    DB_PATH,
)
from agent.heartbeat import (
    begin_session,
    record_success,
    finish_session,
    MonitorAlreadyRunning,
    MonitorSessionLost,
)


def scan_once(db_path=DB_PATH, limit=100):
    """Process the next batch of unrecorded Sysmon events."""
    last_id = get_last_record_id(db_path)

    # Detect an obvious event-log reset rather than silently
    # trusting an obsolete checkpoint.
    latest = get_recent_events(1)

    if latest and last_id:
        if latest[0]["record_id"] < last_id:
            raise RuntimeError(
                "Sysmon record IDs moved backwards. "
                "Possible log reset. Manual review required."
            )

    events = get_events_after(last_id, limit)

    if not events:
        return 0, {"events_saved": 0, "alerts_saved": 0}

    if any(event["record_id"] <= last_id for event in events):
        raise RuntimeError("Non-incremental event query result")

    result = save_events(events, db_path)
    return len(events), result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=float, default=5)
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()

    if not 1 <= args.limit <= 500:
        parser.error("--limit must be between 1 and 500")
    if not 1 <= args.interval <= 300:
        parser.error("--interval must be between 1 and 300")

    print("SentinelLite endpoint monitor")
    print("Read-only monitoring enabled")
    print("Press Ctrl+C to stop.\n")

    session_id = None
    try:
        session_id = begin_session(DB_PATH, args.interval)
        while True:
            count, result = scan_once(limit=args.limit)
            # Heartbeat means the poll completed, even if no events were found.
            record_success(session_id, DB_PATH, count=count, result=result)

            if count or args.once:
                print(
                    f"Read: {count} | "
                    f"Saved: {result['events_saved']} | "
                    f"New alerts: {result['alerts_saved']}"
                )

            if args.once:
                break

            # Continue immediately if the batch was full.
            # There may be more historical records to process.
            if count >= args.limit:
                continue

            time.sleep(args.interval)

    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")
    except (
        pywintypes.error,
        sqlite3.Error,
        OSError,
        ValueError,
        RuntimeError,
    ) as exc:
        print(f"Monitor error: {exc}", file=sys.stderr)
        if session_id is not None:
            try:
                finish_session(session_id, DB_PATH, error=str(exc))
            except (sqlite3.Error, OSError, MonitorSessionLost) as health_exc:
                print(f"Cannot record monitor failure: {health_exc}", file=sys.stderr)
        return 1

    if session_id is not None:
        try:
            finish_session(session_id, DB_PATH)
        except (sqlite3.Error, OSError, MonitorSessionLost) as exc:
            print(f"Cannot record monitor shutdown: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
