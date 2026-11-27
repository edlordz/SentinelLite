
"""SentinelLite - Read-only endpoint event scanner."""

import argparse
import sys

import pywintypes

from agent.collector import get_recent_events
from agent.detection import detect


def scan_events(events):
    """Evaluate Sysmon events against all detection rules."""
    alerts = []

    for event in events:
        alerts.extend(detect(event))

    return alerts


def main():
    parser = argparse.ArgumentParser(
        description="Scan Sysmon process events for suspicious behavior"
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Number of recent events to analyze (1-1000)",
    )

    args = parser.parse_args()

    if not 1 <= args.limit <= 1000:
        parser.error("--limit must be between 1 and 1000")

    try:
        events = get_recent_events(args.limit)
    except pywintypes.error as exc:
        print(f"Sysmon access failed: {exc}", file=sys.stderr)
        return 1

    alerts = scan_events(events)

    print("\n=== SentinelLite Endpoint Scanner ===")
    print(f"Events analyzed: {len(events)}")
    print(f"Alerts detected: {len(alerts)}")

    for alert in alerts:
        print("\n" + "-" * 50)
        print(f"Rule:     {alert['rule_id']}")
        print(f"Severity: {alert['severity']}")
        print(f"Detection: {alert['title']}")
        print(f"Process:  {alert['image']}")
        print(f"Evidence: {alert['evidence']}")

    if not alerts:
        print("\nNo events matched the current detection rules.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
