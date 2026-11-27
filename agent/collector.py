
"""SentinelLite - Sysmon process event collector."""

import argparse
import sys
import xml.etree.ElementTree as ET

import pywintypes
import win32evtlog

LOG_NAME = "Microsoft-Windows-Sysmon/Operational"
NAMESPACE = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def parse_event(xml_text):
    """Convert a Sysmon XML event into structured data."""
    root = ET.fromstring(xml_text)

    system = root.find(f"{NAMESPACE}System")
    event_data = root.find(f"{NAMESPACE}EventData")

    fields = {
        item.get("Name"): item.text or ""
        for item in event_data.findall(f"{NAMESPACE}Data")
        if item.get("Name")
    }

    hashes = fields.get("Hashes", "")
    sha256 = next(
        (
            entry.split("=", 1)[1]
            for entry in hashes.split(",")
            if entry.upper().startswith("SHA256=")
        ),
        None,
    )

    return {
        "event_id": int(system.findtext(f"{NAMESPACE}EventID")),
        "record_id": int(system.findtext(f"{NAMESPACE}EventRecordID")),
        "timestamp_utc": fields.get("UtcTime"),
        "process_guid": fields.get("ProcessGuid"),
        "process_id": fields.get("ProcessId"),
        "image": fields.get("Image"),
        "command_line": fields.get("CommandLine"),
        "parent_image": fields.get("ParentImage"),
        "parent_process_id": fields.get("ParentProcessId"),
        "parent_process_guid": fields.get("ParentProcessGuid"),
        "sha256": sha256,
    }


def get_recent_events(limit=5):
    """Read the newest Sysmon process creation events."""
    flags = (
        win32evtlog.EvtQueryChannelPath
        | win32evtlog.EvtQueryReverseDirection
    )

    query = win32evtlog.EvtQuery(
        LOG_NAME,
        flags,
        "*[System[(EventID=1)]]",
    )

    results = []

    try:
        while len(results) < limit:
            batch = win32evtlog.EvtNext(
                query, min(10, limit - len(results)), 0
            )

            if not batch:
                break

            for event in batch:
                try:
                    xml_text = win32evtlog.EvtRender(
                        event, win32evtlog.EvtRenderEventXml
                    )
                    results.append(parse_event(xml_text))
                finally:
                    event.Close()
    finally:
        query.Close()

    return results


def get_events_after(last_record_id, limit=100):
    """Read Sysmon process events after a given record ID."""
    if type(last_record_id) is not int or last_record_id < 0:
        raise ValueError("Invalid last_record_id")

    if not 1 <= limit <= 500:
        raise ValueError("Limit must be between 1 and 500")

    flags = (
        win32evtlog.EvtQueryChannelPath
        | win32evtlog.EvtQueryForwardDirection
    )

    xpath = (
        "*[System[(EventID=1) and "
        f"(EventRecordID > {last_record_id})]]"
    )

    query = win32evtlog.EvtQuery(LOG_NAME, flags, xpath)
    results = []

    try:
        while len(results) < limit:
            batch = win32evtlog.EvtNext(
                query, min(20, limit - len(results)), 0
            )

            if not batch:
                break

            for event in batch:
                try:
                    xml_text = win32evtlog.EvtRender(
                        event, win32evtlog.EvtRenderEventXml
                    )
                    results.append(parse_event(xml_text))
                finally:
                    event.Close()
    finally:
        query.Close()

    return results


def main():
    parser = argparse.ArgumentParser(
        description="Read recent Sysmon process events"
    )
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()

    if not 1 <= args.limit <= 100:
        parser.error("--limit must be between 1 and 100")

    try:
        events = get_recent_events(args.limit)
    except pywintypes.error as exc:
        print(f"Event Log access failed: {exc}", file=sys.stderr)
        sys.exit(1)

    if not events:
        print("No process creation events found.")
        return

    print(f"\nSentinelLite - {len(events)} process events\n")

    for event in events:
        print(f"Time:   {event['timestamp_utc']} UTC")
        print(f"Image:  {event['image']}")
        print(f"PID:    {event['process_id']}")
        print(f"Parent: {event['parent_image']}")
        print(f"GUID:   {event['process_guid']}")
        print(f"SHA256: {event['sha256'] or 'Unavailable'}")
        print("-" * 60)


if __name__ == "__main__":
    main()
