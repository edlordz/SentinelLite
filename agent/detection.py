
"""SentinelLite - Rule-based endpoint detection engine."""

import ntpath
import re


OFFICE_PROCESSES = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
}

SHELL_PROCESSES = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
}

ENCODED_COMMAND = re.compile(
    r"(?:^|\s)[-/](?:encodedcommand|enc)(?=\s|:|$)",
    re.IGNORECASE,
)


def create_alert(event, rule_id, severity, title, evidence):
    """Create a structured security alert."""

    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "event_id": event.get("event_id"),
        "record_id": event.get("record_id"),
        "timestamp_utc": event.get("timestamp_utc"),
        "process_guid": event.get("process_guid"),
        "image": event.get("image"),
    }


def detect(event):
    """Evaluate one Sysmon event against detection rules."""

    alerts = []

    # Initial rules apply to process creation only.
    if event.get("event_id") != 1:
        return alerts

    image = event.get("image") or ""
    parent_image = event.get("parent_image") or ""
    command_line = event.get("command_line") or ""

    process_name = ntpath.basename(image).lower()
    parent_name = ntpath.basename(parent_image).lower()

    # SL-001: Encoded PowerShell command
    if (
        process_name in {"powershell.exe", "pwsh.exe"}
        and ENCODED_COMMAND.search(command_line)
    ):
        alerts.append(
            create_alert(
                event,
                "SL-001",
                "MEDIUM",
                "Encoded PowerShell execution",
                "PowerShell launched using an encoded command argument.",
            )
        )

    # SL-002: Office application launching a shell
    if (
        parent_name in OFFICE_PROCESSES
        and process_name in SHELL_PROCESSES
    ):
        alerts.append(
            create_alert(
                event,
                "SL-002",
                "HIGH",
                "Office application spawned a command interpreter",
                f"{parent_name} launched {process_name}.",
            )
        )

    # SL-003: Executable running from a temporary directory
    normalized_path = image.lower().replace("/", "\\")

    temporary_paths = (
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
    )

    if any(path in normalized_path for path in temporary_paths):
        alerts.append(
            create_alert(
                event,
                "SL-003",
                "LOW",
                "Executable launched from temporary directory",
                f"Process launched from: {image}",
            )
        )

    return alerts
