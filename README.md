# SentinelLite

**Lightweight Windows endpoint monitoring and response prototype**

SentinelLite is an independent, educational endpoint detection and response (EDR) project built with Python and Microsoft Sysmon. It collects Windows process telemetry and applies transparent, rule-based detections. The planned response system will support user-approved file quarantine, safe process handling, and restoration, with automatic policy-based response as a future upgrade.

> **Project status:** Early prototype. Monitoring and rule evaluation are implemented; manual quarantine, restoration, continuous monitoring, and a dashboard are not implemented yet. SentinelLite is **not** a replacement for antivirus or a production EDR.

## Implemented so far

- Read process creation events (Sysmon Event ID 1) from Windows Event Logs.
- Parse structured event XML to extract process image, PID, process GUID, parent process, timestamp, and SHA-256 hash when available.
- Evaluate three initial detection rules:
  - `SL-001`: Encoded PowerShell command line (medium severity).
  - `SL-002`: Office application spawning a command interpreter (high severity).
  - `SL-003`: Executable launched from a temporary directory (low severity).
- Unit tests for event parsing and detection rules.

**Testing note:** The two collector tests have passed; the five detection-rule tests have been committed but their results have not yet been verified in the development log.

## Planned milestones

1. Connect the detection engine to live Sysmon events and prevent duplicate processing.
2. Persist alerts and audit data in SQLite.
3. Add an authorization-controlled quarantine worker with process identity checks and protected-path safeguards.
4. Implement file recovery with integrity checks and explicit user confirmation.
5. Build a local dashboard for reviewing alerts and manually approving responses.
6. Add configurable, high-confidence automatic response policies in a later version.

## Technology

- **Operating system:** Windows 11 (built-in Sysmon available on supported builds)
- **Language:** Python 3.13
- **Telemetry:** Microsoft Sysmon and Windows Event Logs (`pywin32`)
- **Detection:** Python rule engine
- **Planned response:** Windows process and filesystem APIs, with a restricted privileged worker
- **Planned storage and UI:** SQLite, FastAPI, and a local web dashboard

## Local setup

Enable and configure Sysmon using [Microsoft's official instructions](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). On supported Windows builds, the built-in Sysmon optional feature can be used. Standalone Sysmon must be downloaded separately from Microsoft; its executable is **not redistributed** with this project.

From the cloned repository, in PowerShell:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Read recent Sysmon process creation events:

```powershell
.\.venv\Scripts\python.exe -m agent.collector --limit 5
```

Run unit tests:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Access to the Sysmon event channel may require an elevated shell depending on the Windows configuration. The intended final architecture will separate a low-privilege UI from a restricted, privileged response worker.

## Security and privacy

- Detection matches are indicators for investigation, **not proof of malware**.
- Current code is read-only: it does not terminate processes, move files, or quarantine anything.
- Do not commit raw endpoint logs, quarantined files, secrets, or private device information.
- Test any future quarantine functionality using harmless fixtures and an isolated Windows VM first.

## License

License to be selected before inviting reuse or contributions. Public visibility alone does not grant reuse permission.
