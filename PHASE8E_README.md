# SentinelLite Phase 8E — Monitor heartbeats and process-verified health

Phase 8E adds a persistent monitor session record and a read-only health view to **Operations**. It retains all existing detection, event storage, analyst review, and lab-only response boundaries. There is no new endpoint action in the web dashboard.

## What's new

- `agent/heartbeat.py`: one registered live monitor per database, persistent session identity (`pid` + process creation timestamp), successful-poll heartbeats, totals, clean stop and failure recording.
- `agent/monitor.py`: **the original `scan_once()` is unchanged**. The CLI now registers a session, records a heartbeat after each successful polling cycle (even with **zero events**), and marks clean exits/errors.
- `dashboard/monitor_health.py`: read-only SQLite query plus `psutil` verification of the registered process identity. Read-only means it will never create or migrate the database.
- Updated Operations page: monitor status and detail, last successful poll, heartbeat age, polling interval, and session totals.
- `tests/test_monitor_health.py`: **14** additional tests for idle polling, clean stops, error recording, stale/crashed processes, PID reuse, duplicate monitor prevention, clock skew, read-only views and more.

### States

| State | Meaning |
| --- | --- |
| `starting` | Registered process exists, but has not completed its first poll. |
| `healthy` | Recent completed poll **and** matching PID plus process creation time. |
| `stale` | Polls overdue, process exited unexpectedly, or PID reused. |
| `stopped` | Monitor recorded an ordinary shutdown, e.g. Ctrl+C. |
| `error` | Monitor caught an error and saved its failure state. |
| `clock_skew` | Heartbeat time is in the future; verify the machine clock. |
| `unverified` | Heartbeat schema unavailable or process identity inaccessible. |
| `unknown` | Schema installed but no sessions recorded. |

**Limitations:** A successful poll is not proof of lossless Sysmon telemetry or perfect collection. A locked/blocked monitor may appear `stale` even while its process still exists. Dashboard cannot start or stop the monitor. On some Windows privilege boundaries, process creation times may not be inspectable; the UI will show `unverified` instead of pretending healthy.

## Installation

Work in your existing project directory:

```powershell
cd "$HOME\Projects\SentinelLite"
git status -sb
```

**Stop any already-running copies of the old monitor first** (Ctrl+C). Avoid launching multiple monitors against the same DB during migration. If your worktree has changes, preserve them before overwriting files.

Download `SentinelLite_Phase8E_Heartbeats.zip` into your Downloads folder, then:

```powershell
Expand-Archive "$HOME\Downloads\SentinelLite_Phase8E_Heartbeats.zip" -DestinationPath . -Force
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Expected full-project count: **100 tests** (86 Phase 8D + 14 new Phase 8E), if no other tests were added independently. The 49 dashboard/heartbeat regression tests passed in an isolated environment before packaging. A mocked `--once` CLI run also passed. Windows-specific integration still needs to be run on your laptop.

## Verify on Windows

**PowerShell A — monitoring** (use the permissions required to read the Sysmon event channel):

```powershell
cd "$HOME\Projects\SentinelLite"
.\.venv\Scripts\python.exe -m agent.monitor --interval 5 --limit 100
```

Leave it open. If the Sysmon backlog is large, it may process full batches rapidly; each successful batch still creates a heartbeat. No elevated privileges are needed just for opening the dashboard, although Windows process-identity access may vary.

**PowerShell B — dashboard**, separate from the monitor:

```powershell
cd "$HOME\Projects\SentinelLite"
.\.venv\Scripts\python.exe -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8765
```

Open <http://127.0.0.1:8765/operations>. Refresh the page after the monitor completes at least one poll. It should show **Healthy**, even if it read **0 new events**. Press Ctrl+C in PowerShell A, then refresh; it should show **Stopped**. Press Ctrl+C in PowerShell B to stop Uvicorn. (If `--once` is used, the session will immediately end as `stopped`.)

A forced process termination or machine crash cannot write a clean shutdown record; on the next dashboard refresh, the process check should classify the session as `stale`. This is a lab diagnostic, **not** a recommendation to force-kill the monitor.

## Commit only after testing

```powershell
git add agent/monitor.py agent/heartbeat.py dashboard/app.py dashboard/operations.py dashboard/monitor_health.py dashboard/templates/operations.html dashboard/templates/base.html dashboard/static/style.css tests/test_monitor_health.py PHASE8E_README.md
git commit -m "feat: add process-verified monitor heartbeats and dashboard health"
git push
```

The database under `data/` is excluded from Git by the existing `.gitignore`. Do not commit actual endpoint telemetry or system logs.

## Security

- **Loopback-only** dashboard (`127.0.0.1`); it is not authenticated for network exposure.
- The web dashboard reads the heartbeat table in SQLite **without write permissions**.
- The monitor stores health metadata locally; it does not modify inspected endpoint processes, Sysmon configuration or quarantine files.
- Duplicate-monitor detection applies to upgraded monitors registered to the same DB; old versions do not register a heartbeat, hence the installation warning to stop old monitor copies.
