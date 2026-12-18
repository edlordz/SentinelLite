# SentinelLite Phase 8D — Operational visibility

Phase 8D adds a local **Operations** page to the FastAPI dashboard.

## What the page shows

- UTC timestamp of the latest stored Sysmon event and detection alert
- Count of stored events and alerts during the preceding 24 hours / seven days
- Seven calendar days of daily event and alert counts
- All-time detection rule counts
- Telemetry freshness (recent, aging, historical, clock skew, missing data)
- **Monitor process status: unverified.** A recent database event is *not* proof that the monitor is currently running.

The dashboard **does not start, stop, inspect or terminate the monitor process**, and it does not perform quarantine. The page reads the existing SQLite database in read-only mode; it doesn't write events or change review statuses. Browser alert reviews, added in Phase 8C, retain their existing separate authorization path.

This archive also includes the corrected Phase 8C `alert.html` template and its regression test, so users who missed the earlier hotfix receive it here.

## Installation (PowerShell)

Run from your repository directory (`cd "$HOME\Projects\SentinelLite"`):

```powershell
# Check for uncommitted changes before replacing existing files:
git status -sb

# Download SentinelLite_Phase8D_Operations.zip to Downloads, then:
Expand-Archive "$HOME\Downloads\SentinelLite_Phase8D_Operations.zip" -DestinationPath . -Force

# Run entire test suite:
.\.venv\Scripts\python.exe -m unittest discover -s tests -v

# Launch local-only dashboard:
.\.venv\Scripts\python.exe -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765/operations` and use **Ctrl+C** to stop Uvicorn. If the dashboard's styles look cached, press Ctrl+Shift+R to reload.

Expected full suite: **86 tests** if the preceding phases had 77 tests (66 from Phase 8B, 10 review tests and one layout regression test from Phase 8C). If the Phase 8C layout-fix test was never installed, this archive adds it.

### To capture fresh events

In a **separate PowerShell window with the necessary Sysmon event-log permissions**:

```powershell
cd "$HOME\Projects\SentinelLite"
.\.venv\Scripts\python.exe -m agent.monitor --interval 5 --limit 100
```

This is optional. **Do not launch a second copy if the monitor is already running.** Refresh the Operations page to inspect records; stop the monitor with Ctrl+C.

Even while events are arriving, the dashboard intentionally reports monitor status as `Unverified`. A future phase can add a trustworthy heartbeat and Windows process identity validation.

## Testing performed before packaging

The **35 available dashboard tests** passed in an isolated Linux environment (6 Phase 8A + 9 Phase 8B + 11 Phase 8C with layout regression + 9 Phase 8D). Windows integration and all other SentinelLite tests must be verified on the user's machine.

## Commit after confirming tests and layout

```powershell
git add dashboard/app.py dashboard/operations.py dashboard/templates/operations.html dashboard/templates/base.html dashboard/templates/alert.html dashboard/static/style.css tests/test_dashboard_operations.py tests/test_dashboard_reviews.py PHASE8D_README.md
git commit -m "feat: add read-only operational telemetry dashboard"
git push
```

Run `git status -sb` after the push. All endpoint response controls remain disabled in the web UI. Do not publish the dashboard to the network; Phase 8C review functionality is unauthenticated and intended for `127.0.0.1` only.
