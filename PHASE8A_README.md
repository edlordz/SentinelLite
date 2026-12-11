# SentinelLite — Phase 8A read-only dashboard

This package is a drop-in addition to the SentinelLite repository at commit `0e64fbe`.

## Important security boundaries

- The dashboard is **read-only**. It uses SQLite's `mode=ro` and `PRAGMA query_only=ON` and **does not call** process management, quarantine, or review mutation functions.
- It is designed for **local viewing only**. Bind Uvicorn to `127.0.0.1`. There is no authentication; do **not** publish port 8765 or bind to `0.0.0.0`.
- Process IDs and file paths displayed in alerts are **historical evidence**, not verified live process identities.
- `lab_response_demos` entries are audit events, **not proof** that files are still quarantined.
- HTML template data is escaped to prevent event-driven HTML injection.
- No database tables are created or migrated by the dashboard.

## Installation (Windows PowerShell)

From `C:\Users\<user>\Projects\SentinelLite`:

```powershell
Expand-Archive "$HOME\Downloads\SentinelLite_Phase8A_Dashboard.zip" -DestinationPath . -Force
.\.venv\Scripts\python.exe -m pip install -r requirements-dashboard.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Expected total: **57 tests** (51 existing + 6 dashboard tests), if your baseline remains at 51.

## Launch

```powershell
.\.venv\Scripts\python.exe -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8765
```

Open http://127.0.0.1:8765/ and see http://127.0.0.1:8765/health for DB access status.
Stop with **Ctrl+C**.

## Data shown

- Total stored events, alerts, new alerts and investigating alerts
- Review-state filters for the latest 50 matching alerts
- Alert details: original evidence, process image, parent, command line and hash
- Analyst review history if the `review_audit` table exists
- Recent lab demo audits if the `lab_response_demos` table exists

## Commit after successful verification

```powershell
git add dashboard tests/test_dashboard.py requirements-dashboard.txt PHASE8A_README.md
git commit -m "feat: add local read-only security dashboard"
git push
```

**Note:** The app does not update `requirements.txt`; `requirements-dashboard.txt` records the additional web dependencies. If your project uses a single frozen dependency list, regenerate it **after** installing the extra packages.
