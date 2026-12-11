# SentinelLite Phase 8B — Alert search, filtering and pagination

Updates the working Phase 8A dashboard; not a replacement for the monitoring or triage backend.

## Included changes

- Search historical alert **titles, process image paths and rule IDs**.
- Filter by **review status**, **severity** and **rule ID** simultaneously.
- Literal text search (the symbols `%` and `_` are not wildcards).
- Pagination (20 alerts per page), with query parameters retained between pages.
- Additional response headers (`no-store`, `nosniff`, `DENY`, `no-referrer`).
- Nine new tests using synthetic SQLite databases.

The dashboard remains read-only. It cannot mark alerts, terminate processes, or change files.
Do **not** bind this server to an external network interface; use `127.0.0.1` only.

## Install (PowerShell, run from the SentinelLite project root)

First, finish any work and ensure `git status -sb` is clean.

```powershell
Expand-Archive "$HOME\Downloads\SentinelLite_Phase8B_Filters.zip" -DestinationPath . -Force
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

**Expected full-project result: 66 tests** (57 existing + 9 new).

Start the dashboard:

```powershell
.\.venv\Scripts\python.exe -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8765
```

Navigate to http://127.0.0.1:8765 and try searching `installer`, choosing `LOW`, or filtering `SL-003`.
To stop it, press Ctrl+C in the PowerShell window running Uvicorn.

## Commit only after successful tests and visual inspection

```powershell
git add dashboard/app.py dashboard/templates/index.html dashboard/templates/base.html dashboard/static/style.css tests/test_dashboard_filters.py PHASE8B_README.md
git commit -m "feat: add dashboard alert search filters and pagination"
git push
```

## Safety notes

- The dashboard's `GET` routes make read-only SQLite queries. Search values are passed as SQL parameters; wildcard characters are escaped for literal matching.
- The dashboard doesn't authenticate users; local binding is mandatory.
- The old CLI `agent.triage review` remains the way to record manual assessments for now.
- The `httpx`/Starlette TestClient deprecation warning may still appear, but doesn't fail tests. Update the testing dependency separately when convenient.
