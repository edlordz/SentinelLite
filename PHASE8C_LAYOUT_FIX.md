# SentinelLite Phase 8C — Alert Page Layout Fix

## Issue
The Phase 8C package accidentally inserted the analyst review panel into the Jinja `title` and `breadcrumb` blocks as well as the intended content block. It caused duplicated form elements and visual overlap.

## Included fixes
- `dashboard/templates/alert.html`: One review form, placed after evidence and audit history.
- `tests/test_dashboard_reviews.py`: Regression test verifying the page title, unique review form and placement after evidence.

## Install
From the SentinelLite project directory in PowerShell, with a clean or backed-up working tree:

```powershell
Expand-Archive "$HOME\Downloads\SentinelLite_Phase8C_Layout_Fix.zip" -DestinationPath . -Force
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8765
```

Expected test count: 77 (the previous 76 plus one regression test). Refresh the page. Restart Uvicorn for certainty.

If all tests pass, after stopping Uvicorn:

```powershell
git add dashboard/templates/alert.html tests/test_dashboard_reviews.py
git commit -m "fix: prevent duplicate alert review form in page header"
git push
```

This patch does not modify database data or endpoint response code.
