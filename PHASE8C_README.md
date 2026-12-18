# SentinelLite — Phase 8C: Manual analyst reviews in the dashboard

Upgrades the Phase 8B filterable FastAPI dashboard. **No new endpoint response actions.**
The sole write operation submits a manually approved alert assessment to the existing
`agent.triage.review_alert()` function and its append-only `review_audit` table.
The Sysmon `events` and detection `alerts` evidence tables are not written by the dashboard.

## What changes

- Alert detail page includes **status**, **investigation note**, and exact confirmation (`REVIEW <id>`).
- Approved reviews persist in existing `alert_reviews` and `review_audit` tables.
- Form submission uses POST -> HTTP 303 redirect -> GET (avoids accidental resubmission on refresh).
- CSRF protection: unpredictable per-browser session cookie (HttpOnly, SameSite=Strict),
  an HMAC-SHA256 form token tied to the alert ID, plus browser Origin/Fetch Metadata checks.
- Strict form validation, duplicate-field rejection, 8 KiB body limit, HTML escaping,
  and restrictive Content-Security-Policy.
- Dashboard GETs continue to use read-only SQLite connections; only the explicit
  review route invokes the existing triage write API.
- `/health` changes its `mode` field from `read_only` to `review_only` and adds
  `endpoint_actions: disabled`; the two old health-check tests are updated accordingly.
- Style cache version updated to `?v=8c`.

## Security scope

**LOCAL USE ONLY:** Start Uvicorn with `--host 127.0.0.1`, not `0.0.0.0`.
This is still an unauthenticated local development application. CSRF defenses do not
provide login/authentication or protect against malicious local applications. Do not
publish to the LAN/Internet, run with administrative privileges, or provide direct
system process/file controls via the web UI.

Only change a real alert to `benign` after independently checking its evidence;
installer-looking filenames alone do not prove an executable is trusted.

## Install — PowerShell in the SentinelLite project root

Ensure changes are committed/stashed as appropriate (`git status -sb`).
Download `SentinelLite_Phase8C_Reviews.zip` to Downloads.

```powershell
cd "$HOME\Projects\SentinelLite"
Expand-Archive "$HOME\Downloads\SentinelLite_Phase8C_Reviews.zip" -DestinationPath . -Force
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The full suite should report **76 tests** if the previous 66 remain intact
(10 new tests plus the 2 existing test files updated for the new health mode).
Dashboard-only tests: **25 tests** (6 + 9 + 10); these passed in the preparation environment.

Start dashboard:

```powershell
.\.venv\Scripts\python.exe -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8765
```

Open http://127.0.0.1:8765, click an alert's **Inspect** link, scroll to
**Record analyst review**, select **Investigating**, enter a note, type the exact
`REVIEW <alert-id>` confirmation, then click **Save analyst review**.
Verify the status and new audit entry in the same detail page; refresh the overview.
Stop Uvicorn with Ctrl+C.

## Commit only after validating on Windows

```powershell
git add dashboard/app.py dashboard/templates/alert.html dashboard/templates/base.html dashboard/templates/index.html dashboard/static/style.css tests/test_dashboard.py tests/test_dashboard_filters.py tests/test_dashboard_reviews.py PHASE8C_README.md
git commit -m "feat: enable manually approved alert reviews in dashboard"
git push
```

No additional dependencies are necessary beyond Phase 8A/8B and the existing triage module.
