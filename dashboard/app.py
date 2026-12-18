"""SentinelLite Phase 8C: local alert investigation and review dashboard.

Historical evidence reads remain read-only. The sole write is an approved
analyst review through agent.triage. No endpoint response is exposed.
Run Uvicorn on 127.0.0.1 only; there is no user authentication.
"""

from contextlib import closing
from pathlib import Path
import hashlib
import hmac
import re
import secrets
import sqlite3
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from agent.triage import TriageError, review_alert
from dashboard.operations import read_operations

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB = BASE_DIR.parent / "data" / "sentinellite.db"
STATUSES = ("new", "investigating", "benign", "escalated")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
PAGE_SIZE = 20
CSRF_COOKIE = "sl_review_session"
MAX_FORM_BYTES = 8192


def _connect(db_path: Path) -> sqlite3.Connection:
    """Open an existing database read-only; never create or migrate it."""
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError("SentinelLite database not found")
    connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=3)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")
    return connection


def _tables(db: sqlite3.Connection) -> set[str]:
    return {
        row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }


def _literal_like(text: str) -> str:
    """Treat %, _ and ! as literal text in SQLite LIKE patterns."""
    return "%" + text.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"


def _read_overview(
    db_path: Path, status: str, severity: str = "all",
    rule: str = "all", q: str = "", page: int = 1,
) -> dict:
    with closing(_connect(db_path)) as db:
        tables = _tables(db)
        if not {"alerts", "events"}.issubset(tables):
            raise sqlite3.OperationalError("Required monitoring tables do not exist")

        has_reviews = "alert_reviews" in tables
        review_join = (
            " LEFT JOIN alert_reviews r ON r.alert_id = a.id " if has_reviews else ""
        )
        review_status = "COALESCE(r.status, 'new')" if has_reviews else "'new'"
        joined = (
            " FROM alerts a "
            " JOIN events e ON e.channel = a.channel AND e.record_id = a.record_id "
            + review_join
        )
        total_alerts = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        total_events = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

        review_counts = {name: 0 for name in STATUSES}
        for row in db.execute(
            f"SELECT {review_status} AS status, COUNT(*) AS total "
            f"FROM alerts a {review_join} GROUP BY {review_status}"
        ):
            if row["status"] in review_counts:
                review_counts[row["status"]] = row["total"]

        rule_options = [
            row[0] for row in db.execute(
                "SELECT DISTINCT rule_id FROM alerts ORDER BY rule_id"
            )
        ]

        filters = []
        args = []
        if status != "all":
            filters.append(f"{review_status} = ?")
            args.append(status)
        if severity != "all":
            filters.append("a.severity = ?")
            args.append(severity)
        if rule != "all":
            filters.append("a.rule_id = ?")
            args.append(rule)
        if q:
            pattern = _literal_like(q)
            filters.append("(a.title LIKE ? ESCAPE '!' OR e.image LIKE ? ESCAPE '!' "
                           "OR a.rule_id LIKE ? ESCAPE '!')")
            args.extend([pattern, pattern, pattern])
        where = (" WHERE " + " AND ".join(filters)) if filters else ""

        matched_total = db.execute(
            "SELECT COUNT(*) " + joined + where, args
        ).fetchone()[0]
        page_total = max(1, (matched_total + PAGE_SIZE - 1) // PAGE_SIZE)
        offset = (page - 1) * PAGE_SIZE
        rows = db.execute(
            f"""SELECT a.id, a.rule_id, a.severity, a.title,
                       e.timestamp_utc, e.image, {review_status} AS review_status
                {joined} {where} ORDER BY a.id DESC LIMIT ? OFFSET ?""",
            [*args, PAGE_SIZE, offset],
        )
        alerts = [dict(row) for row in rows]

        demos = []
        if "lab_response_demos" in tables:
            demos = [dict(row) for row in db.execute(
                """SELECT id, alert_id, lab_filename, result, created_at
                   FROM lab_response_demos ORDER BY id DESC LIMIT 6"""
            )]

        return {
            "alerts": alerts, "demos": demos,
            "total_alerts": total_alerts, "total_events": total_events,
            "review_counts": review_counts, "rule_options": rule_options,
            "matched_total": matched_total,
            "page": page, "page_total": page_total,
            "row_start": offset + 1 if alerts else 0,
            "row_end": offset + len(alerts) if alerts else 0,
            "has_prev": page > 1, "has_next": page < page_total,
        }


def _read_alert(db_path: Path, alert_id: int) -> dict | None:
    with closing(_connect(db_path)) as db:
        tables = _tables(db)
        if not {"alerts", "events"}.issubset(tables):
            raise sqlite3.OperationalError("Required monitoring tables do not exist")
        has_reviews = "alert_reviews" in tables
        join = "LEFT JOIN alert_reviews r ON r.alert_id = a.id" if has_reviews else ""
        status = "COALESCE(r.status, 'new')" if has_reviews else "'new'"
        note = "r.note" if has_reviews else "NULL"
        reviewed_at = "r.reviewed_at" if has_reviews else "NULL"
        alert = db.execute(
            f"""SELECT a.id, a.rule_id, a.severity, a.title, a.evidence,
                       e.timestamp_utc, e.process_guid, e.process_id, e.image,
                       e.parent_image, e.command_line, e.sha256,
                       {status} AS review_status, {note} AS review_note,
                       {reviewed_at} AS reviewed_at
                FROM alerts a
                JOIN events e ON e.channel = a.channel AND e.record_id = a.record_id
                {join}
                WHERE a.id = ?""",
            (alert_id,),
        ).fetchone()
        if alert is None:
            return None
        history = []
        if "review_audit" in tables:
            history = [dict(row) for row in db.execute(
                """SELECT previous_status, new_status, note, reviewed_at
                   FROM review_audit WHERE alert_id = ? ORDER BY id DESC LIMIT 50""",
                (alert_id,),
            )]
        return {"alert": dict(alert), "history": history}


def create_app(db_path: Path | str | None = None) -> FastAPI:
    """Build an app with an injectable DB path for isolated tests."""
    selected_db = Path(db_path) if db_path is not None else DEFAULT_DB
    app = FastAPI(title="SentinelLite | Investigation dashboard", version="8E")
    app.state.csrf_secret = secrets.token_bytes(32)
    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

    @app.middleware("http")
    async def protect_read_only_views(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; style-src 'self'; "
            "img-src 'self' data:; base-uri 'none'; form-action 'self'; "
            "frame-ancestors 'none'"
        )
        return response

    @app.get("/", response_class=HTMLResponse)
    def home(
        request: Request, status: str = "all", severity: str = "all",
        rule: str = "all", q: str = "", page: int = 1,
    ):
        if status not in ("all", *STATUSES):
            raise HTTPException(status_code=400, detail="Unsupported review status")
        if severity not in ("all", *SEVERITIES):
            raise HTTPException(status_code=400, detail="Unsupported severity")
        if rule != "all" and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", rule) is None:
            raise HTTPException(status_code=400, detail="Invalid rule ID")
        q = q.strip()
        if len(q) > 120:
            raise HTTPException(status_code=400, detail="Search query too long")
        if page < 1 or page > 100000:
            raise HTTPException(status_code=400, detail="Invalid page")

        filters = {
            "status": status, "severity": severity,
            "rule": rule, "q": q,
        }
        try:
            overview = _read_overview(selected_db, status, severity, rule, q, page)
            return templates.TemplateResponse(
                request, "index.html", {
                    **filters, "statuses": STATUSES,
                    "severities": SEVERITIES, "error": None, **overview,
                },
            )
        except (sqlite3.Error, OSError) as exc:
            return templates.TemplateResponse(
                request, "index.html", {
                    **filters, "statuses": STATUSES,
                    "severities": SEVERITIES,
                    "error": f"Database unavailable: {type(exc).__name__}. "
                             "Run the SentinelLite collector/monitor first.",
                    "alerts": [], "demos": [], "rule_options": [],
                    "total_alerts": 0, "total_events": 0,
                    "review_counts": {name: 0 for name in STATUSES},
                    "matched_total": 0, "page": page, "page_total": 1,
                    "row_start": 0, "row_end": 0,
                    "has_prev": False, "has_next": False,
                },
                status_code=503,
            )

    @app.get("/operations", response_class=HTMLResponse)
    def operations(request: Request):
        try:
            snapshot = read_operations(selected_db)
            return templates.TemplateResponse(
                request, "operations.html", {"snapshot": snapshot, "error": None},
            )
        except (sqlite3.Error, OSError, ValueError):
            return templates.TemplateResponse(
                request, "operations.html",
                {"snapshot": None, "error": "Telemetry database unavailable or incomplete."},
                status_code=503,
            )

    def _csrf_for(session: str, alert_id: int) -> str:
        message = f"SentinelLite-review:{session}:{alert_id}".encode("utf-8")
        return hmac.new(app.state.csrf_secret, message, hashlib.sha256).hexdigest()

    def _alert_page(
        request: Request, alert_id: int, *, error: str | None = None,
        status_code: int = 200, form_status: str | None = None,
        form_note: str = "",
    ):
        if alert_id <= 0:
            raise HTTPException(status_code=404, detail="Alert not found")
        try:
            result = _read_alert(selected_db, alert_id)
        except (sqlite3.Error, OSError):
            raise HTTPException(status_code=503, detail="Alert database unavailable")
        if result is None:
            raise HTTPException(status_code=404, detail="Alert not found")

        session = request.cookies.get(CSRF_COOKIE)
        if session is None or re.fullmatch(r"[A-Za-z0-9_-]{32,128}", session) is None:
            session = secrets.token_urlsafe(32)
            new_session = True
        else:
            new_session = False
        response = templates.TemplateResponse(
            request, "alert.html", {
                **result, "statuses": STATUSES,
                "csrf_token": _csrf_for(session, alert_id),
                "form_error": error,
                "form_status": form_status or result["alert"]["review_status"],
                "form_note": form_note,
                "saved": request.query_params.get("saved") == "1",
            }, status_code=status_code,
        )
        if new_session:
            response.set_cookie(
                CSRF_COOKIE, session, httponly=True, samesite="strict",
                secure=False, path="/alerts",  # localhost HTTP, never public
            )
        return response

    @app.get("/alerts/{alert_id}", response_class=HTMLResponse)
    def show_alert(request: Request, alert_id: int):
        return _alert_page(request, alert_id)

    @app.post("/alerts/{alert_id}/review", response_class=HTMLResponse)
    async def submit_review(request: Request, alert_id: int):
        if alert_id <= 0:
            raise HTTPException(status_code=404, detail="Alert not found")
        # Reject cross-origin browser submissions in addition to the CSRF token.
        origin = request.headers.get("origin")
        if origin:
            source = urlsplit(origin)
            if (source.scheme, source.netloc) != (
                request.url.scheme, request.url.netloc,
            ) or source.username or source.password:
                raise HTTPException(status_code=403, detail="Cross-origin review blocked")
        if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
            raise HTTPException(status_code=403, detail="Cross-site review blocked")
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != (
            "application/x-www-form-urlencoded"
        ):
            raise HTTPException(status_code=415, detail="Unsupported form encoding")
        if request.headers.get("content-length", "").isdigit() and int(
            request.headers["content-length"]
        ) > MAX_FORM_BYTES:
            raise HTTPException(status_code=413, detail="Review form too large")
        body = await request.body()
        if len(body) > MAX_FORM_BYTES:
            raise HTTPException(status_code=413, detail="Review form too large")
        try:
            parsed = parse_qs(
                body.decode("ascii"), keep_blank_values=True,
                encoding="utf-8", errors="strict", max_num_fields=8,
            )
        except (UnicodeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid form data")
        if any(len(values) != 1 for values in parsed.values()):
            raise HTTPException(status_code=400, detail="Duplicate form field")
        data = {key: values[0] for key, values in parsed.items()}
        if set(data) != {"csrf_token", "status", "note", "confirmation"}:
            raise HTTPException(status_code=400, detail="Unexpected form fields")
        session = request.cookies.get(CSRF_COOKIE, "")
        received_token = data["csrf_token"]
        if (
            re.fullmatch(r"[A-Za-z0-9_-]{32,128}", session) is None
            or len(received_token) != 64
            or not hmac.compare_digest(received_token, _csrf_for(session, alert_id))
        ):
            raise HTTPException(status_code=403, detail="Invalid review token; reload and retry")
        status, note = data["status"], data["note"]
        if status not in STATUSES or not note.strip() or len(note) > 500:
            return _alert_page(
                request, alert_id,
                error="Select a valid status and enter a note (1–500 characters).",
                status_code=400,
                form_status=status if status in STATUSES else "new",
                form_note=note[:500],
            )
        if data["confirmation"] != f"REVIEW {alert_id}":
            return _alert_page(
                request, alert_id,
                error=f"Type REVIEW {alert_id} exactly to authorize this review.",
                status_code=400, form_status=status, form_note=note,
            )
        try:
            review_alert(
                alert_id, status, note, approved=True, db_path=selected_db,
            )
        except TriageError as exc:
            # Error responses do not expose local file paths or SQL internals.
            raise HTTPException(status_code=404, detail="Alert unavailable") from exc
        except (sqlite3.Error, OSError):
            raise HTTPException(status_code=503, detail="Review database unavailable")
        return RedirectResponse(url=f"/alerts/{alert_id}?saved=1", status_code=303)

    @app.get("/health")
    def health():
        try:
            with closing(_connect(selected_db)) as db:
                tables = _tables(db)
            ready = {"alerts", "events"}.issubset(tables)
        except (sqlite3.Error, OSError):
            ready = False
        return JSONResponse(
            {"status": "ok" if ready else "database_unavailable", "mode": "review_only", "endpoint_actions": "disabled"},
            status_code=200 if ready else 503,
        )

    return app


app = create_app()
