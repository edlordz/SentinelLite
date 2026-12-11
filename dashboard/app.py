"""SentinelLite Phase 8A: local, read-only FastAPI investigation dashboard.

This application never calls response modules, does not write to the SQLite
store, and never operates on endpoint processes or files. Bind to 127.0.0.1.
"""

from contextlib import closing
from pathlib import Path
import sqlite3

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB = BASE_DIR.parent / "data" / "sentinellite.db"
STATUSES = ("new", "investigating", "benign", "escalated")


def _connect(db_path: Path) -> sqlite3.Connection:
    """Open an existing database read-only; never create or migrate it."""
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError("SentinelLite database not found")
    # pathlib generates correct file:// URIs, including Windows drive letters.
    connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=3)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")
    return connection


def _tables(db: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }


def _read_overview(db_path: Path, status: str) -> dict:
    with closing(_connect(db_path)) as db:
        tables = _tables(db)
        if not {"alerts", "events"}.issubset(tables):
            raise sqlite3.OperationalError("Required monitoring tables do not exist")

        has_reviews = "alert_reviews" in tables
        review_join = (
            " LEFT JOIN alert_reviews r ON r.alert_id = a.id " if has_reviews else ""
        )
        review_status = "COALESCE(r.status, 'new')" if has_reviews else "'new'"

        total_alerts = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        total_events = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        review_counts = {name: 0 for name in STATUSES}
        for row in db.execute(
            f"SELECT {review_status} AS status, COUNT(*) AS total "
            f"FROM alerts a {review_join} GROUP BY {review_status}"
        ):
            if row["status"] in review_counts:
                review_counts[row["status"]] = row["total"]

        stmt = f"""
            SELECT a.id, a.rule_id, a.severity, a.title,
                   e.timestamp_utc, e.image,
                   {review_status} AS review_status
            FROM alerts a
            JOIN events e ON e.channel = a.channel AND e.record_id = a.record_id
            {review_join}
        """
        args = []
        if status != "all":
            stmt += f" WHERE {review_status} = ? "
            args.append(status)
        stmt += " ORDER BY a.id DESC LIMIT 50 "
        alerts = [dict(row) for row in db.execute(stmt, args)]

        demos = []
        if "lab_response_demos" in tables:
            demos = [dict(row) for row in db.execute(
                """SELECT id, alert_id, lab_filename, result, created_at
                   FROM lab_response_demos ORDER BY id DESC LIMIT 6"""
            )]

        return {
            "alerts": alerts,
            "demos": demos,
            "total_alerts": total_alerts,
            "total_events": total_events,
            "review_counts": review_counts,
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
    """Build an app with an injectable DB path for safe synthetic tests."""
    selected_db = Path(db_path) if db_path is not None else DEFAULT_DB
    app = FastAPI(title="SentinelLite | Read-only dashboard", version="8A")
    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request, status: str = "all"):
        if status not in ("all", *STATUSES):
            raise HTTPException(status_code=400, detail="Unsupported review status")
        try:
            overview = _read_overview(selected_db, status)
            return templates.TemplateResponse(
                request, "index.html", {
                    "status": status,
                    "statuses": STATUSES,
                    "error": None,
                    **overview,
                }
            )
        except (sqlite3.Error, OSError) as exc:
            return templates.TemplateResponse(
                request, "index.html", {
                    "status": status,
                    "statuses": STATUSES,
                    "error": f"Database unavailable: {type(exc).__name__}. "
                             "Run the SentinelLite collector/monitor first.",
                    "alerts": [], "demos": [],
                    "total_alerts": 0, "total_events": 0,
                    "review_counts": {name: 0 for name in STATUSES},
                },
                status_code=503,
            )

    @app.get("/alerts/{alert_id}", response_class=HTMLResponse)
    def show_alert(request: Request, alert_id: int):
        if alert_id <= 0:
            raise HTTPException(status_code=404, detail="Alert not found")
        try:
            result = _read_alert(selected_db, alert_id)
        except (sqlite3.Error, OSError):
            raise HTTPException(status_code=503, detail="Alert database unavailable")
        if result is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return templates.TemplateResponse(request, "alert.html", result)

    @app.get("/health")
    def health():
        try:
            with closing(_connect(selected_db)) as db:
                tables = _tables(db)
            ready = {"alerts", "events"}.issubset(tables)
        except (sqlite3.Error, OSError):
            ready = False
        return JSONResponse(
            {"status": "ok" if ready else "database_unavailable", "mode": "read_only"},
            status_code=200 if ready else 503,
        )

    return app


app = create_app()
