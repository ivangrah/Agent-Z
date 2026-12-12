import asyncio
import os
import sys
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from fastapi import Body, Depends, FastAPI, Header, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.requests import Request
from pydantic import BaseModel, Field

from . import audit as audit_mod
from . import collector as collector_mod
from . import llm as llm_mod
from . import rules as rules_mod
from .config import load_settings
from .store import (
    add_finding,
    add_project,
    add_recommendation,
    get_all_projects,
    get_findings,
    get_finding_by_id,
    get_project_by_path,
    get_recommendations,
    init_db,
)

_HTTP_CODE_TO_API_CODE = {
    400: "bad_request",
    401: "unauthorized",
    404: "not_found",
    409: "duplicate",
}


class APIError(Exception):
    def __init__(self, status_code: int, code: str, message: str):
        self.status_code = status_code
        self.code = code
        self.message = message


class ProjectCreate(BaseModel):
    path: str = Field(min_length=1)
    name: Optional[str] = None


async def _periodic_loop(app: FastAPI, interval_seconds: int) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        await asyncio.to_thread(_auto_scan, app)


def _auto_scan(app: FastAPI) -> None:
    try:
        app.state.scan_tick()
    except Exception as exc:  # la boucle doit survivre à une erreur de scan
        print(f"warning: periodic scan failed: {exc}", file=sys.stderr)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = None
    if app.state.scan_state["enabled"]:
        task = asyncio.create_task(_periodic_loop(app, app.state.scan_state["interval_seconds"]))
    try:
        yield
    finally:
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass


def require_api_key(
    x_api_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
) -> None:
    settings = load_settings()
    keys = settings.api_keys
    if not keys:
        return
    if x_api_key is not None:
        key = x_api_key
    elif authorization is not None and authorization.startswith("Bearer "):
        key = authorization.split(" ", 1)[1]
    else:
        key = None
    if key not in keys:
        raise APIError(status_code=401, code="unauthorized", message="Missing or invalid API key")


def serialize_project(project) -> dict:
    return {"id": project.id, "path": project.path, "name": project.name}


def serialize_finding(finding) -> dict:
    return {
        "id": finding.id,
        "rule": finding.rule,
        "project_id": finding.project_id,
        "source": finding.source,
        "line": finding.line,
        "snippet": finding.snippet,
        "message": finding.message,
        "severity": finding.severity,
        "details": finding.details,
    }


def serialize_recommendation(rec) -> dict:
    return {"id": rec.id, "finding_id": rec.finding_id, "content": rec.content}


def _finding_exists(rule: str, project_id, source: str, line) -> bool:
    for f in get_findings(project_id=project_id):
        if f.rule == rule and f.source == source and f.line == line:
            return True
    return False


def _persist_finding(rule, project_id, source, line, snippet, message, severity, details) -> None:
    if _finding_exists(rule, project_id, source, line):
        return
    add_finding(
        rule=rule,
        project_id=project_id,
        source=source,
        line=line,
        snippet=snippet,
        message=message,
        severity=severity,
        details=details,
    )


def create_app() -> FastAPI:
    settings = load_settings()
    app = FastAPI(lifespan=lifespan)

    app.state.scan_lock = threading.Lock()
    app.state.scan_state = {
        "enabled": settings.scan_interval_seconds > 0,
        "interval_seconds": settings.scan_interval_seconds,
        "last_scan_at": None,
        "last_status": None,
        "last_error": None,
    }

    @app.exception_handler(APIError)
    async def api_error_handler(request: Request, exc: APIError):
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message}},
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        code = _HTTP_CODE_TO_API_CODE.get(exc.status_code, "bad_request")
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": code, "message": str(exc.detail)}},
        )

    @app.exception_handler(RequestValidationError)
    async def request_validation_error_handler(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={"error": {"code": "bad_request", "message": "Request validation failed"}},
        )

    @app.get("/api/v1/status", dependencies=[Depends(require_api_key)])
    def status():
        return {"data": {"status": "ok", "version": "1.0.0"}}

    @app.get("/api/v1/projects", dependencies=[Depends(require_api_key)])
    def list_projects():
        return {"data": [serialize_project(p) for p in get_all_projects()]}

    @app.post("/api/v1/projects", dependencies=[Depends(require_api_key)])
    def create_project_endpoint(payload: ProjectCreate = Body(...)):
        path = payload.path
        if not os.path.exists(path):
            raise APIError(status_code=400, code="path_not_found", message=f"path does not exist: {path}")
        if not os.path.isdir(path):
            raise APIError(status_code=400, code="not_a_directory", message=f"path is not a directory: {path}")
        if get_project_by_path(path) is not None:
            raise APIError(status_code=409, code="duplicate", message=f"project path already registered: {path}")
        if payload.name is not None:
            for p in get_all_projects():
                if p.name == payload.name:
                    raise APIError(status_code=409, code="duplicate", message=f"project name already in use: {payload.name}")
        project = add_project(path, payload.name)
        return JSONResponse(status_code=201, content={"data": serialize_project(project)})

    @app.get("/api/v1/findings", dependencies=[Depends(require_api_key)])
    def list_findings():
        findings = get_findings()
        return {"data": [serialize_finding(f) for f in findings], "meta": {"total": len(findings)}}

    @app.get("/api/v1/findings/{finding_id}", dependencies=[Depends(require_api_key)])
    def get_finding_endpoint(finding_id: int):
        finding = get_finding_by_id(finding_id)
        if finding is None:
            raise APIError(status_code=404, code="not_found", message=f"finding not found: {finding_id}")
        return {"data": serialize_finding(finding)}

    @app.get("/api/v1/recommendations", dependencies=[Depends(require_api_key)])
    def list_recommendations():
        recommendations = get_recommendations()
        return {"data": [serialize_recommendation(r) for r in recommendations]}

    def _persist_scan_findings() -> None:
        settings = load_settings()
        projects = get_all_projects()
        # Audit statique de chaque projet
        for project in projects:
            for m in audit_mod.scan_project(project.path):
                _persist_finding(
                    m.rule,
                    project.id,
                    m.source,
                    None,
                    m.snippet,
                    m.message,
                    "medium",
                    {"source": m.source, "line": None, "snippet": m.snippet},
                )
        # Collecte des logs et règles de triage
        for path in settings.log_paths:
            logs = collector_mod.collect_log_files([path], projects)
            for lg in logs:
                project_id = lg.project.id if lg.project is not None else None
                for i, line in enumerate(lg.lines):
                    m = rules_mod.match_line(line)
                    if m is not None and m.rule != "brute_force":
                        _persist_finding(
                            m.rule,
                            project_id,
                            lg.path,
                            i + 1,
                            line,
                            m.message,
                            m.severity,
                            {"source": lg.path, "line": i + 1, "snippet": line},
                        )
                for m in rules_mod.brute_force_matches(lg.lines):
                    snippet = next((l for l in lg.lines if rules_mod._is_brute_trigger(l)), "")
                    details = {"source": lg.path, "line": None, "snippet": snippet}
                    if m.account is not None:
                        details["account"] = m.account
                    if m.ip is not None:
                        details["ip"] = m.ip
                    _persist_finding(
                        m.rule,
                        project_id,
                        lg.path,
                        None,
                        snippet,
                        m.message,
                        m.severity,
                        details,
                    )

    def _add_missing_recommendations() -> None:
        settings = load_settings()
        existing = {r.finding_id for r in get_recommendations()}
        for f in get_findings():
            if f.id in existing:
                continue
            content = llm_mod.recommend_for_finding(f, settings)
            if content is not None:
                add_recommendation(f.id, content)

    def _do_scan() -> None:
        _persist_scan_findings()
        _add_missing_recommendations()

    def _scan_tick() -> bool:
        state = app.state.scan_state
        if not app.state.scan_lock.acquire(blocking=False):
            return False
        state["last_scan_at"] = datetime.now(timezone.utc).isoformat()
        try:
            app.state.run_scan()
        except Exception as exc:
            state["last_status"] = "error"
            state["last_error"] = str(exc)
        else:
            state["last_status"] = "ok"
            state["last_error"] = None
        finally:
            app.state.scan_lock.release()
        return True

    app.state.run_scan = _do_scan
    app.state.scan_tick = _scan_tick

    @app.get("/api/v1/scanner", dependencies=[Depends(require_api_key)])
    def scanner_status():
        state = app.state.scan_state
        return {
            "data": {
                "enabled": state["enabled"],
                "interval_seconds": state["interval_seconds"],
                "last_scan_at": state["last_scan_at"],
                "last_status": state["last_status"],
                "last_error": state["last_error"],
            }
        }

    @app.post("/api/v1/scan", dependencies=[Depends(require_api_key)])
    def scan_endpoint():
        if not _scan_tick():
            raise APIError(
                status_code=409,
                code="scan_in_progress",
                message="a scan is already running",
            )
        if app.state.scan_state["last_status"] == "error":
            raise APIError(status_code=500, code="scan_failed", message="scan failed")
        projects = get_all_projects()
        findings = get_findings()
        recommendations = get_recommendations()
        return {
            "data": {
                "scanned_projects": [p.path for p in projects],
                "findings_count": len(findings),
                "recommendations_count": len(recommendations),
            }
        }

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
    def not_found_route(full_path: str):
        return JSONResponse(
            status_code=404,
            content={"error": {"code": "not_found", "message": f"route not found: /{full_path}"}},
        )

    init_db()
    return app
