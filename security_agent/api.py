import asyncio
import os
import sys
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Body, Depends, FastAPI, Header, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.requests import Request
from pydantic import BaseModel, Field

from . import audit as audit_mod
from . import collector as collector_mod
from . import llm as llm_mod
from . import notify as notify_mod
from . import rules as rules_mod
from . import sarif as sarif_mod
from .auth import (
    SESSION_TTL_HOURS,
    generate_secret,
    hash_password,
    hash_secret,
    verify_password,
)
from .config import DEFAULT_FRONTEND_ORIGINS, load_settings
from .tenancy import Tenant, resolve_request_tenant
from .store import (
    accounts_exist,
    add_api_key,
    add_finding,
    add_invitation,
    add_project,
    add_recommendation,
    add_session,
    consume_invitation,
    delete_session,
    get_account_by_email,
    get_account_by_id,
    get_all_invitations,
    get_all_projects,
    get_api_key_by_hash,
    get_api_keys_for_account,
    get_findings,
    get_finding_by_id,
    get_invitation_by_hash,
    get_project_by_path,
    get_recommendations,
    init_db,
    mark_invitation_used,
    purge_old_findings,
    revoke_api_key,
    update_finding_status,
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


class KeyCreate(BaseModel):
    label: Optional[str] = None


class InvitationCreate(BaseModel):
    expires_in_days: int = Field(default=7, ge=1, le=90)


class RegisterBody(BaseModel):
    email: str = Field(min_length=3)
    password: str = Field(min_length=8)
    invitation_code: str = Field(min_length=1)


class LoginBody(BaseModel):
    email: str
    password: str


class FindingUpdate(BaseModel):
    status: str


VALID_FINDING_STATUSES = {"new", "acknowledged", "resolved"}


RATE_LIMIT_MAX = 5
RATE_LIMIT_WINDOW_SECONDS = 60
MAX_RECOMMENDATIONS_PER_SCAN = 20


def _rate_limit(request: Request) -> None:
    """Limite les tentatives d'authentification par IP (fenêtre glissante en mémoire)."""
    ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with request.app.state.rate_lock:
        bucket = [
            t
            for t in request.app.state.rate_buckets.get(ip, [])
            if now - t < RATE_LIMIT_WINDOW_SECONDS
        ]
        if len(bucket) >= RATE_LIMIT_MAX:
            request.app.state.rate_buckets[ip] = bucket
            raise APIError(
                status_code=429,
                code="rate_limit_exceeded",
                message="too many attempts, retry later",
            )
        bucket.append(now)
        request.app.state.rate_buckets[ip] = bucket


def _is_expired(moment) -> bool:
    if moment is None:
        return True
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment <= datetime.now(timezone.utc)


def _bearer_token(authorization: Optional[str]) -> Optional[str]:
    if authorization is not None and authorization.startswith("Bearer "):
        return authorization.split(" ", 1)[1].strip()
    return None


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
) -> Tenant:
    settings = load_settings()
    keys = settings.api_keys
    if not keys and not accounts_exist():
        return Tenant(owner_hash=None, is_admin=True)
    tenant = resolve_request_tenant(keys, x_api_key, _bearer_token(authorization))
    if tenant is None:
        raise APIError(status_code=401, code="unauthorized", message="Missing or invalid API key")
    return tenant


def serialize_account(account) -> dict:
    return {"id": account.id, "email": account.email, "is_admin": bool(account.is_admin)}


def serialize_api_key(api_key) -> dict:
    return {
        "id": api_key.id,
        "label": api_key.label,
        "created_at": api_key.created_at.isoformat() if api_key.created_at else None,
        "revoked_at": api_key.revoked_at.isoformat() if api_key.revoked_at else None,
    }


def serialize_invitation(invitation) -> dict:
    return {
        "id": invitation.id,
        "created_at": invitation.created_at.isoformat() if invitation.created_at else None,
        "expires_at": invitation.expires_at.isoformat() if invitation.expires_at else None,
        "used_at": invitation.used_at.isoformat() if invitation.used_at else None,
        "used_by": invitation.used_by,
    }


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
        "status": finding.status,
    }


def serialize_recommendation(rec) -> dict:
    return {"id": rec.id, "finding_id": rec.finding_id, "content": rec.content}


def _finding_exists(
    rule: str, project_id, source: str, line, owner_hash, is_admin: bool
) -> bool:
    for f in get_findings(
        project_id=project_id, owner_hash=owner_hash, is_admin=is_admin
    ):
        if f.rule == rule and f.source == source and f.line == line:
            return True
    return False


def _persist_finding(
    rule,
    project_id,
    source,
    line,
    snippet,
    message,
    severity,
    details,
    owner_hash,
    is_admin: bool,
):
    if _finding_exists(rule, project_id, source, line, owner_hash, is_admin):
        return None
    return add_finding(
        rule=rule,
        project_id=project_id,
        source=source,
        line=line,
        snippet=snippet,
        message=message,
        severity=severity,
        details=details,
        owner_hash=owner_hash,
    )


def create_app() -> FastAPI:
    settings = load_settings()
    app = FastAPI(lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.frontend_origins or [DEFAULT_FRONTEND_ORIGINS],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["X-API-Key", "Authorization", "Content-Type"],
    )

    app.state.rate_buckets = {}
    app.state.rate_lock = threading.Lock()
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

    @app.post(
        "/api/v1/auth/register",
        status_code=201,
        dependencies=[Depends(_rate_limit)],
    )
    def register_endpoint(payload: RegisterBody = Body(...)):
        invitation = get_invitation_by_hash(hash_secret(payload.invitation_code))
        if (
            invitation is None
            or invitation.used_at is not None
            or _is_expired(invitation.expires_at)
        ):
            raise APIError(
                status_code=410,
                code="invitation_invalid",
                message="invitation invalid, expired or already used",
            )
        if get_account_by_email(payload.email) is not None:
            raise APIError(
                status_code=409,
                code="duplicate",
                message=f"account already exists: {payload.email}",
            )
        account = consume_invitation(
            hash_secret(payload.invitation_code),
            payload.email,
            hash_password(payload.password),
        )
        if account is None:
            raise APIError(
                status_code=410,
                code="invitation_invalid",
                message="invitation invalid, expired or already used",
            )
        api_key = generate_secret()
        add_api_key(account.id, hash_secret(api_key), label="clé initiale")
        return {"data": {"account": serialize_account(account), "api_key": api_key}}

    @app.post("/api/v1/auth/login", dependencies=[Depends(_rate_limit)])
    def login_endpoint(payload: LoginBody = Body(...)):
        account = get_account_by_email(payload.email)
        if account is None or not verify_password(payload.password, account.password_hash):
            raise APIError(
                status_code=401, code="unauthorized", message="invalid credentials"
            )
        token = generate_secret()
        expires = datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)
        add_session(account.id, hash_secret(token), expires)
        return {
            "data": {
                "session_token": token,
                "expires_at": expires.isoformat(),
                "account": serialize_account(account),
            }
        }

    @app.post("/api/v1/auth/logout", status_code=204)
    def logout_endpoint(
        tenant: Tenant = Depends(require_api_key),
        authorization: Optional[str] = Header(default=None),
    ):
        token = _bearer_token(authorization)
        if token is not None:
            delete_session(hash_secret(token))
        return None

    @app.get("/api/v1/auth/me")
    def me_endpoint(tenant: Tenant = Depends(require_api_key)):
        account = (
            get_account_by_id(tenant.account_id)
            if tenant.account_id is not None
            else None
        )
        return {
            "data": {
                "account": serialize_account(account) if account else None,
                "tenant": {"is_admin": tenant.is_admin},
            }
        }

    def _require_account(tenant: Tenant) -> int:
        if tenant.account_id is None:
            raise APIError(
                403, "forbidden", "an account key or session is required for this route"
            )
        return tenant.account_id

    @app.get("/api/v1/keys")
    def list_keys_endpoint(tenant: Tenant = Depends(require_api_key)):
        account_id = _require_account(tenant)
        return {
            "data": [serialize_api_key(k) for k in get_api_keys_for_account(account_id)]
        }

    @app.post("/api/v1/keys", status_code=201)
    def create_key_endpoint(
        payload: Optional[KeyCreate] = Body(default=None),
        tenant: Tenant = Depends(require_api_key),
    ):
        account_id = _require_account(tenant)
        label = payload.label if payload is not None else None
        secret = generate_secret()
        row = add_api_key(account_id, hash_secret(secret), label)
        data = serialize_api_key(row)
        data["api_key"] = secret
        return {"data": data}

    @app.delete("/api/v1/keys/{key_id}", status_code=204)
    def revoke_key_endpoint(key_id: int, tenant: Tenant = Depends(require_api_key)):
        account_id = _require_account(tenant)
        if not revoke_api_key(key_id, account_id=account_id):
            raise APIError(404, "not_found", f"key not found: {key_id}")
        return None

    def _require_admin(tenant: Tenant) -> None:
        if not tenant.is_admin:
            raise APIError(403, "forbidden", "admin privileges required")

    @app.post("/api/v1/invitations", status_code=201)
    def create_invitation_endpoint(
        payload: Optional[InvitationCreate] = Body(default=None),
        tenant: Tenant = Depends(require_api_key),
    ):
        _require_admin(tenant)
        days = payload.expires_in_days if payload is not None else 7
        code = generate_secret(24)
        expires = datetime.now(timezone.utc) + timedelta(days=days)
        invitation = add_invitation(
            hash_secret(code), created_by=tenant.account_id, expires_at=expires
        )
        return {
            "data": {
                "invitation_code": code,
                "expires_at": invitation.expires_at.isoformat(),
            }
        }

    @app.get("/api/v1/invitations")
    def list_invitations_endpoint(tenant: Tenant = Depends(require_api_key)):
        _require_admin(tenant)
        return {"data": [serialize_invitation(i) for i in get_all_invitations()]}

    @app.get("/api/v1/projects")
    def list_projects(tenant: Tenant = Depends(require_api_key)):
        projects = get_all_projects(
            owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        )
        return {"data": [serialize_project(p) for p in projects]}

    @app.post("/api/v1/projects")
    def create_project_endpoint(
        payload: ProjectCreate = Body(...), tenant: Tenant = Depends(require_api_key)
    ):
        path = payload.path
        if not os.path.exists(path):
            raise APIError(status_code=400, code="path_not_found", message=f"path does not exist: {path}")
        if not os.path.isdir(path):
            raise APIError(status_code=400, code="not_a_directory", message=f"path is not a directory: {path}")
        if get_project_by_path(path, owner_hash=None, is_admin=True) is not None:
            raise APIError(status_code=409, code="duplicate", message=f"project path already registered: {path}")
        if payload.name is not None:
            for p in get_all_projects(
                owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
            ):
                if p.name == payload.name:
                    raise APIError(status_code=409, code="duplicate", message=f"project name already in use: {payload.name}")
        project = add_project(path, payload.name, owner_hash=tenant.owner_hash)
        return JSONResponse(status_code=201, content={"data": serialize_project(project)})

    @app.get("/api/v1/findings")
    def list_findings(tenant: Tenant = Depends(require_api_key)):
        findings = get_findings(
            owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        )
        return {"data": [serialize_finding(f) for f in findings], "meta": {"total": len(findings)}}

    @app.get("/api/v1/findings/export")
    def export_findings_endpoint(
        format: str = "sarif", tenant: Tenant = Depends(require_api_key)
    ):
        if format != "sarif":
            raise APIError(
                status_code=422,
                code="bad_request",
                message=f"unsupported export format: {format}",
            )
        findings = get_findings(
            owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        )
        return sarif_mod.build_sarif(findings)

    @app.get("/api/v1/findings/{finding_id}")
    def get_finding_endpoint(
        finding_id: int, tenant: Tenant = Depends(require_api_key)
    ):
        finding = get_finding_by_id(
            finding_id, owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        )
        if finding is None:
            raise APIError(status_code=404, code="not_found", message=f"finding not found: {finding_id}")
        return {"data": serialize_finding(finding)}

    @app.patch("/api/v1/findings/{finding_id}")
    def update_finding_endpoint(
        finding_id: int,
        payload: FindingUpdate = Body(...),
        tenant: Tenant = Depends(require_api_key),
    ):
        if payload.status not in VALID_FINDING_STATUSES:
            raise APIError(
                status_code=422,
                code="bad_request",
                message=f"invalid status: {payload.status}",
            )
        finding = update_finding_status(
            finding_id,
            payload.status,
            owner_hash=tenant.owner_hash,
            is_admin=tenant.is_admin,
        )
        if finding is None:
            raise APIError(status_code=404, code="not_found", message=f"finding not found: {finding_id}")
        return {"data": serialize_finding(finding)}

    @app.get("/api/v1/recommendations")
    def list_recommendations(tenant: Tenant = Depends(require_api_key)):
        recommendations = get_recommendations(
            owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        )
        return {"data": [serialize_recommendation(r) for r in recommendations]}

    def _persist_scan_findings(tenant: Tenant) -> list:
        settings = load_settings()
        created = []

        def _keep(finding):
            if finding is not None:
                created.append(finding)

        projects = get_all_projects(
            owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        )
        # Audit statique de chaque projet
        for project in projects:
            for m in audit_mod.scan_project(project.path):
                _keep(_persist_finding(
                    m.rule,
                    project.id,
                    m.source,
                    None,
                    m.snippet,
                    m.message,
                    "medium",
                    {"source": m.source, "line": None, "snippet": m.snippet},
                    project.owner_hash,
                    tenant.is_admin,
                ))
        # Collecte des logs et règles de triage
        own_paths = [p.path.rstrip("/") for p in projects]
        for path in settings.log_paths:
            if not tenant.is_admin and not any(
                path == own or path.startswith(own + "/") for own in own_paths
            ):
                continue
            logs = collector_mod.collect_log_files([path], projects)
            for lg in logs:
                project_id = lg.project.id if lg.project is not None else None
                owner = (
                    lg.project.owner_hash if lg.project is not None else tenant.owner_hash
                )
                for i, line in enumerate(lg.lines):
                    m = rules_mod.match_line(line)
                    if m is not None and m.rule != "brute_force":
                        _keep(_persist_finding(
                            m.rule,
                            project_id,
                            lg.path,
                            i + 1,
                            line,
                            m.message,
                            m.severity,
                            {"source": lg.path, "line": i + 1, "snippet": line},
                            tenant.owner_hash,
                            tenant.is_admin,
                        ))
                for m in rules_mod.brute_force_matches(lg.lines):
                    snippet = next((l for l in lg.lines if rules_mod._is_brute_trigger(l)), "")
                    details = {"source": lg.path, "line": None, "snippet": snippet}
                    if m.account is not None:
                        details["account"] = m.account
                    if m.ip is not None:
                        details["ip"] = m.ip
                    _keep(_persist_finding(
                        m.rule,
                        project_id,
                        lg.path,
                        None,
                        snippet,
                        m.message,
                        m.severity,
                        details,
                        owner,
                        tenant.is_admin,
                    ))
        return created

    def _add_missing_recommendations(tenant: Tenant) -> None:
        settings = load_settings()
        existing = {
            r.finding_id
            for r in get_recommendations(
                owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
            )
        }
        created = 0
        for f in get_findings(
            owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        ):
            if f.id in existing:
                continue
            if created >= MAX_RECOMMENDATIONS_PER_SCAN:
                break
            content = llm_mod.recommend_for_finding(f, settings)
            if content is not None:
                add_recommendation(f.id, content)
                created += 1

    def _do_scan(tenant: Tenant) -> None:
        settings = load_settings()
        if settings.retention_days > 0:
            removed = purge_old_findings(settings.retention_days)
            if removed:
                print(
                    f"retention: purged {removed} findings older than {settings.retention_days} days",
                    file=sys.stderr,
                )
        created = _persist_scan_findings(tenant)
        _add_missing_recommendations(tenant)
        if settings.notification_webhook_url:
            high = [f for f in created if f.severity == "high"]
            notify_mod.send_findings_webhook(settings.notification_webhook_url, high)

    def _scan_tick(tenant: Tenant, scan_fn=None) -> bool:
        state = app.state.scan_state
        if not app.state.scan_lock.acquire(blocking=False):
            return False
        state["last_scan_at"] = datetime.now(timezone.utc).isoformat()
        try:
            (scan_fn or (lambda: _do_scan(tenant)))()
        except Exception as exc:
            state["last_status"] = "error"
            state["last_error"] = str(exc)
        else:
            state["last_status"] = "ok"
            state["last_error"] = None
        finally:
            app.state.scan_lock.release()
        return True

    admin_tenant = Tenant(owner_hash=None, is_admin=True)
    app.state.run_scan = lambda: _do_scan(admin_tenant)
    app.state.scan_tick = lambda: _scan_tick(admin_tenant, app.state.run_scan)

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

    @app.post("/api/v1/scan")
    def scan_endpoint(tenant: Tenant = Depends(require_api_key)):
        if not _scan_tick(tenant):
            raise APIError(
                status_code=409,
                code="scan_in_progress",
                message="a scan is already running",
            )
        if app.state.scan_state["last_status"] == "error":
            raise APIError(status_code=500, code="scan_failed", message="scan failed")
        projects = get_all_projects(
            owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        )
        findings = get_findings(
            owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        )
        recommendations = get_recommendations(
            owner_hash=tenant.owner_hash, is_admin=tenant.is_admin
        )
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
