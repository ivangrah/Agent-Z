"""Tests TDD pour l'isolation multi-locataires (clés hachées, admin, 404, CORS)."""

import hashlib
import os

import pytest
from fastapi.testclient import TestClient

from security_agent import store
from security_agent.api import create_app

KEY_ADMIN = "key-admin"
KEY_A = "key-a"
KEY_B = "key-b"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("API_KEYS", f"{KEY_ADMIN},{KEY_A},{KEY_B}")
    monkeypatch.setenv("LOG_PATHS", "")
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "0")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    return TestClient(create_app())


def _headers(key: str) -> dict:
    return {"X-API-Key": key}


def test_project_owner_is_sha256_of_key_not_clear_key(client):
    path = str(tmp_path := os.path.join("/tmp", "tenancy-owner"))
    os.makedirs(path, exist_ok=True)
    response = client.post(
        "/api/v1/projects", json={"path": path, "name": "owner"}, headers=_headers(KEY_A)
    )
    assert response.status_code == 201

    session = store._new_session()
    try:
        project = session.query(store.Project).one()
        assert project.owner_hash == hashlib.sha256(KEY_A.encode()).hexdigest()
        assert KEY_A not in (project.owner_hash or "")
        assert KEY_A not in (project.path or "")
    finally:
        session.close()


def test_tenant_sees_only_own_projects(client, tmp_path):
    for key, name in ((KEY_A, "a"), (KEY_B, "b")):
        path = tmp_path / name
        path.mkdir()
        response = client.post(
            "/api/v1/projects", json={"path": str(path), "name": name}, headers=_headers(key)
        )
        assert response.status_code == 201

    response = client.get("/api/v1/projects", headers=_headers(KEY_A))
    assert response.status_code == 200
    assert [p["name"] for p in response.json()["data"]] == ["a"]


def test_tenant_gets_404_on_other_tenant_finding(client):
    owner_b = hashlib.sha256(KEY_B.encode()).hexdigest()
    finding = store.add_finding(
        rule="sql_injection",
        project_id=None,
        source="/tmp/b.log",
        line=1,
        snippet="UNION SELECT 1",
        message="injection B",
        severity="high",
        details={},
        owner_hash=owner_b,
    )

    response = client.get(f"/api/v1/findings/{finding.id}", headers=_headers(KEY_A))
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_admin_sees_all_and_legacy_is_admin_only(client):
    legacy = store.add_finding(
        rule="debug_leftover",
        project_id=None,
        source="/tmp/legacy.py",
        line=1,
        snippet="print('x')",
        message="legacy",
        severity="medium",
        details={},
        owner_hash=None,
    )
    owner_a = store.add_finding(
        rule="debug_leftover",
        project_id=None,
        source="/tmp/a.py",
        line=1,
        snippet="print('x')",
        message="A",
        severity="medium",
        details={},
        owner_hash=hashlib.sha256(KEY_A.encode()).hexdigest(),
    )

    admin = client.get("/api/v1/findings", headers=_headers(KEY_ADMIN))
    assert admin.status_code == 200
    assert {f["id"] for f in admin.json()["data"]} == {legacy.id, owner_a.id}

    tenant = client.get("/api/v1/findings", headers=_headers(KEY_A))
    assert tenant.status_code == 200
    assert [f["id"] for f in tenant.json()["data"]] == [owner_a.id]


def test_scan_only_scans_own_projects(client, tmp_path):
    paths = {}
    for key, name in ((KEY_A, "a"), (KEY_B, "b")):
        path = tmp_path / name
        path.mkdir()
        (path / "app.py").write_text("API_KEY = 'abc'\n", encoding="utf-8")
        paths[key] = str(path)
        created = client.post(
            "/api/v1/projects", json={"path": str(path), "name": name}, headers=_headers(key)
        )
        assert created.status_code == 201

    response = client.post("/api/v1/scan", headers=_headers(KEY_A))
    assert response.status_code == 200
    assert response.json()["data"]["scanned_projects"] == [paths[KEY_A]]

    session = store._new_session()
    try:
        owners = [f.owner_hash for f in session.query(store.Finding).all()]
    finally:
        session.close()
    assert owners == [hashlib.sha256(KEY_A.encode()).hexdigest()]


def test_cors_preflight_allowed_for_configured_origin(client):
    response = client.options(
        "/api/v1/projects",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-api-key,content-type",
        },
    )
    assert response.status_code in (200, 204)
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_cors_preflight_rejected_for_other_origin(client):
    response = client.options(
        "/api/v1/projects",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-api-key,content-type",
        },
    )
    assert response.status_code == 400


def test_non_admin_cannot_register_path_owned_by_other_tenant(client, tmp_path):
    path = tmp_path / "shared"
    path.mkdir()
    assert (
        client.post(
            "/api/v1/projects", json={"path": str(path), "name": "b"}, headers=_headers(KEY_B)
        ).status_code
        == 201
    )
    response = client.post(
        "/api/v1/projects", json={"path": str(path), "name": "a"}, headers=_headers(KEY_A)
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "duplicate"


def test_non_admin_scan_skips_logs_outside_own_projects(
    client, tmp_path, monkeypatch
):
    project_dir = tmp_path / "proj_a"
    project_dir.mkdir()
    log_dir = tmp_path / "global_logs"
    log_dir.mkdir()
    log = log_dir / "other.log"
    log.write_text("UNION SELECT 1\n", encoding="utf-8")
    monkeypatch.setenv("LOG_PATHS", str(log))
    assert (
        client.post(
            "/api/v1/projects",
            json={"path": str(project_dir), "name": "a"},
            headers=_headers(KEY_A),
        ).status_code
        == 201
    )

    response = client.post("/api/v1/scan", headers=_headers(KEY_A))
    assert response.status_code == 200
    assert response.json()["data"]["findings_count"] == 0

    response = client.post("/api/v1/scan", headers=_headers(KEY_ADMIN))
    assert response.status_code == 200
    assert response.json()["data"]["findings_count"] == 1


def test_cors_wildcard_is_rejected(monkeypatch):
    from security_agent.config import load_settings

    monkeypatch.setenv("FRONTEND_ORIGINS", "*")
    with pytest.raises(ValueError):
        load_settings()


def test_key_comparison_uses_compare_digest_and_no_shared_scan_tenant():
    import inspect

    from security_agent import api, tenancy

    tenancy_source = inspect.getsource(tenancy)
    api_source = inspect.getsource(api)
    auth_source = inspect.getsource(__import__("security_agent.auth", fromlist=["auth"]))
    assert "compare_digest" in tenancy_source
    assert "compare_digest" in auth_source
    assert "scan_tenant" not in api_source


def test_migration_adds_owner_hash_idempotently(monkeypatch, tmp_path):
    db_path = tmp_path / "legacy.sqlite"
    import sqlite3

    connection = sqlite3.connect(db_path)
    connection.executescript(
        """
        CREATE TABLE projects (id INTEGER PRIMARY KEY, path VARCHAR NOT NULL, name VARCHAR);
        CREATE TABLE findings (
            id INTEGER PRIMARY KEY, rule VARCHAR NOT NULL, project_id INTEGER,
            source VARCHAR NOT NULL, line INTEGER, snippet TEXT NOT NULL,
            message TEXT NOT NULL, severity VARCHAR NOT NULL, details JSON, created_at DATETIME
        );
        CREATE TABLE recommendations (
            id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL, content TEXT NOT NULL,
            created_at DATETIME
        );
        """
    )
    connection.close()

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    store._engine = None
    try:
        store.init_db()
        store.init_db()
        connection = sqlite3.connect(db_path)
        for table in ("projects", "findings"):
            columns = [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]
            assert "owner_hash" in columns
        connection.close()
    finally:
        store._engine = None


# --- Tâche 3 : résolution clé de compte / session ---


def test_account_key_resolves_tenant_and_filters_projects():
    from security_agent import auth, tenancy

    acc = store.add_account("carol@example.com", auth.hash_password("motdepasse-carol"))
    key = "cle-carol"
    store.add_api_key(acc.id, auth.hash_secret(key))
    store.add_project("/srv/carol", owner_hash=f"account:{acc.id}")
    store.add_project("/srv/autre", owner_hash="account:999")

    tenant = tenancy.resolve_request_tenant([], None, key)
    assert tenant is not None and tenant.owner_hash == f"account:{acc.id}"
    assert tenant.is_admin is False and tenant.account_id == acc.id
    paths = [p.path for p in store.get_all_projects(tenant.owner_hash, tenant.is_admin)]
    assert paths == ["/srv/carol"]


def test_env_admin_key_still_resolves_admin():
    from security_agent import tenancy

    tenant = tenancy.resolve_request_tenant(["key-admin", "key-other"], "key-admin", None)
    assert tenant is not None and tenant.is_admin is True
    other = tenancy.resolve_request_tenant(["key-admin", "key-other"], None, "key-other")
    assert other is not None and other.is_admin is False


def test_revoked_account_key_is_rejected():
    from security_agent import auth, tenancy

    acc = store.add_account("dave@example.com", auth.hash_password("motdepasse-dave"))
    k = store.add_api_key(acc.id, auth.hash_secret("cle-dave"))
    assert tenancy.resolve_request_tenant([], None, "cle-dave") is not None
    store.revoke_api_key(k.id)
    assert tenancy.resolve_request_tenant([], None, "cle-dave") is None


def test_session_resolves_tenant_and_expired_session_is_deleted():
    from datetime import datetime, timedelta, timezone

    from security_agent import auth, tenancy

    acc = store.add_account("erin@example.com", auth.hash_password("motdepasse-erin"))
    token = "session-erin"
    store.add_session(
        acc.id, auth.hash_secret(token), datetime.now(timezone.utc) + timedelta(hours=1)
    )
    tenant = tenancy.resolve_request_tenant([], None, token)
    assert tenant is not None and tenant.account_id == acc.id

    expired = "session-expiree"
    store.add_session(
        acc.id, auth.hash_secret(expired), datetime.now(timezone.utc) - timedelta(hours=1)
    )
    assert tenancy.resolve_request_tenant([], None, expired) is None
    assert store.get_session_by_hash(auth.hash_secret(expired)) is None


def test_x_api_key_invalid_does_not_fall_back_to_bearer():
    from security_agent import tenancy

    assert tenancy.resolve_request_tenant([], "mauvaise-cle", "session-quelconque") is None
