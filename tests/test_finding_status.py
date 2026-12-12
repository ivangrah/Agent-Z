"""Statut des findings : colonne status, migration idempotente, PATCH /findings/{id}."""

import hashlib
import sqlite3

import pytest
from fastapi.testclient import TestClient

from security_agent import store
from security_agent.api import create_app

KEY_ADMIN = "key-admin"
KEY_A = "key-a"
KEY_B = "key-b"
OWNER_A = hashlib.sha256(KEY_A.encode()).hexdigest()


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("API_KEYS", f"{KEY_ADMIN},{KEY_A},{KEY_B}")
    monkeypatch.setenv("LOG_PATHS", "")
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "0")
    return TestClient(create_app())


def _headers(key: str) -> dict:
    return {"X-API-Key": key}


def _finding(owner_hash=OWNER_A, severity="high"):
    return store.add_finding(
        rule="sql_injection",
        project_id=None,
        source="/tmp/app.log",
        line=3,
        snippet="UNION SELECT 1",
        message="injection",
        severity=severity,
        details={},
        owner_hash=owner_hash,
    )


def test_new_finding_has_status_new_and_is_serialized(client):
    finding = _finding()
    response = client.get(f"/api/v1/findings/{finding.id}", headers=_headers(KEY_A))
    assert response.status_code == 200
    assert response.json()["data"]["status"] == "new"

    listed = client.get("/api/v1/findings", headers=_headers(KEY_A))
    assert listed.json()["data"][0]["status"] == "new"


@pytest.mark.parametrize("status", ["acknowledged", "resolved"])
def test_patch_status_persists(client, status):
    finding = _finding()
    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": status},
        headers=_headers(KEY_A),
    )
    assert response.status_code == 200
    assert response.json()["data"]["status"] == status

    fetched = client.get(f"/api/v1/findings/{finding.id}", headers=_headers(KEY_A))
    assert fetched.json()["data"]["status"] == status


def test_patch_invalid_status_is_422_bad_request(client):
    finding = _finding()
    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "ignored"},
        headers=_headers(KEY_A),
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "bad_request"


def test_patch_missing_status_is_422(client):
    finding = _finding()
    response = client.patch(
        f"/api/v1/findings/{finding.id}", json={}, headers=_headers(KEY_A)
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "bad_request"


def test_patch_other_tenant_finding_is_404(client):
    owner_b = hashlib.sha256(KEY_B.encode()).hexdigest()
    finding = _finding(owner_hash=owner_b)
    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "acknowledged"},
        headers=_headers(KEY_A),
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert store.get_finding_by_id(finding.id, is_admin=True).status == "new"


def test_patch_unknown_finding_is_404(client):
    response = client.patch(
        "/api/v1/findings/99999",
        json={"status": "resolved"},
        headers=_headers(KEY_A),
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_migration_adds_status_column_idempotently(monkeypatch, tmp_path):
    db_path = tmp_path / "legacy_status.sqlite"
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
        INSERT INTO findings (rule, source, snippet, message, severity)
        VALUES ('legacy_rule', '/tmp/old.log', 'snip', 'msg', 'high');
        """
    )
    connection.close()

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    store._engine = None
    try:
        store.init_db()
        store.init_db()
        connection = sqlite3.connect(db_path)
        columns = [row[1] for row in connection.execute("PRAGMA table_info(findings)")]
        legacy_status = connection.execute(
            "SELECT status FROM findings WHERE rule = 'legacy_rule'"
        ).fetchone()[0]
        connection.close()
        assert "status" in columns
        assert legacy_status == "new"
    finally:
        store._engine = None
