"""Tests TDD des invitations : création réservée à l'admin, code affiché une fois, utilisable à l'inscription."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from security_agent import auth, store
from security_agent.api import create_app

ADMIN_KEY = "cle-admin-env"
PASSWORD = "motdepasse-solide"


def _client(monkeypatch):
    for key in (
        "API_KEYS",
        "LLM_API_KEY",
        "LLM_PROVIDER",
        "LOG_PATHS",
        "FRONTEND_ORIGINS",
        "SCAN_INTERVAL_SECONDS",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("API_KEYS", f"{ADMIN_KEY},cle-simple-env")
    return TestClient(create_app())


def test_admin_creates_invitation_and_client_can_register(monkeypatch):
    c = _client(monkeypatch)
    r = c.post(
        "/api/v1/invitations",
        json={},
        headers={"X-API-Key": ADMIN_KEY},
    )
    assert r.status_code == 201
    data = r.json()["data"]
    code = data["invitation_code"]
    assert len(code) >= 24
    assert "expires_at" in data

    reg = c.post(
        "/api/v1/auth/register",
        json={
            "email": "client@example.com",
            "password": PASSWORD,
            "invitation_code": code,
        },
    )
    assert reg.status_code == 201, reg.text


def test_non_admin_key_cannot_create_invitation(monkeypatch):
    c = _client(monkeypatch)
    r = c.post(
        "/api/v1/invitations",
        json={},
        headers={"X-API-Key": "cle-simple-env"},
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"


def test_invitation_requires_auth(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/api/v1/invitations", json={}).status_code == 401


def test_admin_lists_invitations_without_secrets(monkeypatch):
    c = _client(monkeypatch)
    code = c.post(
        "/api/v1/invitations", json={}, headers={"X-API-Key": ADMIN_KEY}
    ).json()["data"]["invitation_code"]
    r = c.get("/api/v1/invitations", headers={"X-API-Key": ADMIN_KEY})
    assert r.status_code == 200
    items = r.json()["data"]
    assert len(items) == 1
    assert set(items[0]) == {"id", "created_at", "expires_at", "used_at", "used_by"}
    assert code not in r.text


def test_account_admin_flag_grants_invitation_rights(monkeypatch):
    c = _client(monkeypatch)
    # compte admin créé directement en base (bootstrap hors API_KEYS)
    admin = store.add_account(
        "admin@example.com", auth.hash_password(PASSWORD), is_admin=True
    )
    key = "cle-compte-admin"
    store.add_api_key(admin.id, auth.hash_secret(key))
    r = c.post("/api/v1/invitations", json={}, headers={"X-API-Key": key})
    assert r.status_code == 201

    client_acc = store.add_account("simple@example.com", auth.hash_password(PASSWORD))
    simple_key = "cle-compte-simple"
    store.add_api_key(client_acc.id, auth.hash_secret(simple_key))
    assert (
        c.post(
            "/api/v1/invitations", json={}, headers={"X-API-Key": simple_key}
        ).status_code
        == 403
    )


def test_invitation_expiry_days_is_validated(monkeypatch):
    c = _client(monkeypatch)
    assert (
        c.post(
            "/api/v1/invitations",
            json={"expires_in_days": 0},
            headers={"X-API-Key": ADMIN_KEY},
        ).status_code
        == 422
    )
    assert (
        c.post(
            "/api/v1/invitations",
            json={"expires_in_days": 365},
            headers={"X-API-Key": ADMIN_KEY},
        ).status_code
        == 422
    )
