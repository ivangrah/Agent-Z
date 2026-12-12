"""Tests TDD de la gestion des clés API par compte (affichage unique, listing sans secret, révocation)."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from security_agent import auth, store
from security_agent.api import create_app

PASSWORD = "motdepasse-solide"


def _clean_env(monkeypatch):
    for key in (
        "API_KEYS",
        "LLM_API_KEY",
        "LLM_PROVIDER",
        "LOG_PATHS",
        "FRONTEND_ORIGINS",
        "SCAN_INTERVAL_SECONDS",
    ):
        monkeypatch.delenv(key, raising=False)


def _invitation(code):
    expires = datetime.now(timezone.utc) + timedelta(days=7)
    store.add_invitation(auth.hash_secret(code), None, expires)


def _signup(c, code, email):
    r = c.post(
        "/api/v1/auth/register",
        json={"email": email, "password": PASSWORD, "invitation_code": code},
    )
    assert r.status_code == 201, r.text
    return r.json()["data"]["api_key"]


def _login(c, email):
    r = c.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["data"]["session_token"]


def _client(monkeypatch):
    _clean_env(monkeypatch)
    return TestClient(create_app())


def test_list_keys_hides_secrets(monkeypatch):
    c = _client(monkeypatch)
    _invitation("inv-1")
    api_key = _signup(c, "inv-1", "alice@example.com")
    r = c.get("/api/v1/keys", headers={"X-API-Key": api_key})
    assert r.status_code == 200
    keys = r.json()["data"]
    assert len(keys) == 1
    item = keys[0]
    assert set(item) == {"id", "label", "created_at", "revoked_at"}
    assert api_key not in r.text


def test_create_key_returns_secret_once_and_works(monkeypatch):
    c = _client(monkeypatch)
    _invitation("inv-1")
    api_key = _signup(c, "inv-1", "alice@example.com")
    session = _login(c, "alice@example.com")
    r = c.post(
        "/api/v1/keys",
        json={"label": "ci"},
        headers={"Authorization": f"Bearer {session}"},
    )
    assert r.status_code == 201
    new_key = r.json()["data"]["api_key"]
    assert new_key != api_key
    assert c.get("/api/v1/status", headers={"X-API-Key": new_key}).status_code == 200
    listing = c.get("/api/v1/keys", headers={"Authorization": f"Bearer {session}"})
    assert len(listing.json()["data"]) == 2
    assert new_key not in listing.text


def test_revoke_key_makes_it_unauthorized(monkeypatch):
    c = _client(monkeypatch)
    _invitation("inv-1")
    api_key = _signup(c, "inv-1", "alice@example.com")
    session = _login(c, "alice@example.com")
    created = c.post(
        "/api/v1/keys",
        json={"label": "temporaire"},
        headers={"Authorization": f"Bearer {session}"},
    ).json()["data"]
    r = c.delete(
        f"/api/v1/keys/{created['id']}",
        headers={"Authorization": f"Bearer {session}"},
    )
    assert r.status_code == 204
    assert (
        c.get("/api/v1/status", headers={"X-API-Key": created["api_key"]}).status_code
        == 401
    )
    assert c.get("/api/v1/status", headers={"X-API-Key": api_key}).status_code == 200
    listing = c.get("/api/v1/keys", headers={"Authorization": f"Bearer {session}"})
    revoked = [k for k in listing.json()["data"] if k["id"] == created["id"]]
    assert revoked and revoked[0]["revoked_at"] is not None


def test_cannot_revoke_key_of_another_account(monkeypatch):
    c = _client(monkeypatch)
    _invitation("inv-a")
    _invitation("inv-b")
    _signup(c, "inv-a", "alice@example.com")
    _signup(c, "inv-b", "bob@example.com")
    session_a = _login(c, "alice@example.com")
    session_b = _login(c, "bob@example.com")
    bob_key = c.post(
        "/api/v1/keys",
        json={},
        headers={"Authorization": f"Bearer {session_b}"},
    ).json()["data"]
    r = c.delete(
        f"/api/v1/keys/{bob_key['id']}",
        headers={"Authorization": f"Bearer {session_a}"},
    )
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"


def test_env_key_without_account_cannot_manage_keys(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setenv("API_KEYS", "env-key")
    c = TestClient(create_app())
    r = c.get("/api/v1/keys", headers={"X-API-Key": "env-key"})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"
