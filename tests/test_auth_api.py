"""Tests TDD des routes d'authentification : inscription sur invitation, session, rate limiting."""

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


def _client(monkeypatch):
    _clean_env(monkeypatch)
    return TestClient(create_app())


def _invitation(code="code-invite", days=7):
    expires = datetime.now(timezone.utc) + timedelta(days=days)
    return store.add_invitation(auth.hash_secret(code), None, expires)


def _register(client, code="code-invite", email="client@example.com", password=PASSWORD):
    return client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "invitation_code": code},
    )


def test_register_with_valid_invitation_returns_key_once(monkeypatch):
    _invitation()
    c = _client(monkeypatch)
    r = _register(c)
    assert r.status_code == 201
    data = r.json()["data"]
    assert data["account"]["email"] == "client@example.com"
    api_key = data["api_key"]
    assert len(api_key) >= 32

    # la clé renvoyée authentifie réellement
    assert c.get("/api/v1/projects", headers={"X-API-Key": api_key}).status_code == 200

    # invitation à usage unique
    assert _register(c, email="autre@example.com").status_code == 410


def test_register_invalid_or_expired_invitation(monkeypatch):
    c = _client(monkeypatch)
    r = _register(c, code="code-inconnu")
    assert r.status_code == 410
    assert r.json()["error"]["code"] == "invitation_invalid"

    _invitation(code="code-expire", days=-1)
    r = _register(c, code="code-expire")
    assert r.status_code == 410


def test_register_duplicate_email(monkeypatch):
    _invitation(code="code-1")
    _invitation(code="code-2")
    c = _client(monkeypatch)
    assert _register(c, code="code-1").status_code == 201
    r = _register(c, code="code-2")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "duplicate"


def test_register_password_validation_and_storage(monkeypatch):
    _invitation()
    c = _client(monkeypatch)
    r = _register(c, password="court")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "bad_request"

    assert _register(c).status_code == 201
    account = store.get_account_by_email("client@example.com")
    assert account.password_hash != PASSWORD
    assert auth.verify_password(PASSWORD, account.password_hash)


def test_login_returns_session_and_me_works(monkeypatch):
    _invitation()
    c = _client(monkeypatch)
    _register(c)
    r = c.post(
        "/api/v1/auth/login",
        json={"email": "client@example.com", "password": PASSWORD},
    )
    assert r.status_code == 200
    data = r.json()["data"]
    token = data["session_token"]
    assert data["account"]["email"] == "client@example.com"

    me = c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["data"]["account"]["email"] == "client@example.com"


def test_login_wrong_password_or_unknown_email_same_generic_error(monkeypatch):
    _invitation()
    c = _client(monkeypatch)
    _register(c)
    r1 = c.post(
        "/api/v1/auth/login",
        json={"email": "client@example.com", "password": "mauvais"},
    )
    r2 = c.post(
        "/api/v1/auth/login",
        json={"email": "inconnu@example.com", "password": PASSWORD},
    )
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json()


def test_logout_revokes_session(monkeypatch):
    _invitation()
    c = _client(monkeypatch)
    _register(c)
    token = c.post(
        "/api/v1/auth/login",
        json={"email": "client@example.com", "password": PASSWORD},
    ).json()["data"]["session_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert c.post("/api/v1/auth/logout", headers=headers).status_code == 204
    assert c.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_login_rate_limited_after_five_attempts(monkeypatch):
    c = _client(monkeypatch)
    for _ in range(5):
        r = c.post(
            "/api/v1/auth/login",
            json={"email": "x@example.com", "password": "mauvais"},
        )
        assert r.status_code == 401
    r = c.post(
        "/api/v1/auth/login",
        json={"email": "x@example.com", "password": "mauvais"},
    )
    assert r.status_code == 429
    assert r.json()["error"]["code"] == "rate_limit_exceeded"
