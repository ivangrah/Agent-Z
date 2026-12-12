import time

from fastapi.testclient import TestClient

from security_agent.api import create_app


def _wait_until(predicate, timeout=6.0, poll=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(poll)
    return False


def _clean_env(monkeypatch):
    for key in ("API_KEYS", "LLM_API_KEY", "LLM_PROVIDER", "LOG_PATHS", "SCAN_INTERVAL_SECONDS"):
        monkeypatch.delenv(key, raising=False)


def test_scan_endpoint_returns_409_when_scan_in_progress(monkeypatch):
    _clean_env(monkeypatch)
    app = create_app()
    with app.state.scan_lock:
        c = TestClient(app)
        r = c.post("/api/v1/scan")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "scan_in_progress"


def test_periodic_scan_persists_findings_without_manual_call(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    log = tmp_path / "app.log"
    log.write_text("2026-12-12 10:00:00 UNION SELECT password FROM users\n", encoding="utf-8")
    monkeypatch.setenv("LOG_PATHS", str(log))
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "1")
    app = create_app()
    with TestClient(app) as c:
        found = _wait_until(lambda: c.get("/api/v1/findings").json()["meta"]["total"] >= 1)
        assert found is True
        body = c.get("/api/v1/findings").json()
        assert body["data"][0]["rule"] == "sql_injection"
        scanner = c.get("/api/v1/scanner").json()["data"]
        assert scanner["enabled"] is True
        assert scanner["interval_seconds"] == 1
        assert scanner["last_status"] == "ok"
        assert scanner["last_scan_at"] is not None


def test_interval_zero_disables_periodic_scan(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "0")
    app = create_app()
    with TestClient(app) as c:
        scanner = c.get("/api/v1/scanner").json()["data"]
        assert scanner["enabled"] is False
        assert scanner["interval_seconds"] == 0
        time.sleep(0.2)
        assert c.get("/api/v1/scanner").json()["data"]["last_scan_at"] is None


def test_periodic_scan_skips_tick_when_manual_scan_holds_lock(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "1")
    app = create_app()
    with app.state.scan_lock:
        with TestClient(app) as c:
            time.sleep(1.4)
            assert c.get("/api/v1/scanner").json()["data"]["last_scan_at"] is None


def test_scan_endpoint_returns_500_envelope_when_scan_fails(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    from security_agent import audit, store

    store.add_project(str(tmp_path))

    def failing(path):
        raise RuntimeError("boom")

    monkeypatch.setattr(audit, "scan_project", failing)
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/scan")
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "scan_failed"
    assert "boom" not in r.text


def test_scan_tick_records_error_then_recovers(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    from security_agent import audit, store

    store.add_project(str(tmp_path))
    real_scan_project = audit.scan_project

    def failing(path):
        raise RuntimeError("boom")

    monkeypatch.setattr(audit, "scan_project", failing)
    app = create_app()
    app.state.scan_tick()
    state = app.state.scan_state
    assert state["last_status"] == "error"
    assert "boom" in state["last_error"]
    assert not app.state.scan_lock.locked()

    monkeypatch.setattr(audit, "scan_project", real_scan_project)
    app.state.scan_tick()
    assert state["last_status"] == "ok"
    assert state["last_error"] is None
