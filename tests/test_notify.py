"""Notifications webhook après scan : un seul POST, findings high nouveaux, jamais bloquant."""

from types import SimpleNamespace

import pytest
import requests
from fastapi.testclient import TestClient

from security_agent import notify, store
from security_agent.api import create_app
from security_agent.config import load_settings

WEBHOOK_URL = "http://127.0.0.1:9/webhook"


class FakeResponse:
    def __init__(self, error=None):
        self.error = error

    def raise_for_status(self):
        if self.error is not None:
            raise self.error


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("API_KEYS", raising=False)
    monkeypatch.setenv("LOG_PATHS", "")
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "0")
    return TestClient(create_app())


def _capture_posts(monkeypatch, response=None):
    calls = []

    def fake_post(url, json=None, timeout=None):
        calls.append({"url": url, "json": json, "timeout": timeout})
        return response or FakeResponse()

    monkeypatch.setattr(requests, "post", fake_post)
    return calls


def _project_with_log(tmp_path, content="UNION SELECT 1\n"):
    proj = tmp_path / "proj"
    proj.mkdir()
    log = tmp_path / "app.log"
    log.write_text(content, encoding="utf-8")
    return proj, log


def test_webhook_url_config(monkeypatch):
    monkeypatch.delenv("NOTIFICATION_WEBHOOK_URL", raising=False)
    assert load_settings().notification_webhook_url is None
    monkeypatch.setenv("NOTIFICATION_WEBHOOK_URL", WEBHOOK_URL)
    assert load_settings().notification_webhook_url == WEBHOOK_URL


def test_no_post_when_webhook_not_configured(client, tmp_path, monkeypatch):
    monkeypatch.delenv("NOTIFICATION_WEBHOOK_URL", raising=False)
    proj, log = _project_with_log(tmp_path)
    monkeypatch.setenv("LOG_PATHS", str(log))
    store.add_project(str(proj))
    calls = _capture_posts(monkeypatch)

    assert client.post("/api/v1/scan").status_code == 200
    assert calls == []


def test_webhook_posts_new_high_findings(client, tmp_path, monkeypatch):
    monkeypatch.setenv("NOTIFICATION_WEBHOOK_URL", WEBHOOK_URL)
    proj, log = _project_with_log(tmp_path)
    monkeypatch.setenv("LOG_PATHS", str(log))
    store.add_project(str(proj))
    calls = _capture_posts(monkeypatch)

    assert client.post("/api/v1/scan").status_code == 200
    assert len(calls) == 1
    call = calls[0]
    assert call["url"] == WEBHOOK_URL
    assert call["timeout"] == 5
    payload = call["json"]
    assert payload["event"] == "security.findings"
    assert payload["high_count"] == 1
    finding = payload["findings"][0]
    assert set(finding) == {"id", "rule", "severity", "source", "line", "message"}
    assert finding["rule"] == "sql_injection"
    assert finding["severity"] == "high"
    assert finding["source"] == str(log)
    assert finding["line"] == 1


def test_webhook_only_reports_new_findings(client, tmp_path, monkeypatch):
    monkeypatch.setenv("NOTIFICATION_WEBHOOK_URL", WEBHOOK_URL)
    proj, log = _project_with_log(tmp_path)
    monkeypatch.setenv("LOG_PATHS", str(log))
    store.add_project(str(proj))
    calls = _capture_posts(monkeypatch)

    client.post("/api/v1/scan")
    client.post("/api/v1/scan")
    assert len(calls) == 2
    assert calls[0]["json"]["high_count"] == 1
    assert calls[1]["json"]["high_count"] == 0
    assert calls[1]["json"]["findings"] == []


def test_webhook_caps_findings_at_50(monkeypatch):
    rows = [
        SimpleNamespace(
            id=i, rule="r", severity="high", source="s", line=i, message="m"
        )
        for i in range(60)
    ]
    calls = _capture_posts(monkeypatch)
    notify.send_findings_webhook(WEBHOOK_URL, rows)
    payload = calls[0]["json"]
    assert payload["high_count"] == 60
    assert len(payload["findings"]) == 50
    assert payload["findings"][-1]["id"] == 49


def test_webhook_network_error_never_fails_scan(
    client, tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("NOTIFICATION_WEBHOOK_URL", WEBHOOK_URL)
    proj, log = _project_with_log(tmp_path)
    monkeypatch.setenv("LOG_PATHS", str(log))
    store.add_project(str(proj))

    def failing_post(url, json=None, timeout=None):
        raise requests.ConnectionError("boom")

    monkeypatch.setattr(requests, "post", failing_post)

    response = client.post("/api/v1/scan")
    assert response.status_code == 200
    assert response.json()["data"]["findings_count"] == 1
    assert len(store.get_findings(is_admin=True)) == 1
    assert "webhook" in capsys.readouterr().err


def test_webhook_http_error_never_fails_scan(client, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("NOTIFICATION_WEBHOOK_URL", WEBHOOK_URL)
    proj, log = _project_with_log(tmp_path)
    monkeypatch.setenv("LOG_PATHS", str(log))
    store.add_project(str(proj))
    _capture_posts(monkeypatch, response=FakeResponse(requests.HTTPError("500")))

    response = client.post("/api/v1/scan")
    assert response.status_code == 200
    assert "webhook" in capsys.readouterr().err
