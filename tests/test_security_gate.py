"""Gate CI scripts/security_gate.py : sortie 1 si finding high non résolu, 0 sinon, 2 si erreur."""

import importlib.util
from pathlib import Path

import pytest
import requests

GATE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "security_gate.py"


class FakeResponse:
    def __init__(self, payload, error=None):
        self.payload = payload
        self.error = error

    def raise_for_status(self):
        if self.error is not None:
            raise self.error

    def json(self):
        return self.payload


@pytest.fixture
def gate():
    spec = importlib.util.spec_from_file_location("security_gate", GATE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _capture_get(monkeypatch, payload=None, error=None):
    calls = []

    def fake_get(url, headers=None, timeout=None):
        calls.append({"url": url, "headers": headers, "timeout": timeout})
        if isinstance(payload, Exception):
            raise payload
        return FakeResponse(payload or {"data": []}, error=error)

    monkeypatch.setattr(requests, "get", fake_get)
    return calls


def _finding(severity, status="new", rule="r", source="s", line=1, message="m", id=1):
    return {
        "id": id,
        "rule": rule,
        "severity": severity,
        "status": status,
        "source": source,
        "line": line,
        "message": message,
    }


def test_exit_0_without_findings(gate, monkeypatch, capsys):
    monkeypatch.setenv("API_KEY", "fake-key")
    _capture_get(monkeypatch, {"data": []})
    assert gate.main([]) == 0
    assert "0 findings" in capsys.readouterr().out


def test_exit_1_with_unresolved_high(gate, monkeypatch, capsys):
    monkeypatch.setenv("API_KEY", "fake-key")
    _capture_get(monkeypatch, {"data": [_finding("high")]})
    assert gate.main([]) == 1
    out = capsys.readouterr().out
    assert "high" in out.lower()


def test_exit_0_when_high_is_resolved(gate, monkeypatch):
    monkeypatch.setenv("API_KEY", "fake-key")
    _capture_get(monkeypatch, {"data": [_finding("high", status="resolved")]})
    assert gate.main([]) == 0


def test_exit_0_when_only_medium_or_low(gate, monkeypatch):
    monkeypatch.setenv("API_KEY", "fake-key")
    _capture_get(
        monkeypatch,
        {"data": [_finding("medium"), _finding("low", id=2)]},
    )
    assert gate.main([]) == 0


def test_exit_2_on_network_error(gate, monkeypatch, capsys):
    monkeypatch.setenv("API_KEY", "fake-key")
    _capture_get(monkeypatch, requests.ConnectionError("boom"))
    assert gate.main([]) == 2
    assert "error" in capsys.readouterr().err.lower()


def test_exit_2_on_http_error(gate, monkeypatch):
    monkeypatch.setenv("API_KEY", "fake-key")
    _capture_get(monkeypatch, {"data": []}, error=requests.HTTPError("401"))
    assert gate.main([]) == 2


def test_exit_2_without_api_key(gate, monkeypatch, capsys):
    monkeypatch.delenv("API_KEY", raising=False)
    calls = _capture_get(monkeypatch, {"data": []})
    assert gate.main([]) == 2
    assert calls == []
    assert "API_KEY" in capsys.readouterr().err


def test_uses_default_api_url_and_api_key_header(gate, monkeypatch):
    monkeypatch.setenv("API_KEY", "fake-key")
    calls = _capture_get(monkeypatch, {"data": []})
    gate.main([])
    assert calls[0]["url"] == "http://localhost:8000/api/v1/findings"
    assert calls[0]["headers"]["X-API-Key"] == "fake-key"


def test_custom_api_url(gate, monkeypatch):
    monkeypatch.setenv("API_KEY", "fake-key")
    calls = _capture_get(monkeypatch, {"data": []})
    gate.main(["--api-url", "http://api.test/api/v1/"])
    assert calls[0]["url"] == "http://api.test/api/v1/findings"


def test_summary_counts_by_severity(gate, monkeypatch, capsys):
    monkeypatch.setenv("API_KEY", "fake-key")
    _capture_get(
        monkeypatch,
        {
            "data": [
                _finding("high"),
                _finding("high", status="resolved", id=2),
                _finding("medium", id=3),
            ]
        },
    )
    gate.main([])
    out = capsys.readouterr().out
    assert "3 findings" in out
    assert "unresolved high: 1" in out
