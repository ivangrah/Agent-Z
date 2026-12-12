"""Export SARIF 2.1.0 des findings : construction du document et endpoint."""

import hashlib
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from security_agent import store
from security_agent.api import create_app
from security_agent.sarif import build_sarif

KEY_ADMIN = "key-admin"
KEY_A = "key-a"
KEY_B = "key-b"
OWNER_A = hashlib.sha256(KEY_A.encode()).hexdigest()
OWNER_B = hashlib.sha256(KEY_B.encode()).hexdigest()


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("API_KEYS", f"{KEY_ADMIN},{KEY_A},{KEY_B}")
    monkeypatch.setenv("LOG_PATHS", "")
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "0")
    return TestClient(create_app())


def _headers(key: str) -> dict:
    return {"X-API-Key": key}


def _finding(rule, severity, source, line, message, owner_hash=OWNER_A):
    return store.add_finding(
        rule=rule,
        project_id=None,
        source=source,
        line=line,
        snippet="snip",
        message=message,
        severity=severity,
        details={},
        owner_hash=owner_hash,
    )


def _row(rule, severity="high", source="/tmp/app.log", line=1, message="msg"):
    return SimpleNamespace(
        rule=rule, severity=severity, source=source, line=line, message=message
    )


# --- Construction du document ---


def test_build_sarif_envelope():
    doc = build_sarif([])
    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Agent-Z"
    assert driver["informationUri"] == "https://github.com/ivangrah/Agent-Z"
    assert driver["rules"] == []
    assert run["results"] == []


def test_build_sarif_one_rule_per_distinct_rule():
    doc = build_sarif(
        [_row("sql_injection"), _row("sql_injection"), _row("brute_force")]
    )
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert rules == [
        {"id": "sql_injection", "name": "sql_injection"},
        {"id": "brute_force", "name": "brute_force"},
    ]


@pytest.mark.parametrize(
    ("severity", "level"), [("high", "error"), ("medium", "warning"), ("low", "note")]
)
def test_build_sarif_level_mapping(severity, level):
    result = build_sarif([_row("r", severity)])["runs"][0]["results"][0]
    assert result["level"] == level


def test_build_sarif_result_shape_with_line():
    result = build_sarif(
        [_row("sql_injection", "high", "/var/log/app.log", 42, "injection détectée")]
    )["runs"][0]["results"][0]
    assert result["ruleId"] == "sql_injection"
    assert result["message"] == {"text": "injection détectée"}
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "/var/log/app.log"
    assert location["region"]["startLine"] == 42


def test_build_sarif_omits_region_when_line_is_null():
    result = build_sarif([_row("brute_force", "high", line=None)])["runs"][0]["results"][0]
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "/tmp/app.log"
    assert "region" not in location


# --- Endpoint ---


def test_export_sarif_endpoint(client):
    _finding("sql_injection", "high", "/tmp/a.log", 7, "injection")
    _finding("debug_leftover", "medium", "/tmp/b.py", None, "print")

    response = client.get("/api/v1/findings/export?format=sarif", headers=_headers(KEY_A))
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    doc = response.json()
    assert doc["version"] == "2.1.0"
    results = doc["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["sql_injection", "debug_leftover"]
    assert results[1]["locations"][0]["physicalLocation"].get("region") is None
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["sql_injection", "debug_leftover"]


def test_export_sarif_defaults_to_sarif_format(client):
    _finding("sql_injection", "high", "/tmp/a.log", 1, "injection")
    response = client.get("/api/v1/findings/export", headers=_headers(KEY_A))
    assert response.status_code == 200
    assert response.json()["version"] == "2.1.0"


def test_export_sarif_rejects_other_formats(client):
    response = client.get("/api/v1/findings/export?format=json", headers=_headers(KEY_A))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "bad_request"


def test_export_sarif_is_tenant_filtered(client):
    _finding("rule_a", "high", "/tmp/a.log", 1, "A", owner_hash=OWNER_A)
    _finding("rule_b", "high", "/tmp/b.log", 1, "B", owner_hash=OWNER_B)

    response = client.get("/api/v1/findings/export?format=sarif", headers=_headers(KEY_A))
    assert response.status_code == 200
    assert [r["ruleId"] for r in response.json()["runs"][0]["results"]] == ["rule_a"]

    admin = client.get("/api/v1/findings/export?format=sarif", headers=_headers(KEY_ADMIN))
    assert [r["ruleId"] for r in admin.json()["runs"][0]["results"]] == [
        "rule_a",
        "rule_b",
    ]


def test_export_sarif_requires_auth_when_keys_configured(client):
    response = client.get("/api/v1/findings/export?format=sarif")
    assert response.status_code == 401
