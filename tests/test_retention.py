"""Rétention des findings : purge des anciens findings et de leurs recommandations."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from security_agent import store
from security_agent.api import create_app
from security_agent.config import load_settings


def _age_finding(finding_id: int, days: int) -> None:
    session = store._new_session()
    try:
        finding = session.query(store.Finding).filter(store.Finding.id == finding_id).first()
        finding.created_at = datetime.now(timezone.utc) - timedelta(days=days)
        session.commit()
    finally:
        session.close()


def _seed(days: int):
    finding = store.add_finding("r", None, "s", 1, "sn", "m", "high", {})
    recommendation = store.add_recommendation(finding.id, "rec")
    _age_finding(finding.id, days)
    return finding, recommendation


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("API_KEYS", raising=False)
    monkeypatch.setenv("LOG_PATHS", "")
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "0")
    return TestClient(create_app())


# --- Configuration ---


def test_retention_days_default_disabled(monkeypatch):
    monkeypatch.delenv("RETENTION_DAYS", raising=False)
    assert load_settings().retention_days == 0


def test_retention_days_custom(monkeypatch):
    monkeypatch.setenv("RETENTION_DAYS", "30")
    assert load_settings().retention_days == 30


@pytest.mark.parametrize("value", ["abc", "-1"])
def test_retention_days_invalid(monkeypatch, value):
    monkeypatch.setenv("RETENTION_DAYS", value)
    with pytest.raises(ValueError):
        load_settings()


# --- store.purge_old_findings ---


def test_purge_disabled_when_days_is_zero():
    _seed(days=90)
    assert store.purge_old_findings(0) == 0
    assert len(store.get_findings(is_admin=True)) == 1


def test_purge_removes_old_findings_and_their_recommendations():
    old_finding, old_rec = _seed(days=40)
    old_finding_2, old_rec_2 = _seed(days=31)
    recent_finding, recent_rec = _seed(days=2)

    assert store.purge_old_findings(30) == 2

    remaining = {f.id for f in store.get_findings(is_admin=True)}
    assert remaining == {recent_finding.id}
    session = store._new_session()
    try:
        rec_ids = {r.id for r in session.query(store.Recommendation).all()}
    finally:
        session.close()
    assert rec_ids == {recent_rec.id}
    assert old_rec.id not in rec_ids and old_rec_2.id not in rec_ids


# --- Intégration au scan ---


def test_scan_purges_when_retention_enabled(client, monkeypatch, capsys):
    monkeypatch.setenv("RETENTION_DAYS", "1")
    old_finding, old_rec = _seed(days=2)
    recent_finding, recent_rec = _seed(days=0)

    assert client.post("/api/v1/scan").status_code == 200

    assert {f.id for f in store.get_findings(is_admin=True)} == {recent_finding.id}
    session = store._new_session()
    try:
        rec_ids = {r.id for r in session.query(store.Recommendation).all()}
    finally:
        session.close()
    assert rec_ids == {recent_rec.id}
    assert "1" in capsys.readouterr().err


def test_scan_keeps_findings_when_retention_disabled(client, monkeypatch):
    monkeypatch.setenv("RETENTION_DAYS", "0")
    old_finding, _ = _seed(days=365)

    assert client.post("/api/v1/scan").status_code == 200
    assert {f.id for f in store.get_findings(is_admin=True)} == {old_finding.id}
