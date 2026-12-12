"""Smoke tests for a fresh install (no pre-created data/ directory)."""

from pathlib import Path

from security_agent import store


def test_init_db_creates_sqlite_parent_directory(tmp_path, monkeypatch):
    db_file = tmp_path / "nested" / "agent.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setattr(store, "_engine", None)

    store.init_db()

    assert db_file.exists()


def test_compose_mounts_data_and_uses_absolute_sqlite_path():
    compose = (Path(__file__).resolve().parents[1] / "docker-compose.yml").read_text()
    assert "./data:/data" in compose
    assert "sqlite:////data/security_agent.db" in compose
