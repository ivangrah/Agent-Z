import pytest

from security_agent.config import load_settings


def test_defaults(monkeypatch):
    for key in (
        "LOG_PATHS",
        "API_KEYS",
        "LLM_PROVIDER",
        "LLM_API_KEY",
        "LLM_MODEL",
        "DATABASE_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    s = load_settings()
    assert s.log_paths == []
    assert s.api_keys == []
    assert s.llm_provider == "openai"
    assert s.llm_api_key is None
    assert s.llm_model is None
    assert s.database_url == "sqlite:///data/security_agent.db"


def test_csv_parsing(monkeypatch):
    monkeypatch.setenv("LOG_PATHS", "a.log,b.log")
    monkeypatch.setenv("API_KEYS", "k1,k2")
    s = load_settings()
    assert s.log_paths == ["a.log", "b.log"]
    assert s.api_keys == ["k1", "k2"]


def test_invalid_llm_provider(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "bogus")
    with pytest.raises(ValueError):
        load_settings()
