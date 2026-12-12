import pytest

from security_agent.config import Settings, load_settings


def test_defaults(monkeypatch):
    for key in (
        "LOG_PATHS",
        "API_KEYS",
        "LLM_PROVIDER",
        "LLM_API_KEY",
        "LLM_MODEL",
        "DATABASE_URL",
        "SCAN_INTERVAL_SECONDS",
    ):
        monkeypatch.delenv(key, raising=False)
    s = load_settings()
    assert s.log_paths == []
    assert s.api_keys == []
    assert s.llm_provider == "openai"
    assert s.llm_api_key is None
    assert s.llm_model is None
    assert s.database_url == "sqlite:///data/security_agent.db"
    assert s.scan_interval_seconds == 300


def test_settings_default_interval_keeps_construction_compatible():
    s = Settings(
        log_paths=[],
        api_keys=[],
        llm_provider="openai",
        llm_api_key=None,
        llm_model=None,
        database_url="sqlite://",
    )
    assert s.scan_interval_seconds == 300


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


def test_nvidia_provider_accepted(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "nvidia")
    monkeypatch.setenv("LLM_API_KEY", "fake-key-for-test")
    s = load_settings()
    assert s.llm_provider == "nvidia"
    assert s.llm_api_key == "fake-key-for-test"


def test_scan_interval_custom(monkeypatch):
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "60")
    assert load_settings().scan_interval_seconds == 60


def test_scan_interval_zero_disables(monkeypatch):
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", "0")
    assert load_settings().scan_interval_seconds == 0


@pytest.mark.parametrize("value", ["abc", "-1"])
def test_scan_interval_invalid(monkeypatch, value):
    monkeypatch.setenv("SCAN_INTERVAL_SECONDS", value)
    with pytest.raises(ValueError):
        load_settings()
