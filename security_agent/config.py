import os
from dataclasses import dataclass


DEFAULT_DATABASE_URL = "sqlite:///data/security_agent.db"

VALID_PROVIDERS = {"openai", "anthropic", "groq", "nvidia"}

DEFAULT_SCAN_INTERVAL_SECONDS = 300

DEFAULT_FRONTEND_ORIGINS = "http://localhost:5173"


@dataclass
class Settings:
    log_paths: list[str]
    api_keys: list[str]
    llm_provider: str
    llm_api_key: str | None
    llm_model: str | None
    database_url: str
    scan_interval_seconds: int = DEFAULT_SCAN_INTERVAL_SECONDS
    frontend_origins: list[str] | None = None
    notification_webhook_url: str | None = None
    retention_days: int = 0


def _csv(value):
    if not value:
        return []
    return [v.strip() for v in value.split(",") if v.strip()]


def _scan_interval() -> int:
    raw = os.environ.get("SCAN_INTERVAL_SECONDS")
    if raw is None or raw == "":
        return DEFAULT_SCAN_INTERVAL_SECONDS
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"invalid SCAN_INTERVAL_SECONDS: {raw}") from None
    if value < 0:
        raise ValueError(f"invalid SCAN_INTERVAL_SECONDS: {raw}")
    return value


def _frontend_origins() -> list[str]:
    origins = _csv(os.environ.get("FRONTEND_ORIGINS", DEFAULT_FRONTEND_ORIGINS))
    if "*" in origins:
        raise ValueError("FRONTEND_ORIGINS must not contain '*'")
    return origins


def _retention_days() -> int:
    raw = os.environ.get("RETENTION_DAYS")
    if raw is None or raw == "":
        return 0
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"invalid RETENTION_DAYS: {raw}") from None
    if value < 0:
        raise ValueError(f"invalid RETENTION_DAYS: {raw}")
    return value


def load_settings() -> Settings:
    provider = os.environ.get("LLM_PROVIDER", "openai")
    if provider not in VALID_PROVIDERS:
        raise ValueError(f"invalid LLM_PROVIDER: {provider}")
    return Settings(
        log_paths=_csv(os.environ.get("LOG_PATHS")),
        api_keys=_csv(os.environ.get("API_KEYS")),
        llm_provider=provider,
        llm_api_key=os.environ.get("LLM_API_KEY") or None,
        llm_model=os.environ.get("LLM_MODEL") or None,
        database_url=os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL),
        scan_interval_seconds=_scan_interval(),
        frontend_origins=_frontend_origins(),
        notification_webhook_url=os.environ.get("NOTIFICATION_WEBHOOK_URL") or None,
        retention_days=_retention_days(),
    )
