import os
from dataclasses import dataclass


@dataclass
class Settings:
    log_paths: list[str]
    api_keys: list[str]
    llm_provider: str
    llm_api_key: str | None
    llm_model: str | None
    database_url: str


DEFAULT_DATABASE_URL = "sqlite:///data/security_agent.db"

VALID_PROVIDERS = {"openai", "anthropic", "groq"}


def _csv(value):
    if not value:
        return []
    return [v.strip() for v in value.split(",") if v.strip()]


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
    )
