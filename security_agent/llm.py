import requests

from .config import Settings

BASE_URLS = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "anthropic": "https://api.anthropic.com/v1/messages",
    "groq": "https://api.groq.com/openai/v1/chat/completions",
    "nvidia": "https://integrate.api.nvidia.com/v1/chat/completions",
}

DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-sonnet-4-5",
    "groq": "openai/gpt-oss-120b",
    "nvidia": "nvidia/llama-3.1-70b-instruct",
}

SYSTEM_PROMPT = "Tu es un expert en cybersécurité."

_RETRYABLE_STATUS = {429, 500, 502, 503, 504}


def _is_retryable_status(status_code: int) -> bool:
    return status_code in _RETRYABLE_STATUS


def _extract_text(provider: str, data: dict) -> str:
    if provider in ("openai", "groq", "nvidia"):
        return data["choices"][0]["message"]["content"]
    return data["content"][0]["text"]


def _build_payload(provider: str, model: str, prompt: str) -> dict:
    if provider in ("openai", "groq", "nvidia"):
        return {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0,
        }
    return {
        "model": model,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
    }


def ask_llm(prompt: str, settings: Settings) -> str | None:
    if settings.llm_api_key is None:
        return None
    if settings.llm_provider not in BASE_URLS:
        return None
    url = BASE_URLS[settings.llm_provider]
    model = settings.llm_model or DEFAULT_MODELS[settings.llm_provider]
    payload = _build_payload(settings.llm_provider, model, prompt)
    for attempt in range(2):
        try:
            response = requests.post(
                url,
                headers={"Authorization": f"Bearer {settings.llm_api_key}"},
                json=payload,
                timeout=30,
            )
        except requests.RequestException:
            if attempt == 1:
                return None
            continue
        if response.status_code == 200:
            try:
                data = response.json()
            except Exception:
                return None
            return _extract_text(settings.llm_provider, data)
        if not _is_retryable_status(response.status_code):
            # Client errors (4xx): no retry.
            return None
        # Retryable status (429, 5xx): try again.
    return None


def recommend_for_finding(finding, settings: Settings) -> str | None:
    if settings.llm_api_key is None:
        return None
    prompt = (
        "Analyse le finding de sécurité suivant et propose un correctif. "
        f"Règle : {finding.rule}\n"
        f"Message : {finding.message}\n"
        f"Source : {finding.source}\n"
        + (f"Ligne : {finding.line}\n" if getattr(finding, "line", None) is not None else "")
    )
    return ask_llm(prompt, settings)
