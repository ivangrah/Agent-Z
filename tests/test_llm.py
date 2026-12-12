import security_agent.llm as llm_mod
from security_agent.config import Settings
from security_agent.llm import ask_llm, recommend_for_finding


def make_settings(**kw):
    base = dict(
        log_paths=[],
        api_keys=[],
        llm_provider="openai",
        llm_api_key=None,
        llm_model=None,
        database_url="sqlite://",
    )
    base.update(kw)
    return Settings(**base)


def test_ask_llm_success(monkeypatch):
    class R:
        status_code = 200

        def json(self):
            return {"choices": [{"message": {"content": "ok"}}]}

    monkeypatch.setattr(llm_mod.requests, "post", lambda *a, **k: R())
    s = make_settings(llm_api_key="key")
    assert ask_llm("p", s) == "ok"


def test_ask_llm_no_key():
    s = make_settings()
    assert ask_llm("p", s) is None


def test_ask_llm_500_two_attempts(monkeypatch):
    calls = []

    class R:
        status_code = 500

    def fake(*a, **k):
        calls.append(1)
        return R()

    monkeypatch.setattr(llm_mod.requests, "post", fake)
    s = make_settings(llm_api_key="key")
    assert ask_llm("p", s) is None
    assert len(calls) == 2


def test_ask_llm_400_one_attempt(monkeypatch):
    calls = []

    class R:
        status_code = 400

    def fake(*a, **k):
        calls.append(1)
        return R()

    monkeypatch.setattr(llm_mod.requests, "post", fake)
    s = make_settings(llm_api_key="key")
    assert ask_llm("p", s) is None
    assert len(calls) == 1


def test_recommend_for_finding_no_key():
    class F:
        rule = "x"
        message = "m"

    s = make_settings()
    assert recommend_for_finding(F(), s) is None


import requests as requests_lib
from requests.exceptions import InvalidURL


def test_ask_llm_request_exception(monkeypatch):
    def fake(*a, **k):
        raise InvalidURL("bad url")

    monkeypatch.setattr(llm_mod.requests, "post", fake)
    s = make_settings(llm_api_key="key")
    assert ask_llm("p", s) is None


def test_nvidia_uses_openai_compatible_endpoint(monkeypatch):
    captured = {}

    class R:
        status_code = 200

        def json(self):
            return {"choices": [{"message": {"content": "ok"}}]}

    def fake(url, **k):
        captured["url"] = url
        captured["payload"] = k["json"]
        captured["headers"] = k["headers"]
        return R()

    monkeypatch.setattr(llm_mod.requests, "post", fake)
    s = make_settings(
        llm_provider="nvidia",
        llm_api_key="key",
        llm_model="nvidia/test-model",
    )
    assert ask_llm("p", s) == "ok"
    assert captured["url"] == "https://integrate.api.nvidia.com/v1/chat/completions"
    assert captured["payload"]["model"] == "nvidia/test-model"
    assert captured["payload"]["messages"][0]["role"] == "system"
    assert captured["headers"]["Authorization"] == "Bearer key"


def test_nvidia_default_model_is_documented():
    assert llm_mod.DEFAULT_MODELS["nvidia"] == "nvidia/llama-3.1-70b-instruct"


def test_recommend_for_finding_prompt_excludes_snippet(monkeypatch):
    captured = {}

    class R:
        status_code = 200

        def json(self):
            return {"choices": [{"message": {"content": "ok"}}]}

    def fake(url, **k):
        captured["payload"] = k["json"]
        return R()

    monkeypatch.setattr(llm_mod.requests, "post", fake)

    class F:
        rule = "info_leak"
        message = "msg"
        source = "s.log"
        line = 3
        snippet = "Traceback: secret = 'abc'"

    s = make_settings(llm_api_key="key")
    assert recommend_for_finding(F(), s) == "ok"
    user_content = captured["payload"]["messages"][1]["content"]
    assert "Snippet" not in user_content
    assert "Traceback: secret" not in user_content
