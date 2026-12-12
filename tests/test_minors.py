import inspect
import typing

from fastapi import HTTPException
from fastapi.testclient import TestClient

from security_agent.audit import audit_file
from security_agent.collector import read_log_lines
from security_agent.rules import RuleMatch, extract_account
import security_agent.audit as audit_mod
import security_agent.rules as rules_mod


# M1 : HTTPException avec statut non mappé -> enveloppe code "bad_request"


def test_http_exception_unmapped_status_returns_bad_request_envelope():
    from security_agent.api import create_app
    app = create_app()
    # retirer le catch-all route (il masquerait la route du probe)
    app.router.routes = [r for r in app.router.routes if getattr(r, "path", None) != "/{full_path:path}"]

    @app.get("/_probe/418")
    def route():
        raise HTTPException(status_code=418, detail="teapot")

    c = TestClient(app)
    r = c.get("/_probe/418")
    assert r.status_code == 418
    body = r.json()
    assert body["error"]["code"] == "bad_request"
    assert body["error"]["message"] == "teapot"


# M2 : route inconnue -> 404 avec enveloppe (code "not_found")


def test_unknown_route_returns_not_found_envelope():
    from security_agent.api import create_app
    app = create_app()
    c = TestClient(app)
    r = c.get("/api/v1/unknown")
    assert r.status_code == 404
    body = r.json()
    assert "error" in body
    assert body["error"]["code"] == "not_found"


# M3 : read_log_lines retire aussi \r


def test_read_log_lines_strips_carriage_return(tmp_path):
    p = tmp_path / "a.log"
    p.write_bytes(b"line1\r\nline2\r\n")
    assert read_log_lines(str(p)) == ["line1", "line2"]


# M4 : audit_file avertit sur stderr et saute un fichier illisible


def test_audit_file_unreadable_warns_and_skips(tmp_path, capsys):
    matches = audit_file(str(tmp_path))  # directory -> IsADirectoryError
    assert matches == []
    err = capsys.readouterr().err
    assert "warning: cannot read file" in err


# M5 : store n'utilise plus datetime.utcnow (tz-aware)


def test_store_uses_timezone_aware_default():
    from security_agent import store
    src = inspect.getsource(store)
    assert "utcnow" not in src
    assert "timezone.utc" in src


# M6 : pattern "token: ..." extrait le compte


def test_token_pattern_extracts_account():
    assert extract_account("401 Unauthorized token: admin") == "admin"


# M7 : sql_concatenation couvre aussi les autres opérateurs (+ - * / ...)


def test_sql_concatenation_with_plus_operator(tmp_path):
    f = tmp_path / "q.php"
    f.write_text('"SELECT * FROM t" + $input\n')
    matches = audit_file(str(f))
    assert "sql_concatenation" in [m.rule for m in matches]


# M8 : secret_in_code détecté même hors début de ligne


def test_secret_not_at_line_start(tmp_path):
    f = tmp_path / "config.php"
    f.write_text("echo 'x'; API_KEY = 'abc'\n")
    matches = audit_file(str(f))
    assert "secret_in_code" in [m.rule for m in matches]


# M9 : hints de type list -> list[str]


def test_collected_log_lines_hint_is_list_str():
    import security_agent.collector as collector_mod
    hints = typing.get_type_hints(collector_mod.CollectedLog)
    assert hints["lines"] == list[str]


def test_read_log_lines_return_hint_is_list_str():
    import security_agent.collector as collector_mod
    hints = typing.get_type_hints(collector_mod.read_log_lines)
    assert hints["return"] == list[str]


def test_brute_force_matches_return_hint_is_list_str():
    hints = typing.get_type_hints(rules_mod.brute_force_matches)
    assert hints["return"] == list[RuleMatch]


def test_audit_file_return_hint_is_list_str():
    hints = typing.get_type_hints(audit_mod.audit_file)
    assert hints["return"] == list[audit_mod.AuditMatch]
