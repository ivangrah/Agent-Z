from security_agent.rules import RuleMatch, brute_force_matches, match_line


def test_single_401_line_no_match():
    assert match_line("401") is None


def test_five_failures_same_account_one_match():
    lines = ["user=admin failed 401"] * 5
    matches = brute_force_matches(lines)
    assert len(matches) == 1
    assert matches[0].rule == "brute_force"
    assert matches[0].severity == "high"
    assert matches[0].account == "admin"


def test_four_failures_no_match():
    lines = ["user=admin failed 401"] * 4
    assert brute_force_matches(lines) == []


def test_union_select_is_sql_injection():
    m = match_line("SELECT * FROM t UNION SELECT password FROM users")
    assert m is not None
    assert m.rule == "sql_injection"
    assert m.severity == "high"


def test_token_expired_is_invalid_token():
    m = match_line("token abc expired")
    assert m is not None
    assert m.rule == "invalid_token"
    assert m.severity == "medium"


def test_traceback_is_info_leak():
    m = match_line("Traceback (most recent call last)")
    assert m is not None
    assert m.rule == "info_leak"
    assert m.severity == "medium"


def test_line_with_401_and_traceback_single_match_priority():
    m = match_line("401 Unauthorized Traceback")
    assert m is not None
    assert m.rule == "brute_force"


def test_account_and_ip_extracted():
    line = "user=admin ip=10.0.0.1 401 Unauthorized"
    m = match_line("ip=10.0.0.1 user=admin 401 Unauthorized Traceback")
    assert m is not None
    assert m.account == "admin"
    assert m.ip == "10.0.0.1"


def test_sql_and_info_leak_single_match():
    m = match_line("UNION SELECT x Traceback")
    assert m is not None
    assert m.rule == "sql_injection"


def test_invalid_token_and_info_leak_single_match():
    m = match_line("token abc invalid Traceback")
    assert m is not None
    assert m.rule == "invalid_token"


def test_sql_priority_over_invalid_token():
    m = match_line("UNION SELECT x token abc invalid")
    assert m is not None
    assert m.rule == "sql_injection"


def test_invalid_token_priority_over_info_leak():
    m = match_line("token abc expired Traceback")
    assert m is not None
    assert m.rule == "invalid_token"


def test_brute_force_priority_over_sql():
    m = match_line("401 Unauthorized UNION SELECT x")
    assert m is not None
    assert m.rule == "brute_force"


def test_window_five_within_five_minutes():
    lines = [f"401 Unauthorized 2026-01-01T00:{i:02d}:00" for i in range(5)]
    matches = brute_force_matches(lines)
    assert len(matches) == 1


def test_window_five_spaced_more_than_five_minutes():
    lines = [f"401 Unauthorized 2026-01-01T{i:02d}:00:00" for i in range(5)]
    assert brute_force_matches(lines) == []
