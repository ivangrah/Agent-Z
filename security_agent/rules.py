import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

BRUTE_FORCE_TRIGGERS = ("401", "Unauthorized", "Invalid credentials")
SQL_PATTERNS = ("UNION SELECT", "' OR '1'='1", "' OR 1=1", "'; --")
TIMESTAMP_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
WINDOW = timedelta(minutes=5)


@dataclass
class RuleMatch:
    rule: str
    severity: str
    account: Optional[str]
    ip: Optional[str]
    message: str


def extract_account(line: str) -> Optional[str]:
    m = re.search(r"user=(\S+)", line) or re.search(r"account: (\S+)", line) or re.search(r"token: (\S+)", line)
    return m.group(1) if m else None


def extract_ip(line: str) -> Optional[str]:
    m = re.search(r"ip=(\S+)", line) or re.search(r"\bip: (\S+)", line)
    return m.group(1) if m else None


def _is_brute_trigger(line: str) -> bool:
    return any(t in line for t in BRUTE_FORCE_TRIGGERS)


def _parse_ts(line: str) -> Optional[datetime]:
    m = TIMESTAMP_RE.search(line)
    if not m:
        return None
    try:
        return datetime.fromisoformat(m.group(1).replace(" ", "T"))
    except ValueError:
        return None


def _text_match(line: str) -> Optional[RuleMatch]:
    if any(p in line for p in SQL_PATTERNS):
        return RuleMatch("sql_injection", "high", None, None, f"sql_injection detected: {line.strip()}")
    if re.search(r"token\b.*\b(invalid|expired)", line):
        return RuleMatch("invalid_token", "medium", None, None, f"invalid or expired token: {line.strip()}")
    if "Traceback" in line or "Exception" in line:
        return RuleMatch("info_leak", "medium", None, None, f"Traceback/Exception in logs: {line.strip()}")
    return None


def match_line(line: str) -> Optional[RuleMatch]:
    bf = _is_brute_trigger(line)
    tm = _text_match(line)
    if bf and tm is not None:
        return RuleMatch(
            "brute_force", "high", extract_account(line), extract_ip(line),
            f"brute_force trigger: {line.strip()}",
        )
    if tm is not None:
        return tm
    return None


def _meets_threshold(timestamps) -> bool:
    parsed = [t for t in timestamps if t is not None]
    if not parsed:
        return len(timestamps) >= 5
    for t in parsed:
        count = sum(1 for x in parsed if t <= x <= t + WINDOW)
        if count >= 5:
            return True
    return False


def brute_force_matches(lines: list[str]) -> list[RuleMatch]:
    failures = []
    for line in lines:
        if _is_brute_trigger(line):
            failures.append((_parse_ts(line), extract_account(line), extract_ip(line)))
    groups = {}
    for ts, account, ip in failures:
        groups.setdefault((account, ip), []).append(ts)
    result = []
    for (account, ip), tss in groups.items():
        if _meets_threshold(tss):
            result.append(
                RuleMatch(
                    "brute_force", "high", account, ip,
                    f"brute_force: >=5 échecs pour le compte {account} / ip {ip} dans la fenêtre de 5 minutes",
                )
            )
    return result
