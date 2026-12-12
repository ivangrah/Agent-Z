import os
import re
import sys
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterator, Optional

EXCLUDED_DIRS = {"node_modules", ".git", "venv", "__pycache__"}

SECRET_NAMES = {"API_KEY", "SECRET", "PASSWORD", "TOKEN", "PASS", "AUTH", "CREDENTIAL"}
SECRET_RE = re.compile(r"([A-Za-z_]\w*)\s*=\s*['\"]([^'\"]+)['\"]")
SQL_CONCAT_RE = re.compile(r"['\"][^'\"]*['\"]\s*[-+*/%&|^.]\s*\$?[A-Za-z_]\w*")


@dataclass
class AuditMatch:
    rule: str
    source: str
    snippet: str
    message: str


def iter_source_files(root: str) -> Iterator[str]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for name in filenames:
            yield os.path.join(dirpath, name)


def _check_line(line: str, source: str) -> list[AuditMatch]:
    matches = []
    m = SECRET_RE.search(line)
    if m and m.group(1) in SECRET_NAMES:
        matches.append(
            AuditMatch("secret_in_code", source, line.strip(), f"secret assigned with a literal value: {m.group(1)}")
        )
    if "print(" in line or "debug=" in line or "console.log" in line:
        matches.append(AuditMatch("debug_leftover", source, line.strip(), "debug leftover: " + line.strip()))
    if "SELECT" in line and SQL_CONCAT_RE.search(line):
        matches.append(AuditMatch("sql_concatenation", source, line.strip(), "SQL concatenation: " + line.strip()))
    return matches


def audit_file(path: str) -> list[AuditMatch]:
    matches = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                matches.extend(_check_line(line.rstrip("\n"), path))
    except OSError:
        print(f"warning: cannot read file {path}, skipping", file=sys.stderr)
    return matches


def audit_dependencies(root: str) -> list[AuditMatch]:
    matches = []
    for f in iter_source_files(root):
        base = os.path.basename(f)
        if base == "requirements.txt":
            if shutil.which("pip-audit") is None:
                continue
            try:
                subprocess.run(
                    ["pip-audit", "--requirement", f],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
            except Exception:
                matches.append(AuditMatch("dependency_audit_failed", f, "", f"pip-audit could not run for {f}"))
        elif base == "package.json":
            if shutil.which("npm") is None:
                continue
            try:
                subprocess.run(
                    ["npm", "audit"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                    cwd=os.path.dirname(f),
                )
            except Exception:
                matches.append(AuditMatch("dependency_audit_failed", f, "", f"npm audit could not run for {f}"))
    return matches


def scan_project(path: str) -> list[AuditMatch]:
    matches = []
    for file in iter_source_files(path):
        matches.extend(audit_file(file))
    matches.extend(audit_dependencies(path))
    return matches
