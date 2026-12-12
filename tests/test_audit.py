from security_agent.audit import EXCLUDED_DIRS, audit_file, iter_source_files, scan_project
import security_agent.audit as audit_mod


def test_excluded_dirs():
    assert EXCLUDED_DIRS == {"node_modules", ".git", "venv", "__pycache__"}


def test_secret_in_code(tmp_path):
    f = tmp_path / "config.php"
    f.write_text('<?php\nAPI_KEY = "x";\n')
    matches = audit_file(str(f))
    assert "secret_in_code" in [m.rule for m in matches]


def test_debug_leftover(tmp_path):
    f = tmp_path / "app.php"
    f.write_text('print("hi");\n')
    matches = audit_file(str(f))
    assert "debug_leftover" in [m.rule for m in matches]


def test_sql_concatenation(tmp_path):
    f = tmp_path / "q.php"
    f.write_text('"SELECT * FROM t" . $input\n')
    matches = audit_file(str(f))
    assert "sql_concatenation" in [m.rule for m in matches]


def test_node_modules_ignored(tmp_path):
    nm = tmp_path / "node_modules"
    nm.mkdir()
    (nm / "x.js").write_text("print(1)\n")
    files = list(iter_source_files(str(tmp_path)))
    assert all("node_modules" not in f for f in files)


def test_scan_project_nonexistent(tmp_path):
    assert scan_project(str(tmp_path / "nope")) == []


def test_scan_project_reports_dependency_audit_failure(monkeypatch, tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("fastapi\n")
    monkeypatch.setattr(audit_mod.shutil, "which", lambda n: "/usr/bin/pip-audit" if n == "pip-audit" else None)

    def boom(*a, **k):
        raise RuntimeError("nope")

    monkeypatch.setattr(audit_mod.subprocess, "run", boom)
    matches = scan_project(str(tmp_path))
    rules = [m.rule for m in matches]
    assert "dependency_audit_failed" in rules


def test_scan_project_skips_dependency_audit_when_tool_missing(monkeypatch, tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("fastapi\n")
    monkeypatch.setattr(audit_mod.shutil, "which", lambda n: None)
    matches = scan_project(str(tmp_path))
    assert [m.rule for m in matches] == []
