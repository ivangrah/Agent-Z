from security_agent.collector import attach_project, collect_log_files, read_log_lines
from security_agent.store import Project


def test_read_log_lines(tmp_path):
    p = tmp_path / "a.log"
    p.write_text("line1\nline2\n")
    assert read_log_lines(str(p)) == ["line1", "line2"]


def test_collect_log_files_missing_file_skipped(tmp_path):
    result = collect_log_files([str(tmp_path / "missing.log")], [])
    assert result == []


def test_collect_log_files_missing_file_warns(tmp_path, capsys):
    result = collect_log_files([str(tmp_path / "missing.log")], [])
    assert result == []
    err = capsys.readouterr().err
    assert "warning: cannot read log file" in err


def test_collect_log_file_two_lines(tmp_path):
    p = tmp_path / "a.log"
    p.write_text("line1\nline2\n")
    result = collect_log_files([str(p)], [])
    assert len(result) == 1
    assert result[0].path == str(p)
    assert result[0].lines == ["line1", "line2"]
    assert result[0].project is None


def test_attach_project_by_prefix(tmp_path):
    project = Project(path=str(tmp_path / "proj"), name=None)
    log = tmp_path / "proj" / "a.log"
    log.parent.mkdir()
    log.write_text("x\n")
    assert attach_project(str(log), [project]) is project
    assert attach_project(str(tmp_path / "other.log"), [project]) is None
