import sys
from dataclasses import dataclass
from typing import Optional

from .store import Project


@dataclass
class CollectedLog:
    path: str
    lines: list[str]
    project: Optional[Project]


def read_log_lines(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
        return [line.rstrip("\r\n") for line in f]


def attach_project(log_path: str, projects: list[Project]) -> Optional[Project]:
    for project in projects:
        p = project.path.rstrip("/")
        if log_path == p or log_path.startswith(p + "/"):
            return project
    return None


def collect_log_files(paths: list[str], projects: list[Project]) -> list[CollectedLog]:
    result = []
    for path in paths:
        try:
            lines = read_log_lines(path)
        except OSError:
            print(f"warning: cannot read log file {path}, skipping", file=sys.stderr)
            continue
        result.append(CollectedLog(path=path, lines=lines, project=attach_project(path, projects)))
    return result
