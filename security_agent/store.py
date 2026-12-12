import os

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import declarative_base
from sqlalchemy.orm import sessionmaker

from .config import load_settings

Base = declarative_base()


class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True)
    path = Column(String, nullable=False)
    name = Column(String, nullable=True)


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True)
    rule = Column(String, nullable=False)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True)
    source = Column(String, nullable=False)
    line = Column(Integer, nullable=True)
    snippet = Column(Text, nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String, nullable=False)
    details = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class Recommendation(Base):
    __tablename__ = "recommendations"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


_engine = None


def get_engine():
    global _engine
    if _engine is None:
        _engine = create_engine(load_settings().database_url)
    return _engine


def init_db():
    url = make_url(load_settings().database_url)
    if url.get_backend_name() == "sqlite" and url.database and url.database != ":memory:":
        os.makedirs(os.path.dirname(os.path.abspath(url.database)), exist_ok=True)
    Base.metadata.create_all(get_engine())


def _new_session():
    return sessionmaker(bind=get_engine())()


def add_project(path: str, name: Optional[str] = None) -> Project:
    session = _new_session()
    try:
        project = Project(path=path, name=name)
        session.add(project)
        session.commit()
        session.refresh(project)
        return project
    finally:
        session.close()


def get_project_by_path(path: str) -> Optional[Project]:
    session = _new_session()
    try:
        normalized = os.path.normpath(path)
        for p in session.query(Project).all():
            if os.path.normpath(p.path) == normalized:
                return p
        return None
    finally:
        session.close()


def add_finding(rule, project_id, source, line, snippet, message, severity, details) -> Finding:
    session = _new_session()
    try:
        finding = Finding(
            rule=rule,
            project_id=project_id,
            source=source,
            line=line,
            snippet=snippet,
            message=message,
            severity=severity,
            details=details,
        )
        session.add(finding)
        session.commit()
        session.refresh(finding)
        return finding
    finally:
        session.close()


def get_finding_by_id(finding_id: int) -> Optional[Finding]:
    session = _new_session()
    try:
        return session.query(Finding).filter(Finding.id == finding_id).first()
    finally:
        session.close()


def get_findings(project_id: Optional[int] = None) -> list[Finding]:
    session = _new_session()
    try:
        query = session.query(Finding)
        if project_id is not None:
            query = query.filter(Finding.project_id == project_id)
        return query.order_by(Finding.id).all()
    finally:
        session.close()


def add_recommendation(finding_id: int, content: str) -> Recommendation:
    session = _new_session()
    try:
        recommendation = Recommendation(finding_id=finding_id, content=content)
        session.add(recommendation)
        session.commit()
        session.refresh(recommendation)
        return recommendation
    finally:
        session.close()


def get_recommendations() -> list[Recommendation]:
    session = _new_session()
    try:
        return session.query(Recommendation).order_by(Recommendation.id).all()
    finally:
        session.close()


def get_all_projects() -> list[Project]:
    session = _new_session()
    try:
        return session.query(Project).order_by(Project.id).all()
    finally:
        session.close()
