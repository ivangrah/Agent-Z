import os

from sqlalchemy import create_engine, inspect
from sqlalchemy.engine import make_url

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import declarative_base
from sqlalchemy.orm import sessionmaker

from .config import load_settings

Base = declarative_base()


class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True)
    path = Column(String, nullable=False)
    name = Column(String, nullable=True)
    owner_hash = Column(String, nullable=True)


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
    owner_hash = Column(String, nullable=True)
    status = Column(String, nullable=False, default="new", server_default="new")


class Recommendation(Base):
    __tablename__ = "recommendations"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class Account(Base):
    __tablename__ = "accounts"

    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    is_admin = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ApiKey(Base):
    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey("accounts.id"), nullable=False)
    key_hash = Column(String, unique=True, nullable=False)
    label = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    revoked_at = Column(DateTime, nullable=True)


class Session(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey("accounts.id"), nullable=False)
    token_hash = Column(String, unique=True, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime, nullable=False)


class Invitation(Base):
    __tablename__ = "invitations"

    id = Column(Integer, primary_key=True)
    code_hash = Column(String, unique=True, nullable=False)
    created_by = Column(Integer, ForeignKey("accounts.id"), nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)
    used_by = Column(Integer, ForeignKey("accounts.id"), nullable=True)


_engine = None


def get_engine():
    global _engine
    if _engine is None:
        _engine = create_engine(load_settings().database_url)
    return _engine


_LEGACY_COLUMNS = {
    "projects": {"owner_hash": "VARCHAR NULL"},
    "findings": {
        "owner_hash": "VARCHAR NULL",
        "status": "VARCHAR NOT NULL DEFAULT 'new'",
    },
}


def _ensure_columns(engine) -> None:
    """Ajoute les colonnes manquantes aux tables existantes, sans backfill ni suppression.

    Idempotent : chaque colonne n'est ajoutée que si sqlalchemy.inspect ne la voit pas.
    """
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    for table, expected in _LEGACY_COLUMNS.items():
        if table not in existing_tables:
            continue
        columns = {column["name"] for column in inspector.get_columns(table)}
        for name, ddl in expected.items():
            if name not in columns:
                with engine.begin() as connection:
                    connection.exec_driver_sql(
                        f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"
                    )


def init_db():
    url = make_url(load_settings().database_url)
    if url.get_backend_name() == "sqlite" and url.database and url.database != ":memory:":
        os.makedirs(os.path.dirname(os.path.abspath(url.database)), exist_ok=True)
    engine = get_engine()
    Base.metadata.create_all(engine)
    _ensure_columns(engine)


def _new_session():
    return sessionmaker(bind=get_engine())()


def add_project(
    path: str, name: Optional[str] = None, owner_hash: Optional[str] = None
) -> Project:
    session = _new_session()
    try:
        project = Project(path=path, name=name, owner_hash=owner_hash)
        session.add(project)
        session.commit()
        session.refresh(project)
        return project
    finally:
        session.close()


def get_project_by_path(
    path: str, owner_hash: Optional[str] = None, is_admin: bool = False
) -> Optional[Project]:
    session = _new_session()
    try:
        normalized = os.path.normpath(path)
        query = session.query(Project)
        if not is_admin:
            query = query.filter(Project.owner_hash == owner_hash)
        for p in query.all():
            if os.path.normpath(p.path) == normalized:
                return p
        return None
    finally:
        session.close()


def add_finding(
    rule,
    project_id,
    source,
    line,
    snippet,
    message,
    severity,
    details,
    owner_hash: Optional[str] = None,
) -> Finding:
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
            owner_hash=owner_hash,
        )
        session.add(finding)
        session.commit()
        session.refresh(finding)
        return finding
    finally:
        session.close()


def get_finding_by_id(
    finding_id: int, owner_hash: Optional[str] = None, is_admin: bool = False
) -> Optional[Finding]:
    session = _new_session()
    try:
        query = session.query(Finding).filter(Finding.id == finding_id)
        if not is_admin:
            query = query.filter(Finding.owner_hash == owner_hash)
        return query.first()
    finally:
        session.close()


def update_finding_status(
    finding_id: int,
    status: str,
    owner_hash: Optional[str] = None,
    is_admin: bool = False,
) -> Optional[Finding]:
    """Met à jour le statut d'un finding du locataire ; None si introuvable."""
    session = _new_session()
    try:
        query = session.query(Finding).filter(Finding.id == finding_id)
        if not is_admin:
            query = query.filter(Finding.owner_hash == owner_hash)
        finding = query.first()
        if finding is None:
            return None
        finding.status = status
        session.commit()
        session.refresh(finding)
        return finding
    finally:
        session.close()


def get_findings(
    project_id: Optional[int] = None,
    owner_hash: Optional[str] = None,
    is_admin: bool = False,
) -> list[Finding]:
    session = _new_session()
    try:
        query = session.query(Finding)
        if project_id is not None:
            query = query.filter(Finding.project_id == project_id)
        if not is_admin:
            query = query.filter(Finding.owner_hash == owner_hash)
        return query.order_by(Finding.id).all()
    finally:
        session.close()


def purge_old_findings(days: int) -> int:
    """Supprime les findings plus vieux que `days` jours et leurs recommandations.

    Retourne le nombre de findings supprimés ; `days <= 0` désactive la purge.
    """
    if days <= 0:
        return 0
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    session = _new_session()
    try:
        old_ids = [
            row[0]
            for row in session.query(Finding.id)
            .filter(Finding.created_at < cutoff)
            .all()
        ]
        if not old_ids:
            return 0
        session.query(Recommendation).filter(
            Recommendation.finding_id.in_(old_ids)
        ).delete(synchronize_session=False)
        deleted = (
            session.query(Finding)
            .filter(Finding.id.in_(old_ids))
            .delete(synchronize_session=False)
        )
        session.commit()
        return deleted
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


def get_recommendations(
    owner_hash: Optional[str] = None, is_admin: bool = False
) -> list[Recommendation]:
    session = _new_session()
    try:
        query = session.query(Recommendation).join(
            Finding, Recommendation.finding_id == Finding.id
        )
        if not is_admin:
            query = query.filter(Finding.owner_hash == owner_hash)
        return query.order_by(Recommendation.id).all()
    finally:
        session.close()


def get_all_projects(
    owner_hash: Optional[str] = None, is_admin: bool = False
) -> list[Project]:
    session = _new_session()
    try:
        query = session.query(Project)
        if not is_admin:
            query = query.filter(Project.owner_hash == owner_hash)
        return query.order_by(Project.id).all()
    finally:
        session.close()


def add_account(email: str, password_hash: str, is_admin: bool = False) -> Account:
    session = _new_session()
    try:
        account = Account(
            email=email.strip().lower(),
            password_hash=password_hash,
            is_admin=is_admin,
        )
        session.add(account)
        session.commit()
        session.refresh(account)
        return account
    finally:
        session.close()


def get_account_by_email(email: str) -> Optional[Account]:
    session = _new_session()
    try:
        return session.query(Account).filter(Account.email == email.strip().lower()).first()
    finally:
        session.close()


def get_account_by_id(account_id: int) -> Optional[Account]:
    session = _new_session()
    try:
        return session.query(Account).filter(Account.id == account_id).first()
    finally:
        session.close()


def add_api_key(account_id: int, key_hash: str, label: Optional[str] = None) -> ApiKey:
    session = _new_session()
    try:
        api_key = ApiKey(account_id=account_id, key_hash=key_hash, label=label)
        session.add(api_key)
        session.commit()
        session.refresh(api_key)
        return api_key
    finally:
        session.close()


def get_api_key_by_hash(key_hash: str) -> Optional[ApiKey]:
    session = _new_session()
    try:
        return session.query(ApiKey).filter(ApiKey.key_hash == key_hash).first()
    finally:
        session.close()


def get_api_keys_for_account(account_id: int) -> list[ApiKey]:
    session = _new_session()
    try:
        return (
            session.query(ApiKey)
            .filter(ApiKey.account_id == account_id)
            .order_by(ApiKey.id)
            .all()
        )
    finally:
        session.close()


def revoke_api_key(key_id: int, account_id: Optional[int] = None) -> bool:
    session = _new_session()
    try:
        query = session.query(ApiKey).filter(ApiKey.id == key_id)
        if account_id is not None:
            query = query.filter(ApiKey.account_id == account_id)
        api_key = query.first()
        if api_key is None:
            return False
        api_key.revoked_at = datetime.now(timezone.utc)
        session.commit()
        return True
    finally:
        session.close()


def add_session(account_id: int, token_hash: str, expires_at: datetime) -> Session:
    session = _new_session()
    try:
        row = Session(account_id=account_id, token_hash=token_hash, expires_at=expires_at)
        session.add(row)
        session.commit()
        session.refresh(row)
        return row
    finally:
        session.close()


def get_session_by_hash(token_hash: str) -> Optional[Session]:
    session = _new_session()
    try:
        return session.query(Session).filter(Session.token_hash == token_hash).first()
    finally:
        session.close()


def delete_session(token_hash: str) -> None:
    session = _new_session()
    try:
        session.query(Session).filter(Session.token_hash == token_hash).delete()
        session.commit()
    finally:
        session.close()


def add_invitation(
    code_hash: str, created_by: Optional[int], expires_at: datetime
) -> Invitation:
    session = _new_session()
    try:
        invitation = Invitation(
            code_hash=code_hash, created_by=created_by, expires_at=expires_at
        )
        session.add(invitation)
        session.commit()
        session.refresh(invitation)
        return invitation
    finally:
        session.close()


def get_invitation_by_hash(code_hash: str) -> Optional[Invitation]:
    session = _new_session()
    try:
        return (
            session.query(Invitation).filter(Invitation.code_hash == code_hash).first()
        )
    finally:
        session.close()


def mark_invitation_used(code_hash: str, account_id: int) -> None:
    session = _new_session()
    try:
        invitation = (
            session.query(Invitation).filter(Invitation.code_hash == code_hash).first()
        )
        if invitation is not None:
            invitation.used_at = datetime.now(timezone.utc)
            invitation.used_by = account_id
            session.commit()
    finally:
        session.close()


def get_all_invitations() -> list[Invitation]:
    session = _new_session()
    try:
        return session.query(Invitation).order_by(Invitation.id).all()
    finally:
        session.close()


def accounts_exist() -> bool:
    session = _new_session()
    try:
        return session.query(Account).first() is not None
    finally:
        session.close()


def consume_invitation(
    code_hash: str, email: str, password_hash: str
) -> Optional[Account]:
    """Consomme une invitation et crée le compte en une seule transaction.

    Retourne None si l'invitation est inconnue, déjà utilisée, ou si l'email
    existe déjà (course incluse).
    """
    from sqlalchemy.exc import IntegrityError

    session = _new_session()
    try:
        invitation = (
            session.query(Invitation).filter(Invitation.code_hash == code_hash).first()
        )
        if invitation is None or invitation.used_at is not None:
            return None
        account = Account(
            email=email.strip().lower(), password_hash=password_hash, is_admin=False
        )
        session.add(account)
        session.flush()
        invitation.used_at = datetime.now(timezone.utc)
        invitation.used_by = account.id
        session.commit()
        session.refresh(account)
        return account
    except IntegrityError:
        session.rollback()
        return None
    finally:
        session.close()
