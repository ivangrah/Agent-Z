"""Identité des locataires : la clé API est hachée, jamais conservée en clair."""

import hashlib
import hmac
from dataclasses import dataclass


@dataclass(frozen=True)
class Tenant:
    owner_hash: str | None
    is_admin: bool
    account_id: int | None = None


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def resolve_tenant(api_keys: list[str], key: str | None) -> Tenant:
    """Résout le locataire à partir d'une clé déjà validée.

    Si aucune clé n'est configurée, l'authentification est désactivée et la
    requête est traitée comme administrateur (comportement historique).
    """
    if not api_keys:
        return Tenant(owner_hash=None, is_admin=True)
    if key is None:
        return Tenant(owner_hash=None, is_admin=False)
    is_admin = hmac.compare_digest(key.encode("utf-8"), api_keys[0].encode("utf-8"))
    return Tenant(owner_hash=hash_key(key), is_admin=is_admin)


def _account_tenant(account_id: int, is_admin: bool) -> Tenant:
    return Tenant(
        owner_hash=f"account:{account_id}", is_admin=is_admin, account_id=account_id
    )


def _tenant_from_account_key(key: str) -> Tenant | None:
    from .auth import hash_secret
    from . import store

    row = store.get_api_key_by_hash(hash_secret(key))
    if row is None or row.revoked_at is not None:
        return None
    account = store.get_account_by_id(row.account_id)
    if account is None:
        return None
    return _account_tenant(account.id, bool(account.is_admin))


def _tenant_from_session(token: str) -> Tenant | None:
    from datetime import datetime, timezone

    from .auth import hash_secret
    from . import store

    token_hash = hash_secret(token)
    row = store.get_session_by_hash(token_hash)
    if row is None:
        return None
    expires = row.expires_at
    if expires is not None and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires is None or expires <= datetime.now(timezone.utc):
        store.delete_session(token_hash)
        return None
    account = store.get_account_by_id(row.account_id)
    if account is None:
        return None
    return _account_tenant(account.id, bool(account.is_admin))


def _match_env_key(api_keys: list[str], key: str) -> Tenant | None:
    for candidate in api_keys:
        if hmac.compare_digest(key.encode("utf-8"), candidate.encode("utf-8")):
            is_admin = hmac.compare_digest(
                key.encode("utf-8"), api_keys[0].encode("utf-8")
            )
            return Tenant(owner_hash=hash_key(key), is_admin=is_admin)
    return None


def resolve_request_tenant(
    api_keys: list[str], x_api_key: str | None, bearer: str | None
) -> Tenant | None:
    """Résout un locataire depuis X-API-Key, sinon Bearer (clé env, clé de compte ou session)."""
    if x_api_key is not None:
        return _match_env_key(api_keys, x_api_key) or _tenant_from_account_key(x_api_key)
    if bearer is not None:
        return (
            _match_env_key(api_keys, bearer)
            or _tenant_from_account_key(bearer)
            or _tenant_from_session(bearer)
        )
    return None
