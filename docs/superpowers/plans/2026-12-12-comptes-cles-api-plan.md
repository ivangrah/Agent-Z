# Comptes clients, sessions et clés API — plan d'implémentation

**Goal :** inscription sur invitation, connexion console par session, gestion de clés API par compte.
**Spec :** `docs/superpowers/specs/2026-12-12-comptes-cles-api-design.md`
**Stack :** Python 3.11 / FastAPI / SQLAlchemy / SQLite + React 19 / Vite / TS.
**Tests :** `cd "/home/aizen/agent securite" && PYTHONPATH=. /tmp/opencode/venv/bin/pytest -q`

## Contraintes globales
- TDD strict : test rouge observé avant tout code de production.
- Aucune nouvelle dépendance Python (scrypt stdlib, secrets).
- Aucune clé, session, invitation ni mot de passe stocké en clair.
- Les 102 tests existants restent verts.
- Aucun commit/push sans autorisation.

## Interfaces gelées
- `security_agent/auth.py` : `hash_password(p: str) -> str`, `verify_password(p: str, stored: str) -> bool`, `generate_secret(nbytes: int = 32) -> str`, `hash_secret(s: str) -> str`, `SESSION_TTL_HOURS = 8`.
- `security_agent/store.py` : modèles `Account(id,email,password_hash,is_admin,created_at)`, `ApiKey(id,account_id,key_hash,label,created_at,revoked_at)`, `Session(id,account_id,token_hash,created_at,expires_at)`, `Invitation(id,code_hash,created_by,created_at,expires_at,used_at,used_by)` + accesseurs (`add_account`, `get_account_by_email`, `get_account_by_id`, `add_api_key`, `get_api_key_by_hash`, `get_api_keys_for_account`, `revoke_api_key`, `add_session`, `get_session_by_hash`, `delete_session`, `add_invitation`, `get_invitation_by_hash`, `mark_invitation_used`, `get_all_invitations`).
- `security_agent/tenancy.py` : `resolve_request_tenant(api_keys, x_api_key, bearer) -> Tenant` résout clé env → clé de compte (`owner_hash=f"account:{id}"`) → session.
- Routes : `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `GET/POST /keys`, `DELETE /keys/{id}`, `POST/GET /invitations` (admin).

## Tâches
1. **auth.py** — primitives de hachage/génération + `tests/test_auth.py` (hash ≠ clair, vérification correcte/incorrecte, secret unique, hash déterministe).
2. **store.py** — 4 modèles + accesseurs ; conftest purge toutes les tables.
3. **tenancy.py** — résolution clé de compte et session ; tests d'isolation (clé d'un compte voit ses projets, pas ceux d'un autre ; admin env voit tout).
4. **Routes auth** (`register` sur invitation, `login`, `logout`, `me`) + rate limiting 5/min/IP sur register/login.
5. **Routes clés** (`GET/POST /keys`, `DELETE /keys/{id}`) : clé affichée une fois, listing sans secret.
6. **Routes invitations** admin (`POST/GET /invitations`).
7. **Frontend** (dispatch `frontend-uiux`) : onglets connexion/inscription, affichage unique de la clé, « Mes clés », logout.
8. **Docs + vérification** : README, RESULTAT_FINAL, suite complète verte, preuve réelle curl.

## Points de revue
- Une clé révoquée répond 401 partout.
- Une session expirée/révoquée est refusée.
- Un compte ne peut pas lister/révoquer la clé d'un autre (404).
- Invitation réutilisée ou expirée refusée (410).
- Email en doublon refusé (409) et énumération impossible (message générique login).
- Rate limiting : 6e tentative → 429.
