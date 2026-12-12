# Journal BANKAI / ARCANE — isolation multi-locataires + frontend

**Date :** 2026-12-12  
**Mode :** bankai (résolu + confirmé + testé + approuvé + re-testé + ré-approuvé), plafond 5 tours.  
**Décision du chef :** l'utilisateur dort ; toutes les décisions restantes sont prises par le chef de projet, sans question. Aucun commit/push (autorisation explicite toujours requise).

## Objectif vérifiable

Livrer une application Agent-Z où (1) chaque clé API identifie un locataire par hash SHA-256, la première clé étant admin ; (2) les ressources d'autrui renvoient 404 ; (3) la migration `owner_hash` est idempotente et non destructive ; (4) une interface React/Vite/TS fonctionnelle consomme l'API ; (5) le tout est vérifié par tests réels, revue sécurité, revue DBA et testeur.

## Périmètres figés (arcane-clone)

| Agent | Périmètre exclusif | Statut |
|---|---|---|
| backend | `security_agent/{api,store,config,tenancy}.py`, `tests/test_tenancy.py`, `.env.example` | REPRIS PAR LE CHEF, LIVRÉ (TDD) |
| frontend-uiux | `frontend/**` | LIVRÉ, re-vérifié par chef |
| dba | `docs/dba/tenant-migration.md` (lecture seule sur code) | LIVRÉ, re-vérifié par chef |
| cybersecurite | `docs/securite/tenant-review.md` + addendum (lecture seule sur code) | LIVRÉ, addendum post-backend EN COURS |
| testeur | vérification indépendante, aucun code | EN COURS |

## Contrat gelé

- `X-API-Key` prioritaire, sinon `Authorization: Bearer` ; `owner_hash = sha256(clé)`.
- Première clé de `API_KEYS` = admin (`api_keys[0]` après CSV).
- `owner_hash` nullable sur `Project`/`Finding` ; `NULL` = legacy visible admin seulement.
- Filtrage de `GET /projects`, `GET /findings`, `GET /findings/{id}`, `GET /recommendations`, `POST /scan`; ressource d'autrui → `404 not_found`.
- CORS : `FRONTEND_ORIGINS` CSV, défaut `http://localhost:5173`.
- Frontend : clé en `sessionStorage`, `VITE_API_BASE_URL`, endpoint `/api/v1`.

## Tour 0 — état initial documenté

- Sources : rapports des 4 agents + rejeux du chef (`git status`, `npm run build`, greps, lecture SQLite `mode=ro`).
- Preuves fraîchement relancées par le chef : `npm run build` → succès (251,82 Ko / 77,21 Ko gzip) ; `grep -R` frontend → aucune occurrence interdite ; base réelle → `projects`/`findings` sans `owner_hash`.
- Décision : adopter frontend, note DBA et revue sécurité pré-implémentation comme **entrées**, pas comme preuves du backend.
- Objection ouverte : backend non livré ; aucun verdict bankai possible avant sa livraison.

---

## Tour 1 — backend repris par le chef (TDD), frontend déjà vérifié

- **Problème :** l'agent `backend` n'a livré aucun fichier (aucun `git diff` sur `security_agent/`) ; l'isolation était donc absente.
- **Hypothèse :** l'agent est bloqué ; le chef peut exécuter le lot directement en TDD avec le contrat gelé ci-dessus.
- **Action :** écriture de `tests/test_tenancy.py` (8 tests) → RED vérifié (8 failed : `owner_hash` absent, filtres absents, CORS absent, migration absente) → implémentation de `security_agent/tenancy.py` (`hash_key` SHA-256, `resolve_tenant`), `config.py` (`DEFAULT_FRONTEND_ORIGINS`, champ `frontend_origins`), `store.py` (colonnes `owner_hash`, `_ensure_owner_hash_columns` idempotent, filtres des accesseurs), `api.py` (CORS, `require_api_key` → `Tenant`, routes filtrées, scan par locataire) → GREEN.
- **Preuves rejouées dans ce tour :** `pytest tests/test_tenancy.py -q` → **8 passed** ; suite complète → **98 passed** (90 avant + 8).
- **Verdict :** backend livré et vert ; reste l'approbation indépendante (testeur, addendum sécurité) avant clôture bankai.

---
## Tour 2

- **Objectif :** lever les objections du testeur (S1, S2) et de l'addendum sécurité.
- **Action :** 4 tests ajoutés d'abord (`test_non_admin_cannot_register_path_owned_by_other_tenant`, `test_non_admin_scan_skips_logs_outside_own_projects`, `test_cors_wildcard_is_rejected`, `test_key_comparison_uses_compare_digest_and_no_shared_scan_tenant`) → RED vérifié (4 failed) → correctifs : `compare_digest` (`api.py`, `tenancy.py`), refus de `FRONTEND_ORIGINS='*'`, doublon de chemin global, suppression de `app.state.scan_tenant` (locataire figé en argument : `_persist_scan_findings(tenant)`, `_scan_tick(tenant)`), saut des logs hors projets du locataire. Tests scheduler adaptés au nouveau seam (`audit.scan_project` monkeypatché).
- **Preuves rejouées dans ce tour :** `pytest tests/test_tenancy.py` → **12 passed** ; `pytest tests/test_scheduler.py` → **6 passed** ; suite complète → **102 passed**.
- **Verdict :** S1, S2 et les points testables de l'addendum traités. Restes ouverts (non bloquants pour bankai) : confinement complet des chemins (allowlist), rate limiting, index `owner_hash`, `/scanner` global. NO-GO production reste en revue sécurité (C1 clés brutes en Settings).
