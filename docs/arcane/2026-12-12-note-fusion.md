# Note de fusion ARCANE — 2026-12-12

## Inventaire des sources
- Livraison chef : isolation multi-locataires TDD (`security_agent/tenancy.py`, `api.py`, `store.py`, `config.py`, `tests/test_tenancy.py`).
- Livraison `frontend-uiux` : `frontend/**` (React 19 + Vite 6 + TS).
- Livraison `dba` : `docs/dba/tenant-migration.md`.
- Livraison `cybersecurite` : `docs/securite/tenant-review.md` + `tenant-review-addendum.md`.
- Rapport `testeur` : REFUSÉ en l'état (S1 course scan, S2 fuite cross-tenant).

## Matrice de concordance
- Accords : filtrage par locataire nécessaire (testeur + cyber + chef) ; 404 pour ressource d'autrui ; clés comparées en temps constant.
- Contradictions : aucune non tranchable. Testeur et cyber convergent sur la fuite LOG_PATHS et la course `scan_tenant` → corrigés (Tour 2).
- Lacunes : confinement des chemins complet, rate limiting, index `owner_hash`, `/scanner` global, CSP frontend → reliquats documentés, non adoptés.
- Doublons : revue sécurité initiale et addendum → l'addendum supersède.

## Adoption (vérified frais)
- Adopté : isolation multi-locataires (12 tests tenancy), frontend (build rejoué), addendum sécurité comme avis.
- Reliquats : rate limiting, allowlist de chemins, index, CSP.
- Escalade : NO-GO production sécurité (C1 : clés brutes conservées en `Settings`) → décision produit, pas tranchée en silence.

## Preuves fraîches relancées
`PYTHONPATH=. /tmp/opencode/venv/bin/pytest -q` → **102 passed** en 32,60 s.
