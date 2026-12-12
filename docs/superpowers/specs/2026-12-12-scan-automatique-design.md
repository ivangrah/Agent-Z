# Scan automatique périodique (vrai 24/7) — conception courte

**Date :** 2026-12-12
**Périmètre :** petit changement sur le service existant `agent securite`.

## Intention

Le service tourne en continu mais ne détecte que lorsqu'un client appelle `POST /api/v1/scan`. Il faut que la détection elle-même soit périodique et automatique, sans intervention extérieure, tout en restant sûre (pas de scans simultanés) et observable.

## Approches considérées

- **A (retenue) : tâche de fond dans le cycle de vie FastAPI.** Une boucle `asyncio` démarre au lancement de l'application, attend `SCAN_INTERVAL_SECONDS`, exécute le scan dans un thread (`asyncio.to_thread`) pour ne pas bloquer l'event loop, et s'arrête proprement à l'arrêt du serveur. Aucune dépendance ajoutée.
- **B : cron externe qui appelle `POST /scan`.** Simple mais déplace la responsabilité hors du conteneur et exige une configuration d'hôte ; incompatible avec « l'agent se gère lui-même ».
- **C : APScheduler / Celery beat.** Puissant mais ajoute une dépendance et une infrastructure (broker) disproportionnées pour un intervalle fixe.

## Décisions prises

1. `SCAN_INTERVAL_SECONDS` (entier, défaut `300`, `0` désactive) est ajouté à `Settings` et validé comme `LLM_PROVIDER` (valeur invalide → `ValueError`).
2. Un verrou non bloquant (`threading.Lock`) protège le scan : si un scan manuel est en cours, la tâche périodique saute son tick ; si la tâche est en cours, `POST /scan` répond `409` avec `{"error":{"code":"scan_in_progress",...}}`.
3. Le premier scan automatique a lieu après un intervalle complet ; la boucle continue après une erreur (erreur journalisée sur stderr, jamais de crash du service).
4. Les erreurs et le dernier scan sont exposés via une nouvelle route `GET /api/v1/scanner` : `{"data":{"enabled":bool,"interval_seconds":int,"last_scan_at":str|null,"last_status":"ok|error|null","last_error":str|null}}`. `GET /api/v1/status` reste inchangé (contrat existant).
5. Le scan automatique réutilise exactement la logique du scan manuel (`_persist_scan_findings` + `_add_missing_recommendations`) : aucune divergence de détection.
6. Documentation : `.env.example` et README décrivent la variable et la route ; le README précise que le scan est automatique et que `POST /scan` reste disponible pour forcer un scan.

## Fichiers touchés

- `security_agent/config.py` — champ `scan_interval_seconds`, validation.
- `security_agent/api.py` — verrou, fonction de scan partagée, lifespan avec tâche de fond, route `/api/v1/scanner`.
- `.env.example`, `README.md` — configuration et documentation.
- `tests/test_config.py`, `tests/test_scheduler.py` (nouveau) — tests TDD, dont un test de non-chevauchement et un test d'intervalle désactivé.

## Risques et mitigations

- **Blocage de l'event loop** → exécution du scan via `asyncio.to_thread`.
- **Scans concurrents / accès SQLite concurrent** → verrou non bloquant partagé ; une seule session à la fois.
- **Appels LLM longs (30 s chacun)** → le verrou reste pris ; c'est intentionnel et documenté ; le tick suivant est sauté, pas mis en file.
- **Arrêt du serveur pendant un scan** → annulation de la tâche au shutdown ; le scan en cours se termine dans son thread.
- **Tests existants** → `TestClient(app)` sans contexte ne déclenche pas le lifespan ; aucun test existant ne doit changer de résultat.

## Critères de réussite

- Tests `RED` puis `GREEN` pour chaque comportement ; suite complète verte.
- Démonstration réelle : démarrage avec `SCAN_INTERVAL_SECONDS=1`, log avec une règle connue, `GET /api/v1/findings` montre le finding sans appel à `POST /scan`.
- Aucun commit/push sans autorisation explicite.
