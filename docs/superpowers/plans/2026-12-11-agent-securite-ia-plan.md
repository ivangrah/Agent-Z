# Agent IA de sécurité — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Construire un service FastAPI (mode 24/7 via Docker Compose) qui surveille des logs, audit le code des projets déclarés et génère des recommandations via LLM, exposées via une API REST versionnée `/api/v1`.

**Architecture:** Service FastAPI unique (aucun frontend) avec modules `config`, `store`, `rules`, `collector`, `audit`, `llm`, `api`, `main`. Détection déterministe des règles de triage, audit statique récursif, LLM optionnel (1 appel par finding). Stockage SQLite.

**Tech Stack:** Python 3.11, FastAPI, Uvicorn, SQLAlchemy, requests, pytest (TestClient), Docker (`python:3.11-slim`).

**Spec:** `docs/superpowers/specs/2026-12-11-agent-securite-ia-design.md`

## Global Constraints

- Pile technique : Python (FastAPI) ; Uvicorn serveur.
- API REST versionnée `/api/v1` ; enveloppe `{data: ...}` / `{error: {code, message}}` ; codes HTTP standards (200/201/204/400/401/403/404/409/422/429/500).
- Auth par clé API : header `X-API-Key` prioritaire, sinon `Authorization: Bearer <key>` ; clés via variable d'environnement `API_KEYS` (virgules) ; plusieurs clés acceptées ; si aucune clé → auth désactivée.
- Règles de triage fixes : `brute_force`, `sql_injection`, `invalid_token`, `info_leak` ; sévérités : brute_force high, sql_injection high, invalid_token medium, info_leak medium.
- Déduplication : clé (rule, project_id, source, line) ; idempotence (un scan ne duplique pas).
- LLM : un appel par finding ; 1 recommandation par finding ; timeout 30s ; 2 tentatives (retryables : timeout, 429, 5xx, erreur réseau ; non retryables : 4xx, clé absente) ; température 0 ; prompt système « expert en cybersécurité » ; réponse en français ; si clé LLM absente ou appel échoue → finding persisté sans recommandation.
- Docker : Dockerfile (python:3.11-slim) ; service `security-agent` ; port 8000 (8000:8000) ; volume `./data:/data` ; `restart: unless-stopped`.
- Jamais de commit ni de push sans autorisation (règle projet) : les étapes « Commit » sont supprimées.
- Réponses de l'agent dans le domaine (défense uniquement) : vocabulaire imposé (vulnérabilité, menace, risque, patch).

## Review Focus

1. Une ligne de log déclarant plusieurs règles → un seul finding, la première de la priorité (brute_force > sql_injection > invalid_token > info_leak).
2. Fichier de log introuvable ou illisible → warning (stderr) et skip, le scan continue.
3. `POST /projects` avec path inexistant ou non répertoire → 400 (`path_not_found` / `not_a_directory`).
4. Doublon de path ou de name → 409 (`duplicate`).
5. brute_force : 4 échecs dans la fenêtre → aucun finding ; 5 → finding.
Chaque point doit être couvert par un test dans la tâche qui le porte.

---

### Task 1: Scaffolding (config, store, Docker, auth, status)

**Files:**
- Create: `requirements.txt`
- Create: `.env.example`
- Create: `Dockerfile`
- Create: `docker-compose.yml`
- Create: `security_agent/__init__.py`
- Create: `security_agent/config.py`
- Create: `security_agent/store.py`
- Create: `security_agent/api.py`
- Create: `security_agent/main.py`
- Create: `tests/conftest.py`
- Create: `tests/test_config.py`
- Create: `tests/test_api.py`

**Interfaces:**
- `security_agent/config.py` : `Settings` dataclass (`log_paths: list[str]`, `api_keys: list[str]`, `llm_provider: str`, `llm_api_key: str | None`, `llm_model: str | None`, `database_url: str`) ; `load_settings() -> Settings` ; lit `LOG_PATHS` (CSV), `API_KEYS` (CSV), `LLM_PROVIDER` (défaut `openai`), `LLM_API_KEY` (optionnel), `LLM_MODEL` (optionnel), `DATABASE_URL` (défaut `sqlite:///data/security_agent.db`).
- `security_agent/store.py` : `init_db() -> None` (crée les tables via `Base.metadata.create_all`), `get_engine() -> Engine`, `add_project(path: str, name: str | None) -> Project`, `get_project_by_path(path: str) -> Project | None`, `add_finding(...) -> Finding`, `get_finding_by_id(finding_id: int) -> Finding | None`, `get_findings(project_id: int | None = None) -> list[Finding]`, `add_recommendation(finding_id: int, content: str) -> Recommendation`, `get_recommendations() -> list[Recommendation]`.
- `security_agent/api.py` : `create_app() -> FastAPI` ; dépendance `require_api_key` (header `X-API-Key` prioritaire, sinon `Authorization: Bearer <key>` ; clés de `settings.api_keys` ; si `api_keys` vide → auth désactivée) ; route `GET /api/v1/status` → `{"data": {"status": "ok", "version": "1.0.0"}}`.
- `security_agent/main.py` : `app = create_app()` (point d'entrée Uvicorn).

**Steps:**
- [ ] **Step 1: Write the failing tests** — `tests/test_config.py` (defaults, CSV parsing) et `tests/test_api.py` (status 200 sans clé ; sans clé configurée, toutes routes accessibles ; avec `API_KEYS=secret`, requête sans clé → 401 `{"error":{"code":"unauthorized"}}`).
- [ ] **Step 2: Run test to verify it fails** — `pytest tests/test_config.py tests/test_api.py -v` ; attendu : FAIL (modules inexistants).
- [ ] **Step 3: Implement** — créer les fichiers ci-dessus : `requirements.txt` (fastapi, uvicorn, sqlalchemy, requests, pydantic, pytest, httpx), `.env.example`, `Dockerfile` (python:3.11-slim ; `pip install -r requirements.txt` ; copie du code ; `CMD uvicorn security_agent.main:app --host 0.0.0.0 --port 8000`), `docker-compose.yml` (service `security-agent` ; ports `8000:8000` ; volume `./data:/data` ; `restart: unless-stopped` ; `env_file: .env`), `config.py`, `store.py`, `api.py` (route status + dépendance auth), `main.py`.
- [ ] **Step 4: Run test to verify it passes** — `pytest tests/test_config.py tests/test_api.py -v` ; attendu : PASS.

### Task 2: Règles de triage (`rules.py`)

**Files:**
- Create: `security_agent/rules.py`
- Create: `tests/test_rules.py`

**Interfaces:**
- `security_agent/rules.py` : `RuleMatch` dataclass (`rule: str`, `severity: str`, `account: str | None`, `ip: str | None`, `message: str`) ; `match_line(line: str) -> RuleMatch | None` (applique les motifs dans l'ordre de priorité : brute_force, sql_injection, invalid_token, info_leak ; une ligne ne produit qu'un seul match) ; `brute_force_matches(lines: list[str]) -> list[RuleMatch]` (groupes les lignes contenant 401 / Unauthorized / "Invalid credentials" ; fenêtre glissante de 5 minutes ; seuil ≥5 échecs pour le même (account, ip) → un match `brute_force` severity high ; account/ip extraits par regex si présents).
- Motifs : brute_force = lignes contenant `401`, `Unauthorized`, `"Invalid credentials"` ; sql_injection = motifs (UNION SELECT, ' OR '1'='1, etc.) ; invalid_token = lignes contenant `token ... invalid` ou `token ... expired` ; info_leak = lignes contenant `Traceback` ou `Exception`.
- Sévérités : brute_force high, sql_injection high, invalid_token medium, info_leak medium.

**Steps:**
- [ ] **Step 1: Write the failing tests** — cas : ligne "401" seule → None (pas de brute_force) ; 5 lignes 401 sur 5 min, même compte → 1 match brute_force ; 4 lignes → 0 ; motif UNION SELECT → sql_injection ; "token abc expired" → invalid_token ; "Traceback" → info_leak ; ligne avec "401" et "Traceback" → un seul match (brute_force prioritaire).
- [ ] **Step 2: Run test to verify it fails** — `pytest tests/test_rules.py -v` ; attendu : FAIL.
- [ ] **Step 3: Implement `security_agent/rules.py`** selon les interfaces ci-dessus.
- [ ] **Step 4: Run test to verify it passes** — `pytest tests/test_rules.py -v` ; attendu : PASS.

### Task 3: Collector (lecture de logs, rattachement projet)

**Files:**
- Create: `security_agent/collector.py`
- Create: `tests/test_collector.py`

**Interfaces:**
- `security_agent/collector.py` : `read_log_lines(path: str) -> list[str]` (lit le fichier texte, une ligne = un événement) ; `attach_project(log_path: str, projects: list[Project]) -> Project | None` (premier projet dont le `path` est un préfixe par composant du chemin du fichier ; sinon None) ; `collect_log_files(paths: list[str]) -> list[CollectedLog]` où `CollectedLog` a `path: str`, `lines: list[str]`, `project: Project | None`.
- Fichier introuvable ou illisible → warning (stderr) et skip ; le reste continue.

**Steps:**
- [ ] **Step 1: Write the failing tests** — fichier de log avec 2 lignes → CollectedLog.lines == 2 ; fichier manquant → absent de la liste ; fichier sous le répertoire d'un projet → project attaché (premier projet par ordre).
- [ ] **Step 2: Run test to verify it fails** — `pytest tests/test_collector.py -v` ; attendu : FAIL.
- [ ] **Step 3: Implement `security_agent/collector.py`** selon les interfaces ci-dessus.
- [ ] **Step 4: Run test to verify it passes** — `pytest tests/test_collector.py -v` ; attendu : PASS.

### Task 4: Audit statique

**Files:**
- Create: `security_agent/audit.py`
- Create: `tests/test_audit.py`

**Interfaces:**
- `security_agent/audit.py` : `EXCLUDED_DIRS = {"node_modules", ".git", "venv", "__pycache__"}` ; `iter_source_files(root: str) -> Iterator[str]` (parcours récursif, exclut ces répertoires) ; `audit_file(path: str) -> list[AuditMatch]` où `AuditMatch` a `rule: str`, `source: str`, `snippet: str`, `message: str` ; règles : `secret_in_code` (assignation de secret avec valeur littérale non vide), `debug_leftover` (substring `print(`, `debug=`, `console.log`), `sql_concatenation` (concaténation entre une sous-chaîne contenant SELECT et une variable) ; `scan_project(path: str) -> list[AuditMatch]`.

**Steps:**
- [ ] **Step 1: Write the failing tests** — projet avec `API_KEY = "x"` → secret_in_code ; `print(` → debug_leftover ; `"SELECT * FROM t" . $input` → sql_concatenation ; node_modules ignoré ; répertoire inexistant → [].
- [ ] **Step 2: Run test to verify it fails** — `pytest tests/test_audit.py -v` ; attendu : FAIL.
- [ ] **Step 3: Implement `security_agent/audit.py`** selon les interfaces ci-dessus.
- [ ] **Step 4: Run test to verify it passes** — `pytest tests/test_audit.py -v` ; attendu : PASS.

### Task 5: LLM (recommandations)

**Files:**
- Create: `security_agent/llm.py`
- Create: `tests/test_llm.py`

**Interfaces:**
- `security_agent/llm.py` : `BASE_URLS = {"openai": "https://api.openai.com/v1/chat/completions", "anthropic": "https://api.anthropic.com/v1/messages", "groq": "https://api.groq.com/openai/v1/chat/completions"}` ; `DEFAULT_MODELS = {"openai": "gpt-4o-mini", "anthropic": "claude-sonnet-4-5", "groq": "llama-3.3-70b"}` ; `ask_llm(prompt: str, settings: Settings) -> str | None` (1 appel ; timeout 30s ; 2 tentatives pour les erreurs retryables : timeout, 429, 5xx, erreur réseau ; non retryables : 4xx ; température 0 ; prompt système « expert en cybersécurité » ; réponse en français) ; `recommend_for_finding(finding, settings: Settings) -> str | None` (None si `settings.llm_api_key` est None).
- Si la clé LLM est absente ou l'appel échoue → la fonction retourne None (le finding est persisté sans recommandation).

**Steps:**
- [ ] **Step 1: Write the failing tests** — mock de `requests` : succès → texte ; clé absente → None ; erreur 500 → 2 tentatives puis None ; erreur 400 → 1 tentative.
- [ ] **Step 2: Run test to verify it fails** — `pytest tests/test_llm.py -v` ; attendu : FAIL.
- [ ] **Step 3: Implement `security_agent/llm.py`** selon les interfaces ci-dessus.
- [ ] **Step 4: Run test to verify it passes** — `pytest tests/test_llm.py -v` ; attendu : PASS.

### Task 6: API (projects, findings, recommendations, scan) + orchestration

**Files:**
- Create: `security_agent/api.py` (complété : routes projets, findings, recommandations, scan)
- Create: `tests/test_api.py`
- Create: `tests/test_scan.py`

**Interfaces:**
- Routes : `GET /api/v1/status`, `GET /api/v1/projects`, `POST /api/v1/projects`, `GET /api/v1/findings`, `GET /api/v1/findings/{id}`, `GET /api/v1/recommendations`, `POST /api/v1/scan`.
- `POST /api/v1/projects` : body `{"path": "...", "name": "..."}` ; 201 `{data: project}` ; 400 codes `bad_request` (path absent/non-string), `path_not_found`, `not_a_directory` ; 409 code `duplicate`.
- `POST /api/v1/scan` (sans corps) : réponse `{data: {scanned_projects: [chemins], findings_count: n, recommendations_count: m}}` (totaux après scan).
- Orchestration du scan : pour chaque projet en base → audit (`scan_project`) ; pour chaque fichier de log (`settings.log_paths`) → collect + règles (`match_line` / `brute_force_matches`) ; rattachement projet par préfixe (collector) ; findings persistés avec clé (rule, project_id, source, line) ; recommandations : pour chaque finding, `recommend_for_finding` (1 par finding) si LLM disponible.
- Erreurs standard : `{error: {code, message}}` avec codes `unauthorized`, `bad_request`, `path_not_found`, `not_a_directory`, `duplicate`, `not_found`.

**Steps:**
- [ ] **Step 1: Write the failing tests** — POST /projects (201 ; 400 path_not_found ; 400 not_a_directory ; 409 duplicate) ; POST /scan (scanned_projects = chemins des projets ; findings_count/recommendations_count = totaux) ; GET /findings/{id} ; GET /findings (meta.total) ; GET /recommendations ; idempotence (deux scans → aucun doublon).
- [ ] **Step 2: Run test to verify it fails** — `pytest tests/test_api.py tests/test_scan.py -v` ; attendu : FAIL.
- [ ] **Step 3: Implement** — compléter `security_agent/api.py` (routes, validation Pydantic, appel store + rules + audit + llm, orchestration du scan) et les tests.
- [ ] **Step 4: Run test to verify it passes** — `pytest -v` ; attendu : PASS.

## Self-Review

- Couverture spec : chaque décision du design doc est représentée (pile, mode 24/7, API, auth, règles, sémantiques, dedup, LLM, audit, scan, Docker). Les items de Review Focus sont couverts par les tests des tâches correspondantes.
- Steps : chaque étape est une action à résultat vérifiable ; pas de step vide ni redondant.
- Types : signatures définies une seule fois (config, store, rules, collector, audit, llm) et référencées par les tâches suivantes.
- Proportion : le plan reste plus court que le code attendu (signatures déclarées, corps à écrire par l'implémenteur).
