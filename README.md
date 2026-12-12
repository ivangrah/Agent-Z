# Agent IA de Sécurité

**Agent IA de sécurité 24/7** — service de détection et de recommandations de sécurité pour code source et logs d'application.

Le projet expose une API REST versionnée (`/api/v1`) construite avec **FastAPI**, persisté via **SQLAlchemy / SQLite**, conteneurisable avec **Docker Compose**. Un agent IA (OpenAI, Anthropic, Groq ou NVIDIA NIM) génère, à partir de chaque finding, une recommandation de correctif.

---

## Sommaire

1. [Présentation et cas d'usage](#présentation-et-cas-dutilisation)
2. [Architecture et modules](#architecture-et-modules)
3. [Configuration et variables d'environnement](#configuration-et-variables-denvironnement)
4. [Démarrage rapide](#démarrage-rapide)
5. [Référence de l'API REST](#référence-de-lapi-rest)
6. [Règles de détection et scan](#règles-de-détection-et-scan)
7. [Lancement des tests](#lancement-des-tests)
8. [Structure du projet](#structure-du-projet)

---

## Présentation et cas d'usage

L'agent de sécurité surveille en continu (24/7) trois sources d'information :

- **le code source** des projets enregistrés (audit statique) ;
- **les logs applicatifs** (chemins listés dans `LOG_PATHS`) ;
- **les dépendances** (audit via `pip-audit` / `npm audit` lorsque les outils sont disponibles).

Il détecte notamment :

- des tentatives de force brute (`brute_force`) ;
- des injections SQL (`sql_injection`) ;
- des tokens invalides ou expirés (`invalid_token`) ;
- des fuites d'information (`info_leak`) ;
- des secrets codés en dur, des restes de debug et des concaténations SQL dangereuses dans le code ;
- des dépendances vulnérables.

Chaque finding sans recommandation est ensuite soumis à un LLM (OpenAI, Anthropic, Groq ou NVIDIA NIM) pour obtenir une recommandation de correctif. Si `LLM_API_KEY` n'est pas défini, les recommandations ne sont pas générées (elles restent disponibles sur les findings persistés).

**Stack technique :** Python 3.11, FastAPI, Uvicorn, SQLAlchemy, SQLite, Docker / Docker Compose.

---

## Architecture et modules

Le code principal vit dans le package `security_agent/` :

| Module | Rôle |
|---|---|
| `config.py` | Chargement des variables d'environnement (`Settings`, `load_settings`) ; validation du fournisseur LLM |
| `rules.py` | Règles de détection par ligne de log (`match_line`) et détection de force brute sur fenêtre glissante (`brute_force_matches`) |
| `collector.py` | Lecture des fichiers de logs (`collect_log_files`) et rattachement des logs à un projet (par préfixe de chemin) |
| `audit.py` | Audit statique du code source (`scan_project`) : secrets en dur, debug résiduel, concaténation SQL, audit des dépendances |
| `llm.py` | Abstraction des fournisseurs LLM (`ask_llm`, `recommend_for_finding`) avec retries et timeout |
| `store.py` | Persistance SQLAlchemy : modèles `Project`, `Finding`, `Recommendation` et CRUD |
| `sarif.py` | Export SARIF 2.1.0 des findings (`build_sarif`) |
| `notify.py` | Notification webhook best effort après scan (`send_findings_webhook`) |
| `api.py` | Application FastAPI : routes `/api/v1`, authentification, orchestration du scan, enveloppes de réponse |
| `main.py` | Point d'entrée : crée l'application (`app = create_app()`) |

L'application est construite via la fabrique `create_app()` (voir `security_agent/api.py`), qui initialise aussi la base de données (`init_db()`).

---

## Configuration et variables d'environnement

Variables lues par `security_agent/config.py` (voir `.env.example` pour un modèle) :

| Variable | Obligatoire | Défaut | Description |
|---|---|---|---|
| `LOG_PATHS` | non | *(vide)* | Chemins des fichiers de logs à surveiller, séparés par des virgules |
| `API_KEYS` | non | *(vide)* | Clés API d'environnement acceptées, séparées par des virgules (la première = admin). L'authentification n'est désactivée que si aucune clé n'est configurée ET qu'aucun compte n'existe en base |
| `LLM_PROVIDER` | non | `openai` | Fournisseur LLM : `openai`, `anthropic`, `groq` ou `nvidia` (API NIM compatible OpenAI, `https://integrate.api.nvidia.com/v1`). Toute autre valeur lève une erreur au démarrage |
| `LLM_API_KEY` | non | *(vide)* | Clé API du fournisseur ; sans elle, aucune recommandation LLM n'est générée |
| `LLM_MODEL` | non | *(vide)* | Surcharge du modèle par défaut du fournisseur |
| `DATABASE_URL` | non | `sqlite:///data/security_agent.db` | URL de la base de données SQLAlchemy |
| `SCAN_INTERVAL_SECONDS` | non | `300` | Intervalle du scan automatique en secondes ; `0` désactive la détection périodique |
| `NOTIFICATION_WEBHOOK_URL` | non | *(vide)* | URL notifiée après un scan : un POST JSON des findings high nouveaux (5 s de timeout, une tentative, erreurs ignorées) |
| `RETENTION_DAYS` | non | `0` | Purge à chaque scan des findings plus anciens que N jours (et de leurs recommandations) ; `0` désactive |

Exemple (`.env`) :

```dotenv
LOG_PATHS=/var/log/app1.log,/var/log/app2.log
API_KEYS=<clé-générée-localement>
LLM_PROVIDER=openai
LLM_API_KEY=sk-...
LLM_MODEL=
DATABASE_URL=sqlite:///data/security_agent.db
SCAN_INTERVAL_SECONDS=300
NOTIFICATION_WEBHOOK_URL=
RETENTION_DAYS=0
```

Le scan est **automatique** : une tâche de fond exécute la détection toutes les `SCAN_INTERVAL_SECONDS` (300 s par défaut) dès le démarrage du service. `POST /api/v1/scan` reste disponible pour forcer un scan immédiat. Un seul scan à la fois : si un scan est déjà en cours, la requête manuelle répond `409 scan_in_progress` et le tick automatique est sauté.

Le `DATABASE_URL` par défaut est `sqlite:///data/security_agent.db` : chemin **relatif** au dossier de lancement, dont le répertoire parent est créé automatiquement au démarrage. Sous Docker Compose, la variable d'environnement du service force `sqlite:////data/security_agent.db` (chemin absolu dans le conteneur), ce qui garantit la persistance via le volume `./data:/data` — elle surcharge toute valeur de `.env`.

---

## Démarrage rapide

### Local (sans Docker)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn security_agent.main:app --host 0.0.0.0 --port 8000
```

L'API est alors disponible sur `http://localhost:8000` (`/api/v1/...`). Copiez `.env.example` en `.env` et renseignez les variables si nécessaire.

### Conteneurisé (Docker Compose)

```bash
cp .env.example .env   # puis renseigner les valeurs
docker compose up --build
```

Le service `security-agent` écoute sur le port `8000` (exposition `8000:8000`), monte `./data` sur `/data`, charge le fichier `.env` (`env_file: .env`) et redémarre automatiquement en cas de crash (`restart: unless-stopped`). Le serveur lancé dans le conteneur est `uvicorn security_agent.main:app --host 0.0.0.0 --port 8000`.

---

## Référence de l'API REST

Toutes les routes sont sous le préfixe `/api/v1`.

### Enveloppes

- Succès : `{"data": ...}` (les erreurs sont enveloppées de façon homogène).
- Erreur : `{"error": {"code": "...", "message": "..."}}`.

Codes d'erreur :

| Code | HTTP | Signification |
|---|---|---|
| `bad_request` | 400 / 422 | Requête invalide ou payload invalide (y compris les erreurs de validation Pydantic → 422) |
| `unauthorized` | 401 | Clé API manquante ou invalide |
| `not_found` | 404 | Ressource ou route introuvable |
| `duplicate` | 409 | Doublon (chemin ou nom de projet) |
| `path_not_found` | 400 | Le chemin indiqué n'existe pas |
| `not_a_directory` | 400 | Le chemin indiqué n'est pas un répertoire |

L'authentification s'applique à toutes les routes `/api/v1/*` si `API_KEYS` est défini. La clé est fournie via l'en-tête `X-API-Key` ou via `Authorization: Bearer <clé>`. Si aucune clé n'est configurée, l'authentification est désactivée.

### Routes

| Méthode | Route | Auth | Description | Succès |
|---|---|---|---|---|
| GET | `/api/v1/status` | oui (si `API_KEYS`) | Statut du service | `200` — `{"data": {"status": "ok", "version": "1.0.0"}}` |
| GET | `/api/v1/projects` | oui | Liste des projets | `200` — `{"data": [ ... ]}` |
| POST | `/api/v1/projects` | oui | Enregistre un projet (chemin doit exister et être un répertoire) | `201` — `{"data": { ... }}` |
| GET | `/api/v1/findings` | oui | Liste les findings | `200` — `{"data": [ ... ], "meta": {"total": N}}` |
| GET | `/api/v1/findings/export?format=sarif` | oui | Exporte les findings visibles en document SARIF 2.1.0 (`format` par défaut : `sarif`) | `200` — document SARIF (`application/json`) ; `422 bad_request` si `format` ≠ `sarif` |
| GET | `/api/v1/findings/{finding_id}` | oui | Retourne un finding par identifiant | `200` — `{"data": { ... }}` |
| PATCH | `/api/v1/findings/{finding_id}` | oui | Change le statut d'un finding (`new`, `acknowledged`, `resolved`) : `{"status": "acknowledged"}` | `200` — `{"data": { ... }}` ; `422 bad_request` si statut invalide ; `404` si finding d'un autre locataire |
| GET | `/api/v1/recommendations` | oui | Liste les recommandations | `200` — `{"data": [ ... ]}` |
| GET | `/api/v1/scanner` | oui | État du scan périodique : activé, intervalle, dernier scan, statut et dernière erreur | `200` — `{"data": {"enabled": true, "interval_seconds": 300, "last_scan_at": "...", "last_status": "ok", "last_error": null}}` |
| POST | `/api/v1/scan` | oui | Force un scan : audit statique des projets, collecte des logs de `LOG_PATHS`, persistance des findings (dédupliqués) puis génération des recommandations manquantes | `200` — `{"data": {"scanned_projects": [...], "findings_count": N, "recommendations_count": N}}` ; `409` — `{"error": {"code": "scan_in_progress", ...}}` ; `500` — `{"error": {"code": "scan_failed", ...}}` |
| POST | `/api/v1/auth/register` | non | Inscription sur invitation : la clé API n'est affichée qu'une fois | `201` ; `409 duplicate` ; `410 invitation_invalid` |
| POST | `/api/v1/auth/login` | non | Connexion console (email + mot de passe) | `200` — `session_token` ; `401` ; `429 rate_limit_exceeded` |
| POST | `/api/v1/auth/logout` | session | Révoque la session courante | `204` |
| GET | `/api/v1/auth/me` | oui | Compte courant et rôle du locataire | `200` |
| GET | `/api/v1/keys` | compte | Liste ses clés API (métadonnées seules, jamais la clé) | `200` |
| POST | `/api/v1/keys` | compte | Crée une clé API (affichée une seule fois) | `201` ; `403` pour une clé d'environnement sans compte |
| DELETE | `/api/v1/keys/{key_id}` | compte | Révoque une clé | `204` ; `404` si elle appartient à un autre compte |
| POST | `/api/v1/invitations` | admin | Crée une invitation (code affiché une seule fois) | `201` ; `403` si non admin |
| GET | `/api/v1/invitations` | admin | Liste les invitations (sans le code) | `200` ; `403` si non admin |
| `*` | `/api/v1/{full_path:path}` | — | Route inconnue | `404` — `{"error": {"code": "not_found", "message": "route not found: /..."}}` |

### Exemples

`GET /api/v1/status` (sans clé configurée) :

```bash
curl -i http://localhost:8000/api/v1/status
```

```json
{"data": {"status": "ok", "version": "1.0.0"}}
```

`GET /api/v1/projects` avec authentification :

```bash
curl -H "X-API-Key: $API_KEY" http://localhost:8000/api/v1/projects
```

```json
{"data": [{"id": 1, "path": "/srv/app", "name": "mon-app"}]}
```

`POST /api/v1/projects` :

```bash
curl -X POST http://localhost:8000/api/v1/projects \
  -H "X-API-Key: $API_KEY" -H "Content-Type: application/json" \
  -d '{"path": "/srv/app", "name": "mon-app"}'
```

```json
{"data": {"id": 1, "path": "/srv/app", "name": "mon-app"}}
```

Erreurs possibles sur `POST /api/v1/projects` :

```json
{"error": {"code": "path_not_found", "message": "path does not exist: /nope"}}
```

```json
{"error": {"code": "not_a_directory", "message": "path is not a directory: /nope/f.txt"}}
```

```json
{"error": {"code": "duplicate", "message": "project path already registered: /srv/app"}}
```

`GET /api/v1/findings` :

```json
{"data": [{"id": 1, "rule": "sql_injection", "project_id": null, "source": "app.log", "line": null, "snippet": "SELECT * FROM t UNION SELECT password FROM users", "message": "sql_injection detected: ...", "severity": "high", "details": {}}], "meta": {"total": 1}}
```

`GET /api/v1/findings/1` :

```json
{"data": {"id": 1, "rule": "sql_injection", "project_id": null, "source": "app.log", "line": null, "snippet": "SELECT * FROM t UNION SELECT password FROM users", "message": "sql_injection detected: ...", "severity": "high", "details": {}}}
```

`GET /api/v1/findings/99999` (introuvable) :

```json
{"error": {"code": "not_found", "message": "finding not found: 99999"}}
```

`GET /api/v1/recommendations` :

```json
{"data": [{"id": 1, "finding_id": 1, "content": "Utiliser des requêtes paramétrées plutôt qu'un concaténation SQL."}]}
```

`POST /api/v1/scan` (aucun corps requis) :

```bash
curl -X POST -H "X-API-Key: $API_KEY" http://localhost:8000/api/v1/scan
```

```json
{"data": {"scanned_projects": ["/srv/app"], "findings_count": 4, "recommendations_count": 0}}
```

Champs des entités :

- Projet : `id`, `path`, `name`.
- Finding : `id`, `rule`, `project_id`, `source`, `line`, `snippet`, `message`, `severity`, `details`, `status` (`new` par défaut).
- Recommandation : `id`, `finding_id`, `content`.

---

## Comptes, sessions et clés API

L'accès peut se faire de trois façons :

| Mode | En-tête | Usage |
|---|---|---|
| Clé d'environnement | `X-API-Key: <clé>` (ou `Authorization: Bearer <clé>`) | Clés de `API_KEYS` ; la **première** est admin |
| Clé de compte | `X-API-Key: <clé>` | Clé créée via `POST /api/v1/keys` |
| Session console | `Authorization: Bearer <session_token>` | Connexion email/mot de passe, valable 8 h |

- **Isolation** : chaque clé ou session est un locataire. Un locataire ne voit que ses projets, findings et recommandations ; une ressource d'autrui renvoie `404`. L'admin voit tout. Les données sans propriétaire (legacy) ne sont visibles que par l'admin.
- **Inscription sur invitation** : l'admin crée un code (`POST /api/v1/invitations`), le client s'inscrit (`POST /api/v1/auth/register`) et reçoit sa clé API, affichée **une seule fois**.
- **Secrets** : mots de passe hachés avec scrypt ; clés, sessions et invitations stockées en SHA-256 uniquement. Rien n'est renvoyé en clair après la création.
- **Rate limiting** : 5 tentatives par minute et par IP sur `auth/register` et `auth/login` (`429 rate_limit_exceeded`).
- **Révocation** : `DELETE /api/v1/keys/{key_id}` ; une clé révoquée répond `401`.

Parcours typique :

```bash
# 1. L'admin crée une invitation (clé admin)
curl -X POST http://localhost:8000/api/v1/invitations \
  -H "X-API-Key: $ADMIN_KEY" -H "Content-Type: application/json" -d '{}'
# → {"data": {"invitation_code": "...", "expires_at": "..."}}

# 2. Le client s'inscrit (la clé n'est affichée qu'une fois)
curl -X POST http://localhost:8000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "client@example.com", "password": "motdepasse-solide", "invitation_code": "<code>"}'

# 3. Connexion console
curl -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "client@example.com", "password": "motdepasse-solide"}'
# → {"data": {"session_token": "...", "expires_at": "...", "account": {...}}}

# 4. Gestion des clés (session ou clé)
curl -H "Authorization: Bearer $SESSION" http://localhost:8000/api/v1/keys
curl -X POST -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  -d '{"label": "ci"}' http://localhost:8000/api/v1/keys
curl -X DELETE -H "Authorization: Bearer $SESSION" http://localhost:8000/api/v1/keys/2
```

La **console web** (`frontend/`, React + Vite) propose la connexion, l'inscription sur invitation, l'affichage unique de la clé, les vues projets/findings/recommandations, « Mes clés » et la zone admin d'invitations. Lancement : `cd frontend && npm install && npm run dev` (port 5173) ; l'API doit tourner sur le port 8000 et `FRONTEND_ORIGINS` doit contenir l'origine du frontend.

---

## Règles de détection et scan

### Règles de logs (module `rules.py`)

| Règle | Sévérité | Déclencheur |
|---|---|---|
| `brute_force` | high | Ligne contenant un trigger (`401`, `Unauthorized`, `Invalid credentials`) **et** un autre critère textuel ; ou groupe de ≥ 5 échecs pour le même compte/IP dans une fenêtre glissante de 5 minutes |
| `sql_injection` | high | Contient `UNION SELECT`, `' OR '1'='1`, `' OR 1=1` ou `'; --` |
| `invalid_token` | medium | Regex `token` suivi de `invalid` ou `expired` |
| `info_leak` | medium | Contient `Traceback` ou `Exception` |

Priorité lorsqu'une même ligne déclenche plusieurs règles : `brute_force` > `sql_injection` > `invalid_token` > `info_leak` (une seule règle par ligne). Le compte est extrait via `user=`, `account: ` ou `token: ` ; l'IP via `ip=` ou `ip: `.

### Règles d'audit statique (module `audit.py`)

| Règle | Sévérité | Déclencheur |
|---|---|---|
| `secret_in_code` | medium | Variable nommée `API_KEY`, `SECRET`, `PASSWORD`, `TOKEN`, `PASS`, `AUTH`, `CREDENTIAL` avec une valeur littérale |
| `debug_leftover` | medium | `print(`, `debug=` ou `console.log` dans le code |
| `sql_concatenation` | medium | Requête `SELECT` avec concaténation de chaînes |
| `dependency_audit_failed` | — | `pip-audit`/`npm audit` indisponible (rare) |

Les fichiers `node_modules`, `.git`, `venv` et `__pycache__` sont exclus de l'audit source. Les logs sont rattachés à un projet si le chemin du log correspond au chemin du projet ou commence par celui-ci.

### Scan (automatique et `POST /api/v1/scan`)

Le service lance une boucle de fond au démarrage : après chaque intervalle `SCAN_INTERVAL_SECONDS`, il exécute le même scan que l'endpoint manuel, dans un thread pour ne pas bloquer l'API. Un verrou garantit qu'un seul scan tourne à la fois ; les erreurs sont enregistrées dans `GET /api/v1/scanner` et journalisées sur stderr, sans arrêter la boucle.

1. Audit statique de chaque projet enregistré (code source + dépendances).
2. Lecture des fichiers de logs listés dans `LOG_PATHS`.
3. Persistance des findings, avec déduplication sur `(rule, project_id, source, line)`.
4. Génération d'une recommandation pour chaque finding qui n'en a pas (via le LLM ; aucune recommandation si `LLM_API_KEY` est absent ou si le fournisseur est injoignable).

En complément, à chaque scan :

- si `RETENTION_DAYS` > 0, les findings plus anciens que N jours (et leurs recommandations) sont supprimés, et le nombre purgé est journalisé sur stderr ;
- si `NOTIFICATION_WEBHOOK_URL` est défini, un unique POST JSON (`{"event": "security.findings", "high_count": N, "findings": [...]}`, findings high nouveaux, 50 max, timeout 5 s) est envoyé ; toute erreur réseau/HTTP est journalisée sur stderr sans faire échouer le scan.

Le scan est idempotent : les findings déjà présents ne sont pas dupliqués. La première exécution automatique a lieu après un intervalle complet ; `POST /api/v1/scan` permet de déclencher immédiatement un scan.

### Gate CI

`scripts/security_gate.py` interroge `GET /findings` et échoue si un finding `high` n'est pas `resolved` :

```bash
API_KEY=<clé> python3 scripts/security_gate.py --api-url http://localhost:8000/api/v1
```

Codes de sortie : `0` (aucun high non résolu), `1` (au moins un high non résolu), `2` (erreur d'appel). La clé est lue dans la variable d'environnement `API_KEY`, jamais en argument.

---

## Lancement des tests

Les dépendances (dont `pytest` et `httpx`) sont listées dans `requirements.txt`. Depuis la racine du projet :

```bash
pip install -r requirements.txt
pytest
```

`pytest.ini` fixe `testpaths = tests` et `pythonpath = .`. La suite couvre la configuration, les règles, le collector, l'audit, le LLM, l'API, le scan, le scan périodique, l'isolation multi-locataires, les comptes/sessions/clés API, les invitations, le statut des findings, l'export SARIF, les notifications webhook, la rétention et le gate CI (185 tests au 12 décembre 2026).

---

## Structure du projet

```
.
├── security_agent/
│   ├── __init__.py
│   ├── config.py
│   ├── rules.py
│   ├── collector.py
│   ├── audit.py
│   ├── llm.py
│   ├── notify.py
│   ├── sarif.py
│   ├── store.py
│   ├── api.py
│   └── main.py
├── scripts/
│   └── security_gate.py
├── tests/
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── pytest.ini
└── .env.example
```
