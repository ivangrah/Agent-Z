# Design — Agent IA de sécurité (service FastAPI + API REST)

Date : 2026-12-11
Statut : en attente d'approbation du user

## 1. Intent et pourquoi

L'utilisateur veut créer un projet **nouveau** (rien sur le disque) : un agent IA spécialisé dans la sécurité, destiné à sécuriser plusieurs projets de tout type, tournant 24/7 et exposant son fonctionnalité via une API REST.

L'agent expose trois capacités :
1. Surveillance continue des logs / détection d'anomalies (règles déterministes fixes) ;
2. Audit statique du code et des dépendances ;
3. Analyse via un LLM externe (OpenAI, Anthropic, Groq) produisant des recommandations de correctifs.

## 2. Objectifs, non-objectifs, anti-objectifs

Objectifs :
- Permettre l'enregistrement de projets à sécuriser (`POST /projects`).
- Détecter des anomalies dans des fichiers de logs (règles fixes).
- Scanner récursivement le code d'un projet (secrets en clair, `print(`/debug=/`console.log`, concaténation SQL) et les dépendances si `pip-audit`/`npm audit` sont disponibles.
- Générer, pour chaque finding, une recommandation via le LLM (si clé LLM configurée).
- Exposer `status`, `findings`, `recommendations` et la déclenchement de scans via une API REST.

Non-objectifs (décision) :
- Pas de découverte automatique des projets (l'opérateur les déclare).
- Pas de pagination des findings.
- Pas de timer de scan (scan manuel via `POST /scan`).

Anti-objectifs :
- Ne pas faire d'audit offensif (interdits : formation-cybersecurite — aucun mode d'exploitation sans autorisation écrite).
- Ne pas exposer les secrets ni les détails internes dans les réponses API.
- Ne pas utiliser le LLM pour la détection (les règles de triage sont déterministes).

## 3. Contraintes

- Pile technique : Python (FastAPI).
- LLM : clé API externe ; `LLM_PROVIDER` ∈ {openai, anthropic, groq} ; URLs de base codées en dur ; modèles par défaut : gpt-4o-mini (openai), claude-sonnet-4-5 (anthropic), llama-3.3-70b (groq) ; surcharge via `LLM_MODEL`.
- Base de données : SQLite par défaut à `data/security_agent.db` (chemin relatif au répertoire de travail du service) ; `DATABASE_URL` surcharge (format URL SQLAlchemy complet, ex. `sqlite:///...` ou `postgresql://...`).
- Secrets (clé LLM, etc.) uniquement via variables d'environnement, jamais en code.
- Contraintes sécurité (défense, formation-cybersecurite) : triade CIA ; OWASP ; auth ; etc.

## 4. Approches et choix

**A. Détection déterministe (règles fixes sur les logs) + audit statique déterministe + LLM uniquement pour rédiger des recommandations.**
Avantages : détection fiable et testable sans dépendance LLM ; LLM optionnel et isolé dans un sous-ensemble (1 appel par finding).
Inconvénients : les règles sont fixes (pas de détection d'anomalies non listées).

**B. Tout piloté par LLM (analyse par prompt quelconque).**
Inconvénients : non déterministe, non testé, coûteux, non fiable pour la détection.

**Choix : A.** La détection est déterministe (règles fixes), le LLM ne sert que l'enrichissement des recommandations.

## 5. Décisions prises

1. Pile technique : Python (FastAPI).
2. Mode 24/7 : Docker Compose ; Dockerfile (python:3.11-slim) ; service `security-agent` ; port 8000 (8000:8000) ; volume `./data:/data` (base SQLite) ; `restart: unless-stopped`.
3. Via une API : REST versionnée sous `/api/v1` ; enveloppe `{data: ...}` pour le succès et `{error: {code, message}}` pour l'erreur (conventions api-design) ; codes HTTP standards (200/201/204/400/401/403/404/409/422/429/500).
4. Capacités : (a) surveillance des logs / détection d'anomalies (base), (b) audit statique du code et des dépendances, (c) analyse LLM → recommandations.
5. Règles de triage fixes : `brute_force`, `sql_injection`, `invalid_token`, `info_leak` ; sévérités : brute_force high, sql_injection high, invalid_token medium, info_leak medium.
6. Source des logs : fichiers dont les chemins sont configurés (`LOG_PATHS`) ; format texte brut ; une ligne = un événement.
7. Corrélation logs↔projets : préfixe par composant de chemin (le fichier de log est sous le répertoire du projet) ; premier projet dont le `path` est un préfixe par composant du chemin du fichier ; sinon `project_id` null.
8. Sémantique et granularité des règles (voir §10) : pour les règles texte, chaque ligne qui déclenche une règle (hors règles de priorité) produit un finding ; un seul finding par ligne (la première règle de priorité gagne) ; `brute_force` : un finding par (compte ou ip, source) à partir du seuil ≥5 dans une fenêtre glissante de 5 minutes ; account/ip extraits par regex (patterns : `user=...`, `ip=...`, `account: ...`, `token: ...`) ; sinon null.
9. Déduplication : idempotence par clé (rule, project_id, source, line) ; un scan ne duplique pas ; les findings existants sont conservés ; les recommandations existantes sont conservées.
10. Stockage findings dans une base de données ; SQLite par défaut à `data/security_agent.db` ; `DATABASE_URL` surcharge (URL SQLAlchemy complet).
11. Auth API : clés via variable d'environnement `API_KEYS` (liste séparée par des virgules) ; plusieurs clés acceptées ; header `X-API-Key` prioritaire si les deux présents, sinon `Authorization: Bearer` ; auth requise sur tous les endpoints ; si aucune clé configurée → auth désactivée (décision de sécurité moindre).
12. `POST /projects` : body `{"path": "...", "name": "..."}` (`name` optionnel) ; codes : 201 (créé, `{data: project}`) ; 400 code `bad_request` si path absent/non-string, code `path_not_found` si path inexistant, code `not_a_directory` si path n'est pas un répertoire ; 409 code `duplicate` si path ou name dupliqué.
13. Audit statique périmètre : récursif, exclusions `node_modules`, `.git`, `venv`, `__pycache__`.
14. Règles d'audit statique : `secret_in_code` (assignation d'un secret avec valeur littérale non vide, ex. `API_KEY = "..."`), `debug_leftover` (correspondance substring de `print(`, `debug=`, `console.log`), `sql_concatenation` (concaténation entre une sous-chaîne contenant SELECT et une variable).
15. Appels LLM : un par finding ; 1 recommandation par finding ; timeout 30s ; 2 tentatives (retryables : timeout, HTTP 429, HTTP 5xx, erreurs réseau ; non retryables : HTTP 4xx, clé absente) ; température 0 ; prompt système « expert en cybersécurité » ; réponse en français ; si la clé LLM est absente ou l'appel échoue → le finding est persisté sans recommandation. Les appels sont séquentiels pendant un scan ; les recommandations sont générées au moment du scan.
16. Configuration LLM : `LLM_PROVIDER` (openai|anthropic|groq), `LLM_API_KEY`, `LLM_MODEL` (défaut par provider : gpt-4o-mini, claude-sonnet-4-5, llama-3.3-70b) ; URLs de base codées en dur.
17. `details` des findings : objet JSON avec `source` (chemin du fichier de log ou fichier analysé), `line` (numéro de ligne ou null), `snippet` (ligne brute ou extrait), plus champs spécifiques par règle (account, ip pour brute_force) ; `line` null si non applicable.
18. Fichiers de logs injoignables/illisibles : warning (stderr) et skip ; le scan continue.
19. `POST /scan` : réponse `{data: {scanned_projects: [chemins des projets scannés], findings_count: n, recommendations_count: m}}` ; les compteurs sont les totaux après le scan.
20. Pas de pagination des findings ; pas de scan automatique (scan manuel via `POST /scan`).

## 6. Architecture

### Frontend
Aucun (l'API est consommée par un client externe ; pas de composant UI dans ce projet).

### Backend (composants)
- `config` : lecture des variables d'environnement (ports, chemins de logs, provider LLM, clés API).
- `collector` : lecture des fichiers de logs (chemins `LOG_PATHS`), raccordage au projet par préfixe par composant ; fichiers injoignables → warning + skip.
- `rules` : règles de triage (brute_force, sql_injection, invalid_token, info_leak) sur les lignes de logs ; granularité et priorité décrites au point 8.
- `audit` : scan statique récursif d'un projet (avec exclusions), règles secret_in_code / debug_leftover / sql_concatenation, dépendances via pip-audit/npm audit si disponibles.
- `llm` : appel LLM (un par finding) → recommandation (1 par finding).
- `store` : persistance des projets, findings, recommandations (base SQLite par défaut).
- `api` : routes FastAPI.

### Security (points de contrôle)
- Auth par clé sur tous les endpoints ; clés via `API_KEYS` (auth désactivée si aucune clé configurée).
- Validation d'entrée côté serveur (schémas Pydantic) pour les requêtes (ex. `POST /projects` : path requis, doit exister et être un répertoire) ; codes d'erreur définis au point 12.
- Réponses minimales : jamais de fuite de détails internes (enveloppe standard).
- Secrets uniquement via variables d'environnement.
- Les règles de triage sont déterministes (aucun appel LLM pour la détection).
- Conformité OWASP/CIA (défense) : pas de concaténation d'entrée utilisateur dans du SQL, pas de XSS, etc.

## 7. API

Toutes les routes sont protégées (clé API), sauf si aucune clé n'est configurée (auth désactivée). En cas d'erreur, réponse `{error: {code, message}}` avec un code HTTP standard. Codes d'erreur : `unauthorized` (401), `bad_request` (400), `path_not_found` (400), `not_a_directory` (400), `duplicate` (409), `not_found` (404).

Codes d'erreur et leur sens :
- `unauthorized` : clé absente ou invalide.
- `bad_request` : corps invalide ou champ manquant/non conforme.
- `path_not_found` : le `path` du projet n'existe pas.
- `not_a_directory` : le `path` n'est pas un répertoire.
- `duplicate` : doublon de path ou de name.
- `not_found` : ressource introuvable.

Routes :
| Méthode | Route | Description |
|---|---|---|
| GET | `/api/v1/status` | Statut du service. |
| GET | `/api/v1/projects` | Liste des projets enregistrés. |
| GET | `/api/v1/findings` | Liste des findings (avec `meta.total`). |
| GET | `/api/v1/findings/{id}` | Détail d'un finding. |
| GET | `/api/v1/recommendations` | Liste des recommandations. |
| POST | `/api/v1/scan` | Déclenche un scan (pas de corps). |
| POST | `/api/v1/projects` | Enregistre un projet (201). |

Schémas de réponse :
- `GET /api/v1/status` → `{data: {status: "ok", version: "1.0.0"}}`.
- `GET /api/v1/projects` → `{data: [project...]}`.
- `GET /api/v1/findings` → `{data: [finding...], meta: {total: n}}` ; pas de pagination.
- `GET /api/v1/findings/{id}` → `{data: finding}`.
- `GET /api/v1/recommendations` → `{data: [recommandation...]}`.
- `POST /api/v1/scan` (sans corps) → `{data: {scanned_projects: [chemins], findings_count: n, recommendations_count: m}}`.
- `POST /api/v1/projects` → 201 `{data: project}`.

## 8. Modèle de données

- `projects` : `id`, `path`, `name` (optionnel).
- `findings` : `id`, `rule`, `project_id` (nullable), `source`, `line`, `snippet`, `message`, `severity`, `details` (JSON), `created_at`.
- `recommendations` : `id`, `finding_id`, `content`, `created_at`.

## 9. Intégration LLM

- Provider choisi via `LLM_PROVIDER` (openai, anthropic, groq) ; clé via `LLM_API_KEY` ; modèle via `LLM_MODEL` (défaut par provider : gpt-4o-mini, claude-sonnet-4-5, llama-3.3-70b).
- URLs de base : openai → `https://api.openai.com/v1/chat/completions` ; anthropic → `https://api.anthropic.com/v1/messages` ; groq → `https://api.groq.com/openai/v1/chat/completions`.
- Un appel LLM par finding ; 1 recommandation par finding.
- Timeout 30s ; 2 tentatives (retryables : timeout, HTTP 429, HTTP 5xx, erreurs réseau ; non retryables : HTTP 4xx, clé absente) ; température 0 ; prompt système « expert en cybersécurité » ; réponse en français.
- Si la clé LLM est absente ou l'appel échoue → le finding est persisté, sans recommandation.
- Les appels sont séquentiels pendant un scan ; les recommandations sont générées au moment du scan.

## 10. Règles de triage et audit statique

Sémantique des logs (texte brut, une ligne = un événement) et granularité (décision 8) :
- Priorité de règle pour une même ligne : `brute_force` > `sql_injection` > `invalid_token` > `info_leak` (une seule règle par ligne).
- `brute_force` : lignes contenant 401 / Unauthorized / "Invalid credentials" ; compte/IP extraits par regex (patterns : `user=...`, `ip=...`, `account: ...`, `token: ...`) si présents, sinon null ; un finding par (compte ou ip, source) est émis à partir du seuil ≥5 échecs pour le même (compte, ip) dans une fenêtre glissante de 5 minutes ; sévérité `high`.
- `sql_injection` : motifs (UNION SELECT, ' OR '1'='1, etc.) ; sévérité `high`.
- `invalid_token` : lignes contenant "token ... invalid" / "token ... expired" ; sévérité `medium`.
- `info_leak` : lignes contenant Traceback / Exception ; sévérité `medium`.
- Chaque ligne déclarant une règle (hors la priorité ci-dessus) produit un finding avec `source` (chemin du fichier de log), `line` (numéro de ligne), `snippet` (la ligne), `details` conforme au point 17.

Audit statique (sur chaque projet, périmètre récursif avec exclusions node_modules, .git, venv, __pycache__) :
- `secret_in_code` : assignation d'un secret avec valeur littérale non vide (ex. `API_KEY = "..."`).
- `debug_leftover` : substring `print(`, `debug=`, `console.log`.
- `sql_concatenation` : concaténation entre une sous-chaîne contenant SELECT et une variable (ex. `"SELECT * FROM t" . $input`).
- Dépendances : via `pip-audit` / `npm audit` si disponibles, sinon rien.

## 11. Non-décisions

- Pas de pagination des findings.
- Pas de scan automatique (scan manuel via `POST /scan`).
- Pas de découverte auto des projets.

## 12. Critères de réussite

- Un fichier de logs contenant ≥5 échecs d'authentification sur un même (compte, ip) dans une fenêtre glissante de 5 minutes produit un finding `brute_force` (sev high).
- Un projet contenant un secret en clair, un `print(`, un `debug=` ou une concaténation SQL produit les findings correspondants.
- Un scan ne duplique pas les findings (idempotence par clé (rule, project_id, source, line)).
- L'API fonctionne avec des clés API valides et renvoie les erreurs standard.
- Le service tourne via Docker Compose (conteneur longtemps actif).
