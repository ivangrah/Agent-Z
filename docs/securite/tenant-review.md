# Revue défensive — design multi-locataires (Agent-Z, service `agent securite`)

**Date :** 2026-12-12
**Périmètre :** contrat gelé multi-locataires (clés hachées, admin = première clé, `owner_hash` nullable, 404 sur ressource d'autrui, `sessionStorage` + CORS restreint, scan périodique 300 s avec verrou non bloquant).
**Statut au moment de la lecture :** **PRÉ-IMPLÉMENTATION**. Le backend lu ne contient aucun mécanisme multi-locataires. Un frontend est apparu en parallèle pendant la revue (agent distinct) et a été lu en complément, sans modification. La revue ci-dessous est donc (a) une analyse du design avant livraison et (b) une grille de re-vérification à appliquer au code livré par l'agent backend. Aucun fichier de code ni test n'a été modifié ; seul ce document a été créé ; aucun commit/push.

**Discipline de preuve utilisée :**
- `[vérifié chemin:ligne]` = état réel lu dans le dépôt le 2026-12-12.
- `[non encore implémenté]` = comportement exigé par le contrat mais absent du code lu (preuve = absence, pas invention).
- `[hypothèse]` = point à confirmer à la re-lecture post-livraison.

---

## 0. Conformité au contrat gelé — état actuel

| Exigence du contrat | État | Preuve / observation |
|---|---|---|
| Clé identifie un locataire par SHA-256 | **Non implémenté** | `[vérifié config.py:15,48]` `api_keys: list[str]` brut ; `[vérifié api.py:95]` comparaison en clair `if key not in keys`. Aucun `hashlib`/`hmac` dans `security_agent/` (recherche exhaustive : AUCUN). |
| Clé en clair jamais stockée ni loggée | **Non implémenté (stockée)** | `[vérifié config.py:48]` les clés brutes vivent dans `Settings`. Gabarits sains : `.env.example` `API_KEYS=VIDE`, `.env` ignoré et non suivi par Git. |
| Première clé = admin, voit tout | **Non implémenté** | `[vérifié api.py:81-96]` aucune notion de rôle ni d'administrateur. |
| `owner_hash` nullable sur `Project`/`Finding`, NULL = legacy admin seul | **Non implémenté** | `[vérifié store.py:18-23]` `Project` sans `owner_hash` ; `[vérifié store.py:26-38]` `Finding` sans `owner_hash`. |
| Ressource d'autrui → 404 `not_found` | **Non implémenté** | `[vérifié api.py:207-212]` 404 uniquement si l'ID n'existe pas ; aucune notion de propriété. |
| Frontend `sessionStorage`, CORS via `FRONTEND_ORIGINS` | **Frontend partiellement vérifié ; CORS non implémenté** | `[vérifié frontend/src/api.ts:3,66-76]` `SESSION_KEY="agent-z.api-key"` + `get/save/clearApiKey` en `sessionStorage` ; `[vérifié frontend/src/api.ts:109-111]` en-tête `X-API-Key`. Aucun middleware CORS : `[vérifié api.py:145]` `FastAPI(lifespan=lifespan)` nu ; `FRONTEND_ORIGINS` absente `[vérifié config.py:42-54]`. |
| Scan périodique 300 s, verrou non bloquant | **Implémenté** | `[vérifié config.py:9,20,29-39,53]` ; `[vérifié api.py:52-55,147,285-300]` `acquire(blocking=False)` + `[vérifié api.py:318-325]` 409 `scan_in_progress`. |

---

## 1. Menaces et piliers CIA impactés

Vocabulaire : vulnérabilité, menace, surface d'attaque, risque (probabilité × impact), patch. Menace réaliste retenue : locataire authentifié curieux/malveillant + scanners automatisés — pas l'attaquant sophistiqué.

| ID | Menace / vulnérabilité | Surface | CIA cassé | Risque | Défense attendue |
|---|---|---|---|---|---|
| T1 | **IDOR horizontal (OWASP API1)** : un locataire lit une ressource d'autrui par ID prédictible (clés primaires `Integer` séquentielles `[vérifié store.py:21,29]`) | `[vérifié api.py:182-217]` listes + item | **Confidentialité** (snippets de logs d'autrui), **Intégrité** si écriture | Élevé | Filtre `owner_hash` serveur sur **chaque** lecture + 404 uniforme |
| T2 | **Vol / rejeu de clé** (API2) : clé en clair dans `API_KEYS`, en-têtes ou logs proxy | `[vérifié config.py:48]`, `[vérifié api.py:89-95]` | Confidentialité + Intégrité | Critique | SHA-256 à l'Ouverture, `compare_digest`, rotation, zéro clé en log |
| T3 | **Élévation verticale par position** : l'admin est inféré de la 1ʳᵉ clé d'un CSV ordonné | `[vérifié config.py:23-26,48]` `_csv()` **supprime les entrées vides** → une clé vide en tête décale l'admin | Confidentialité + Intégrité | Critique | Rôle explicite (`ADMIN_KEY_HASH` / `key_roles`) ; test « première clé vide → admin inchangé » |
| T4 | **Fuite par erreur / observable** : exception ou état de scan exposé contenant une clé ou un chemin interne | `[vérifié api.py:58-62]` `print(...{exc})` stderr ; `[vérifié api.py:293-294,305-316]` `last_error` public | Confidentialité | Moyen | Erreurs génériques, `last_error` sans secret, journalisation contrôlée |
| T5 | **XSS → vol de clé `sessionStorage`** : snippet/`details` issu de logs contrôlables par un locataire rendu en HTML brut côté frontend | `[vérifié api.py:241-259]` lignes de logs stockées telles quelles dans `snippet`/`details` ; frontend **absent du dépôt** `[non encore implémenté]` | Confidentialité + Intégrité | Élevé | Échappement React strict, CSP stricte, pas de `dangerouslySetInnerHTML` sur du contenu de finding |
| T6 | **CORS permissif / CSRF** : `allow_origins=["*"]` + credentials, ou `Origin` réfléchi | `[vérifié api.py:145]` aucun middleware ; `[vérifié api.py:339]` `OPTIONS` tombe sur le catch-all | Confidentialité | Moyen à élevé | Origines exactes, en-têtes allowlist, `allow_credentials=False` |
| T7 | **Fuite par agrégation** : métadonnées globales renvoyées à tout locataire (`scanned_projects`, statut scanner) | `[vérifié api.py:328-337]`, `[vérifié api.py:305-316]` | Confidentialité | Élevé | Réponse `/scan` filtrée par locataire ; `/scanner` admin-only ou minimal |
| T8 | **Abus / DoS inter-locataires** : `/scan` coûteux (LLM ~30 s/appel `[vérifié api.py:271-279]`) et verrou global ==> un locataire affame les autres | `[vérifié api.py:147,285-300,318-325]` ; aucun rate limiting trouvé (recherche exhaustive : AUCUN) | **Disponibilité** | Élevé | Quota par `owner_hash` + par IP hachée, `429` + `Retry-After` |
| T9 | **Oracle de timing** sur la validation de clé (sortie anticiper de `in` sur une liste) | `[vérifié api.py:95]` | Confidentialité | Moyen | Comparaison à temps constant sur hashes |
| T10 | **Validation de chemin sans confinement** : un locataire enregistre n'importe quel répertoire lisible puis en extrait les fichiers comme findings | `[vérifié api.py:47-49,186-200]` `os.path.exists/isdir` sans racine autorisée ; `[vérifié store.py:83-92]` simple `normpath` | Confidentialité | Élevé | Racine par locataire + allowlist ; message d'erreur générique |

---

## 2. Hachage des clés et absence de fuite de clé

**Constat vérifié (pré-implémentation).** `Settings.api_keys` est une liste de **chaînes brutes** `[vérifié config.py:15]` chargées depuis `API_KEYS` via `_csv()` `[vérifié config.py:23-26,48]`. `require_api_key` fait une appartenance littérale `[vérifié api.py:95]` puis lève une erreur générique `[vérifié api.py:96]` — le message d'erreur est déjà bon et doit rester tel quel. Aucun hachage, aucun `hmac.compare_digest`, aucune identité de locataire dérivée (recherche exhaustive dans `security_agent/` : AUCUN). Le `.env` local est ignoré `[vérifié .gitignore:10]` et non suivi par Git ; `.env.example` propose `API_KEYS` vide (contrôle masqué : `PRESENT/VIDE` uniquement, valeur non affichée) — ce point est sain et doit le rester.

**Exigences de vérification à la re-lecture post-livraison (cochettes) :**
1. `hashlib.sha256(key.encode("utf-8")).hexdigest()` calculé au chargement ; **la clé brute n'est pas conservée** dans `Settings` (vérifier qu'il n'existe pas de champ `api_keys` brut résiduel). `[hypothèse — à vérifier]`
2. Comparaison à temps constant des hashes (`hmac.compare_digest`) ou, à défaut, dictionary keyé par hash **sans jamais comparer de clair**. `[hypothèse]`
3. Aucune interpolation de la clé (ni du hash tronqué) dans : messages d'erreur `[cf. api.py:96]`, `print` de `_auto_scan` `[api.py:62]`, `last_error` exposé `[api.py:294,314]`, traces HTTP, rapports de test.
4. `owner_hash` dérivé **côté serveur uniquement** de la clé authentifiée ; **jamais** d'un en-tête client tel que `X-Tenant-Id`/`X-User-*` (OWASP API5). `[hypothèse]`
5. Rôle admin dérivé explicitement, pas de la position dans le CSV (voir T3) ; test automatisé « entrée vide en tête → admin correct ».
6. Rotation : ajout de la nouvelle clé hashée puis révocation de l'ancienne ; si compromission suspectée → révocation immédiate, **pas de fenêtre double** ; un secret par locataire, jamais partagé.
7. `.env.example` et tout gabarit suivi restent à vide pour `API_KEYS`/`LLM_API_KEY` ; secret déjà passé dans Git = compromis → révoquer d'abord.

---

## 3. Analyse du choix 404 vs 403

**Décision : le choix est correct et doit être conservé.** Renvoyer `404 not_found` pour une ressource existante mais appartenant à un autre locataire évite l'oracle d'existence (OWASP API1/API3) : un locataire ne peut pas énumérer les identifiants d'autrui. `[vérifié api.py:32-37]` `404 → "not_found"` dans la table de codes ; `[vérifié api.py:207-212]` 404 actuel pour ID inexistant ; `[vérifié api.py:339-344]` catch-all 404 cohérent.

Conditions de réussite à vérifier impérativement après livraison :

- **Uniformité du corps d'erreur** : même objet `{"error":{"code":"not_found",...}}` pour « inexistant » et « appartient à autrui ». Le message actuel inclut l'ID demandé `[vérifié api.py:211]` : c'est un écho de l'entrée client, acceptable, mais un message générique est plus sûr. Ne jamais renvoyer 403 avec « forbidden: resource owned by tenant X ».
- **Filtrage sur TOUS les points de lecture**, pas seulement l'item : `[vérifié api.py:184]` `get_all_projects()`, `[vérifié api.py:204]` `get_findings()`, `[vérifié api.py:216]` `get_recommendations()` renvoient aujourd'hui **toutes** les lignes `[vérifié store.py:124-132,147-160]`. Une recommandation liée à un finding d'autrui reste fuie via `/recommendations` si seul `/findings/{id}` est corrigé. `[non encore implémenté]`
- **Métadonnées** : `[vérifié api.py:328-337]` `/scan` renvoie `scanned_projects` (chemins absolus) pour tous les projets — fuite même si les findings sont filtrés. À filtrer ou réserver à l'admin.
- **Admin** : première clé voit tout par exception explicite et documentée ; le 404 s'applique aux locataires, le 403 est réservé à un éventuel refus de rôle sur une route admin. Ne pas transformer un 404 en 403 « vous n'êtes pas admin ».
- **Timing** : la décision 404 doit être prise avant tout travail coûteux, avec un chemin d'exécution identique entre « inexistant » et « d'autrui » (éviter un nouveau canal auxiliaire après correction de T9).
- **Injections / SQL** : le filtre doit passer par SQLAlchemy (`query.filter(Finding.owner_hash == owner)`), jamais par concaténation — `[vérifié store.py:127-130]` montre le motif sain à reproduire.

---

## 4. Risques `sessionStorage` / XSS et atténuations

**Constat.** `sessionStorage` est préférable à `localStorage` (portée à l'onglet, effacée à sa fermeture) mais **reste lisible par tout JavaScript exécuté sur l'origine**. Un XSS = vol de la clé du locataire, puis usurpation complète de son périmètre. Le frontend a été lu partiellement : `[vérifié frontend/src/api.ts:3,66-76]` clé en `sessionStorage`, `[vérifié frontend/src/components/LoginScreen.tsx:19-33]` champ `type="password"`, `autoComplete="off"`, `clearApiKey()` sur échec de validation — ces points sont sains. Recherche exhaustive dans `frontend/src` : **aucun** `dangerouslySetInnerHTML`, `innerHTML` ni `console.log` de la clé. En revanche aucune CSP n'est posée côté frontend `[vérifié frontend/vite.config.ts:1-10]` : elle doit être fournie par l'API/gateway (voir §5).

**Vecteur concret lié à ce service :** `[vérifié api.py:241-259]` les `snippet`/`details` des findings sont des lignes de logs stockées verbatim. Si un locataire peut écrire une ligne de log contenant du HTML et que le frontend l'injecte via `dangerouslySetInnerHTML`, on obtient un **XSS stocké** qui frappe le prochain locataire/admin consultant le finding → vol de clé (T5).

**Atténuations exigées avant production :**
1. Échappement React par défaut ; **`dangerouslySetInnerHTML` interdit** sur `snippet`, `message`, `details`, `rule`. Si nécessaire : DOMPurify avec allowlist stricte et justification écrite.
2. CSP stricte livrée par l'API/gateway : `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; connect-src 'self' https://<api>` — sans `unsafe-inline`/`unsafe-eval` (toute dérogation = dette documentée).
3. Aucun script tiers sur l'origine applicative ; SRI pour tout script CDN inévitable ; verrouillage des dépendances (lockfile committé, `npm audit` en CI).
4. Alternative à privilégier : backend-for-frontend avec cookie `HttpOnly; Secure; SameSite=Strict` pour sortir la clé du reach JS. Si le contrat `sessionStorage` est maintenu, accepter le risque résiduel et compenser par rotation courte.
5. Effacer la clé à la déconnexion **et** à la fermeture d'onglet ; jamais dans l'URL, les analytics, les rapports d'erreur ni un log navigateur.

---

## 5. CORS — origines, en-têtes, erreurs à éviter

**Constat vérifié.** Aucun middleware CORS `[vérifié api.py:145]` ; `FRONTEND_ORIGINS` n'est pas lue `[vérifié config.py:42-54]` ; la route catch-all accepte `OPTIONS` et échoe `full_path` `[vérifié api.py:339-344]`, donc la prévol est aujourd'hui traitée comme une 404.

**Configuration attendue :**
- `allow_origins` = liste explicite issue de `FRONTEND_ORIGINS` (CSV d'origines **complètes** `https://host:port`, sans `*`, sans correspondance suffixe lâche type `.*exemple.com` qui accepterait `evil-exemple.com`).
- `allow_methods=["GET","POST"]` (minimal selon les routes existantes `[vérifié api.py:178-337]`), `allow_headers=["X-API-Key","Authorization","Content-Type"]`, `max_age` borné (≈600 s).
- `allow_credentials=False` : l'authentification est par en-tête de clé, pas par cookie — aucun besoin de credentials. Ne jamais combiner `*` et credentials (interdit et dangereux).
- `Vary: Origin` géré par Starlette ; vérifier que `Access-Control-Allow-Origin` est l'origine exacte demandée, pas réfléchie arbitrary.

**Erreurs à éviter :** `allow_origins=["*"]` « temporaire » ; accepter l'en-tête `Origin` fourni par le client comme liste blanche ; laisser le catch-all `OPTIONS` répondre avant le middleware ; exposer des détails internes dans la réponse de prévol ; supposer que l'absence de cookies rend CSRF impossible — avec une clé lisible par JS, un XSS reste équivalent à un CSRF authentifié.

**Vérification post-livraison :** `curl -I -H 'Origin: https://frontend-attendu' …` **doit** renvoyer l'origine exacte ; `curl -I -H 'Origin: https://evil.example' …` **ne doit pas** renvoyer d'en-tête CORS autorisant ; tester la prévol `OPTIONS /api/v1/projects` avec `Access-Control-Request-Headers: x-api-key`.

---

## 6. Recommandations production

1. **HTTPS obligatoire** frontend↔API et sur tout lien interne sensible ; HSTS après TLS validé ; certificats renouvelés automatiquement. La clé circule en en-tête : sans TLS, elle est interceptable (T2).
2. **Rate limiting** par `owner_hash` **et** par IP hachée sur `/api/v1/scan`, `/api/v1/*` et les échecs d'authentification ; `429` + `Retry-After`; journaliser les pics d'échecs **sans clé ni IP en clair**. Aucun mécanisme aujourd'hui `[vérifié recherche exhaustive : AUCUN]`.
3. **Rotation des clés** : une clé = un locataire ; rotation planifiée = courte fenêtre de double acceptation puis révocation ; compromission = révocation immédiate ; inventer un identifiant de clé (`key_id`) pour tracer les rotations sans exposer la clé. Remplacer l'invariant fragile « première clé = admin » par un rôle explicite (T3).
4. **Séparation `LOG_PATHS` par locataire** : aujourd'hui CSV global `[vérifié config.py:47]` avec montage nginx global en lecture seule `[vérifié docker-compose.yml:8-9]`. Exiger un mapping `owner_hash → [chemins]`, un montage par locataire, et l'horodatage `owner_hash` sur chaque finding issu de logs. Les logs partagés (nginx) doivent être marqués `owner_hash=NULL` (legacy, admin seul) ou exclus des réponses locataires — jamais attribués implicitement à tous.
5. **Scan périodique** : conserver le verrou non bloquant `[vérifié api.py:287-300]` mais ajouter un quota par locataire (T8) ; s'assurer que `_persist_scan_findings` `[vérifié api.py:219-269]` estampille correctement le propriétaire et que le tick automatique ne mélange pas les locataires.
6. **Base** : `owner_hash` indexé avec `(owner_hash, id)` ; concurrence avec la migration expand/contract ; ne jamais exposer `owner_hash` dans les réponses API ; contrainte cohérente pour `NULL`.
7. **Secrets et CI** : secrets en variables d'environnement/injecteur uniquement ; `.env` ignoré `[vérifié .gitignore:10]` ; gabarits audités en masqué avant commit ; secret scanning activé ; lockfiles committés.
8. ** Documentation** : `README.md:82` montre `API_KEYS=secret1,secret2` — à remplacer par une description de hashes/rotation (M2).

---

## 7. Findings classés

### Critical

- **C1 — Authentification en clair, sans hachage ni identité de locataire (T2/T9).** `[vérifié config.py:15,48]` `api_keys: list[str]` brut ; `[vérifié api.py:95]` `if key not in keys` (comparaison littérale, sortie anticipée). **Risque :** vol de clé = usurpation totale ; oracle de timing. **Correctif :** SHA-256 au chargement, `compare_digest`, `Settings` sans clair, dérivation de `owner_hash` serveur. `[non encore implémenté]`
- **C2 — Aucune isolation de propriété sur les lectures (T1).** `[vérifié store.py:124-132,147-160]` `get_findings`, `get_recommendations`, `get_all_projects` sans filtre owner ; `[vérifié store.py:116-121]` `get_finding_by_id` sans contrôle ; `[vérifié api.py:182-217]` routes correspondantes. **Risque :** IDOR — chaque locataire authentifié lit toutes les données. **Correctif :** filtre `owner_hash` sur **tous** les accès par identifiant + injections du contexte locataire. `[non encore implémenté]`
- **C3 — Admin inféré de la position dans un CSV (T3).** `[vérifié config.py:23-26,48]` `_csv()` écarte les entrées vides, donc la « première clé » peut changer silencieusement ; `[vérifié api.py:81-96]` aucune gestion de rôle. **Risque :** élévation verticale → lecture de tout le tenant. **Correctif :** `ADMIN_KEY_HASH`/`key_roles` explicite + test « clé vide en tête ». `[non encore implémenté]`

### Important

- **I1 — Fuite cross-tenant par `[vérifié api.py:328-337]`** (`scanned_projects` = chemins de tous les projets) et `[vérifié api.py:305-316]` (`/scanner` global). Filtrer ou réserver à l'admin. `[non encore implémenté]`
- **I2 — Scan global sans propriétaire (T7).** `[vérifié api.py:219-269]` persistance de findings pour tous les projets et tous les `LOG_PATHS` `[vérifié config.py:47]` ; avec `NULL = legacy admin seul`, les locataires perdent la visibilité de leurs propres scans et le risque d'attribution erronée reste entier. Estampiller `owner_hash` par projet/chemin. `[non encore implémenté]`
- **I3 — `require_api_key` ne transmet pas le contexte (obstacle technique à C2).** `[vérifié api.py:81-84]` retourne `None` ; `[vérifié api.py:178,182,186,202,207,214,305,318]` utilisé comme `dependencies=[Depends(...)]`, donc la valeur est **ignorée**. Les endpoints devront passer à `tenant: TenantContext = Depends(require_api_key)`. `[non encore implémenté]`
- **I4 — Absence de CORS explicite + `OPTIONS` non géré (T6).** `[vérifié api.py:145]`, `[vérifié api.py:339-344]`, `FRONTEND_ORIGINS` absente `[vérifié config.py:42-54]`. Risque de configuration `*` en dépanne. `[non encore implémenté]`
- **I5 — XSS stocké via snippets de logs + `sessionStorage` (T5).** `[vérifié api.py:241-259]` contenu non fiable persisté verbatim ; frontend absent du dépôt. CSP + échappement strict exigés. `[non encore implémenté]`
- **I6 — Aucun rate limiting sur `/scan` coûteux (T8).** `[vérifié api.py:271-279,318-325]` ; verrou global `[vérifié api.py:147,287-300]` = un locataire peut bloquer les autres. `[non encore implémenté]`
- **I7 — Enregistrement de chemin sans confinement (T10).** `[vérifié api.py:47-49,186-200]` accepte tout répertoire existant ; messages « path does not exist / not a directory » `[vérifié api.py:190-192]` = oracle système de fichiers. Racine autorisée par locataire + erreur générique. `[non encore implémenté]`

### Minor

- **M1 — Erreurs qui échouent l'entrée.** `[vérifié api.py:190-198,211,343]` chemins/IDs/chemins de route réfléchis. Harmoniser vers le corps `not_found` générique.
- **M2 — Documentation encourageant le clair.** `[vérifié README.md:82]` `API_KEYS=secret1,secret2`. Remplacer par des hashes + consigne de rotation.
- **M3 — Hygiène des gabarits (contrôle fait, sain).** `.env.example` `API_KEYS=VIDE`, `.env` ignoré `[vérifié .gitignore:10]` et non suivi par Git ; `LLM_PROVIDER`/`DATABASE_URL`/`SCAN_INTERVAL_SECONDS` non vides mais non sensibles. Maintenir ce statut ; tout secret non vide dans un gabarit = NO-GO du lot.
- **M4 — `last_error` public.** `[vérifié api.py:293-294,314]` exposition de `str(exc)` via `/scanner` ; garantir qu'aucune clé, URL d'autorisation ni chemin interne n'y transite après livraison.
- **M5 — `VITE_API_BASE_URL` est public à la compilation.** `[vérifié frontend/src/api.ts:1-2]` valeur intégrée dans le bundle via `import.meta.env` : ne jamais y placer de secret ni de clé, uniquement l'URL de l'API. `[hypothèse — doc Vite à confirmer si changement d'outil]`

---

## 8. Porte de re-vérification — phase 2 (post-livraison backend)

À la livraison, je relirai **sans modification** `security_agent/api.py`, `config.py`, `store.py` et produirai un addendum daté avec preuves `chemin:ligne`. Critères d'acceptation (tous requis) :

1. `config.py` : hash SHA-256 des clés, `Settings` sans clair, admin explicite (pas de position), `FRONTEND_ORIGINS` lue.
2. `api.py` : `require_api_key` retourne un contexte injecté dans **toutes** les routes ; filtre owner sur `/projects`, `/findings`, `/findings/{id}`, `/recommendations` ; 404 uniforme ; `/scan` et `/scanner` filtrés/admin ; CORS explicite ; pas de clé dans `print`/`last_error`.
3. `store.py` : `owner_hash` nullable sur `Project` et `Finding`, indexé, filtres appliqués, séparation `LOG_PATHS`.
4. Tests exécutés par l'agent backend : « locataire A ne voit pas les ressources de B » sur **chaque** endpoint, « clé vide en tête → admin correct », « pepper/clé absents → rejet » (analogue fail-closed), « pepper/clé jamais en log », « CORSOrigine inconnue refusée ». Un scan vert seul ne suffit pas : angles morts connus = clair dans `Settings`, ordre du CSV, corps de 404, `scanned_projects`.

**Limites / angles morts de cette revue :** frontend apparu en cours de revue et lu partiellement uniquement (`api.ts`, `LoginScreen.tsx`, `vite.config.ts`) — les autres composants et la CSP effective via gateway restent à vérifier ; pas d'accès à l'environnement de production (CORS/TLS/rate limiting réels non testés) ; aucune preuve d'historique Git de secret n'a été recherchée au-delà de l'état suivi/non suivi de `.env` ; aucun outil offensif ni scan externe n'a été lancé (environnement non explicitement autorisé à cet effet). Les éléments marqués `[hypothèse]` doivent être confirmés par la re-lecture avant tout GO production.
