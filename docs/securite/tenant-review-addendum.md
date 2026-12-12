# Addendum de re-vérification — isolation multi-locataires (post-implémentation)

**Date :** 2026-12-12
**Périmètre :** `security_agent/tenancy.py` (27 l.), `security_agent/api.py` (421 l.), `security_agent/store.py` (220 l.), `security_agent/config.py` (58 l.), `security_agent/collector.py` (37 l.), `security_agent/llm.py` (95 l.), `tests/test_tenancy.py` (195 l.), `tests/conftest.py`, `frontend/src/api.ts`, `frontend/index.html`, `docker-compose.yml`, `.env.example` (contrôle masqué), `README.md`.
**Mode :** lecture seule. Aucun fichier de code, de test ou de configuration n'a été modifié ; seul le présent addendum a été créé. Aucun commit.
**Discipline de preuve :** `[vérifié chemin:ligne]` = lu dans le dépôt le 2026-12-12 ; `[non vérifié]` = ne peut pas être prouvé ici.

> **Verdict global : NO-GO production en l'état.** L'isolation des lectures par identifiant est réelle et correcte sur les quatre routes principales, mais le contrat « clé hachée, jamais stockée en clair » n'est pas respecté, et deux fuites inter-locataires subsistent (chemins de logs globaux, enregistrement de chemin arbitraire). Les 98 tests verts annoncés n'ont pas pu être re-exécutés dans cet environnement.

---

## 0. Synthèse des verdicts

| Point | Verdict | Reste à faire |
|---|---|---|
| **C1** clés en clair / timing | **Partiellement fermé** | Hachage utilisé seulement pour `owner_hash` ; clés brutes conservées dans `Settings` et comparées en clair |
| **C2** IDOR sur les listes | **Fermé** sur `/projects`, `/findings`, `/findings/{id}`, `/recommendations` | Résidus portés par I1/I2 (`/scanner`, logs) |
| **C3** admin par ordre du CSV | **Conforme au contrat gelé**, mais fragile | Pas de test « clé vide en tête », pas de rôle explicite |
| **I1** `/scan` + `/scanner` | **Partiellement fermé** | `/scanner` reste global, `last_error` exposé |
| **I2** scan sans propriétaire | **Partiellement fermé** | Fuite cross-tenant par `LOG_PATHS` (Critical, voir N1) |
| **I3** contexte non injecté | **Fermé** | — |
| **I4** CORS | **Partiellement fermé** | Wildcard accepté sans validation, pas de CSP frontend |
| **I5** XSS stocké | **Partiellement fermé** | Pas de `dangerouslySetInnerHTML` trouvé ; CSP toujours absente |
| **I6** rate limiting | **Ouvert** | Aucun mécanisme |
| **I7** confinement de chemin | **Ouvert** (escaladé Critical en multi-locataire) | Un locataire peut enregistrer le chemin d'un autre et le scanner |
| **M1–M5** | M3 sain ; M1, M2, M4 ouverts ; M5 inchangé | Voir §3 |

**Tests :** `[non vérifié]` `python3 -m pytest` échoue dans cet environnement (`No module named pytest`). Le cache `.pytest_cache/v/cache/nodeids` date du 2026-12-12 11:35 et contient 99 identifiants ; le fichier `lastfailed` du 11:33 mentionne encore `tests/test_minors.py::test_finding_created_at_is_timezone_aware`. Je ne peux donc ni confirmer ni infirmer l'affirmation « 98 tests verts » : indice non concluant, à re-exécuter par l'agent testeur.

---

## 1. Critical

### C1 — Clé API en clair et comparaison non constante : PARTIELLEMENT FERMÉ

**Fait :**
- `[vérifié tenancy.py:13-14]` `hash_key()` = SHA-256 hexadécimal ; `[vérifié tenancy.py:27]` `owner_hash=hash_key(key)`.
- `[vérifié api.py:102-121]` aucun sérialiseur n'expose `owner_hash` dans une réponse API.
- `[vérifié api.py:99]` le contexte `Tenant` est dérivé côté serveur de la clé authentifiée, jamais d'un en-tête client.

**Non fait / contradiction avec le contrat gelé :**
- `[vérifié config.py:17,51]` `Settings.api_keys: list[str]` conserve **les clés brutes** ; il n'existe pas de champ de hashes pré-calculés.
- `[vérifié api.py:97]` `if key not in keys` : appartenance à une liste, comparaison de chaînes en clair avec sortie anticipée.
- `[vérifié tenancy.py:27]` `is_admin=key == api_keys[0]` : seconde comparaison en clair, non constante.
- Recherche exhaustive dans `security_agent/` : **aucun** `hmac`, `compare_digest` ni dictionnaire indexé par hash.

**Risque réel :** oracle de timing (T9) sur la position et le préfixe de la clé ; une clé brute résiduelle peut fuiter via un `repr(Settings)`, un log ou un futur code qui sérialise la configuration. Le contrat « clé hachée SHA-256, jamais stockée en clair » n'est pas satisfait, même si l'identité locataire (`owner_hash`) l'est.
**Correctif :** au chargement, calculer la liste des hashes et **jeter les clés brutes** de `Settings` ; valider une clé en recalculant son hash et en comparant avec `hmac.compare_digest` sur **tous** les hashes sans court-circuit ; déterminer `is_admin` par comparaison constante avec le hash admin.
**Test à ajouter :** clé valide → locataire correct ; clé invalide de même préfixe → même réponse et même chemin d'exécution ; `repr(Settings)` ne contient aucune clé.

### C2 — IDOR sur les lectures : FERMÉ (résidus ailleurs)

**Fait :**
- `[vérifié store.py:210-220]` `get_all_projects` filtre `Project.owner_hash` pour un non-admin.
- `[vérifié store.py:166-180]` `get_findings` filtre `Finding.owner_hash`.
- `[vérifié store.py:153-163]` `get_finding_by_id` filtre `Finding.owner_hash`.
- `[vérifié store.py:195-207]` `get_recommendations` joint `Finding` et filtre `Finding.owner_hash`.
- `[vérifié api.py:209-214,238-243,245-254,256-261]` les quatre routes injectent `Tenant` et le passent aux fonctions.
- `[vérifié api.py:252-253]` 404 `not_found` pour absent **ou** d'autrui ; le message reprend l'ID demandé (écho d'entrée, uniforme entre les deux cas).
- `[vérifié tests/test_tenancy.py:62-78]` test A ne voit pas le finding de B ; `[vérifié tests/test_tenancy.py:48-59]` test projets.

**Résidus :** `/scanner` (I1) et lecture des logs via `/scan` (I2/N1) ne sont pas couverts par ce verdict. Aucun test cross-tenant sur `/recommendations` ni sur `/scan` en dehors des projets.

### C3 — Admin inféré de l'ordre du CSV : CONFORME AU CONTRAT GELÉ, MAIS FRAGILE

Le contrat gelé impose explicitement « première clé de `API_KEYS` = admin » ; l'implémentation fait exactement cela `[vérifié tenancy.py:27]`. Le risque T3 initial demeure toutefois : `[vérifié config.py:26-29]` `_csv()` supprime les entrées vides, donc `API_KEYS=",clé"` promeut silencieusement la deuxième clé ; `[vérifié tests/test_tenancy.py]` (8 tests) **aucun** test « entrée vide en tête → admin correct » n'existe ; aucune variable `ADMIN_KEY_HASH` ni `key_roles` `[vérifié config.py:14-23]`.
**Recommandation :** soit valider `API_KEYS` au boot (rejeter les entrées vides plutôt que les supprimer, exiger au moins une clé en production), soit passer à un rôle explicite indexé par hash. À défaut, ajouter le test manquant.

---

## 2. Important (revue initiale)

- **I1 — `/scan` et `/scanner` : PARTIELLEMENT FERMÉ.** `/scan` ne renvoie plus que les projets et compteurs du locataire `[vérifié api.py:396-410]`. Mais `GET /api/v1/scanner` reste global, ouvert à tout locataire authentifié `[vérifié api.py:369-380]`, et expose `last_error` `[vérifié api.py:358,378]` ainsi que l'activité de scan. Le `print` stderr `[vérifié api.py:64]` peut aussi contenir des chemins internes. Aucune donnée nominative d'autrui n'est prouvée, mais c'est un observable inter-locataire. **Recommandation :** réserver `/scanner` à l'admin, ou ne renvoyer qu'un état minimal (`enabled`, `interval_seconds`) et supprimer `last_error` des réponses non-admin ; journaliser l'erreur complète côté serveur uniquement.
- **I2 — Scan sans propriétaire : PARTIELLEMENT FERMÉ, avec fuite Critical résiduelle (N1).** Les findings d'audit statique sont estampillés `project.owner_hash` `[vérifié api.py:281]`. En revanche, la collecte des logs parcourt **tous** les `LOG_PATHS` `[vérifié api.py:285]` et les findings non brute-force sont attribués à `tenant.owner_hash` `[vérifié api.py:304]`, pas au propriétaire du journal ; le brute-force utilise `owner` `[vérifié api.py:323]`. Voir N1.
- **I3 — Contexte non transmis : FERMÉ.** `require_api_key` retourne `Tenant` `[vérifié api.py:83-99]` et chaque route métier l'injecte `[vérifié api.py:210,218,239,247,257,383]`.
- **I4 — CORS : PARTIELLEMENT FERMÉ.** Middleware présent `[vérifié api.py:165-171]` : origines issues de `FRONTEND_ORIGINS`, `allow_credentials=False`, méthodes et en-têtes en allowlist. Tests prévol acceptée/refusée `[vérifié tests/test_tenancy.py:138-160]`. Mais `[vérifié config.py:26-29,57]` aucune validation ne rejette `*` ni une origine malformée ; `[vérifié api.py:167]` `settings.frontend_origins or [DEFAULT_FRONTEND_ORIGINS]` retombe sur localhost si la variable est vide. Voir N3.
- **I5 — XSS stocké : PARTIELLEMENT FERMÉ.** `sessionStorage` `[vérifié frontend/src/api.ts:3,66-76]` ; recherche exhaustive dans `frontend/src` : **aucun** `dangerouslySetInnerHTML` ni `innerHTML` ; le bundle `frontend/dist` ne contient que `sessionStorage`. Mais `[vérifié frontend/index.html]` aucune CSP (`meta http-equiv`) et aucune CSP serveur `[vérifié security_agent/]` ; le contenu des findings reste du texte de logs non fiable. **Recommandation :** CSP stricte servie par le gateway/API, `default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`.
- **I6 — Rate limiting : OUVERT.** Recherche exhaustive dans `security_agent/` et `requirements.txt` : aucun limiteur, aucun middleware de quota. `[vérifié api.py:351-364]` verrou global non bloquant ; `[vérifié api.py:382-395]` scan synchrone dans le thread de requête ; `[vérifié api.py:271-279,341]` coût LLM par finding. Un locataire peut tenir le verrou et affamer les autres (`409`), et les échecs 401 ne sont pas limités. **Recommandation :** quota par `owner_hash` et par IP hachée, `429` + `Retry-After`, scan asynchrone.
- **I7 — Confinement de chemin : OUVERT, escaladé Critical en multi-locataire.** `[vérifié api.py:221-224]` seul `os.path.exists`/`isdir` est contrôlé, avec messages reflétant le chemin ; `[vérifié store.py:104-118]` comparaison par `normpath` sans `realpath` ni racine autorisée ; `[vérifié api.py:225-235]` le contrôle de doublon est **filtré par locataire**, donc A peut enregistrer le même chemin que B. `[vérifié api.py:270-283]` le scan audite ensuite ce chemin et expose des extraits de code en findings. **Risque réel :** un locataire authentifié enregistre le répertoire d'un autre locataire (ou `/etc`, un lien symbolique…) puis en lit des extraits via `/findings` → violation de confidentialité inter-locataires. **Correctif :** racine autorisée par locataire, `os.path.realpath`, interdiction globale de dupliquer un chemin déjà possédé par un autre locataire, erreur générique.

---

## 3. Minor (revue initiale)

- **M1 — Erreurs reflétées : OUVERT.** `[vérifié api.py:222,224,228,234,253,417]` chemins/IDs réfléchis. Harmoniser vers un corps générique.
- **M2 — README : OUVERT.** `[vérifié README.md:82]` montre toujours `API_KEYS=secret1,secret2`. Remplacer par la description des hashes et de la rotation ; noter aussi `[vérifié README.md:71,140]` que l'authentification est désactivée si `API_KEYS` est vide (voir N4).
- **M3 — Gabarits : SAIN.** Contrôle masqué de `.env.example` : `API_KEYS` vide, `LLM_API_KEY` vide, `LOG_PATHS` vide ; `.env` non suivi `[vérifié .gitignore]`. Maintenir ce statut.
- **M4 — `last_error` public : OUVERT.** `[vérifié api.py:358,378]` ; voir I1.
- **M5 — `VITE_API_BASE_URL` public à la compilation : INCHANGÉ.** `[vérifié frontend/src/api.ts:1-2]` aucune clé n'y est placée ; rappel à maintenir.

---

## 4. Nouveaux risques introduits ou révélés par l'implémentation

### N1 (Critical) — Fuite inter-locataires par les chemins de logs globaux

**Preuve :** `[vérifié api.py:285]` `for path in settings.log_paths:` parcourt **tous** les journaux configurés, quel que soit le locataire ; `[vérifié collector.py:20-25]` `attach_project` ne compare qu'aux projets **du locataire courant** ; `[vérifié api.py:288-291]` si aucun projet ne correspond, `project_id=None` et `owner = tenant.owner_hash` ; `[vérifié api.py:295-306]` les findings non brute-force sont persistés avec `tenant.owner_hash` ; `[vérifié api.py:314-325]` le brute-force utilise `owner`, mais `owner` vaut aussi `tenant.owner_hash` quand `lg.project is None`.
**Scénario :** `LOG_PATHS` contient le journal d'un projet de B (ou les logs nginx partagés, montés globalement `[vérifié docker-compose.yml:8]`). A lance `POST /scan` : le service lit ces journaux, `attach_project` ne trouve rien dans les projets de A, et les findings (extraits de lignes brutes, comptes, IP `[vérifié api.py:308-313]`) sont attribués à A et visibles par A via `/findings`. Inversement, un scan admin/périodique attribue les findings non brute-force à l'admin au lieu du propriétaire du projet `[vérifié api.py:304]`, donc les locataires perdent la visibilité de leurs propres logs.
**Correctif :** mapping `owner_hash → [chemins]` par locataire ; ne parcourir que les journaux du locataire ; journaux partagés marqués `owner_hash=NULL` (admin seul) ; attribuer chaque finding au propriétaire réel du journal ; test « A ne voit aucun finding issu d'un journal de B ».

### N2 (Important) — Race condition sur `app.state.scan_tenant`

**Preuve :** état global mutable `[vérifié api.py:181]` ; écrit par la requête `[vérifié api.py:384]` ; remis à l'admin dans `finally` `[vérifié api.py:393]` même si un autre scan tourne ; lu au milieu du scan `[vérifié api.py:265,329]`. Le verrou `[vérifié api.py:351]` protège contre deux scans simultanés, pas contre la mutation du contexte.
**Scénario :** A lance un scan long ; B appelle `/scan` en parallèle, échoue à prendre le verrou (`409`) et remet `scan_tenant` à l'admin. La seconde moitié du scan de A (`_add_missing_recommendations`) peut alors s'exécuter avec le contexte admin (tous les findings, coût LLM, écritures pour tous) ou avec le contexte B. Un locataire peut provoquer un scan en contexte admin sans en recevoir les résultats, mais avec les effets de bord (coût, écritures).
**Correctif :** supprimer l'état global ; passer `tenant` en argument à `run_scan`/`scan_tick` ; le scan périodique utilise explicitement un contexte admin local ; ne jamais réinitialiser un contexte partagé depuis un `finally` de requête perdante.

### N3 (Important) — Wildcard CORS accepté silencieusement

**Preuve :** `[vérifié config.py:26-29]` `_csv` accepte n'importe quelle valeur, y compris `*` ; `[vérifié config.py:57]` `FRONTEND_ORIGINS` est passé tel quel ; `[vérifié api.py:167]` `allow_origins=settings.frontend_origins`. Avec `allow_credentials=False`, Starlette renvoie `Access-Control-Allow-Origin: *` et autorise toute origine à lire les réponses pour lesquelles elle possède déjà la clé. Le risque est borné par l'authentification par en-tête, mais la restriction d'origine est alors annulée et deviendrait critique si un cookie était ajouté. Aucun test ne couvre `*` `[vérifié tests/test_tenancy.py:138-160]`.
**Correctif :** validation au chargement : rejeter `*`, exiger un schéma `http(s)`, un hôte, pas de chemin ni de slash final ; test dédié.

### N4 (Important) — `API_KEYS` vide = administrateur sans authentification (fail-open)

**Preuve :** `[vérifié api.py:89-90]` `if not keys: return Tenant(owner_hash=None, is_admin=True)` ; `[vérifié tenancy.py:23-24]` même comportement ; `[vérifié README.md:71,140]` documenté comme intentionnel. Si la variable manque ou est mal orthographiée en production, **toutes** les routes sont accessibles en admin sans clé.
**Correctif :** échouer au démarrage en production si `API_KEYS` est vide, sauf flag explicite de développement (`AUTH_DISABLED=true`) ; avertir au boot ; test « vide + production → refus de démarrer ».

### N5 (Minor) — Absence d'index sur `owner_hash`

**Preuve :** `[vérifié store.py:24,40]` `owner_hash = Column(String, nullable=True)` sans `index=True` ; `[vérifié store.py:71-74]` migration `ALTER TABLE ... ADD COLUMN owner_hash VARCHAR NULL` sans index. Chaque requête filtrée fait un balayage complet ; combiné à l'absence de rate limiting (I6), un locataire peut amplifier la charge. **Correctif :** index simple et composite `(owner_hash, id)` sur `projects` et `findings`, migration idempotente.

### N6 (Minor) — `owner_hash` = SHA-256 sans sel ni poivre

**Preuve :** `[vérifié tenancy.py:13-14]`. Une clé faible et une fuite de base permettent une attaque hors ligne ; le même hash identifie le même locataire sur tous les environnements. Acceptable si les clés sont à forte entropie, mais aucune politique ne l'impose. **Recommandation :** documenter une longueur minimale (≥ 32 octets aléatoires), ou HMAC-SHA256 avec poivre serveur.

### N7 (Minor) — Déduplication admin qui ignore le propriétaire

**Preuve :** `[vérifié api.py:124-132]` `_finding_exists` passe `is_admin` à `get_findings` ; pour un admin, `[vérifié store.py:176-177]` ne filtre pas `owner_hash`. Un finding identique `(project_id, source, line)` déjà présent pour un locataire peut empêcher sa persistance pour un autre (notamment `project_id=None` sur les logs). **Correctif :** dédupliquer sur `(owner_hash, project_id, source, line)` même pour l'admin.

### N8 (Minor) — Doublons de projets sous concurrence

**Preuve :** `[vérifié api.py:225-235]` contrôle puis insertion non atomiques ; `[vérifié store.py:90-101]` aucune contrainte d'unicité. Deux `POST /projects` simultanés du même locataire peuvent créer deux lignes. **Correctif :** contrainte unique `(owner_hash, path)` + gestion `IntegrityError` (et canonicalisation `realpath` à l'insertion, cf. I7).

---

## 5. Recommandations priorisées (avant tout GO production)

1. **Bloquant :** N1 (logs par locataire) et I7 (confinement de chemin) — fuites de confidentialité inter-locataires.
2. **Bloquant contrat :** C1 (ne plus conserver de clé brute, `compare_digest`).
3. **Important :** N2 (supprimer `scan_tenant` global), N4 (fail-closed), I6 (rate limiting), N3 (valider les origines), I5 (CSP).
4. **Ensuite :** I1 (`/scanner` admin-only), N5 (index), C3 (test clé vide), M1/M2/M4.
5. **Tests manquants à ajouter :** clé vide en tête → admin inchangé ; `FRONTEND_ORIGINS=*` rejeté ; deux `/scan` concurrents → aucun changement de contexte ; journal de B jamais visible par A ; A ne peut pas enregistrer le chemin de B ; `/scanner` non-admin ; recommandations cross-tenant ; `owner_hash` absent des réponses.

---

## 6. Limites de cet addendum

- Tests non re-exécutés : `pytest` absent de l'environnement ; le cache indique une exécution récente mais contient un `lastfailed` antérieur non concluant.
- Frontend lu partiellement (`api.ts`, `index.html`, recherche dans `src` et `dist`) ; CSP effective via gateway non vérifiée.
- Aucun accès à l'environnement de production ; CORS/TLS/rate limiting réels non testés.
- Aucun outil offensif ni scan externe lancé (pas d'autorisation explicite dans cette mission).
- Les valeurs de `.env` et `.env.example` n'ont été contrôlées qu'en mode masqué (nom + présent/vide) ; aucun secret n'est repris ici.
