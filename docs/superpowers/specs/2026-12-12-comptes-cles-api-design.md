# Comptes clients, sessions et clés API par inscription sur invitation

**Date :** 2026-12-12
**Auteur :** chef de projet
**Statut :** proposé (en attente d'approbation)

## 1. Intention

Aujourd'hui l'accès repose uniquement sur `API_KEYS` (variables d'environnement) : aucun
compte, aucune interface de gestion. Un client externe ne peut pas obtenir de clé sans
que l'administrateur édite `.env` à la main.

Objectif : le client s'inscrit sur la plateforme via un système d'authentification
(email + mot de passe) avec un **code d'invitation** fourni par l'admin ; une clé API
lui est attribuée à l'inscription. L'admin garde la maîtrise de qui peut s'inscrire.

Approche choisie : **B) inscription sur invitation** (vs A : inscription ouverte).
Raison : service de sécurité exposé à Internet ; l'ouverture libre attire les abus et
les scanners.

## 2. Objectifs / non-objectifs / anti-objectifs

**Objectifs**
- Inscription sur invitation (code à usage unique, expirant, créé par l'admin).
- Connexion email + mot de passe pour la console web (session).
- Attribution d'une clé API à l'inscription, affichée **une seule fois**.
- Gestion par le client de ses clés : lister (métadonnées), créer, révoquer.
- Isolation multi-locataires conservée, identité de locataire stable même après
  rotation de clé.
- Rétro-compatibilité : les clés `API_KEYS` continuent de fonctionner (amorce admin).

**Non-objectifs (cette version)**
- Vérification d'email, réinitialisation de mot de passe, MFA, OAuth/SSO.
- Interface d'administration complète (gestion des comptes clients dans le front).
- Facturation, quotas, rate limiting persistant distribué.

**Anti-objectifs**
- Inscription ouverte à tous.
- Stocker une clé API ou un mot de passe en clair.
- Exposer la clé d'un autre compte, même à l'admin (l'admin ne voit que les métadonnées).
- Réutiliser une session expirée ou révoquée.

## 3. Contraintes

- Python 3.11, FastAPI, SQLAlchemy, SQLite par défaut (`DATABASE_URL` surchargeable).
- Aucune nouvelle dépendance Python obligatoire : hachage mot de passe via
  `hashlib.scrypt` (stdlib), code de session/clé via `secrets`.
- Enveloppe API `{data}` / `{error:{code,message}}`, préfixe `/api/v1`.
- Frontend React 19 + Vite + TS existant dans `frontend/`.
- TDD : chaque comportement écrit en test d'abord (RED → GREEN).
- Aucun commit/push sans autorisation explicite.

## 4. Modèle de données (nouvelles tables)

```
accounts
  id            INTEGER PK
  email         VARCHAR UNIQUE NOT NULL (minuscule, unique)
  password_hash VARCHAR NOT NULL  -- "scrypt$n$r$p$<sel hex>$<hash hex>"
  is_admin      BOOLEAN NOT NULL DEFAULT 0
  created_at    DATETIME NOT NULL

api_keys
  id         INTEGER PK
  account_id INTEGER FK accounts(id) NOT NULL
  key_hash   VARCHAR UNIQUE NOT NULL   -- sha256 hex de la clé
  label      VARCHAR NULL
  created_at DATETIME NOT NULL
  revoked_at DATETIME NULL            -- révocation soft

sessions
  id         INTEGER PK
  account_id INTEGER FK accounts(id) NOT NULL
  token_hash VARCHAR UNIQUE NOT NULL   -- sha256 hex du token de session
  created_at DATETIME NOT NULL
  expires_at DATETIME NOT NULL         -- 8 h par défaut, révoquée au logout

invitations
  id          INTEGER PK
  code_hash   VARCHAR UNIQUE NOT NULL  -- sha256 hex du code
  created_by  INTEGER FK accounts(id) NULL
  created_at  DATETIME NOT NULL
  expires_at  DATETIME NOT NULL        -- 7 jours par défaut
  used_at     DATETIME NULL
  used_by     INTEGER FK accounts(id) NULL
```

**Identité de locataire (`owner_hash`)** : pour une clé d'environnement (legacy), on
garde `sha256(clé)`. Pour un compte, `owner_hash = f"account:{account.id}"` : stable
même si la clé est révoquée/renouvelée. Les colonnes `owner_hash` existantes de
`projects` et `findings` restent inchangées.

## 5. Authentification et autorisation

- **Clé API** : `X-API-Key` (prioritaire) ou `Authorization: Bearer <clé>`.
  - Clés d'environnement `API_KEYS` : comme aujourd'hui ; la **première = admin**.
  - Clés de compte : trouvées par `sha256(clé)` dans `api_keys` (non révoquées).
- **Session console** : `Authorization: Bearer <session_token>` (opaque, 8 h).
  Ordre de résolution : `X-API-Key` d'abord ; sinon Bearer essayé comme clé API,
  puis comme session.
- Sans `API_KEYS` ni compte : comportement actuel conservé (auth désactivée) pour
  ne pas casser le développement local, mais l'admin bootstrap reste `API_KEYS[0]`.
- Toutes les routes existantes restent authentifiées comme aujourd'hui.
- Routes publiques (sans authentification) : `POST /api/v1/auth/register`,
  `POST /api/v1/auth/login`.
- `POST /api/v1/invitations` : admin uniquement (clé admin ou compte `is_admin`).
- Ressource d'autrui : 404 (jamais 403 qui révèle l'existence).

## 6. API (nouvelles routes)

```
POST /api/v1/auth/register   {email, password, invitation_code}
  → 201 {data:{account:{id,email}, api_key:"..."}}   # clé affichée UNE fois
  → 400 bad_request (champs), 409 duplicate (email), 410 invitation_invalid
  → 422 validation Pydantic

POST /api/v1/auth/login      {email, password}
  → 200 {data:{session_token, expires_at, account:{id,email,is_admin}}}
  → 401 unauthorized

POST /api/v1/auth/logout     (session)
  → 204

GET  /api/v1/auth/me        (session ou clé)
  → 200 {data:{account:{id,email,is_admin}|null, tenant:{is_admin}}}

GET  /api/v1/keys           → {data:[{id,label,created_at,revoked_at}]}
POST /api/v1/keys           {label?} → 201 {data:{id,label,api_key}}  # une fois
DELETE /api/v1/keys/{id}    → 204 (soft revoke ; refus de révoquer sa dernière clé active ? non : autorisé)

POST /api/v1/invitations    (admin) {expires_in_days?}
  → 201 {data:{invitation_code, expires_at}}          # code affiché UNE fois
GET  /api/v1/invitations    (admin) → métadonnées des invitations
```

Codes d'erreur ajoutés : `invitation_invalid` (410), `duplicate` (409) déjà existant.

**Rate limiting minimal** : fenêtre glissante en mémoire par IP sur
`/auth/register` et `/auth/login` (5 tentatives / minute) → 429
`rate_limit_exceeded`. Non distribué (suffisant pour un déploiement mono-process).

## 7. Sécurité

- Mot de passe : `scrypt` (n=2^14, r=8, p=1, sel 16 octets), comparaison constante.
- Clés et tokens : 32+ octets `secrets.token_urlsafe`, jamais stockés en clair
  (SHA-256 suffit : entropie élevée). Affichage unique à la création.
- Invitations : code `token_urlsafe(24)`, usage unique, expiration.
- Sessions : expiration 8 h, révocation au logout, invalidation en base.
- Comparaisons de secrets : `hmac.compare_digest`.
- Aucun secret dans les réponses de listing, ni dans les logs.
- Messages d'erreur génériques en auth (pas d'énumération email : même réponse
  pour email inconnu et mauvais mot de passe).

## 8. Frontend (React/Vite)

- Écran de connexion : onglets « Connexion » (email + mot de passe) et
  « Inscription » (email, mot de passe, code d'invitation).
- Après inscription : écran affichant la clé API une seule fois (copie + avertissement).
- Session stockée en `sessionStorage` (comme la clé aujourd'hui) ; bouton « Se déconnecter »
  (appelle logout).
- Vue « Mes clés » : liste, création (avec label), révocation.
- Si la session expire (401) : retour à l'écran de connexion.

## 9. Migration et compatibilité

- Nouvelles tables créées par `Base.metadata.create_all` (aucune migration destructive).
- Aucune donnée existante modifiée ; `owner_hash` des projets/findings existants inchangé.
- Les tests existants (102) doivent rester verts.

## 10. Critères de réussite

1. Tests backend : inscription avec invitation valide (clé renvoyée une fois),
   invitation invalide/expirée/déjà utilisée refusée, email en doublon refusé,
   mot de passe stocké haché (jamais en clair), login/logout/session expirée,
   clé révoquée refusée (401), listing de clés sans secret, isolation : un compte
   ne voit pas les projets d'un autre, admin voit tout, rate limiting 429.
2. Tests front : build `npm run build` vert ; parcours connexion/inscription affichés.
3. Suite complète verte + preuve réelle (démarrage API, inscription via curl).
4. Aucun secret exposé dans les réponses ou les logs.
