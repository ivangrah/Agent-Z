# Note DBA — migration multi-locataires `owner_hash` (`projects`, `findings`)

**Date :** 2026-12-12  
**Auteur :** agent DBA (lecture seule sur le code ; aucun fichier applicatif modifié)  
**Périmètre :** ajout non destructif des colonnes `owner_hash VARCHAR NULL` sur `projects` et `findings`.  
**Contrat gelé :** `NULL` = donnée legacy, visible uniquement par l'administrateur (première clé de `API_KEYS`). Aucun backfill, aucun `UPDATE` de ces lignes dans la migration.

---

## 0. Références lues (preuves)

| Fichier:ligne | Fait observé |
|---|---|
| `security_agent/store.py:18-23` | `class Project` → table `projects`, colonnes `id`, `path`, `name`. |
| `security_agent/store.py:26-38` | `class Finding` → table `findings`, `id`, `rule`, `project_id`, `source`, `line`, `snippet`, `message`, `severity`, `details`, `created_at`. |
| `security_agent/store.py:31` | `project_id = Column(Integer, ForeignKey("projects.id"), nullable=True)`. |
| `security_agent/store.py:41-47` | `recommendations.finding_id` → FK vers `findings.id` (à préserver). |
| `security_agent/store.py:53-57` | `get_engine()` → `create_engine(load_settings().database_url)` (moteur global mis en cache). |
| `security_agent/store.py:60-64` | `init_db()` crée le répertoire parent SQLite puis `Base.metadata.create_all(get_engine())`. **Pas d'Alembic.** |
| `security_agent/config.py:5` | `DEFAULT_DATABASE_URL = "sqlite:///data/security_agent.db"`. |
| `security_agent/config.py:12-20` / `:42-53` | `Settings` inclut `api_keys`, `database_url` ; `load_settings()` lit `DATABASE_URL` (`:52`). |
| `security_agent/config.py:23-26` / `:48` | `API_KEYS` = CSV → `api_keys[0]` est la « première clé » (= admin). |
| `README.md:71,75,92,140` | `API_KEYS` / `DATABASE_URL` documentés ; surcharge Docker en `sqlite:////data/security_agent.db`. |
| `tests/conftest.py:3` | `DATABASE_URL=sqlite:////tmp/opencode/test_security_agent.db` → base de test **isolation par fichier**. |

**État réel observé** (base `data/security_agent.db`, lecture seule via URI `mode=ro`) :

```
projects(id INTEGER NOT NULL, path VARCHAR NOT NULL, name VARCHAR, PRIMARY KEY(id))
findings(id INTEGER NOT NULL, rule VARCHAR NOT NULL, project_id INTEGER, source VARCHAR NOT NULL,
         line INTEGER, snippet TEXT NOT NULL, message TEXT NOT NULL, severity VARCHAR NOT NULL,
         details JSON, created_at DATETIME, PRIMARY KEY(id), FOREIGN KEY(project_id) REFERENCES projects(id))
recommendations(id INTEGER NOT NULL, finding_id INTEGER NOT NULL, content TEXT NOT NULL,
                created_at DATETIME, PRIMARY KEY(id), FOREIGN KEY(finding_id) REFERENCES findings(id))
PRAGMA table_info(projects) -> id, path, name     # pas de owner_hash
PRAGMA table_info(findings) -> id, rule, project_id, source, line, snippet, message, severity, details, created_at
count(projects)=0 ; count(findings)=0 ; count(recommendations)=0 ; PRAGMA foreign_key_check(findings)=[]
```

> ⚠️ La base observée est **vide (0 ligne)** : elle ne prouve pas la compatibilité avec des données réelles. Voir §6.

---

## 1. État initial et cible

### Initial (avant migration)

```text
projects(id PK, path NOT NULL, name NULL)
findings(id PK, rule NOT NULL, project_id NULL -> projects.id, source NOT NULL, line NULL,
         snippet NOT NULL, message NOT NULL, severity NOT NULL, details JSON NULL, created_at NULL)
recommendations(id PK, finding_id NOT NULL -> findings.id, content NOT NULL, created_at NULL)
```

### Cible (après migration)

```text
projects(id PK, path NOT NULL, name NULL, owner_hash VARCHAR NULL)          -- +1 colonne
findings(id PK, ..., created_at NULL, owner_hash VARCHAR NULL)              -- +1 colonne
recommendations : inchangée
Aucune ligne modifiée : owner_hash IS NULL pour 100 % des lignes préexistantes.
Aucune FK, contrainte ou donnée supprimée.
```

Sémantique : `owner_hash IS NULL` = legacy → lecture réservée à l'admin (`api_keys[0]`) ; `owner_hash = '<hash>'` = locataire. Le backfill éventuel est une **décision applicative séparée**, jamais inclus dans cette migration DDL.

---

## 2. Migration SQLite idempotente (référence DDL)

SQLite ne permet pas de DDL conditionnel en SQL pur : le test d'idempotence se fait avec `PRAGMA table_info` (pas d'`information_schema`). La logique ci-dessous est la **référence** que l'agent backend doit porter dans `security_agent/store.py` (je ne touche pas ce fichier).

```python
# Référence — à intégrer par l'agent backend dans init_db()
import sqlite3

DB_PATH = "data/security_agent.db"          # ou URL SQLAlchemy résolue via config.py:52
TABLES = ("projects", "findings")           # liste fixe -> aucune injection SQL

def ensure_owner_hash_columns(db_path: str) -> None:
    con = sqlite3.connect(db_path, timeout=5)
    try:
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("BEGIN IMMEDIATE")                    # atomique, verrou écrit court
        for table in TABLES:
            names = {row[1] for row in con.execute(f"PRAGMA table_info({table})")}
            if "owner_hash" not in names:                 # idempotence
                con.execute(f"ALTER TABLE {table} ADD COLUMN owner_hash VARCHAR NULL")
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()
```

DDL brut équivalent (à n'exécuter que si la colonne est absente) :

```sql
ALTER TABLE projects ADD COLUMN owner_hash VARCHAR NULL;
ALTER TABLE findings ADD COLUMN owner_hash VARCHAR NULL;
```

**Ordre d'exécution recommandé dans `init_db()` :** `create_all()` **puis** `ensure_owner_hash_columns()`.

* Raison : sur une base neuve, le modèle ORM mis à jour crée déjà les tables **avec** `owner_hash` ; le garde-fou ne fait alors rien. Sur une base legacy, `create_all(checkfirst=True)` ignore les tables existantes (`store.py:64`) et le `ALTER` complète le schéma. Inverser l'ordre ferait échouer le `ALTER` sur base neuve (`no such table`) si le garde-fou ne teste pas aussi `sqlite_master`.
* `ALTER TABLE ... ADD COLUMN` sur colonne **nullable sans DEFAULT** est une opération métadonnée : pas de réécriture de table, FKs et indexes existants préservés. SQLite interdit d'ajouter une colonne `PRIMARY KEY`/`UNIQUE`, ou `NOT NULL` sans valeur par défaut → notre choix respecte ces contraintes.
* Ne pas ajouter de `DEFAULT` : cela attribuerait rétroactivement un propriétaire aux lignes legacy et casserait le contrat `NULL = admin`.

---

## 3. Stratégie PostgreSQL (si `DATABASE_URL` pointe vers PG)

`config.py:52` accepte toute URL SQLAlchemy ; le design documente explicitement `postgresql://...` (`docs/superpowers/specs/2026-12-11-agent-securite-ia-design.md:38,64`).

```sql
-- Session dédiée, connexion DIRECTE PostgreSQL (jamais via PgBouncer en mode transaction)
SET lock_timeout = '2s';          -- session uniquement, pas postgresql.conf global

-- Idempotence via information_schema
SELECT column_name FROM information_schema.columns
 WHERE table_schema = current_schema()
   AND table_name IN ('projects','findings') AND column_name = 'owner_hash';

ALTER TABLE projects ADD COLUMN IF NOT EXISTS owner_hash VARCHAR NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS owner_hash VARCHAR NULL;

-- Index : CONCURRENTLY, HORS transaction (interdit dans une migration transactionnelle)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_projects_owner_hash
    ON projects (owner_hash) WHERE owner_hash IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_owner_hash
    ON findings (owner_hash) WHERE owner_hash IS NOT NULL;

-- Contrôle d'un index concurrent échoué (INVALID = ignoré en lecture, coûteux en écriture)
SELECT c.relname, i.indisvalid FROM pg_index i
  JOIN pg_class c ON c.oid = i.indexrelid
 WHERE c.relname IN ('idx_projects_owner_hash','idx_findings_owner_hash');
```

Notes PG :
* Colonne nullable sans `DEFAULT` → ajout métadonnée (PG 11+) : verrou `ACCESS EXCLUSIVE` très bref, avec `lock_timeout` court + retry ; pas besoin de `NOT VALID`/`VALIDATE CONSTRAINT` (aucun CHECK/FK ajouté).
* Un `CREATE INDEX CONCURRENTLY` interrompu laisse un index `INVALID` : le contrôler via `pg_index.indisvalid`, le `DROP INDEX` puis réessayer.
* Isolation Database-per-Service respectée : migrer **uniquement** la base du service Agent-Z ; ne pas croiser les schémas des autres microservices.
* Après DDL, risque de plan caché côté pool : prévoir un `RECONNECT`/recyclage des connexions applicatives.

---

## 4. Vérification post-migration

### 4.1 Pré-vol (avant toute migration, sur une copie représentative)

```sql
-- Compteurs de référence (à rejouer après migration : doivent être identiques)
SELECT (SELECT count(*) FROM projects) AS projects,
       (SELECT count(*) FROM findings) AS findings,
       (SELECT count(*) FROM recommendations) AS recommendations;

-- Orphelins FK (doivent valoir 0)
SELECT count(*) FROM findings f LEFT JOIN projects p ON p.id = f.project_id
 WHERE f.project_id IS NOT NULL AND p.id IS NULL;
SELECT count(*) FROM recommendations r LEFT JOIN findings f ON f.id = r.finding_id
 WHERE f.id IS NULL;
```

### 4.2 SQLite — commandes reproductibles (CLI `sqlite3` absent ici ⇒ Python stdlib)

```bash
cd "/home/aizen/agent securite"
python3 - <<'PY'
import sqlite3
con = sqlite3.connect("file:data/security_agent.db?mode=ro", uri=True)
for t in ("projects", "findings"):
    cols = [r[1] for r in con.execute(f"PRAGMA table_info({t})")]
    print(t, "owner_hash" in cols, cols)
    print(t, "rows=", con.execute(f"SELECT count(*) FROM {t}").fetchone()[0],
          "nulls=", con.execute(f"SELECT count(*) FROM {t} WHERE owner_hash IS NULL").fetchone()[0])
print("fk_check:", con.execute("PRAGMA foreign_key_check").fetchall())
print("integrity:", con.execute("PRAGMA integrity_check").fetchone()[0])
print("indexes:", con.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall())
con.close()
PY
```

**Critères d'acceptation :** `owner_hash` présent sur les 2 tables ; compteurs avant = après ; `nulls = rows` (aucune valeur écrite par la migration) ; `fk_check = []` ; `integrity_check = ok`.

### 4.3 PostgreSQL

```sql
SELECT table_name, column_name, data_type, is_nullable
  FROM information_schema.columns
 WHERE table_name IN ('projects','findings') AND column_name='owner_hash';

SELECT count(*) FROM projects;  SELECT count(*) FROM findings;
SELECT count(*) FROM findings WHERE owner_hash IS NULL;  -- doit égaler count(*) juste après migration
SELECT count(*) FROM findings f LEFT JOIN projects p ON p.id=f.project_id
 WHERE f.project_id IS NOT NULL AND p.id IS NULL;          -- 0
```

---

## 5. Rollback prudent

1. **Rollback applicatif d'abord** : désactiver la lecture/écriture de `owner_hash` (retour au comportement legacy admin) et laisser la colonne en place. Une colonne `NULL` supplémentaire est ignorée par l'ancien code → aucune perte, aucun `DROP` nécessaire. C'est le rollback recommandé et réversible.
2. **Ne pas automatiser `DROP COLUMN`** (même si SQLite ≥ 3.35 le supporte) : il échoue si la colonne est indexée, référencée par une FK/vue/trigger ; et sur PG il prend un verrou `ACCESS EXCLUSIVE`. Toute suppression physique est un **Niveau 3** : autorisation explicite + fenêtre de maintenance.
3. **Sauvegarde avant toute manipulation destructive** :
   ```bash
   cd "/home/aizen/agent securite"
   python3 - <<'PY'
   import sqlite3
   c = sqlite3.connect("file:data/security_agent.db?mode=ro", uri=True)
   c.execute("VACUUM INTO 'data/security_agent.db.bak-20261212'")  # copie cohérente, sans arrêt des writers
   c.close()
   PY
   ```
4. **Dernier recours uniquement** (sur copie d'abord) : reconstruction de table (`CREATE TABLE ..._new` sans `owner_hash` → `INSERT ... SELECT` explicite des colonnes → échange) avec `foreign_keys=OFF` pendant l'opération, recréation des indexes, puis rejeu intégral de §4. Attention SQLite : le `RENAME TABLE` peut réécrire les références FK de `findings`/`recommendations` (`store.py:31,45`) → rejouer `PRAGMA foreign_key_check` et comparer `sqlite_master` avant/après.

---

## 6. Risques et recommandations

| # | Risque | Recommandation |
|---|---|---|
| R1 | **Base de test vide (0 ligne)** : les vérifications actuelles ne prouvent pas la compatibilité avec des données réelles. | jouer la migration sur une **copie** de la base de production contenant des lignes, incluant des `project_id`/`finding_id` orphelins et des `NULL` ; refuser la mise en production si un compteur diffère. |
| R2 | `create_all()` ne modifie **jamais** une table existante (`store.py:64`). Une migration DDL séparée est obligatoire ; sans elle, le ORM mappant `owner_hash` lève `no such column`. | exécuter `ensure_owner_hash_columns()` au démarrage, **avant** de servir des requêtes ; ordre `create_all()` → garde-fou. |
| R3 | Fenêtre d'incohérence schéma/ORM si le code déployé lit `owner_hash` avant l'ALTER. | expand/contract : (a) DDL nullable, (b) déployer code avec double lecture, (c) bascule des lectures, (d) contract en release séparée. |
| R4 | Un `DEFAULT` ou un backfill `UPDATE` attribuerait le legacy à un locataire et casserait le contrat admin. |aucun `DEFAULT`, aucun `UPDATE` dans la migration ; backfill éventuel = migration distincte, autorisée, avec sauvegarde. |
| R5 | Index sur une colonne majoritairement `NULL` = coût d'écriture sans bénéfice pour les requêtes admin (`IS NULL`). | index **partiel** `WHERE owner_hash IS NOT NULL` (SQLite ≥ 3.8, PG) pour les filtres locataires ; ne pas indexer si le volume reste faible ; vérifier avec `EXPLAIN QUERY PLAN` (SQLite) / `EXPLAIN (ANALYZE, BUFFERS)` (PG), requête réelle encadrée par `BEGIN`/`ROLLBACK`. |
| R6 | `CREATE INDEX CONCURRENTLY` échoué → index `INVALID` (PG), ignoré en lecture mais coûteux en écriture. | contrôler `pg_index.indisvalid`, `DROP INDEX`, réessayer hors transaction. |
| R7 | DDL via PgBouncer `transaction` : `SET`, verrous de session, `PREPARE` incompatibles. | session dédiée, connexion directe PG, `lock_timeout` 1–3 s + retry ; recyclage des connexions après DDL. |
| R8 | Budget connexions / isolation des bases. | ne migrer que la base du service ; sommer `default_pool_size` × paires (user, base) sous `max_connections`. |
| R9 | FKs `findings.project_id` et `recommendations.finding_id` non concernées par l'ALTER, mais à ne pas casser lors d'un rollback par reconstruction. | `PRAGMA foreign_keys=ON`, `PRAGMA foreign_key_check` avant/après ; comparer `sqlite_master`. |

### Commande de contrôle d'isolation de la base de test avant tout run destructif

```bash
cd "/home/aizen/agent securite"
python3 - <<'PY'
import sqlite3, os
p = "/tmp/opencode/test_security_agent.db"   # tests/conftest.py:3
print("test_db_exists:", os.path.exists(p))
c = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
print("tables:", [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")])
c.close()
PY
```

---

## Conclusion

Migration **additive, idempotente et sans perte de données** : deux `ALTER TABLE ... ADD COLUMN owner_hash VARCHAR NULL`, zéro `UPDATE`, zéro `DROP`, FKs et compteurs inchangés. Points bloquants avant production : (1) rejeu sur une copie **non vide**, (2) ordre `create_all()` → garde-fou au démarrage, (3) rollback = retour applicatif, jamais `DROP COLUMN` automatique.
