# The policy catalog: where policy lives and how it is operated

A node reads its policy - virtual catalogs, roles, grants, issuers, mappings - from exactly one
**policy source**. Three exist; the last one enabled wins and is the exclusive source for every
resolver:

| source | enabled by | writable | enumerable | for |
| --- | --- | --- | --- | --- |
| memory | nothing (the default) | yes, in process memory | no | dev and tests; the `acl_grant_*` / `acl_define_token` stubs |
| catalog | `acl_use_db(db [, schema [, init]])` | yes, through the admin functions and `ACL ADMIN` | yes | production: tables in any ATTACHed database (spec 006) |
| function driver | `acl_use_functions('{"slot": "fn", ...}')` | no | no | a platform that serves its catalog through registered table functions (spec 008) |

`acl_status()` says which is active: `backend` (`memory` / `catalog` / `functions`),
`schema_version`, `policy_version`, `version_check_interval`, `enumerates`. Both doors refuse to serve
without a policy source ([authentication.md](authentication.md)).

## Choosing the catalog database

The supported catalog databases are:

| database | how | notes |
| --- | --- | --- |
| PostgreSQL | `postgres_scanner`, `ATTACH '…' AS store (TYPE postgres)` | several nodes; tested in CI (integration) |
| SQL Server | the mssql scanner (spec 033), `ATTACH '…' AS store (TYPE mssql)` | several nodes; tested by the integration scenarios |
| SQLite | the sqlite extension, `ATTACH 'policy.db' AS store (TYPE sqlite)` | its one schema: `acl_use_db('store', 'main', true)` - SQLite creates no schema |
| a duckdb file | `ATTACH 'policy.duckdb' AS store` | one node: a duckdb file has one writer process |

DuckLake cannot hold the policy: it has no `PRIMARY KEY`, so `acl_use_db(…, true)` stops at the first table. MySQL
is not a supported catalog database. The extension speaks **standard duckdb dialect
only** and never depends on the source: reads run on short-lived connections on the same instance,
with literal predicates the scanners push down; writes run as `BEGIN; ...; UPDATE meta; COMMIT` on a
short-lived connection, with portable `DELETE`+`INSERT` upserts.

```sql
ATTACH 'policy.duckdb' AS store;                                   -- a file
ATTACH 'dbname=aclmeta host=... user=...' AS store (TYPE postgres); -- or a scanner
SELECT acl_use_db('store');                 -- schema 'acl', must already exist
SELECT acl_use_db('store', 'security');     -- another schema name
SELECT acl_use_db('store', 'acl', true);    -- init: create the schema if it is absent
```

Two ways to get the schema there:

- **`init := true`** creates every table (`CREATE TABLE IF NOT EXISTS`, one statement each) and
  stamps the version. Re-running it on a current catalog is cheap and changes nothing. It refuses a
  catalog stamped with an older version (below) rather than replaying DDL over it.
- **By hand**: apply [`schema/acl_schema.sql`](https://github.com/hugr-lab/duckdb-acl/blob/main/schema/acl_schema.sql) with your own tooling - the
  duckdb-dialect rendering, ready to run, creating schema `acl` in the database it runs against -
  and then `acl_use_db('store', 'acl', false)`. This is how the catalog lives in a database the node
  is not allowed to create tables in, under somebody else's migration tooling and grants. Whoever
  applies it owns the grants on those tables; a node that only reads needs only `SELECT`, and admin
  writes from such a node fail with *"acl catalog: write failed: ..."*.

For another engine, translate the file (the SQL is plain; sqlglot and friends handle it). Two things a
target may need changing, both from the SQL Server experience (spec 033):

- **Key columns are indexed**, so they need a bounded type where the engine cannot index an unbounded
  one. The source file marks them `ACL_KEY_TEXT`; the extension substitutes `VARCHAR` everywhere but
  on an `mssql` catalog, where it uses the scanner's `MSSQL_VARCHAR(255)`. On SQL Server, 255
  characters is therefore a real limit on a catalog name, an object name, a role, a schema path or an
  issuer.
- `IF NOT EXISTS` on `CREATE TABLE` / `ADD COLUMN` is not universal - T-SQL guards instead.

**PostgreSQL: the indexes.** Its scanner writes a filter with `COLLATE "C"`, and only an index in that collation serves it.
`acl_use_db(…, true)` and `acl_migrate_catalog` make one per table, `<table>_c`, whatever the catalog's version. The
migration's answer says so when it could not. For a schema applied by hand, run `acl_migrate_catalog` once as the tables'
owner. Creating them locks the tables against writes, a few seconds for 18,000 objects. Without them the policy is served,
but each read of one name scans its table.

The stored boolean columns are always compared (`= true`), never asserted bare, so engines without a
boolean type work.

## The tables at a glance

Every table carries a primary key (sources without rowids need one for `DELETE`/`UPDATE`); `''`
stands in for "global" / "any" wherever NULL cannot be part of a key. `caps` columns hold a flat JSON
object of booleans (`{"select": true, "manage": true}`), extensible without a migration. From
[`schema/policy_schema.sql`](https://github.com/hugr-lab/duckdb-acl/blob/main/schema/policy_schema.sql), the source of truth:

| table | holds |
| --- | --- |
| `meta` | `schema_version` (the shape of these tables), `min_reader_version` (the oldest build that may read it, spec 094), `policy_version` (bumped on every policy write) and `config_version` (on every cluster profile write, spec 093) |
| `catalogs` | the virtual catalogs and their comments |
| `relations` | virtual tables and views: `form` (`alias` / `subquery` / `view`), physical target, view SQL, inline RLS, origin, whether the RLS was checked, the object's own type policy (`alias_types`, `enum_types`; NULL = the node's, spec 099), `query` (a principal's view as written, read under its reader's grants - spec 169) |
| `relation_types` | the source's column types an exposure policy changes, probed where the object is written: per column the exposed spelling with aliases stripped, with ENUMs as VARCHAR, and with both (spec 099) |
| `relation_columns` | an object's own projection: position, name, expression, nullability |
| `relation_write_values` | what an INSERT (`verb` 'insert') or an UPDATE ('update') of a relation sets by itself: position, column, expression (spec 172) |
| `object_columns` | the declared or derived column schema (name, type, comment, nullable) of every object, keyed by kind - what `DESCRIBE` and the listings answer with (spec 010) |
| `functions` | virtual table functions and scalars: kind, `form` (`alias` / `macro`), target, template, params |
| `schemas` | virtual schemas: path, physical path (an alias) or none, origin (an expansion), comment |
| `schema_dropped` | records dropped on purpose from an expanded schema, so a `REFRESH` does not bring them back |
| `roles` | the roles and their comments, a role's session script (`session_script`, `session_on_error`; spec 181) |
| `role_claims` | a role's default claims (`role, claim, value`) |
| `role_doors` | the doors a role may come through (`role, door`; spec 251); one row with the door `''` is a role with none, no row takes `acl_default_doors` |
| `role_catalogs` | catalog grants: `is_main`, caps, RLS, `rls_checked`, `versions`, `comment` (a column list is no longer written, spec 158) |
| `role_schemas` | schema grants: caps, whether inherited, `into` (the physical home for `create`), `virtual_only` |
| `role_object_caps` | object grants: caps, RLS, `columns` (the test: names, `*`, `* EXCLUDE (…)`), `masks`, `versions` (spec 158), `comment` |
| `function_categories` | the function categories (spec 072): name, comment, `builtin` (seeded at creation - never touched by the extension again) |
| `function_category_members` | a category's keys: `database, schema, name, kind` (`scalar` / `table`) |
| `function_grants` | per-role or every role's (`role = ''`) grants and denies on a category (key columns `''`) or on a function by name (category `''`); a deny anywhere wins |
| `resource_groups` | spec 085: a group's limits (`window_start`, `window_max`, `batch_bytes`, `max_result_rows`, `queue_priority`, `max_sessions`; NULL = the node's setting), comment and session script (spec 181) |
| `role_resource_groups` | which roles are in which groups, and the session script of that grant (spec 181) |
| `admins` | administration scopes keyed `(role, scope, vcat)` - a role holds several bundles (spec 117) - optionally per catalog; a scope this build does not know grants nothing but keeps the role privileged |
| `platform_grants` | point grants and denies on the `platform` catalog's objects (`role, object, kind, allowed`; kind `view`, `function`, `source`, or `plan_policy_set` / `sync_policy_set`; specs 117, 118.3, 239) |
| `issuers` | JWT issuers (spec 095): name, URL, the name of an `oidc_issuer` secret with its service - never a key -, and `kubernetes` (spec 225) |
| `clients` | which tokens of an issuer count and what they become: audiences, azp, requires, roles from/constant, unmapped, attributes, subject, token type, client id, flows, an `oidc_client` secret's name, implicit - never a credential |
| `role_mappings` | external value → role, scoped to a client or an issuer (`scope_kind`, `scope_name`), per source (`group` / `claim-value`) |
| `references` / `reference_columns` | declared join paths between objects and the columns each end names (spec 022) |
| `keys` | a declared primary key per object - a hint, never enforced (spec 048) |
| `column_comments` | a column's virtual comment where the object stores no column list (spec 143) |

## Schema versions and migration

The catalog says which shape it is (specs 034, 094): `meta.schema_version`, currently **29**. It also says the oldest
build that may still read it: `meta.min_reader_version`, currently **28**. A build judges the pair
where the catalog is chosen (`acl_use_db`) and again at every freshness check (below), so a catalog
migrated under a running node is noticed without a restart.

| the catalog is | the node | message |
| --- | --- | --- |
| the build's version | serves and writes | - |
| newer, and `min_reader_version` ≤ the build | **serves, never writes** (read-only) | a write: *"… is schema version 17 and this node's build writes 16 - policy is written from a node of the catalog's build …"* |
| newer, outside that window | refuses every statement (fail closed) | *"… is schema version 17, readable from build 17 on, and this build is 16 - upgrade the node"* |
| older | refuses, and says what to do | *"… is schema version 15 and this build reads 16 - migrate it first: SELECT acl_migrate_catalog('store', 'acl') on a node of this build"* |

A catalog without a stamp is not an acl schema. A stamp that is not a number is refused, and
`init := true` repairs an unreadable one.

**Migrating: `acl_migrate_catalog(db[, schema])`.** A build carries its migration steps (from v11 on)
and applies every step above the catalog's version in **one transaction**, then answers what it did:
*"… migrated from schema version 15 to 16 (readable from build 15 on)"*.
- It is idempotent: *"… is already schema version 16"*.
- It refuses a newer catalog, because a catalog only moves forward.
- It refuses a catalog older than the build's first step: migrate with an older build first.
- Like every `acl_*` function it is denied to a principal. It is the operator's or the node agent's
  step, run on the node's own connection.

**A rolling upgrade across a schema change**, for a step that keeps older builds in its window:

1. Run `acl_migrate_catalog` from one node or job of the new build. The old nodes keep serving from the
   migrated catalog, and they refuse policy writes.
2. Roll the nodes to the new build.
3. Write policy again. Every node is now of the catalog's build.

A step that cannot keep older builds reading (`min_reader` equal to its own version) turns the old
nodes off at their next freshness check. That upgrade is a switch-over, not a rolling one.

**The window is declared, never assumed.** Each step in `schema/migrations/` states
`-- min_reader: <n>` in its header. Only its author knows whether an older build that ignores what the
step adds can ever admit more. A new column that *narrows* access, read by the new build only, would
widen access on an old node that ignores it, so such a step must declare its own version. v16 only
adds the cluster profile's tables, so it keeps v15 readers, and v18 only marks a default resource group,
so it keeps v17 readers (a v17 build has no placement to widen). v19 adds the type policy and facts
(spec 099) and keeps v18 readers: a v18 build ignores them and exposes types exactly as it always
did - it has no `SET TYPES` to honour, and it refuses policy writes for the window, so during a
rolling upgrade an object set to `enums = varchar` still shows its ENUM on the old nodes until they
are rolled. v22, v23 and v29 only add what an older build ignores, so they keep older readers too. Every other step is
strict - v17 rebuilds the identity tables.

The steps are also kept as files (`schema/migrations/v<n>.sql`, duckdb dialect) for applying by hand on
another engine. The shipped steps are:

| step | spec | what it does |
| --- | --- | --- |
| `v11` | 048 | adds `nullable` to the column tables and adds `keys` |
| `v12` | 064 | adds `client_id` and `client_secret` to `issuers` |
| `v13` | - | drops the unused `schema_aliases` table |
| `v14` | 072 | adds the function categories, seeded |
| `v15` | 085 | adds the resource groups |
| `v16` | 093 | adds the cluster profile; stamps `min_reader_version` 15 |
| `v17` | 095 | rebuilds `issuers` (name, URL, secret), adds `clients`, scopes `role_mappings`; each issuer becomes the short form (an issuer named by its URL and its implicit client); keys, algs, `jwks_uri` and `client_secret` are **dropped** - an issuer that relied on them needs an `oidc_issuer` / `oidc_client` secret or reads its keys by discovery; an audience `*` no longer means "any"; a client's lists are JSON arrays (spec 196 - the policy reads no other form) |
| `v18` | 096 | adds `is_default` to `resource_groups` (the default group); keeps `min_reader_version` 17 |
| `v19` | 099 | adds `alias_types` / `enum_types` to `relations` and the `relation_types` facts (empty until an object is written or `ANALYZE`d - `acl_check_catalog` reports `types_stale` until then); keeps `min_reader_version` 18 |
| `v20` | 116 | names may hold a quoted part and compare case-insensitively; refuses case collisions; stamps `min_reader_version` 20 |
| `v21` | 117 | rebuilds `admins` keyed `(role, scope, vcat)`, adds `platform_grants`; refuses a catalog named `platform`; stamps `min_reader_version` 21 |
| `v22` | 120 | adds `created_by` / `created_roles` to `relations`, `schemas`, `functions`, `references` (who defined an object first; the roles the source gate bound for its current definition); keeps `min_reader_version` 21 |
| `v23` | 143 | adds `column_comments` (a virtual comment for an alias relation's column); keeps `min_reader_version` 21 |
| `v24` | 167 | adds `versions` to `role_catalogs` and `role_object_caps` (the versions of a time-travel table a grant admits); stamps `min_reader_version` 24 |
| `v25` | 158 | adds `masks` to `role_object_caps`; a catalog grant's column list is no longer written; stamps `min_reader_version` 25 |
| `v26` | 169 | adds `query` to `relations` (a principal's view, read under its reader's grants); stamps `min_reader_version` 26 |
| `v27` | 158 | drops `grant_columns`; stamps `min_reader_version` 27 |
| `v28` | 172 | adds `relation_write_values` (values an object computes on a write); stamps `min_reader_version` 28 |
| `v29` | 181 | adds `session_script` / `session_on_error` to `roles`, `resource_groups`, `role_resource_groups`; keeps `min_reader_version` 28 |
| `v35` | 225 | adds `kubernetes` to `issuers` (an older build reads such an issuer without the service account, so it trusts no token of it); keeps `min_reader_version` 34 |
| `v36` | 234 | adds `comment` to `role_catalogs` and `role_object_caps` (no right reads it); keeps `min_reader_version` 34 |
| `v37` | 239 | adds `policy_sets` and `policy_set_items` (the sets of files the policy is kept in, and what each wrote; no right reads them); keeps `min_reader_version` 34 |

**The platform catalog needs v21 or later** (spec 117): `admins` is keyed `(role, scope, vcat)` - a role holds
several bundles - and `platform_grants` is new. The v21 step reads the rows spec 009 wrote as bundles (`manage` →
policy + observe, a catalog-scoped `manage` → that catalog, `observe`, `passthrough` as they are) - nothing is
rewritten. It refuses while a virtual catalog (or a grant on one) is named `platform`: rename or drop it, then
migrate. It sets `min_reader_version` to 21, so a build before it, which does not know the bundles, does not serve a
v21 catalog. v22's `created_by` and `created_roles` (spec 120) come at the end of their tables and are nullable, so a
v21 build serves a v22 catalog and, inside the window, never writes it; objects defined before v22 stay NULL.

The contract behind this is in `schema/migrations/README.md`:
- `acl_schema.sql` always creates the current version complete, and a migrated catalog must be
  identical to a fresh one.
- `make schema` renders `schema/policy_schema.sql` into the C++ header (with the steps embedded) and
  into `schema/acl_schema.sql`.
- `make schema-check` builds a catalog from the schema `origin/main` ships, applies every step above
  it, and diffs every `acl` table's column shape against a fresh catalog.

## Staleness: `policy_version` and `acl_version_check_interval`

Every admin write - an `ACL ADMIN` statement, an `acl_*` admin function - runs in one transaction that
ends with `UPDATE meta SET value = value + 1 WHERE key = 'policy_version'`. Each node keeps result
caches (resolved objects and functions, gate verdicts, role claims, issuers, admin rights) keyed by
that version and the principal's sorted role set, and re-reads the version at most once per
`acl_version_check_interval` milliseconds (GLOBAL, default `1000`; `0` = check on every batch). A
changed version clears what it changed (below); the node that wrote forces a re-read on its own next
resolve. So a policy change is visible on the writing node immediately and on every other node within
the interval - nothing needs restarting.

**When the store does not answer** (spec 272) a node goes on with the rights it holds for `acl_policy_max_staleness`
seconds after the store's last answer (GLOBAL, default `60`; `0` = not at all). Past that every statement of a principal
is refused with the store's error until it answers again. So a revoke that a node cannot read is without effect there for
that long at most. A node that wrote the policy itself waits for its own version, and a schema outside the build's window
refuses at once. With `acl_policy_notices` a node asks only when it is told of a write, and the bound counts from there.

**What a version changed** (spec 213). A principal's own DDL - dbt creating, renaming and dropping its models - does
not clear everything:

- **A write that wrote nothing is no version.** A principal's `RENAME` of a table under a live schema alias has no
  record to move, so the version stays and no node clears anything.
- **A record writes what it changed.** The record of a principal's view, a created object in an expanded schema, its
  rename, its drop (one that takes no grant with it) writes a row to `policy_changes` naming the object, in the same
  transaction as its version.
- **A node clears only that object.** A node that adopts versions whose rows all name objects clears only what those
  names shaped: the objects' resolutions (a "not found" for the name included), their chunks and descriptions, the
  names index and the listings. A role's grants, rights, claims and session scripts stay.
- **Anything else clears everything, as before.** A version with no row is anything else: a grant, a role, a catalog,
  an operator's edit, a gap, more than 1000 versions at once.
- **A listing never fails because the version moved while it was built.** It lists at the version the node holds when
  it runs.
- **A platform can tell its nodes instead of polling.** acl gives the platform a hook (`NodeTraits::policy_written`, the
  version only) and a call (`PolicyStore::PolicyNotice`). With `acl_policy_notices` (GLOBAL, default `false`) a node
  never polls. It reads the store only when told of a newer version, after its own write, or when a read found the
  store ahead. It waits until the writes pause for `acl_policy_settle` (500 ms), but never longer than
  `acl_version_check_interval` after the first, so a series applies together, up to 1000 versions targeted. Without notices a node checks every interval, as before.

### The cache of the policy

What a node read of the policy - roles' grants, objects, names, listings - stays in memory, so a statement's rights are
checked without asking the store (spec 249).

- **It has a limit of its own**: `acl_policy_cache_limit`, a size or a percentage of `memory_limit`, `256MB` by default.
  Over it the least recently used entries go. The memory is counted in `duckdb_memory()`'s `OBJECT_CACHE` row.
- **A change drops only what it changed**, and loads nothing. A statement that needs a dropped entry reads it again.
- **What it takes**: over 18,000 objects, 1.5 MB for the catalog's names, shared by all roles, about 11 KB a role and 2 KB
  a table a role reads. Wide tables and masks take more. `acl.policy.cache_evictions` that keeps growing says the limit
  is too small.
- **When memory is short**, a read of the policy waits for it up to `acl_policy_memory_wait` instead of refusing the
  statement.
- **Metadata listings are kept prepared**: `information_schema`, `duckdb_tables()` and the like run on connections of the
  node's own, up to `acl_listing_connections` (8) kept between statements. A client inside a transaction has its listing
  planned in its own statement, a few tens of milliseconds more, so it sees what it created there.

The parsed templates are entries of duckdb's object cache, which the pool evicts when it needs room.

The resolver reads the policy the same way (spec 203): a role's grants, the names of the relations and functions with
the live schema aliases, and each object it resolves are read once per version, the first time a statement needs them,
and a principal's roles are answered from them - a role that never reaches the node is never read, and a new combination
of roles seen before costs no query. Each is read in one transaction with `policy_version` and used only at the version
the node adopted, so no answer combines two versions. An edit made with your own SQL into these tables must bump
`policy_version` in the same transaction, as every writer does (and `acl_migrate_catalog`): an edit that does not is
read piecemeal - what a node read before it stays, what it reads first after it is new - until the version moves. A
capability on the MAIN grant (`temp`, `explain`, `secrets`, `ingest`) is judged at the adopted version too: one revoked
on another node is refused once this node adopts the write.

The version is the policy's, not the sources': what is read from a source or the node - an object's comments and tags
for the Arrow schema, a role set's callable functions (an extension loaded adds some) - is read again once older than
`acl_policy_cache_ttl` (GLOBAL, seconds, default `300`; `0` = the version alone bounds it). Any entry nobody read for
that long is dropped, at most once a minute, so a node keeps what its statements use now. A read's columns, masks and
column tests are never cached: they are part of the statement, applied to the source's columns as duckdb binds it.

A `policy_version` source that answers other than one row is
refused (*"acl catalog: the policy_version source returned N rows, expected 1"*).

Rights are resolved per statement against the store; only identity is cached in a session handle
([authentication.md](authentication.md)), so a revoked grant bites at the next statement.

## The function-driver source

For a platform whose catalog lives behind C-API table functions (spec 008) - which never receive filter
pushdown, so a table-shaped source would materialise everything on each miss - the callback arguments
*are* the pushdown:

```sql
SELECT acl_use_functions('{
  "policy_version":   "my_policy_version",
  "role_catalogs":    "my_role_catalogs",
  "relations":        "my_relations",
  "relation_columns": "my_relation_columns",
  "schema_aliases":   "my_schema_aliases",
  "functions":        "my_functions",
  "object_caps":      "my_object_caps",      -- optional
  "function_categories":       "my_function_categories",  -- optional, the three together (spec 072)
  "function_category_members": "my_function_members",
  "function_grants":           "my_function_grants",
  "role_claims":      "my_role_claims",      -- optional
  "issuers":          "my_issuers",          -- optional, spec 095
  "clients":          "my_clients",          -- optional, spec 095
  "role_mappings":    "my_role_mappings",    -- optional
  "admin_scopes":     "my_admin_scopes"      -- optional
}');
```

The map is explicit - no autodetection. Enabling fails closed: the six core slots are required
(*"acl_use_functions: required slot "role_catalogs" is missing"*), every named function must exist
in `duckdb_functions()` (*"slot "x" names an unknown function "y""*), and the `policy_version`
callback is probed before the switch. The contract, positional (extra columns are ignored; list
arguments arrive as `VARCHAR[]` literals):

| slot | called as | must return |
| --- | --- | --- |
| `policy_version` | `()` | one row: `(version BIGINT)` |
| `role_catalogs` | `(roles)` | `(role, vcat, is_main, caps)` |
| `relations` | `(catalogs, names)` | `(vcat, vname, form, phys, view_sql, rls)` |
| `relation_columns` | `(catalogs, names)` | `(vcat, vname, pos, name, expr)` |
| `schema_aliases` | `(catalogs)` | `(vcat, alias_path, phys_path)` |
| `functions` | `(catalogs, names)` | `(vcat, vname, kind, form, target, template)` |
| `object_caps` | `(roles, catalogs, names)` | `(role, vcat, vname, caps)`; absent = catalog-default caps only |
| `function_categories` | `()` | `(category, comment, builtin)` - spec 072: the three category slots are declared together or not at all; absent = the shipped categories decide |
| `function_category_members` | `()` | `(category, database, schema, name, kind)` |
| `function_grants` | `()` | `(role, category, database, schema, name, kind, allowed)`, `''` role = every role |
| `role_claims` | `(roles)` | `(role, claim, value)`; absent = no role-default claims |
| `issuers` | `()` | `(name, url, secret_service, secret[, kubernetes])`; `kubernetes` a BOOLEAN, absent = false (spec 225); no slot = no JWT issuers (spec 095) |
| `clients` | `()` | the `clients` table's columns in order (`name, issuer, audiences, azp, requires, roles_from, roles_constant, unmapped, attributes, subject, token_type, client_id, flows, secret_service, secret, implicit`; lists as JSON arrays); absent = no clients, so no token verifies |
| `role_mappings` | `()` | `(scope_kind, scope_name, source, external_value, role)`; absent = no mappings - an unmapped value counts as a role (for a client with `UNMAPPED AS ROLE`) iff `role_catalogs([value])` grants it something |
| `admin_scopes` | `(roles)` | `(role, scope, vcat)`; absent = no global admin scopes |

What the driver does *not* have: a schema level (no schema grants, no `create`/`drop` homes), any
write path (*"acl catalog: the function-driver policy source is read-only"* on every admin write),
and enumeration - the introspection listings refuse (*"this policy source does not expose
enumeration ..."*), `acl_status()` reports `enumerates = false` with no versions, and the doors'
auth discovery lists what the `issuers` and `clients` slots answer (nothing without them).
Staleness and caches are the catalog's (`acl_version_check_interval` applies to the
`policy_version` callback). `test/sql/acl_functions_driver.test` mocks the whole contract with
`CREATE MACRO ... AS TABLE` over `VALUES`, which is the quickest way to see the shapes in use.

## Introspection for operators

One table function per listing, readable in the native context (every `acl_*` name is denied inside
a principal's query - *"table function "acl_issuers" is not allowed"*): `acl_catalogs()`,
`acl_schemas()`, `acl_relations()`, `acl_relation_columns()`, `acl_object_columns()`,
`acl_functions()`, `acl_references()`, `acl_reference_columns()`, `acl_roles()`, `acl_role_claims()`,
`acl_grants()` (from `role_catalogs`), `acl_schema_grants()` (from `role_schemas`),
`acl_object_grants()` (from `role_object_caps`), `acl_admins()`,
`acl_issuers()`, `acl_clients()`, `acl_role_mappings()`, `acl_function_categories()`, `acl_function_category_members()`,
`acl_function_grants()`, and `acl_status()` - plus `acl_function_status([role])`, which joins the
node's own `duckdb_functions()` with the categories (spec 072): every function with its categories
and status (`never` / `categorized` / `uncategorized`), and with a role, whether it may call it and
what decided. The three category listings answer in every mode, the seed included.

The column names and types come from the storage at bind, so a listing cannot drift from the tables;
the rows are read per execution, so a prepared statement shows the policy as it is now. No key and no
credential is in them to begin with: an issuer's keys and a client's secret live in the secrets
service (spec 095), and the listings show the secret's name. Without a source the listings refuse rather than answer nothing -
*"no policy source is active, so there is nothing to list - run acl_use_db() or acl_use_functions()
first"* - because on an admin surface silence reads as "nothing is configured"; `acl_status()` always
answers.

The session and node surfaces are separate and live in memory, not in the catalog: `acl_sessions()`,
`acl_session_count()`, `acl_session_kill(id)`, `acl_session_sweep()`, and the graceful stop
`acl_drain()` / `acl_drain_status()` / `acl_resume()` (spec 066).

## Backing up and moving a catalog

The catalog is ordinary tables in the database you chose, so its backup is that database's backup -
a duckdb file is copied or `EXPORT DATABASE`d, PostgreSQL is dumped. Keep the two `meta` rows: a
restored schema without `schema_version` is refused as not an acl schema, and `policy_version` is what
every node's cache is keyed on (a restore that *lowers* it still changes it, which clears the caches
- any change does). [`BACKUP POLICY`](management-sql.md#backing-up-and-restoring-a-policy) writes the policy as lines of
JSON instead, for another database of another kind.

To move a catalog, attach it under its new home and point the node at it with init disabled:
`acl_use_db('newstore', 'acl', false)`. The version check applies as on any open. The schema name is
whatever it was created as; `acl_schema.sql` renders `acl` and an operator wanting another name edits
the applied copy.

What is **not** in the catalog, and does not travel with it: sessions (per node, in memory), the
discovery/JWKS document cache and the doors' OIDC endpoint cache (per node / per process), the
issuers' and clients' secrets (the secrets service's), the settings (`SET GLOBAL` per node -
`acl_version_check_interval`, `acl_jwt_clock_skew`, the JWKS and session settings), and everything the
memory-mode stubs hold (`acl_define_token`, an issuer defined before `acl_use_db`).

## Several nodes on one catalog

Nodes are identical and share nothing but the catalog:

- Every node reads the same tables and polls `policy_version` on its own interval, so a write from
  any node - or from your own tooling, as long as it bumps `policy_version` - reaches the fleet within
  `acl_version_check_interval`.
- Sessions are per node: a client's session exists only on the node that opened it, so a front that
  routes must keep a client on one node (the Flight door's session cookie, quack's per-connection
  binding). There is no shared session backend, by decision. A Flight session whose node goes away moves:
  its `USE` and settings ride a cookie, and what cannot move errors once (spec 135, see
  [deployment](deployment.md#a-session-moves-to-another-node)).
- Issuer keys are re-read per node (`acl_jwks_refresh_interval`), so an IdP rotation reaches each
  node independently; a `kid` a node has not seen triggers its own re-read. A secret's change reaches
  each node at its next read through the service's cache, with no policy write.
- Settings are per node; set them identically, or accept that a node with `every_use` and another
  with `connect` judge the same session differently.
- A read-only replica of the catalog database serves a node that never writes; administration goes
  to a node attached to the primary.
- Two nodes writing at once are ordered by the version row: each write is one transaction that takes it first (its
  bump), so a write from another node waits for it, then reads what it committed (spec 219). Under PostgreSQL's
  REPEATABLE READ - postgres_scanner's default - the one that waited is refused once; nothing of it ran yet, so it is
  tried again, for up to `acl_policy_write_wait` (30 seconds) from the first conflict; the node's other policy writes
  wait with it. A write the store still refuses is counted (`acl.policy.write_failures`) and audited
  (`policy` event `write_failed`, its stage and the error's class). A long write - probes before it is written -
  holds the others meanwhile.

### What a write makes the other nodes drop

A node drops only what a version changed when the version's change log says so (specs 213, 220): a principal's DDL
record names its object; a management write names the catalog, the objects, the roles or the functions it touched - a
table's or view's create, alter, key, comment, ANALYZE and drop; a catalog's create and drop; a schema's (anything in
its catalog); catalog, schema and object grants and their revokes; a role's creation, claims, comment, bundles, point
grants, scripts, group bindings and drop; a virtual function's writes; function grants and categories. A role's change
is read again only by the role sets holding that role, an object's only where its name can answer. What still clears
every node's caches: mappings, issuers and clients, native users, a resource group's own rows and script, catalog
comments, references. Raw SQL into the policy tables must bump `policy_version` itself (a version with no change row:
every cache).

### The change log's size

`policy_changes` (spec 213) holds what each version changed. A node reads it only for the versions it has not
adopted, at most 1000 behind: a node further behind clears everything instead. So rows older than that are never
read.

- `acl_policy_changes_kept` (GLOBAL, default `1024`): a policy write deletes the rows more than that many versions
  behind its own, in its own transaction.
- `0`: the writer never deletes. Pruning is the platform's call, when it is ready or on a schedule:
  `SELECT acl_prune_policy_changes([keep])` on a node, or `platform.prune_policy_changes([keep])` for a principal with
  the `cluster` bundle (the orchestrator) or `passthrough`. It deletes the rows more than `keep` versions behind (default
  `1000`) and answers how many went. It changes no version, so no node clears anything.

### The attached sources' own metadata caches

acl's caches follow the policy. The objects a policy names also live in the sources a node attaches, and each source
extension keeps its own cache of that database's schemas, tables and columns. A DDL a node runs through the extension
(a principal's `CREATE TABLE` under a live schema alias, dbt's models) updates that node's cache only. Every other node
keeps its own cache of that source until it expires or is cleared, and until then a table made elsewhere is "not found"
there and a dropped one still listed.

| source extension | its cache | what to set |
| --- | --- | --- |
| mssql (SQL Server) | `mssql_catalog_cache_ttl` (GLOBAL, seconds) - default `0` means **never expires** (manual refresh only) | set a TTL on every node, e.g. `60`; or clear: `mssql_invalidate_cache('db'[, 'schema'[, 'table']])` marks one table, one schema or all stale, `mssql_refresh_cache('db')` reloads all now. `mssql_statistics_cache_ttl_seconds` bounds the row-count statistics; `mssql_exec_invalidate_cache` (default `false`) is the node's own `mssql_exec()` DDL only |
| postgres_scanner (PostgreSQL) | kept until cleared, per attachment (every schema at once) | nothing - acl clears the attachment on the other nodes (below). **Do not turn on `pg_staleness_query_enabled`** (registered `false`): with it, every lookup of a loaded schema first queries `pg_class` (oid, name, `xmin`) - a round trip, under every statement - and reloads the whole schema when the answer moved, which autovacuum and ANALYZE do too (they rewrite a table's `pg_class` row). A policy catalog on PostgreSQL is such a schema: its tables change with every policy write, and a load measured a read's p95 at 63 s with the check on, 47 ms without. Without the check a table made elsewhere is found when named but missing from listings, and an altered one keeps its old columns, until the reset. `postgres_query('<db>', 'SELECT 1', clear_catalog_cache := true)` clears one attachment; `CALL postgres_clear_cache()` clears every PostgreSQL attachment, the policy store's included |
| mysql_scanner (MySQL) | no TTL: kept until cleared | `CALL mysql_clear_cache()` (every MySQL attachment) |
| sqlite (SQLite) | per transaction | nothing: the next transaction sees another process's tables |
| ducklake (DuckLake) | per snapshot | nothing: each transaction reads the latest snapshot |

**On a PostgreSQL source, describe tables and views with their columns** in the virtual catalog:

```sql
ACL ADMIN CREATE VIRTUAL TABLE sales.orders AS pg.public.orders COLUMNS (id, tenant);
ACL ADMIN CREATE VIRTUAL VIEW sales.tenants (tenant VARCHAR) AS SELECT DISTINCT tenant FROM pg.public.orders;
```

- The table then has `id` and `tenant` for a principal, and nothing else: a column added to the source stays invisible
  until it is declared.
- After a change of the source made outside acl, declare the new columns and run `REFRESH SOURCE` (below). A declared
  column the source dropped refuses the object's reads until the list is changed.
- A column name that is not there is refused at the node and never reaches the source. For a principal's statement it
  leaves the caches as they are (spec 237). For the operator's own and `ACL NATIVE`, postgres_scanner clears every
  PostgreSQL attachment of the node and reads the schema again.

Set them where the nodes' settings are set: on the hugr platform, by the resource group's script or profile, so every
node of a group has the same. For example, `CLUSTER SET mssql_catalog_cache_ttl = 60 IN GROUP g`.

**acl resets them on the other nodes** (spec 214), so a TTL is only the safety net:

- **After a principal's DDL.** A principal's `CREATE TABLE`, `DROP TABLE` or `ALTER TABLE … RENAME` in a source (dbt's
  models under a live alias) writes a `source` row to the policy's change log, at the client's `COMMIT` when inside a
  transaction. Every other node that applies that version resets the attached catalog's cache for the table. The node
  the DDL ran on skips it: its extension reset as the DDL passed.
- **After a change outside acl** (an ETL tool, a migration, an `ACL NATIVE` DDL), refresh the source yourself. Every
  node resets it, this one too:
  - `REFRESH SOURCE <database>[.<schema>[.<table>]]` (spec 218), or `SELECT acl_refresh_source('<database>'[,
    '<schema>'[, '<table>']])`, on a node;
  - `platform.refresh_source(…)` for the `cluster` bundle (the orchestrator);
  - for a principal, `SELECT refresh_source('<catalog>[.<schema>[.<table>]]')` by its virtual name, once it is
    granted the function by name (`ACL ADMIN GRANT FUNCTION refresh_source TO ROLE etl`). It refreshes what the name
    stands on and what the principal may read, and answers how many sources, never which. It is written once per
    execution, after the statement - however many rows call it, never by a plain `EXPLAIN` - and it is no part of a
    view or a column's definition.
- **What runs.** Each level (`TABLE`, `SCHEMA`, `SOURCE`) has an SQL script per attached physical catalog. The
  defaults come from the catalog's extension:
  - mssql: `mssql_invalidate_cache(…)` at each level;
  - PostgreSQL: that attachment cleared at every level, `postgres_query(${database}, 'SELECT 1', clear_catalog_cache
    := true)` (spec 216) - the extension has nothing finer, and never `postgres_clear_cache()`, which would clear the
    policy store's attachment too; one batch clears an attachment once;
  - MySQL: `mysql_clear_cache()`;
  - the others: nothing.

  A catalog's own script replaces a default: `ALTER SOURCE <database> SET CACHE RESET TABLE | SCHEMA | SOURCE
  '<sql>'` (`''` = nothing at that level), `ALTER SOURCE <database> DROP CACHE RESET [<level>]` (spec 218; functions
  `acl_set_source_cache_reset('<database>', '<level>', '<sql>')`, `acl_drop_source_cache_reset('<database>'[,
  '<level>'])`). The
  `policy` bundle's own: a script runs as the node. `${database}`, `${schema}` and `${table}` in it are replaced by
  SQL string literals. `platform.source_cache_resets` lists what runs, per catalog and level: the catalog's own
  script or the extension's default, for the answering node's attached catalogs (platform-catalog.md).
- **Only an attached catalog is reset.** A lazy source not yet woken, one outside the node's group's source set, or
  one the node does not attach has no cache to reset. Many tables of one schema in one batch become one reset of the
  schema, many schemas one reset of the source.
- **A node too far behind** - past the change log's pruning (`acl_policy_changes_kept`) - cannot know what changed, so
  it resets every attached source.
- **A failed script** counts in `acl.source.cache_resets{database, level, outcome}` and is audited by its class, and
  never fails a statement.
