---
paths:
  - "src/acl_policy.cpp"
  - "src/acl_policy_catalog.cpp"
  - "src/acl_catalog_admin.cpp"
  - "src/acl_catalog_validation.cpp"
  - "src/acl_catalog_maintenance.cpp"
  - "src/acl_admin_functions.cpp"
  - "src/acl_schema_sql.hpp"
  - "src/include/acl_policy.hpp"
  - "src/include/acl_policy_catalog.hpp"
  - "src/include/acl_maintenance.hpp"
  - "src/acl_policy_load.cpp"
  - "src/include/acl_policy_load.hpp"
  - "src/include/acl_name_path.hpp"
  - "src/include/acl_admin_functions.hpp"
  - "schema/**"
  - "scripts/gen_schema.py"
  - "scripts/check_schema.sh"
  - "test/sql/**/acl_ddl_records.test"
  - "test/sql/**/acl_record_rollback.test"
  - "test/sql/**/acl_quoted_names*.test"
  - "test/sql/**/acl_one_expression.test"
  - "test/sql/**/acl_parallel_writes.test"
  - "test/sql/**/acl_catalog*.test"
  - "test/sql/**/acl_schema_*.test"
  - "test/sql/**/acl_references.test"
  - "test/sql/**/acl_two_part_phys.test"
  - "test/sql/**/acl_virtual_*.test"
  - "test/sql/**/acl_functions_driver.test"
  - "test/sql/**/acl_maintenance_forms.test"
  - "test/cpp/test_acl_name_path.cpp"
  - "test/cpp/test_acl_schema_steps.cpp"
  - "test/cpp/test_acl_ddl_records.cpp"
  - "test/sql/**/acl_drop*.test"
  - "test/sql/**/acl_validation_completeness.test"
  - "test/sql/**/acl_declared_shape.test"
---

# The policy store: the catalog backend, its writers, schema, names and records

The policy catalog as storage: `PolicyStore` / `CatalogBackend`, the catalog model and its admin functions, references,
maintenance (check / repair), the schema window and migrations, canonical name keys, a principal's DDL records and their
rollback, write locking.

Two layers (spec 006). **Catalog model**: `acl_use_db(name[,schema[,init]])` switches the store to a policy catalog in
any ATTACHed database (standard duckdb dialect only, source agnostic); `acl_create_catalog`,
`acl_add_relation/_view/_schema_alias/_table_function[_alias]/_scalar[_alias]`, `acl_grant_catalog(role, vcat,
caps_json, is_main)`, `acl_revoke_catalog`, `acl_drop_relation`. Settings `acl_version_check_interval` (policy
staleness) and `acl_jwt_clock_skew` (JWT exp/nbf).

**Spec 008**: `acl_use_functions('{"slot": "fn", ...}')` — the function-driver policy source (registered table-function
callbacks, explicit slot map, read-only); and management SQL — `ACL ADMIN CREATE VIRTUAL CATALOG / CREATE ROLE / CREATE
ISSUER / ADD TABLE|VIEW|SCHEMA|... / GRANT CATALOG ... TO ROLE ... / MAP GROUP ... / DROP RELATION` — compiled (no
parse-time side effects) into the admin functions; anything else after `ACL ADMIN` stays native passthrough. **Legacy
stubs / wrappers**: `acl_define_token` (memory-only), `acl_define_role`, `acl_grant_table`, `acl_grant_view`,
`acl_grant_table_function[,_alias]`, `acl_grant_scalar[,_alias]`, `acl_deny_function`, `acl_allow_function` — without a
catalog they fill the in-memory store; with one they write the same content into the implicit virtual catalog `default`
(the last two are now wrappers over spec 072's grants by name to every role, for both kinds).

**Spec 022**: references — declared join paths between objects: `acl_add_reference(vcat, name, from, to, pairs, expr,
cardinality, optional, join_method, comment[, mode])` / `acl_drop_reference`, or `ACL ADMIN CREATE VIRTUAL REFERENCE
c.name FROM a TO [FUNCTION] b ON (col = col) | ON EXPRESSION '<sql>' [CARDINALITY …] [OPTIONAL] [JOIN asof] [COMMENT
'…']`. An end may be a table, a view or a table function; for a function the parenthesis after its name is the argument
substitution (`TO FUNCTION f(param => col)`, checked against the declared signature) and `ON` is the join condition on
its result — either may stand alone. A hint an agent reads, never enforced and granting nothing; visible only when both
ends and every column it names are. A principal reads its own through `acl_references([object])`, substituted before the
function gate.

**Spec 039 — catalog maintenance**: the source drifts and nothing on the query path may look (spec 065), so
`acl_check_catalog([vcat])` / `ACL ADMIN CHECK VIRTUAL CATALOG c` (a table function, the operator's, catalog-scoped
under a role's `manage`) probes every stored fact against the source off the query path and answers one row per finding
— `source_missing`, `column_missing`, `definition_broken`, `schema_stale`, `rls_broken/unchecked`,
`grant_column_missing`, `mask_broken`, `schema_missing`, `expansion_stale`, `reference_dangling` — each with the repair
statement to paste. `acl_repair_relation(vcat, vname, action[, spec])` / `REPAIR VIRTUAL TABLE c.n REMAP (…) | DROP
MISSING COLUMNS [AND MASKS]` mends a declared list: `remap` probes each new expression to bind first; `drop_missing`
refuses while an object grant masks a name it would drop (never a silent loss of protection, spec 038); `AND MASKS`
removes those mask items by name and counts them; a catalog grant's mask is never touched (it protects the column
elsewhere; the object's reads refuse per 038 and the check says `mask_broken`). The tables listings mark a broken
declared-list object in its comment (`acl: broken - declared column(s) … no longer exist in the source`) by a join,
never a probe; the columns surface keeps the contract as written. A role whose grant masks the vanished column keeps its
rows (the mask never reads it). `MgmtCallName` knows the one compiled form that is a table function in FROM.

**Spec 094 — the schema window**: a catalog carries `schema_version` and `min_reader_version` (the oldest build that may
read it, declared per step as `-- min_reader: <n>` in schema/migrations and checked by `make schema`). A build judges
the pair at open, at init and at every freshness check (`JudgeSchema`): its own version serves + writes; newer inside
the window serves and NEVER writes (`compat_read_only`, and `Write`/`WriteWithReads` re-check `schema_version` inside
the transaction); newer outside it, or older, is refused (fail closed; older says `acl_migrate_catalog`). The steps are
embedded (`ACL_SCHEMA_STEPS`) and `acl_migrate_catalog(db[, schema])` applies them in one transaction - never
automatically. `acl_catalog_schema()` reports build/catalog/window/mode.

**Spec 116 — quoted names**: a virtual catalog, schema, object, function - and its physical name - may be named the way
SQL allows (case, spaces, `.`/`"` in a part). **Every vcat / vname / path / phys string in C++ is a canonical key**
(`NamePath`, header-only `acl_name_path.hpp`): parts joined by `.`, a part quoted only when it holds `.` or `"` (the
inverse of `QualifiedName::ParseComponents`; an empty part is refused). Concatenating keys with `.` is a key; a RAW part
joins with `NamePath::ChildKey`; never split a key on `.` (use `SplitHeadKey` / `SplitLeaf` / `KeyToQualified`, and in
SQL `KeyEqSql`, `KeyPrefixSql`, `KeyLeafSql`, `KeyParentSql`, `KeyPartsSql`, ...). A physical key becomes SQL by
`KeyToSql`; an operator-facing name by `ToGrammar` (`ToSql` quotes keywords). Names compare case-insensitively at read
with ONE fold - ASCII, as duckdb (`KeyFoldSql` = translate A-Z, never SQL `lower()`; `Ä` / `ä` are two names); a lookup
whose winning reading names two objects is refused as ambiguous, never merged; an alias tail is cut by parts; the audit
notes a resolved object by its canonical name; every write first takes the stored spelling (`PolicyStore::SpellCatalog`
/ `SpellName` / `SpellReference` at each admin-function name argument, read by `KeyArg` / `CatalogArg`), and a NEW name
differing only by case from any stored name of its catalog is refused - so joins between policy tables stay exact.
Grammar: `Ident` / `Path` (a `"…"` is ONE identifier), `PathName` (`'…'` = the legacy whole path), `NameValue` for
issuers/clients/groups/secrets. Roles/groups compare exactly, issuers/clients in any case (spec 152). Listings compute
in key space and show names unquoted at the end (`named(...)`; a one-part schema holding a dot shows as its key `"a.b"`,
`NamePath::Display` / `FromDisplay`). Schema v20, `min_reader` 20; the step refuses case collisions and unreadable keys.
Tests: `test_acl_name_path.cpp`, `acl_quoted_names.test` (memory mode: resolution only - the memory store lists
nothing), `acl_quoted_names_driver.test`.

**Spec 137 — a relation's physical name is stored whole**: the listings join an object to its source by three parts, so
a two-part `phys` (`pg.orders`) was read but never listed. `PolicyStore::SpellRelationPhysical` (the relation writers:
add / register / grant_table / alter `phys`, after an IF NOT EXISTS skip; a schema alias's `<db>.<schema>` keeps
SpellPhysical; the memory store keeps names as written) expands it by `PhysicalObjectReadings` (acl_platform.hpp, a
fresh connection): `a` an attached database (not system/temp) - the entry duckdb's own `Catalog::GetEntry(catalog, no
schema)` finds, by its catalog/schema/name (MySQL `acltest`, not `main`), else the default schema's real name; `a` also
a schema of the default database = refused as ambiguous; `a` only such a schema = KEPT AS WRITTEN (the default database
is one node's; a shared policy must not carry it). The source gate: a definition's two-part name via `SourceGranted(db,
…)` as stored; a BODY's name with `as_written` = the plain check (names inside a physical view bind in the view's
catalog) AND the attached database's reading; ambiguous = `ThrowAmbiguousPhysical` (names neither reading), a lookup
that threw = refused. Stored rows are never rewritten: `acl_check_catalog`'s `phys_incomplete` gives the `SET PHYS`
repair.

**Spec 148 — a policy expression is one expression**: an RLS, a mask, a computed column, a REMAP item, a scalar template
and a reference's join expression must be exactly one expression - `OneExpression` (acl_catalog_validation.cpp, the real
parser only: `SELECT <text>` = one item, no alias, no clause; and `SELECT <text> AS __acl_a, 1 AS __acl_b FROM __acl_t
WHERE true` keeps that structure with the same first item - an open comment, a parenthesis, a tail break it; unparseable
refused). Refused where written (`RequireOneExpression` in `RequirePolicyFreeExpressions` and the template / reference
writers), and never spliced by a probe (`ItemBinds`, `ProjectionSchema`, `PredicateError` judge first - a stored row is
the check's `mask_broken` / `rls_broken` with the reason). The gates judged `ParseExpressionList`'s select list, which
drops a FROM written after a mask. Test `acl_one_expression.test`.

**Spec 151 — a DDL's record answers nothing** (since spec 200 stage 3 a DDL's record is no statement: it rides on the
decision's note and is written at the statement's end - `StatementEnd` in a client's transaction, `TransactionCommit`
after an autocommit, `RunRecordCall`; the DDL answers as duckdb does; a view / VIRTUAL ONLY stays its record alone, the
statement below): the record the rewriter appends after a principal's DDL / USE (`acl_register_created|existing|view`,
`acl_rename_relation`, `acl_drop_relation`, `acl_session_use`) is `PRAGMA <record>(…)`, a statement of its own after the
DDL (`AclRecord`; `RunRecord` in acl_admin_functions.cpp binds the SYSTEM catalog's scalar of that name; a false
answer - a USE for a session gone - is an error). It answers `Success`, no row. quack's collector skips it
(`AclQuackRecordStatement`, a sync.py hunk), so `CREATE …; SELECT …` answers the SELECT. `EXPLAIN` of a statement with a
record is refused (it ran the record: `EXPLAIN CREATE VIEW` made the view); `CREATE TABLE IF NOT EXISTS` with no record
turns ERROR_ON_CONFLICT (it adopted a physical table the expansion did not show); what a record probes inside a client's
transaction is probed again at commit (`RefreshAtCommit` -> `CatalogRefreshSchema`; a rename queues its new name); `ACL
INGEST` creates only where no record is kept. With `drop` on an expansion the drop is physical, an unrecorded table
included. A record follows the client's ROLLBACK (spec 154). Tests `acl_ddl_records.test`, `test_acl_ddl_records.cpp`.

**Spec 154 — a record follows the client's ROLLBACK**: a record is written on the store's own connection (spec 113), so
a record write inside a client's transaction (`acl_register_created|existing|view`, `acl_drop_relation`,
`acl_rename_relation`, only while `RunRecord` runs it - an operator's own call commits at once) keeps a `RecordWrite`:
the names it changed (a rename: both) with their rows before and after (`RelationRowSources` - the tables a drop clears,
the drop's deletes built from the same list - as sorted value SQL, the mark, the record's form/phys/body), read in its
own transaction (`WriteWithReads`' `after_writes`), and the policy version it committed. `RecordUndo` (cleared at every
TransactionBegin/Commit) replays at ROLLBACK newest first through `CatalogUndoRecordWrite`, in one write: a record
CREATED goes as a drop takes it (what was written on it meanwhile too) while it is still that record (`SameRecord`:
form/phys/body + the facts probed from its source; declarations go with it), a rename of such a record (`takes_created`)
is taken where it is and goes back only to a free old name, and a take puts back only what the write changed (the mark);
a record DROPPED comes back only when every store version since the drop is this transaction's own (a cascade - a role /
schema / catalog dropped, a catalog grant revoked - never touches the name's rows; the version chain sees it; any other
write makes the drop stand, named only by the event); a replace or a rename is put back while every name's rows are the
after-image. Conflicts retried; a step not undone is a `policy` event `record_not_undone` +
`acl.policy.records_not_undone{reason}` (changed_since / written_since / other_store / name_taken / refused). Lineage is
reconciled at the end (`NoteDefinitionLineageIfChanged`: what a drop / rename announced vs what the catalog holds). Test
`acl_record_rollback.test`.

**Spec 198**: a node's writes to the policy catalog (`CatalogBackend::Write` / `WriteWithReads` / the migration) hold
`write_lock` (recursive) for the whole transaction - an `acl_*` writer a statement runs on several threads conflicted on
the version row after some calls committed. Test `acl_parallel_writes.test`.

**Spec 213 — a policy version and what it changed** (stages 1-2 built; stage 3 - hugr-node and the orchestrator
deliver the notices - theirs): **A** a `WriteWithReads` on `policy_version` whose body added no statement rolls back and
answers the version as it stands (no bump, no `written` event). **C** a writer that declares `CatalogBackend::PolicyChange`
(`{vcat, vname}`; `WriteWithReads(…, after_writes, &changes)`, a body may fill it) writes them to `policy_changes`
(schema v31, min_reader 30) in its own transaction after the bump, with the version it bumped to, pruning rows 1024
behind; declared only by `CatalogRegisterView` / `CatalogRegisterCreated` / `CatalogRenameRelation` (old + new name) /
`CatalogDropRelation` (unless a grant or reference row goes with it) - every other writer, `Write` and hugr-node's
cluster writes declare nothing, and a version with no row is "anything". `EnsureFresh` reads the rows of (adopted,
current] (`ReadChanges`, after the version: visible whatever the isolation); every version covered, all `object`,
≤ 1000 → `name_generations[NameLeaf(vname)]++` (folded leaf, across catalogs) + `objects_generation++`, the version
adopted without a new epoch (`reloaded`, reason `objects`); else the full flush (new epoch, generations cleared). Keys:
`acl_objects` (a "not found" too), `acl_object_chunk`, `acl_description` carry the name's generation; `acl_name_index`,
`acl_listing_objects` their catalog's (spec 249, pool.md: a changed name patched, entries dropped by tags); role chunks, rights, claims, known roles, session scripts, the function model stay.
**D** `NodeTraits::policy_written(version)` after a commit (`on_written`; `Write` reads its version back), and
`PolicyStore::PolicyNotice(version)` (notes `notified`; -1 = something changed). The log's size:
`acl_policy_changes_kept` (GLOBAL, 1024; 0 = the writer never prunes) and `acl_prune_policy_changes([keep])` →
`CatalogBackend::PruneChanges` (rows more than `keep`, default 1000, behind the current version; no bump; under
`write_lock`, `RequireWritableSchema`), `platform.prune_policy_changes` (`INFRASTRUCTURE`). `acl_policy_notices` (GLOBAL, false):
no poll - `EnsureFresh` reads the store only while `notified` is past the adopted version, after this node's own write,
or after `StoreMoved` (a chunk read past it), and at most once per `acl_version_check_interval` (the batch: every
version told meanwhile applies at once); `Recheck` (a listing's "read now") does nothing under it. Tests `acl_policy_version_writes.test`, `acl_policy_changes.test`
(the writer, the reading side by raw SQL as another node writes: targeted, no row, a gap, `all`, > 1000; atomic),
`test_acl_policy_version_writes.cpp` (the hook; notices: no poll, a notice applies, a batch per interval);
integration `acl_catalog_postgres.test` / `acl_catalog_sqlserver.test` (the log on those stores).

**Spec 214 — a source's metadata cache, reset on every other node**: reset scripts per level (`TABLE` / `SCHEMA` /
`SOURCE`) bound to the attached physical catalog (`source_cache_reset(database, level, sql)`, schema v32; writers
`acl_set_source_cache_reset` / `acl_drop_source_cache_reset`, `platform.set_ / drop_source_cache_reset` - POLICY; '' =
`NONE`; listed by `platform.source_cache_resets`, spec 215 in platform.md), else the extension type's defaults
(`DefaultSourceReset`: mssql `mssql_invalidate_cache` per level; postgres every level = that attachment cleared,
`postgres_query(${database}, 'SELECT 1', clear_catalog_cache := true)` - spec 216, never `postgres_clear_cache()` (every
PG attachment, the store's too) nor `pg_staleness_query_enabled`; mysql `mysql_clear_cache()`; others nothing). A
principal's physical CREATE / DROP / RENAME (both names, one version) gets the record `acl_source_changed(database,
schema, table[, table])` (`NoteSourceDdl`; dropped under EXPLAIN), which writes a `source` row
(`PolicyStore::NoteSourceTargets` → `CatalogBackend::WriteSourceChanges`; in a client's transaction at its COMMIT -
`SourceChangesAtCommit`; the version noted in `own_source_versions` before the commit). `acl_refresh_source(database[,
schema[, table]])` / `platform.refresh_source` (INFRASTRUCTURE) and the principal's `refresh_source('<virtual name>')`
(node category, granted by name; answered in the rewrite - `RefreshSourceNow` resolves - `SourceTargets`: a catalog's
sources, an object's table read with `select`, a live alias's schema its grants reach; the operator's object by its
record - and answers a constant, its targets a record `acl_refresh_source_rows(db, schema, table, …)` on the decision's
note: written once per execution, after the statement; refused in a view's body and a column's definition; the
operator's own function writes once per name a chunk) write rows for every node, its own too. A source row is no catalog
record (`HasCatalogRecord`: EXPLAIN drops it, EXPLAIN ANALYZE keeps it, an implicit PIVOT admits it); an autocommit row
that cannot be written is counted, never the DDL's error; a node inside the schema window writes none. `EnsureFresh`
collects the `source` rows past what the node holds (not its own, targeted or not; the watermark `meta.changes_pruned` -
kept by every prune - read after the rows: a node behind it, or more than 1000 versions behind, resets every attached
source; a schema- or source-level row makes the version a full flush) and runs them after its lock (`RunSourceResets`:
only catalogs attached now - `duckdb_databases()`, never the store's own nor a tresor - what
platform.source_cache_resets lists; 32 tables of a schema → the schema, 8 schemas → the source; one text runs once;
names as `Lit`s); a source row bumps the table leaf's generation, and a source-only version leaves the objects'
generation (names index, listings). `acl.source.cache_resets{database, level, outcome}`, `source_reset_failed` (class
only). Tests `acl_source_cache_reset.test`, integration `acl_catalog_sqlserver.test` (two attachments: mssql's default
reset).

**Spec 216 — PostgreSQL's reset without the staleness check**: the owner's choice after the v0.6.0 load
(`pg_staleness_query_enabled` took a read's p95 to 63 s under a PostgreSQL policy catalog - a `pg_class` round trip per
lookup of a loaded schema, a whole schema reloaded when (oid, relname, xmin) moves, which autovacuum / ANALYZE do too):
no check; spec 214's reset covers a PostgreSQL source at every level. postgres_scanner (8b9d0bb) caches per attachment
and has nothing finer, so `DefaultSourceReset("postgres", any level)` = `SELECT count(*) FROM
postgres_query(${database}, 'SELECT 1', clear_catalog_cache := true)` (cleared at its scan's init, that attachment
only - `postgres_clear_cache()` would clear every PG attachment, the policy store's own included); the three levels
substitute to one text, so `RunSourceResets`' `ran` clears an attachment once a batch. policy-catalog.md says not to
turn the check on. Tests: integration `acl_catalog_postgres.test` (src / src2 / src3 attachments: a source row for src
clears src only), `acl_postgres.test` (the defaults as `acl_source_cache_resets()` lists them).

**Spec 219 — a policy write waits for the version row**: `CatalogBackend::BeginWrite(con, version_key, bump)` begins
every store write by taking its version row - the bump for `WriteWithReads` / `Write` (any version key:
`policy_version`, hugr-node's `config_version`), the row as it stands for `PruneChanges` - before anything else
(`RequireWritableSchema` after it), so a writer on another node waits on the row and the write's reads see its commit; a
conflict there (`IsWriteConflict`: PostgreSQL's "could not serialize access" - postgres_scanner is REPEATABLE READ by
default - and deadlock, SQL Server's update conflict / deadlock victim, MySQL's deadlock, duckdb's conflict) is tried
again in a new transaction, `WritePause` 10-400 ms jittered, for up to `acl_policy_write_wait` (30000 ms GLOBAL, 0 =
refused at once; spec 263) from the first conflict, `write_lock` held. A no-op policy write answers `version -
1`; spec 154's undo reads the store's version as the row less one. `FailWrite(stage, what, error)` (`begin` / `version`
/ `read` / `write` / `commit`) calls `on_write_failed` → `PolicyStore::AuditWriteFailed`:
`acl.policy.write_failures{stage, class, conflict}` + a `policy` event `write_failed` (DENIED, `write_conflict` |
`store_error`, stage and class - never the store's text) before `StoreFailed`; `on_write_retry` →
`acl.policy.write_retries{version}`. Test stand-in `acl_debug_policy_write_conflicts` (GLOBAL, 0). Tests
`acl_policy_write_conflicts.test`, integration `acl_catalog_postgres.test` (spec 219's section: a `DO` block holds the
row while this node writes, `concurrentforeach`).

**Spec 220 — a management write says what it touched**: `PolicyChange` kinds `object` (c, n), `role` (c or '', r),
`catalog` (c, '' - anything in c), `function` (c, f or ''), `function_grants` ('', r or '' - the function model),
`source` (spec 214), `group` ('', g - spec 231). Declared by: `CatalogCreate` (catalog), the relation writers / key / comment /
`CatalogRefreshSchema` for a name (object; ANALYZE + the roles it re-judged, a catalog-wide refresh: catalog),
`CatalogDropRelation` (object + roles whose grants go), `CatalogDropCatalog` (`DroppedCatalogChanges`: catalog, function
when it holds one, roles), catalog / object / schema grants and revokes (role; `CatalogRematerializeSchemaCaps`: the
roles it moves, none = no write), schema writers (catalog; a drop + roles, function), role writers -
`CatalogDefineRole`, `CatalogCommentRole`, `WriteForRole` (GRANT / REVOKE ADMIN), `CatalogWritePlatformGrant`,
`CatalogSessionScript` (role or grant), `CatalogBindResourceGroup`, `CatalogDropRole` (role; a mapping names it: none) -
virtual function writers (function; a drop + roles), `CatalogWriteFunctionGrant` (function_grants r or ''), category
writers (function_grants ''). A reference going, past `DECLARED_CHANGES_MAX`, or any other writer: none (the full
flush). `EnsureFresh`: object → `catalog_name_generations[(c, leaf)]` + objects (spec 224 B: + `schema_generations[(c,
its schema)]` and `catalog_object_generations[c]` - a schema's name order, the catalog's schemas); catalog →
`catalog_generations[c]` + objects; role → `role_generations[r]`; function → `functions_generation` + objects;
function_grants → `function_model.reset()` (a model read before a drop is not kept: `function_model_drops`, spec 271)
+ r's generation or the functions'; source → `name_generations[leaf]` (all cleared with the epoch). Keys: `RoleGeneration` / `RoleSetSig` (RoleSig `len:role@gen;`) in role chunks, `acl_known_role`,
`acl_role_claims`, `acl_session_scripts` and every role set's (`acl_objects`, `acl_functions`, `acl_rights`,
`acl_callable`, `acl_description`, `acl_listing_objects`); `FunctionsGeneration` in `acl_functions`, `acl_callable`,
`acl_function_chunk`; `NameGeneration(vcat, vname)` (object chunk, `acl_description`) and `NameGeneration(catalogs,
vname)` over `ReadingCatalogs(principal, sig, vname)` (`acl_objects`: the catalogs the role set holds any grant on, kept
per RoleSig in `held_catalogs` ≤ 4096, plus the first part; not kept past the adopted version). Chunk, known-role and
claims keys are taken once, before the read. Tests `acl_policy_changes_targeted.test`, `acl_policy_changes.test`,
`acl_role_union_audit.test`, `acl_source_cache_reset.test`, `test_acl_view_as.cpp`.

**Spec 231 — a resource group's own row**: `CREATE | ALTER | DROP RESOURCE GROUP`, its default, comment and own script
declare `group` ('', g); `EnsureFresh` → `group_generations[g]`, only in the `acl_session_scripts` key (placement and
limits are read at every open). Also `acl_reached_sources(roles[], sources[])` (`ReachedSources`,
acl_platform_rights.cpp): the asked databases any of the roles reaches, `acl_exposures`' rule bounded by the catalogs the
roles hold, `GrantDecisions` asked in growing steps to the first yes; hugr-node's caller. Tests
`acl_policy_changes_targeted.test`, `acl_reached_sources.test`.

**Spec 249 — PostgreSQL's indexes**: `CatalogBackend::IndexForScanner` (creating the schema, `Migrate` at any version)
makes `<table>_c`, each primary key in the collation "C" that postgres_scanner's filters name, by `postgres_execute` -
there alone: a read's SQL never differs by the kind of database. Its connection does (spec 260, `ReadByIndex`):
`pg_use_ctid_scan` off, or a table past 1,000 pages is read by ranges of pages and no index (measured; no test
holds it). Test `integration/acl_catalog_postgres.test`.

**Spec 234 — a policy load**: `LOAD POLICY '<json>' | FROM (<query>)`, `CHECK POLICY LOAD …`
(`acl_policy_load.cpp`; table functions `acl_load_policy` / `acl_check_policy_load`). `DocumentReader` turns an entry
into management statement texts; `PolicyLoad::Execute` reads each by the grammar (exactly one statement), judges it with
the loader's rights in the node's policy (`PlatformRight::EACH_ENTRY`: the call itself needs any administration, a query
passthrough) and runs it on `PolicyWorkingCopy` - the policy in an attached in-memory database with a `PolicyStore` of
its own. A context carrying `WorkingCopyState` is served the copy's store by `SharedStoreOf` and its author by
`StatementPrincipal` / `StatementAuthor`; nobody else sees it. `Compare` + `Write` put the EXCEPT difference into the
real store in one `WriteWithReads`, one version; a version that moved judges the load again, unless the log
names only `source` rows or, for a load of object grants alone, nothing of its `LoadFootprint` (spec 249).
`LoadedTables` lists the tables a load may change and what a row of each names in the log: a table a writer of a loaded
kind starts to write belongs there. `CatalogBackend::origin_*`: the real store is refused as a source by its own
address. What a re-create drops and a file left out (a comment, a function's columns' comments) an entry reads from the copy
first (`Item::keep`) and says again; `Item::later` are the statements that need what the copy holds by then (a
category's members, a script to drop). A role that administers (`PolicyWorkingCopy::Administers`: a bundle, a grant on
`platform` but its sources) is refused. Tests `acl_policy_load.test`, `acl_policy_load_parity.test` and
`acl_policy_load_kinds.test` (rows equal to the single statements'),
`integration/acl_policy_load_{postgres,sqlserver}.test`, `test_acl_policy_load.cpp` (other writes meanwhile).
The single grant's round trips: `StoredCatalog` / `StoredName` look a name up as written before the folded search;
`PolicyStore::ReadTogether` makes a call's reads one transaction; `ReadGrantedRelation` reads the object once for all
checks of a grant, and `binds` spares the source a second question. `acl_grant_reads.test` counts them (duckdb's query
log), and that a load asks the store as often for 100 entries as for one.

**Spec 239 — policy as code** (stage 1): an entry `{"kind": "sql", "file", "sql"}` is a file of management
SQL, read whole by `ParseMgmtBatch` with `BatchPlaces` (where each statement starts, and the one a refusal is about) -
never split by us. `PolicyLoad::Compile` reads every entry's and file's statements once, sorts them by `PolicyStep` (a CREATE
before the parts of its thing) and refuses one thing said twice. What a statement says is asked of its `acl_*` call:
`DescribeFileStatement` (`acl_policy_things.cpp`) answers the thing, its key and the part, makes a CREATE a replace, and
refuses any call it does not list - a management statement a file may hold is added there. `WrittenInDollars`: `$$ … $$`
only for a script, a comment, a policy document. Test `acl_policy_load_sql.test`.
**A policy set** (`CREATE | ALTER | DROP | PLAN | SYNC POLICY SET`, `acl_policy_sets.cpp`): `policy_sets` says which
parts and places its files may hold (`PolicySet::Holds`), `policy_set_items` whose each thing is and the digest its last
sync left. `PolicyLoad::SetAttempt` runs the entries on the working copy, then `RemovalOf` for what the set wrote and
the files do not state (last things first), and compares the policy's facts before and after: `PolicyFactsSql` turns
every policy table's rows into (thing, label, value) - a policy table or a kind added needs its line there, in
`SpaceOrder`, `PartOf` and `RemovalOf`. `PlanOf` gives each difference its action; whatever vanishes that is not the
set's refuses the sync. Items are written into the copy, so a sync is one transaction and one version; their change kind
`set` drops no cache. A plan's id is a digest of its rows: a sync that removes needs it. Test `acl_policy_sets.test`.
`… POLICY SETS` (`SetRequest::several`): each entry's `set`, one working copy, one plan; `NamedThings` says whose files
state a thing, so it may move between them. A script is a thing (`ScriptThing`, `PolicyStep::SCRIPT`, part `scripts`,
never of `all`), in a load too. **The right to a set** (`GRANT PLAN | SYNC ON POLICY SET`): rows of `platform_grants`
(kinds `plan_policy_set` / `sync_policy_set`, the set's name folded - set names are one in any case, `SetNamedSql`; `DROP
POLICY SET` deletes them), read by `AdminRights::PolicySetRight`. Such a set is `PolicySet::by_right`: `AuthorizeSetCall`
stands for `AuthorizeMgmt` alone - sources, bodies and role targets are judged as ever - and `PlanOf` refuses a difference
that gives or takes more than a catalog's data capabilities (`HandsOutMore`, an allowlist) or lies in no set of the
plan. Bodies are judged by the node's store, not the copy, below the policy bundle; `Keeps(set)` says who may name its
repository or release from it; the copy (`acl_load_<uuid>`, `IsWorkingCopy`) is the policy store to every definition
(spec 264, `acl_policy_set_limits.test`). A new management call a file may hold: is it safe
under the right alone (`PolicyBundleOnly`, `AuthorizeSources`)? Test `acl_policy_set_rights.test`.
**The cluster profile** is the part `bootstrap` (`IsProfileSpace`; the writers and `CLUSTER` are hugr-node's, its spec
074): `INFRASTRUCTURE` calls, so the `cluster` bundle's under a right too. A platform writer does nothing but rows where
`OnWorkingCopy()`; `NodeTraits::profile_prepare` runs before the write; `Compare` gives the items that differ the next
`config_version`, `Write` bumps it in the same transaction. Test `test/cpp/test_acl_profile_set.cpp`.
**An export** (stage 3): `EXPORT POLICY [SET | CATALOG] [AS SQL]` = `acl_export_policy(set, catalog, form)`.
`PolicyWorkingCopy::Holdings` takes the things of the plan's own facts that a `PolicySet` may hold, `ExportEntries`
(`acl_policy_export.cpp`) writes each as an entry of the load's document, and the SQL is that entry read by
`DocumentReader` (`StatementsOf`) - no second writer of statements. A policy table, column or entry field added needs its
field there: `acl_policy_export.test` loads an export into an empty policy, in both forms, and compares every table.
What a file cannot say has a row with a `note`. The profile's statements are hugr-node's (`NodeTraits::profile_sql`).
**A backup** is the policy's rows, not entries: `acl_backup_policy()` / `acl_restore_policy(document, query)`
(`PolicyWorkingCopy::Backup` / `Restore`, the lines in `acl_policy_backup.cpp`; platform's, passthrough's alone). A table
or a column the schema gains is in it with no code; a table a first administrator needs goes to `Restore`'s FIRST list,
or a platform's own first policy refuses the restore. `acl_policy_backup.test`.
`caps` are one fact however they are spelled (`SameCaps`). Rights: `acl_policy_export_rights.test`.
The copy's database is bookkeeping to the lineage hook while the load runs (`PolicyStore::NoteWorkingCopy`).

**Spec 268 — a grant lives as long as what it was written on**: `CatalogRevoke` takes `role_schemas` too.
`CatalogDropSchemaAlias` refuses while object grants are under the path (no CASCADE, those of nested schemas that stay
aside) or an outer live alias would take them over; CASCADE takes nested schemas and their grants;
`CatalogRematerializeSchemaCaps` runs after. `RequireNoGrantTakenOver` is one rule for a relation's and a function's drop; a
PRUNE keeps the rows a same-named function shares. `TakeName` leaves a grant it did not write where `AliasPhysAt` finds an
alias. A PREPARE keeps its records by text hash (`AclProfileState::prepared_records`), each execution writes them. Role
names compare exactly (never a `case_insensitive_map_t` keyed by role). Tests `acl_names_and_grants.test`,
`test_acl_ddl_records.cpp`.
