# Spec 203: a role set resolved from cached policy chunks, and acl's memory in the pool, measured

- **Status**: accepted (the owner, 2026-12-08); phases 1-3 implemented (phase 4: the SQL path removed after a release)
- **Date**: 2026-12-08
- **Author**: hugr lab (the owner, 2026-12-08: "keep them as duckdb chunks (tables) in the cache, already built, so
  they can be selected directly with duckdb's vectorized operations; the memory for 2,000 roles is acceptable, but it
  must be reserved in duckdb's pool" - and: "30K objects and 2,000 roles, and the columns too, may take a lot of memory
  and is not always needed on the nodes - the cache must be built lazily" - and: "a TTL is needed, because some grants
  may declare no grants on columns or tables (a grant may be given on a schema or a catalog)" - "and masking")
- **Builds on**: specs 147 (the bench), 187-191 (acl's bytes in duckdb's pool)

## Summary

A role set the node has not seen costs 14 ms on its first statement over a big catalog, and its answers stay in maps
outside duckdb's pool (~16 KB a role set, unbounded until the next policy write). The resolver asks the policy catalog
in SQL with the role set written into the text, so every new role set is a new statement duckdb parses, plans and
optimizes from scratch. This spec keeps what the resolver reads as lazily built chunks of duckdb's own column format in
the pool - per catalog, per object, only what is touched - and answers a role set by filtering them in C++, so a new
role set costs microseconds, and every byte acl keeps is the pool's.

## Problem

Measured on spec 147's catalog (30,000 objects, 1,000 roles; macOS arm64, main at 2026-12-08 with spec 147 PR 2):

- **A new role set**: 1,000 statements on one table, each under a different role set: 14 ms each; the same statements of
  one role set: 1.1 ms; of 1,000 subjects holding one role set: 0.7 ms. The profile of a new role set's statement:
  `LookupRelation`'s query 55%, `ResolveFunction`'s 23%, the token's signature 9%, smaller policy queries the rest
  (known roles, admin rights, versions, write values). Inside `LookupRelation`'s query: parsing, binding, planning and
  optimizing 52% (the optimizer 31%), executing 24% - the scans 2%. The role list is written into the SQL as constants,
  so the text differs per role set; a prepared statement with the roles as a parameter would not help - duckdb plans
  a prepared read again at every execution.
- **Memory outside the pool**: the process's RSS at its end, after N statements of N distinct role sets: 250 -> 378
  MiB, 500 -> 385, 1,000 -> 394, 2,000 -> 406 (one role set: 342). ~16 KB a role set stays outside the pool, linear,
  bounded only by the next policy write. The holders keyed by a role set or by roles, outside the pool: the backend's
  `rights_cache`, `session_scripts_cache`, `known_roles_cache`, `claims_cache`; the audit's floors `union_floor`
  (object x capability x roles - one per widening union) and `unreadable_floor`.
- **Under a memory limit** (8,000 distinct tables, `memory_limit = 600MB`): the pool holds (592 MB used); acl's share of
  it is small (`OBJECT_CACHE` 20 MiB, `EXTENSION` 10 MiB). RSS 985 MiB: ~390 MiB outside the pool, where a native
  process reading the same tables has ~294 MiB (its catalog of 10,000 tables).

## Design

### Lazily built policy chunks, in the pool

What a resolution reads, kept per policy version as `ColumnDataCollection`s allocated through the instance's buffer
manager (their bytes are the pool's; tag `OBJECT_CACHE` through an `ObjectCache` entry weighing them - spec 189's
`PoolCacheEntry`), built on first need and never ahead of it:

- **A catalog's grants** - `role_catalogs` rows of one catalog, every role (role, is_main, caps, rls, versions,
  rls_checked); built when a statement first resolves an object of that catalog. 2,000 roles: ~0.4 MB.
- **A catalog's schema grants** - `role_schemas` rows of one catalog (sparse: the roles that hold one).
- **An object** - built when the object is first resolved, for whatever role set: its `relations` row, its declared
  columns, its type facts, its write values, its key, and its `role_object_caps` rows (sparse: only roles with an object
  grant on it). A node that touches 500 objects of 30,000 holds 500.

Each is an `ObjectCache` entry keyed by the backend's `cache_epoch` (spec 189: a version adopted starts a new epoch and
the old entries are never read again) and the catalog / object key; the pool evicts them under pressure like any
cache, and an evicted chunk is built again from one query the next time it is needed. No eager snapshot: a node builds
only what its statements touch.

### TTL: what the policy does not say

A version is the policy's: it says nothing about the sources or the node. A grant on a catalog or a schema - above all
over a live schema alias - names no table and no column; what it covers is whatever the source holds, and the source
gains a table or changes a column without any policy write. What that means for each kind of entry:

- **A read's columns, masks and column tests are never cached.** The rewrite puts them into the statement -
  `SELECT COLUMNS(lambda …) FROM (SELECT * REPLACE (<masks>) FROM <read>)` over a live object (spec 158) - and duckdb
  applies them to the source's columns as it binds that statement: a column the source gains (`ssn_backup` beside a
  masked `ssn` - security.md's "a grant on the source's future") or loses is seen at once, by every statement.
  A mask stored cast to the column's type where the grant was written is policy, not cache: its drift from the source
  is `acl_check_catalog`'s `types_incompatible` (spec 099), not a TTL's.
- **What is kept and reads the source or the node** - `acl_description` (an object's comments and tags for the Arrow
  schema, spec 143: today a fixed ten minutes) and `acl_callable` (a role set's callable functions, from the node's
  `duckdb_functions()` - an extension loaded adds some) - carries the time it was built, and is built again once older
  than `acl_policy_cache_ttl` (GLOBAL, seconds; default 300, 0 = the version alone bounds it), used or not.
- **An entry nobody used for the TTL is dropped**, whatever it reads: a node keeps what its statements use now. A
  registry of the keys acl put into the object cache (weak references, in the instance's object cache itself - spec
  191) is swept at most once a minute from the freshness check every resolution makes; the pool's pressure evicts
  earlier, as it does now.
- **The chunks of phase 2 hold the policy alone**: no source fact is read on a query's path (spec 065), so they follow
  the version, and the idle rule.

`acl_check_catalog` and ANALYZE stay the operator's way to see and fix a drift at once.

### A role set answered from the chunks

`LookupRelation` (and `LookupSchemaAlias`, `ResolveFunction`) take the chunks of the object and its catalog and produce,
in C++, exactly the rows their SQL produces today - one per role of the set holding a catalog grant: the catalog row,
the schema row of the longest held prefix (the role's own), the object row (`coalesce(object, schema, catalog)` for the
caps, the same for RLS / columns / masks / versions as the SQL composes them), `prio` (qualified name vs the unique
MAIN catalog), the relation's columns and types - and hand them to the assembly they feed today (`GrantUnion`, spec
146's per-role judgment, spec 158's columns), unchanged. The filter is a hash set of the role set over the chunk's role
column, vectorized over the chunk; nothing is parsed or planned per role set.

The per-role-set results stay cached as today (`acl_objects` / `acl_functions`, weighted). The small per-role-set
reads - known roles, admin rights, a role's claims, versions, write values, session scripts - come from the same chunks
or become `ObjectCache` entries with a weight; none stays in a map outside the pool.

The function-driver source (spec 008) keeps its SQL path: its slots are callbacks, not tables.

### The audit's floors

`union_floor` and `unreadable_floor` are bounded already (4,096 keys, then cleared): at most a few hundred KB. Left as
they are.

### Equivalence

The SQL path stays, as the reference, for one release: an environment variable read at load (`ACL_RESOLVER_COMPARE=1`,
never a SQL setting) makes every resolution run both and fail on a difference; a CI job runs the whole suite with it.
Then the SQL path goes.

## Phase 1, built (2026-12-08)

- **The keys and their ages.** An entry of acl's in the object cache (`PoolCacheEntryBase`, acl_pool_cache.hpp) carries
  when it was built and when it was last read; `PoolCacheGet(…, max_age_ms)` does not answer one built longer ago
  (the reader builds it again under the same key). `PoolCacheRegistry` - itself an entry of the instance's object cache,
  never evicted, its bytes counted under `OBJECT_CACHE` (`PoolHeld` takes a tag now) - keeps every key acl put with a
  weak reference; `CatalogBackend::SweepCaches`, from `EnsureFresh`, at most once a minute (once a TTL when that is
  shorter), forgets what the pool evicted and deletes what nobody read for the TTL.
- **The TTL** - `acl_policy_cache_ttl` (GLOBAL, 300 s, 0 = none): `acl_description` (it was a fixed ten minutes) and
  `acl_callable` are read with it.
- **No map of ours outside the pool**: a role set's rights (`acl_rights`), whether a role is known (`acl_known_role`),
  a role's default claims (`acl_role_claims` - exact, as roles compare; a driver's spelling matched case-insensitively,
  spec 008) and a role set's session scripts (`acl_session_scripts`) are entries with a weight, keyed by the epoch.
- **The bench** (`test/bench/catalog_scale.py`, its memory section) - the process's RSS at its end, `duckdb_memory()`
  by tag:

  | | per statement | RSS at the end | the pool |
  |---|---|---|---|
  | 8,000 distinct tables, native | 0.11 ms | 330 MiB | `BASE_TABLE` 35 MiB |
  | 8,000 distinct tables, 1 role | 9.4 ms | 2,445 MiB | `BASE_TABLE` 2,038, `OBJECT_CACHE` 22, `EXTENSION` 10 MiB |
  | the same, `memory_limit = 600MB` | 9.5 ms | 984 MiB | `BASE_TABLE` 531, `OBJECT_CACHE` 22, `EXTENSION` 10 MiB |
  | 1,000 distinct role sets, one table | 14.5 ms | 401 MiB | `OBJECT_CACHE` 3 MiB |
  | 2,000 distinct role sets, one table | 15.0 ms | 417 MiB | `OBJECT_CACHE` 5 MiB |

  `BASE_TABLE` is duckdb's block cache of the tables a row filter scans (a native `count(*)` answers from statistics).
  What stays outside the pool - ~16 KB a new role set, ~90 MiB over 8,000 objects - is not acl's data: a heap diff
  (macOS `heap`, 250 vs 2,000 role sets) puts it in duckdb's `BlockMemory` records, ~40 a new role set, left by the
  temporary blocks of the resolver's SQL until the buffer pool purges them. Phase 2 runs no SQL per role set, so they
  go with it.

## Phase 2, built (2026-12-09)

What the resolver's SQL computes today was mapped line by line (`LookupRelation`, `LookupSchemaAlias`,
`ResolveFunction`, `ApplyGrantVersions`, `ReadWriteValueRows`, and the small reads on `ResolveTable`'s path); phase 2
answers the same rows from chunks, in C++, and hands them to the same assembly.

### The chunks

Each kept as the rows its query answered - duckdb `Value`s, NULLs and types as the SQL gave them
(`acl_policy_chunks.hpp`: `RoleChunk`, `NameIndex`, `ObjectChunk`, `FunctionChunk`) - in an `ObjectCache` entry whose
weight is their bytes (`ValueBytes`, a list's and a struct's children counted) plus the index: reserved in the pool
through the object cache, evicted by it; keyed by the epoch; built the first time it is needed (the missing roles of a
set together), never ahead. A role set reads a handful of rows by key, never a scan, so
the rows are kept as values rather than as a `ColumnDataCollection`. The values the SQL computes from a row are computed
by the chunk's query with the same expressions - `nullif(trim(caps), '')` for the object and schema terms,
`struct_pack(c := columns, m := masks)`, the lists of columns, type facts (ordered here) and write values - so C++ never
re-implements SQL's `trim` or a list's shape.

**One version's rows, never two.** The old resolver read the grants and the object in one statement - one snapshot. A
chunk's tables are read in ONE transaction with `meta.policy_version`, read before and after them (`ReadSnapshot` on
`InSnapshot`: a revoke or a drop deletes rows of several tables in one commit; a store whose transaction is no
snapshot - READ COMMITTED, SQL Server's default - shows a write in between as a moved version, every writer bumping it
in its own transaction), and a chunk is kept and used only when that is the version the node adopted (`Adopted`: the
epoch and the version, read together, once a resolution; an unread version, -1, never matches). What the chunks do not
answer is read by SQL in ONE snapshot (`InSnapshot`: every `Query` of the thread on one transaction): the relation
again when the snapshot is not the chunks' version (the store moved past it), the schema alias reading (still SQL), and
then the versions and the write values of what it found - so a relation the adopted version's chunks do not show is
never answered by an alias reading a newer grant (the raw table under it, without the object's own policy). So every chunk of an epoch is that epoch's version, and a resolution combines one epoch's
only - a role's grants read after an object was dropped never meet the object read before it (its grants gone, the
object in full). The versions and the write values are read from the same role and object chunks the rows were made
from (`PolicyRows::roles`, `::objects`); a chunk's key length-prefixes the catalog (`ChunkKey`), so no character of a
name makes two keys one.


| chunk | key | rows | built when |
|---|---|---|---|
| a role | role (exact) | every grant of the role: its `role_catalogs` rows (vcat, is_main, caps, rls, columns, rls_checked, versions), its `role_schemas` rows (vcat, schema_path, caps - blank caps kept: they still win the longest prefix) and its `role_object_caps` rows (vcat, vname, caps, rls, columns, masks, rls_checked, versions) | a principal holding the role is first resolved on this node |
| the names | - | the (vcat, vname, kind) of every relation and function, indexed by the folded name | the first resolution of the version |
| an object | (vcat, vname) exact | its `relations` row, `relation_columns` (pos order), `relation_types`, `relation_write_values` (verb, pos order) - no role | the object is first resolved |
| a function | (vcat, vname, kind) | its `functions` row | the function is first resolved |

Everything a role holds is the role's chunk, and nothing in an object's chunk depends on a role: a role that never
reaches the node (its resource group places it elsewhere) costs nothing, and no product of objects and roles is ever
built. The catalog-wide answers other paths read from the same rows (`unique_main`, the MAIN catalog,
`ManageCatalogs`, `PrincipalMainCap`) come from the roles' chunks too (phase 3 moves those readers).

### The variants, measured

On the bench's catalog (20,000 relations, 1,000 roles, 10,000 object grants; the duckdb CLI, wall time with its own
printing):

| | a query | how often |
|---|---|---|
| today: the resolver's SQL, the role set inlined | 6.6 ms | every new role set x object (14 ms a statement with the versions' and write values' reads and the assembly) |
| the same SQL for every role, kept | 6.7 ms, ~1,000 rows / ~226 KB an object | once an object - 1.8 GB over 8,000 objects; roles that never come to the node included |
| a role's chunk | 0.5 ms | once a role |
| an object's chunk (exact key) | 3 ms | once an object |
| the names | 7 ms (20,000 names) | once a version |

A new role set whose roles and objects were seen before runs no SQL.

### A role set answered

For a written name (`SplitHeadKey`: head, rest; `unqualified` = rest after `main.`), from the name chunk the
candidates; for each candidate and each role of the set in byte order whose chunk holds the candidate's catalog (`g`):

- the qualified reading (folded vcat = head, folded vname = rest) is prio 1; the MAIN reading - this ROW's `is_main`
  and the set's `unique_main` (over every catalog the set holds), folded vname = unqualified - prio 2;
- caps = `coalesce(nullif(sqltrim(oc.caps), ''), <schema caps>, g.caps)` - `oc` the role's object grant on the
  candidate (exact vcat and vname), `sqltrim` SQL's `trim` (Unicode space separators only, not `\t` / `\n`), the
  catalog term untrimmed; schema caps = the role's schema row of the catalog with the LONGEST path the name lies under
  (folded prefix), its own caps `nullif(sqltrim(...), '')` - a blank longest row gives NULL, never a shorter row's
  caps;
- the six policy columns as `GrantPolicyExprs` gives them (`oc` absent: the struct of two NULLs, so `ReadColumns("",
  "")` runs - all columns, no mask);
- the rows ordered by prio, then role (bytes) - the order the assembly's union, masks and error texts follow.

The rows go to the existing assembly unchanged (the ambiguity check first and never cached; caps over every winning
row, the policy over the rows holding the capability - `select` for a function; `ApplyGrantPolicy`;
`NoteUnionWidens` on a miss only), then the versions (the object's versions if non-NULL - `''` counts -, else the
catalog's, else `''`; the object's row matched FOLDED, as today) and the write values (folded, verb then pos) - from
the same chunks. The schema alias reading (`LookupSchemaAlias`: an open-ended tail) keeps its SQL in phase 2 and moves
in phase 3, with `path_case` chosen by `vcat == head` as today.

Function mode (spec 008) keeps its SQL: its slots are callbacks.

### Equivalence

`ACL_RESOLVER_COMPARE=1` (an environment variable read when the backend is made; never a SQL setting) builds the rows
both ways where they are read - a relation's and a function's rows (`RelationRowsFromSql` / `…FromChunks`,
`FunctionRowsFromSql` / `…FromChunks`), the versions' rows, the write values' - and compares them before the one
assembly runs (so no audit runs twice): the run of (prio, role) in order, the rows as a set (the type facts' list as a
set - the SQL's has no order). A difference is written to stderr (`ACL_RESOLVER_COMPARE mismatch`) and fails the
statement; rows the chunks made at a version the store has since moved past are no difference (the chunks answer the
adopted version, the SQL the rows as they are now - the version compared as a number). Each value is compared with its
type. CI's linux job runs
`test/sql/*` and the integration scenarios with it and greps the log (a listing or a lineage tag swallows the error).
Known: the "exact" joins follow duckdb's `default_collation` in SQL and bytes in C++ - the chunks are the rule (roles
and policy keys compare exactly, spec 116 / 152).

### What it changed beside the resolver

- **An operator's own SQL into the policy tables must bump the version** - in the same transaction, as every writer
  does: an edit that does not is read piecemeal (what a node read before it stays, what it reads first after it is
  new) until the version moves. `acl_migrate_catalog` now bumps `policy_version` too (a step may rewrite the rows).
- **The listing of functions and a call may differ for a moment**: `ResolveFunctions` (a listing's, SQL) reads the
  store as it is, `ResolveFunction` (a call's, chunks) the adopted version - until the node adopts a write, at most
  `acl_version_check_interval`.

### Measured

`test/bench/catalog_scale.py`'s memory section, before (phase 1) and after:

| | a statement | RSS at the end | `OBJECT_CACHE` |
|---|---|---|---|
| 8,000 distinct tables, 1 role | 9.4 -> 4.9 ms | 2,445 -> 2,457 MiB (`BASE_TABLE` 2,038) | 22 -> 31 MiB |
| 1,000 distinct role sets, one table | 14.5 -> 2.4 ms | 401 -> 367 MiB | 3 -> 12 MiB |
| 2,000 distinct role sets, one table | 15.0 -> 1.4 ms | 417 -> 370 MiB | 5 -> 15 MiB |

RSS no longer grows with the role sets (+3 MiB from 1,000 to 2,000, +16 before): what grew was duckdb's bookkeeping of
the resolver's SQL, outside the pool; what the chunks hold is in it. A chunk read in one transaction (the snapshot
rule) costs ~0.5 ms more on a new object (4.3 ms without it), nothing measurable on a new role set.

### Its tests

- The suite and the integration scenarios under `ACL_RESOLVER_COMPARE=1` (CI).
- `acl_policy_chunks.test`: a write read by the next statement (a role's chunk is its version's); a blank object caps
  is no term; the longest schema grant decides, a blank one too (never a shorter one's caps); the MAIN reading is each
  role's own, and two MAIN catalogs between the roles give none; an object grant on a function decides the call; two
  spellings of one name are refused as ambiguous; chunks of two versions are never combined (a role whose object grant
  narrows an object first comes after another node dropped the object and its grants in one commit, before this node
  adopted the version: refused, never the object in full); what the chunks do not answer is read in one snapshot (a
  role granted a catalog by another node reads an object under a live schema alias with the object's own RLS, never the
  raw table through the alias). It fails when the chunks pick the shortest schema grant, read the MAIN catalog without
  the row's own `is_main`, keep a chunk of a version the node has not adopted, or read the alias without the relation
  in the same snapshot (each checked).
- `acl_one_expression.test`, `platform_effective_rights.test`, `acl_versioned_tables.test`, `acl_two_part_phys.test`
  write the operator's own rows into the policy tables: each now bumps `policy_version` after them (with the check at
  every statement) - they had passed only because the role's chunk happened to be read after the rows.
- The bench's memory section (above).
- Not built: a C++ test that an untouched object has no chunk and an evicted one is built again - a test binary cannot
  read the library's object cache (its own layout), and no SQL lists it; the bench's `OBJECT_CACHE` row shows what is
  held.

## Phase 3, built (2026-12-09)

Measured first (a trace of the store's queries on the bench's catalog): a new role set of roles the node has seen runs
**no** query; a role the node has not seen runs nine once a version - its chunk (three tables and the version twice),
whether it is known (one), its rights (three). Moving the last four onto the role's chunk would save a query or two per
new role, once a version: not done. What still runs SQL per call is what phase 3 moves:

- **The schema alias reading** (`LookupSchemaAlias`): a relation the chunks do not show is looked up under the live
  aliases by SQL - once per role set and name, and in a snapshot of its own. The aliases (`schemas` rows with a
  `phys_path`: vcat, path, its length, phys_path) join the names chunk (one snapshot with the names); a role set's rows
  are put together like a relation's - the qualified reading (`KeyEq(vcat, head)` and `rest` under the alias), the MAIN
  reading (the row's `is_main`, the set's `unique_main`, the whole name under the alias), the object grant matched
  FOLDED on `path_case` (`rest` when the alias's catalog folds to `head`, else the written name), the schema grant on
  `path_case`, ordered by prio, the alias's length (longest first), role - and the same assembly reads them; the versions
  from the same role chunks. A resolution's relation reading and alias reading are then one epoch's chunks: no snapshot
  needed unless the store moved past them (then both by SQL in one, as now).
- **A role set's catalog-level reads that decide how a name is read** - its catalogs (`HeldCatalogs`: is a name's
  first part a catalog), its MAIN catalog (`MainCatalog`: a function called by a short name), whether the MAIN grant
  holds a capability (`PrincipalMainCap`: `temp`, `explain`, `secrets`, `ingest`): a `GrantsCte` query each call
  today; from the role chunks of the adopted version (the version the name is then resolved at), else by SQL. A
  capability revoked on another node is therefore refused once this node adopts the write, as every grant the resolver
  reads - no longer at once.
- **Kept by SQL**: the reads whose answer is spliced into a listing's SQL that reads the store as it is now -
  `PrincipalCapsLevels` (which caps-chain levels a listing keeps) and `PrincipalCatalogsWithCap` (the `lineage`
  catalogs that filter the definitions listing): answered from the adopted version, a level dropped would leave out a
  term of a grant written since, and the listing would show what neither version shows.
- Each with its SQL kept as the reference and compared under `ACL_RESOLVER_COMPARE=1`.
- Not moved: `GrantDecisions` (`platform.effective_rights`, an operator's listing - its SQL is the resolver's
  expressions, compared by its own tests); function mode (callbacks).
- The SQL path goes after a release under the comparison job (a phase 4).

As built: `AliasRowsFromChunks` (the rows `AliasRowsFromSql` gives, from the role chunks and the names chunk a
relation's rows were looked up in - no read of its own) and `LookupSchemaAlias` the assembly over either; `ResolveTable`
reads the relation, then the alias, from one epoch's chunks, and both by SQL in one snapshot when the store moved past
it. `HeldCatalogs`, `MainCatalog` and `PrincipalMainCap` keep their SQL as `by_sql`, answer from `RoleSetChunks` at the
adopted version and compare (`CompareText`); `PrincipalCapsLevels` and `PrincipalCatalogsWithCap` stay SQL (a review
found the mix a listing would make). A trace of the store's queries: a seen role reading two more names under a live alias runs none (it
ran the alias's SQL for each). `acl_policy_chunks.test` adds an object grant under an alias read qualified and by the
MAIN reading, a name under the alias no relation declares, a relation declared under it (the relation, not the alias),
a schema grant on the alias's path deciding a write under it, a MAIN capability (`temp`) held with one MAIN catalog and refused with two - and fails when the alias's grants are read
on the whole name instead of `path_case`, or a MAIN capability is answered without `unique_main` (both checked). The
snapshot case of phase 2 now answers the adopted version (no access) and, once the node adopts the write, the new one.

## Enforcement & security

The rows are the same rows: the chunks hold what the queries read, each chunk one snapshot of the version the node
adopted, and the assembly after them is the one that runs today. A chunk of another version is never kept and never
combined with this one's (the resolution reads by SQL then); a version change starts a new epoch, so no chunk built
under an older policy is read again; a chunk evicted is rebuilt from the catalog, never guessed. A role absent from a chunk holds no grant there, as a row
absent from the query. The comparison mode proves it on the whole suite before the SQL path is removed.

## Testing

- `test/bench/catalog_scale.py` gains a memory section: N distinct objects and N distinct role sets read in one process,
  `duckdb_memory()` by tag and the process's RSS at its end, and the same under a `memory_limit`; targets - a new role
  set's first statement under 2 ms, RSS outside the pool not growing with role sets, RSS under a limit within the
  native process's + a constant.
- The suite under `ACL_RESOLVER_COMPARE=1` (CI) and `acl_policy_chunks.test` (phase 2, above).
- The TTL: an object's description built again after the TTL (a comment changed in the source is seen then, not
  before); a role set's callable functions see a function an extension added after the TTL; an entry unused for the
  TTL is gone after the sweep; `0` keeps the version as the only bound.
- Masks and column tests stay current with no cache: a live object's source gains a column - a masked read and an
  `EXCLUDE` test see it at the next statement (pinned, so a future cache does not take it away).

## Alternatives considered

- **An eager snapshot of the whole policy per version**: 30,000 objects x 2,000 roles x columns in memory on every node,
  most of it never read (the owner).
- **The roles as a prepared statement's parameter**: duckdb plans a prepared read again at every execution.
- **Bigger caches**: a new role set's first statement stays 14 ms; the bytes stay outside the pool.

## Phases

1. The memory accounting of what exists - the per-role-set maps as `ObjectCache` entries with a weight, the TTL on
   the entries that read the source or the node, the idle sweep - and the bench's memory section. Built.
2. The chunks and the C++ assembly for `LookupRelation` / `ResolveFunction`, their versions and write values, with the
   comparison mode and its CI job.
3. `LookupSchemaAlias` and a role set's catalog-level reads from the same chunks (known roles, rights and claims stay
   cached per role: measured, no gain worth the change).
4. The SQL path removed after a release under the comparison job.
