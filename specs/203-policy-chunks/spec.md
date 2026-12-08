# Spec 203: a role set resolved from cached policy chunks, and acl's memory in the pool, measured

- **Status**: accepted (the owner, 2026-12-08); phase 1 implemented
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

## Enforcement & security

The rows are the same rows: the chunks hold what the queries read, at the same version, and the assembly after them is
the one that runs today. A version change starts a new epoch, so no chunk built under an older policy is read again; a
chunk evicted is rebuilt from the catalog, never guessed. A role absent from a chunk holds no grant there, as a row
absent from the query. The comparison mode proves it on the whole suite before the SQL path is removed.

## Testing

- `test/bench/catalog_scale.py` gains a memory section: N distinct objects and N distinct role sets read in one process,
  `duckdb_memory()` by tag and the process's RSS at its end, and the same under a `memory_limit`; targets - a new role
  set's first statement under 2 ms, RSS outside the pool not growing with role sets, RSS under a limit within the
  native process's + a constant.
- The suite under `ACL_RESOLVER_COMPARE=1` (CI).
- A C++ test: chunks built lazily (an untouched object has none), evicted under a small `memory_limit` and rebuilt, a
  policy write starting a new epoch; the floors bounded.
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
2. The chunks and the C++ assembly for `LookupRelation` / `ResolveFunction`, with the comparison mode.
3. `LookupSchemaAlias` and the small reads; the SQL path removed after a release under the comparison job.
