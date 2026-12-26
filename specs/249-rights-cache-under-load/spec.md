# Spec 249: the rights cache holds under load, a listing reads the role's own

- **Status**: implemented
- **Date**: 2026-12-26
- **Author**: the owner's request, the agent
- **Amends**: specs 189 and 203 (whose the caches are), 213 and 220 (what a version drops), 119, 205, 224 and 243 (what
  a listing reads)

## Problem

A run on Azure (4 nodes, a catalog of 18,000 objects, dbt writing the policy all the time) spent half a second and more
on a statement's rights, where a warm check takes under half a millisecond. Reproduced on one machine:

- **Memory.** The rights were entries of duckdb's object cache. When a statement needs memory and the blocks cannot be
  evicted, duckdb empties that whole cache. Every statement then read its rights again, and those reads, short of memory
  too, were refused: `policy store failed`.
- **Writes.** The names index was one for all catalogs. Any object created anywhere dropped it, and the next statement
  read every name of the policy.
- **Listings.** The objects a listing shows were joined with the policy's tables. A join is no filter a scanner sends, so
  each listing read the tables whole, some of them five times, whatever the role held. A listing that named no catalog
  also visited the physical sources of every catalog of the policy.

## Design

**The cache is acl's, with its own limit.** `PoolCacheRegistry` holds the entries: counted in the pool under
`OBJECT_CACHE`, never the pool's to evict. `acl_policy_cache_limit` bounds them, a size or a percentage of
`memory_limit`, `256MB` by default; over it the least recently used goes. With `0`, and for an entry larger than the
limit, duckdb's cache holds it as before.

What it takes, over 18,000 objects of 4 columns without masks:

| read | held |
| --- | --- |
| 1 role, 1 table | 1.6 MiB (the catalog's names 1.5, shared by all) |
| 100 roles, a table each | 2.6 MiB |
| 500 roles, a table each | 7 MiB |
| and 100 of them 100 tables each | 23.5 MiB |

**A version drops what it changed, and reads nothing.** Each entry carries tags: the role, catalog, object, schema or
source it was made of. Adopting a version drops the entries whose tags it names. What replaces them is read when a
statement needs it.

- The names index is one per catalog. A relation written marks its name alone; the name is read when asked. Past 1024
  marked names the catalog's index is dropped.
- `acl_policy_settle` (500 ms, with `acl_policy_notices`): a series of writes is adopted together, once it pauses, and
  never later than `acl_version_check_interval` after its first write.
- A node never adopts a version older than the one it has.

**A policy read waits for memory.** One that met out-of-memory is tried again, up to `acl_policy_memory_wait` (5000 ms),
then refused as before.

**A listing reads the role's own.**

- `acl_listing_facts(part, roles, ...)` replaces the policy's tables in a listing's SQL. It takes the objects the
  listing shows when it runs, and asks the store for their rows by name. Past 1000 names it asks for the role's catalogs
  whole, which costs less than the list. The tables are read together, once a statement.
- The physical readers take the roles, and read the sources of the catalogs they hold.
- Both are decided when the listing runs, so a prepared one shows a catalog granted since.
- A principal's functions are read the same way.

**Counters**, exported by acl-otel as every other: `acl.policy.checks{cache}`, `acl.policy.check_us{cache}`,
`acl.policy.read_us`, `acl.policy.cache_evictions`, `acl.policy.memory_waits`, `acl.streams.queue_passed{ask,line,outcome}`,
`acl.streams.queue_wait_us{ask,line}`.

## Enforcement & security

- Tags only drop. An entry's key still carries the epoch and the generations it was read at, so one whose drop was
  missed is not found under the new key.
- The settle delays a revoke by at most `acl_version_check_interval`, the bound that held before. The node that wrote
  adopts at once.
- A policy read that never gets its memory is refused: nothing is admitted without rights.
- `acl_listing_facts` is in the never set, as every `acl_*`. It narrows what is read; what is shown is still judged by
  the resolver's rule.

## Measured

12 clients, one PostgreSQL, writes to the same catalog all the time, the whole statement p50 / p95 in ms:

| memory | before | after |
| --- | --- | --- |
| enough | 0.45 / 0.74 | 0.44 / 0.69 |
| 1200 MB, 6 heavy reads | 116 / 346, 783 refused by the policy store | 0.82 / 2.9, none |
| 600 MB, 6 heavy reads | 107 / 313, 855 refused | 0.59 / 1.3, none |

Listings, PostgreSQL 1 ms away, 18,000 objects in the catalog, warm, ms (the first run of a pair, the machine quiet):

| listing | 10 tables seen, before | after | all 18,000 seen, before | after |
| --- | --- | --- | --- | --- |
| `information_schema.tables` | 58 | 46 | 63 | 77 |
| `tables` of one schema | 40 | 32 | 41 | 34 |
| `information_schema.columns` | 247 | 128 | 309 | 275 |
| `columns` of one table | 179 | 82 | 165 | 77 |
| `duckdb_tables()` | 239 | 134 | 320 | 236 |
| `information_schema.schemata` | 28 | 27 | 44 | 52 |

A role that sees the whole catalog pays some 10 ms more on the two smallest: the facts are read in a transaction of
their own. What is left of `columns` is planning (about 30 ms) and the round trips of two reads.

## Testing

- `test_acl_pool_cache.cpp`: the limit, the order of eviction, the tags, a short pool; `test_acl_policy_version_writes.cpp`:
  the settle, a prepared listing and a later grant.
- `acl_names_by_catalog.test`, `acl_rights_under_change.test`: what a write reads again.
- `acl_listing_own_catalogs.test`: a failing source of a catalog the role does not hold is never tried.
- The whole suite with `ACL_RESOLVER_COMPARE=1`.

## Alternatives considered

- **A share of the node's memory by default**: 2% of 128 GB is 2.5 GB nobody uses.
- **The role's catalogs as constants of the listing's SQL**: a prepared listing would miss a catalog granted later.
- **Stopping statements that read an older version**: a loaded key is shared already, and a stale one is not kept.

## Follow-ups

- A cold object takes 11 round trips to the store; the owner takes that as it is.
- PostgreSQL's scanner asks by `ctid`, so a read by name is still a scan of the table on the server.
