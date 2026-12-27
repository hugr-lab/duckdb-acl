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

- **PostgreSQL's indexes.** Its scanner writes a filter as `x = '…' COLLATE "C"`, whatever the database's collation, and
  PostgreSQL serves that from an index declared in "C" alone. Every read of one name read its table whole.
- **A load beside other writes.** `LOAD POLICY` was judged again after any other write. With one a second, to another
  catalog, 500 grants were judged five times and refused.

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
  marked names the catalog's index is dropped. An index is used with the marks of its own generation or asked for again.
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
- A principal's functions are read the same way, under the functions' generation: a function written moves no name's.
- The rows are kept in the rights cache an object at a time (`acl_object_facts`, under the object's generation). The
  store is asked for the objects nothing keeps, in one query; a write of an object reads that one again. Rows of whole
  catalogs are one entry (`acl_listing_facts`), dropped by any write of an object there.

**A listing is planned once.** Its SQL is large, its answer small, and planning was most of its time. The SQL differs
between principals only in the roles and in what is asked about, so those are given to its producers when it runs
(`ListingRun`, a state of the connection it runs on).

- The rewriter writes `acl_listing(surface, roles, catalogs, schemas, tables)`. It takes a connection with that listing
  prepared (`ListingPool`), or prepares one, sets the run, and streams the rows. Nobody waits: a pool that has none free
  makes one more.
- `acl_listing_connections` (8) says how many are kept between statements, 2 to 6 MiB each. One unused for
  `acl_policy_cache_ttl`, over the number, or left before its end is closed. `0`: planned by the statement, as before.
- The columns a statement reads are part of the prepared text, so what nobody reads is not computed.
- A connection holds its database. The pool is held by the client connections that listed something and by the Flight
  door's sessions, never by the door, the store has a weak reference: the last of them closes it and the database can
  close.
- A client's interrupt reaches the connection its listing runs on (`InterruptCarrier`, `acl_interrupt.hpp`).
- Planned by the statement as before: a listing in a client's transaction (it shows what the client wrote there), a page
  of a level (spec 224), the functions, `acl_keys()` / `acl_references()`, a principal with a share of the platform
  catalog.
- A role's column lists are constants of the SQL still, so roles with different lists have a listing each.

**The primary keys are indexed in "C" too, in PostgreSQL.** Creating the schema and `acl_migrate_catalog` make
`<table>_c` for each table that lacks it (`IndexForScanner`), by `postgres_execute`: the scanner's own DDL cannot say a
collation. It is part of creating and migrating the schema alone: a read is the same SQL over every database. No schema
version: a catalog without them is served as before, slower. SQL Server's keys are binary already (spec 033); duckdb gets
no index.

**A load of grants on objects stands beside other writes.** Such a grant reads its object, its catalog's schemas and
functions, and its role's rows (`LoadFootprint`). When the load is written, the log says what every version since its copy
changed. If none of it is in the footprint, nor a role of the loader's, the load is written as judged. Any other load, and
a version the log does not name, is judged again as before.

**Counters**, exported by acl-otel as every other: `acl.policy.checks{cache}`, `acl.policy.check_us{cache}`,
`acl.policy.read_us`, `acl.policy.cache_evictions`, `acl.policy.memory_waits`, `acl.streams.queue_passed{ask,line,outcome}`,
`acl.streams.queue_wait_us{ask,line}`.

## Enforcement & security

- A native user's new password, and `DROP USER`, forget the user the node had read (`PoolCacheDrop`). The object cache's
  own `Delete` leaves an entry acl holds, and an old ticket would open sessions for up to a minute more.
- Tags only drop. An entry's key still carries the epoch and the generations it was read at, so one whose drop was
  missed is not found under the new key.
- The settle delays a revoke by at most `acl_version_check_interval`, the bound that held before. The node that wrote
  adopts at once.
- A policy read that never gets its memory is refused: nothing is admitted without rights.
- `acl_listing_facts` and `acl_listing` are in the never set, as every `acl_*`. They narrow what is read; what is shown is
  still judged by the resolver's rule.
- One prepared listing serves every role, so the run is set before each execution and a connection serves one run at a
  time. A producer bound without roles and without a run is refused. A run that failed or was cut short gives its
  connection to nobody.
- A statement prepared outside a transaction and run inside one does not show the client's own uncommitted DDL.

- A load skips the second judgement by the log's word. A change of a kind it does not know, one of a role the loader
  holds, and a log with a gap all judge it again.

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
| `information_schema.tables` | 58 | 22 | 63 | 26 |
| `tables` of one schema | 40 | 4 | 41 | 4 |
| `information_schema.columns` | 247 | 33 | 309 | 64 |
| `columns` of one table | 179 | 5 | 165 | 5 |
| `duckdb_tables()` | 239 | 47 | 320 | 72 |
| `information_schema.schemata` | 28 | 3 | 44 | 23 |

`columns` of one table, five tables in turn, through the kept connections and without them:

| clients | without, a second | p50 / p95 ms | kept, a second | p50 / p95 ms |
| --- | --- | --- | --- | --- |
| 1 | 30 | 33 / 34 | 257 | 3.8 / 4.5 |
| 8 | 203 | 39 / 43 | 1211 | 6.3 / 7.9 |

Three reads of rights by name, 8 connections straight to PostgreSQL, 18,000 objects: 50 to 68 rounds a second without the
indexes, 4,500 with them. One client alone gains a few ms on a cold read.

`LOAD POLICY` of 500 grants beside a write a second to another catalog: 14.1 s and refused before, 2.7 s and written now.

The first listing of a kind on a node, and the first after a write of what it shows, still take 80 to 230 ms.

## Testing

- `test_acl_pool_cache.cpp`: the limit, the order of eviction, the tags, a short pool; `test_acl_policy_version_writes.cpp`:
  the settle, a prepared listing and a later grant.
- `acl_native_users.test` (with `ACL_FLIGHT_TESTS=1`): an old ticket after a new password.
- `acl_names_by_catalog.test`, `acl_rights_under_change.test`: what a write reads again.
- `acl_listing_own_catalogs.test`: a failing source of a catalog the role does not hold is never tried.
- `acl_listing_prepared.test`: one prepared listing and several roles, a later grant, comment and revoke, a client's
  transaction. `test_acl_listing_pool.cpp`: eight clients of four roles at once, the number kept, a run cut short, the
  database closes, what a write reads again.
- `test_acl_listing_rows_held.cpp`: four roles' listings and a cache with room for one. Under a load with dbt writing
  the policy a node died (SIGSEGV in `ListingFactsInit`, three cores of one stack): the loop over the shown objects held
  no reference to the rows, and the cache let go of them meanwhile. Whoever walks kept rows names their owner first.
- `test_acl_policy_load.cpp`: grants loaded beside a writer that never pauses; a dropped object, a dropped catalog.
- `integration/acl_catalog_postgres.test`: the indexes, and a catalog that lacks one migrated.
- `acl_comments_listed.test`: a comment written on anything that has one is what every listing shows next.
- The whole suite with `ACL_RESOLVER_COMPARE=1`.

## Alternatives considered

- **A share of the node's memory by default**: 2% of 128 GB is 2.5 GB nobody uses.
- **The role's catalogs as constants of the listing's SQL**: a prepared listing would miss a catalog granted later.
- **Stopping statements that read an older version**: a loaded key is shared already, and a stale one is not kept.

- **Kept connections for the reads of rights**: opening one takes 0.02 ms, and duckdb plans a query over PostgreSQL's
  tables again at every execution. A snapshot of six reads: 9.5 ms, 9.2 with a kept connection and prepared reads.
- **The names as a parameter** (`IN (SELECT unnest(?))`, `= ANY(?)`, a materialized CTE): duckdb makes a join of it and
  reads the whole table, 64 ms against 20 to 29 for the literals. No other scanner sends it either.
- **The names in batches of a fixed size**, prepared: a query costs 12 ms whatever it names. 1000 names in one take
  20 ms, by 100 135, by 10 1200.
- **One prepared text with as many slots as it may need**, the spare ones naming nothing: 1 name 24 ms against 19 for
  the literals, 10 names 25 against 23, 1000 names 29 and 29.

- **The columns themselves in "C"**: as fast as the indexes, but it alters every table of a catalog that stands.
- **`ORDER BY` in the reads**, which the scanner sends whole and without the collation: it depends on a query's shape.

## Follow-ups

- A read of rights that waits for memory does not see its statement cancelled: up to `acl_policy_memory_wait`.
- A role that sees more than 1000 objects reads its catalogs' rows again after any write of an object there.
- A cold object takes 11 round trips to the store; the owner takes that as it is.
- The scanner itself: `=` needs no collation (its `IN` has none). Fixed there, every PostgreSQL source gains.
