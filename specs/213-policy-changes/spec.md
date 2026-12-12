# Spec 213: a policy version and what it changed - a node drops only what a change touched

- **Status**: implemented - stages 1 (A, B) and 2 (C, D) in duckdb-acl; stage 3 (the delivery) is hugr-node's and the
  orchestrator's (the owner, 2026-12-12: "with versions and what changed, right")
- **Date**: 2026-12-12
- **Author**: the owner's direction after hugr-platform's load test (spec 020), Claude

## Summary

Today every write to the policy bumps one counter, `policy_version`, and every node then drops all of acl's caches.
A listing built across a bump is refused. That includes a principal's own DDL record: dbt creates, renames and drops
its models all the time.

This spec changes three things:

- **A.** A write that changed nothing bumps nothing.
- **B.** A listing no longer fails because the version moved while it was built.
- **C.** Each version records what it changed (`policy_changes`). The node that wrote, and every other node at its
  next freshness check, drops only the cache entries the change touched. A full flush stays for anything not proven
  local.

## Problem

Measured on hugr-demo (2026-12-12, hugr-platform main ded14ae, hugr-node v0.5.0, the spec 020 load run):

- **The trigger.** dbt-duckdb over quack ran about 950 principal DDL statements in 5 minutes (311 CREATE, 424 RENAME,
  216 DROP). `policy_version` went from 18 to 949.
- **What a bump costs.** Every bump makes each node take a new cache epoch (`CatalogBackend::EnsureFresh`:
  `cache_epoch = NewCacheEpoch()`, `function_model.reset()`). The writer does this at once, the others within
  `acl_version_check_interval` (1 s). Every cache is then rebuilt by queries to the catalog's PostgreSQL:
  - `acl_role_chunk`, `acl_name_index`, `acl_object_chunk`, `acl_function_chunk`;
  - `acl_rights`, `acl_known_role`, `acl_role_claims`, `acl_session_scripts`;
  - `acl_objects` / `acl_functions` (resolved policies, negative ones included);
  - `acl_listing_objects`.
- **The effect.** p95 went from about 0.3 s to 4-5 s across every class of every client.
- **Listings refused.** A listing takes visibility from the chunks of version V (`acl_principal_objects`) and reads
  the objects' facts (columns, types, comments) by SQL at execution. It refuses, with "the policy changed while the
  listing was built - run it again", when the stored version moved meanwhile (the `vcheck` CTE, and the chunk readers'
  `scope.version != version`). This refused 26 of the listings and 26 of 80 dbt runs. A quack client's `ATTACH` is
  such a listing.
- **Measured on the CLI, under a live schema alias** (the ETL's `taxi.marts` / `taxi.staging`):
  - a principal's `CREATE TABLE` and `DROP TABLE` write nothing and bump nothing;
  - `ALTER TABLE … RENAME` bumps although nothing was written: the object has no record, so `CatalogRenameRelation`
    adds no statement, and `WriteWithReads` bumps unconditionally;
  - a principal's view always writes its record (spec 169), so it bumps on create, rename and drop;
  - dbt's table materialization does create tmp, rename old to backup, rename tmp to final, drop backup: two flushes
    of every cache on every node, per model, per run.

## Design

### A. A write that changed nothing bumps nothing

`CatalogBackend::WriteWithReads` already knows the statements it ran. When the body added none, and `after_writes`
reports that it wrote nothing, the transaction is rolled back. Nothing is bumped, no `written` event is emitted, and
the call answers the current version. `after_writes` (a capture such as `CaptureAfter`) says whether it wrote. A
rename of an object under a live alias stops being a write. A view's record is still a write.

### B. A listing does not break on a version change

- **Visibility and column tests** come from the chunks the listing reads when it is built: the adopted version.
- **The objects' facts** (columns, types, comments, the spec 039 marks) are read as they are at execution.
- **Removed:**
  - the `vcheck` CTE;
  - the refusals in `VisibleFunctions`, `MetadataListingSql` (role chunks), `ListingObjectRows` and
    `BuildListingObjectRows`;
  - the prepared listing's "prepare it again".
  A prepared listing reads the version adopted when it runs.
- **Why it is safe.** Facts are the object's, never a grant's. Masks and tests come from the chunks (spec 158), so a
  newer fact never shows more than the role's grant allows. An object a newer version made visible is not listed,
  because it is not visible at V. One a newer version hid is listed until the next build. That is the same window as
  today's freshness interval, and a read is enforced when it runs, not by the listing.

### C. What a version changed

**The log.** `policy_changes(version BIGINT, kind VARCHAR, vcat VARCHAR, name VARCHAR)`, schema v31.

**One transaction** (the owner, 2026-12-12). The policy's statements, the version's bump and the version's log rows
are written in one transaction, `WriteWithReads`'s, in this order:

1. the writer's statements;
2. `after_writes`;
3. the bump (`UPDATE meta … + 1`), whose row lock serializes writers from every node;
4. the version read back in the same transaction;
5. the log rows, `INSERT INTO policy_changes` at that version;
6. the pruning;
7. `before_commit`;
8. `COMMIT`.

A failure at any step rolls everything back. No reader ever sees a version without its rows, rows without their
version, or the policy's change without either. The log rows carry the version the transaction itself bumped to, so
two writers can never claim the same version, and a version committed without rows cannot happen. If it is ever seen,
it is the gap that flushes.

**Reading.** A node reads the version and the rows past its own in one snapshot: one query, or `InSnapshot`. A reader
under READ COMMITTED therefore never takes version `b` with rows only up to `b - 1`.

The rows:

- `kind = 'object'`: a named object of one catalog, a relation or a view, by `(vcat, vname)`. A rename writes two rows,
  old name and new.
- **Anything else** has no row. A version with no row, as built, means "anything": every writer that declares nothing
  (and `Write`, and hugr-node's cluster writes on `config_version`) writes no row, so a writer is precise only where it
  was made so. A row of any kind other than `'object'` (`'all'`) is read the same way.
- **Who declares `'object'`**: only the writers of a principal's DDL records:
  - `acl_register_created` / `_existing` / `_view`;
  - `acl_rename_relation`;
  - the record's drop;
  - spec 154's undo at the client's ROLLBACK.
  They declare it only when every table they touched is object-level: `relations`, `relation_columns`,
  `relation_types`, `relation_write_values`, `object_columns`, `column_comments`, `keys`, and the name's own
  `schema_dropped` mark. A drop that also removes an object grant (`role_object_caps`) or a reference declares nothing
  (the full flush). Spec 154's undo declares nothing. The writer
  knows its own statements and declares; a statement's text is never read to find out.
- **Pruning** (the owner, 2026-12-12: a setting, 0 = manual, and a function the orchestrator calls).
  `acl_policy_changes_kept` (GLOBAL, default 1024): the writer deletes the rows more than that many versions behind
  its own, in the same transaction (step 6). `0`: the writer never deletes. `acl_prune_policy_changes([keep])` deletes
  the rows more than `keep` versions behind the current one (default 1000: a node further behind takes the full flush
  and reads none of them), answers the count, and bumps nothing. The platform calls it, when ready or on a schedule;
  `platform.prune_policy_changes([keep])` is the `cluster` bundle's (`INFRASTRUCTURE`) or passthrough.

**Generations instead of one epoch.** The epoch stays, as the full flush. Beside it:

- **A name's generation.** A counter per folded leaf name, the last part of `vname`, shared across catalogs. Keys that
  are resolved by a written name carry the generation of the name's leaf:
  - `acl_objects`, negative entries included: dbt's existence check before a CREATE leaves a "not found";
  - `acl_object_chunk`;
  - `acl_description`.

  Functions are written by the operator only, which declares nothing, so their caches keep the epoch alone.
  A change to `(c, s.t)` bumps `t`'s generation. Every resolution of any written name ending in `t` is then read
  again, in any catalog or schema, under any `USE`, whether bare or qualified. Over-dropping a namesake is accepted;
  under-dropping is not possible.
- **The objects' generation.** A counter bumped by every `'object'` change. `acl_name_index` and
  `acl_listing_objects` carry it, so the name index is rebuilt by its one query and listings are built again.
- **Untouched:** `acl_role_chunk`, `acl_rights`, `acl_known_role`, `acl_role_claims`, `acl_session_scripts` and the
  function model stay. An object change touches no grant; if it did, it was declared `'all'`.

**On the node that wrote.** After the commit, it applies its own rows: it bumps the generations and adopts the new
version without a new epoch. The session's next statement sees its new object at once (dbt creates and then uses).

**On every other node, at its freshness check.** The version moved from `a` to `b`, so the node reads
`policy_changes WHERE version > a`, one query beside the version's.

- **Targeted.** It applies the rows as the writer did and adopts `b` without a new epoch, only when all of these hold:
  - there is a row for every version in `(a, b]`;
  - every row is `'object'`;
  - `b - a <= 1000`.
- **Full flush.** Otherwise it takes a new epoch, as today:
  - an `'all'` row;
  - a gap: a version without a row, or rows pruned past `a`;
  - too many changes;
  - an unreadable log;
  - a function-driver source, which has no log.

**Consistency.** A chunk kept from version V for an object no change named is that object at `b` too, and the log
proves it. A chunk of a named object is never read again, because its key's generation moved. The resolver's
`ChunkScope` carries the adopted version and epoch as now; "consistent" means "read at the adopted version or kept
across proven changes".

### D. Telling the other nodes: a hook, the platform's to fill

acl alone is one node: it learns of another node's write by its freshness check, every `acl_version_check_interval`.
Telling the nodes at once is the platform's job (the owner, 2026-12-12): node → orchestrator → the platform's nodes.
acl gives the contract and keeps no transport.

- **Out: `NodeTraits::policy_written(int64_t version)`**, the trait hugr-node already fills.
  - When it is called: after a write committed and after the writer applied its own rows.
  - What it carries: the version only, never what changed.
  - Where it runs: after the commit, on the writer's thread, still under acl's write lock. It must not block and must
    not write the policy; hugr-node queues the notice. `Write` reads its version back in its transaction to tell it.
- **In: `PolicyStore::PolicyNotice(int64_t version)`**, which hugr-node calls for each notice the orchestrator relays.
  It only notes the newest version told (`-1`: "something changed"). The next statement whose freshness check is due
  reads the store and applies everything from the adopted version to the newest:
  - the version and the log rows past the node's own, read in one snapshot;
  - then the targeted apply, or a full flush.
  A notice never says what changed, so a node reads what changed from the store's log, where only a policy writer can
  write. A lost, late, repeated or forged notice costs one extra check at most, never a stale entry.
- **No poll: `acl_policy_notices`** (GLOBAL, default false; the owner, 2026-12-12: "a poll is not needed"). hugr-node
  sets it when it delivers notices. The node then reads the policy store only in three cases:
  - a notice is past the adopted version;
  - this node wrote (its own write, at once);
  - a read found the store past the adopted version (`StoreMoved`: a chunk read at a newer version).

  A listing's "read the version now" (`Recheck`) does nothing under notices: it lists at the adopted version, which B
  made safe.
- **Many writers at once: one apply per interval.** Under notices, `acl_version_check_interval` is the least time
  between two applies, a second by default. Everything told within it is applied together, from the adopted version to
  the newest. Up to 1000 versions apply targeted (the writer keeps 1024 rows behind its own); past that, a full flush.
  Many clients changing the policy in different places at once therefore cost one apply per second per node, not one
  per write.
- **Without hugr-node, nothing changes.** `acl_policy_notices` is off, and the poll stays every interval. A version
  nobody announces is not seen under notices until the next notice, which reads everything up to the current version.
  That includes an operator's raw SQL into the store, which is already discouraged (it must bump the version) and which
  no node announces.
- **The audit reports, never drives.** The `written` policy event carries the change's kind (`object` / `all`) and
  its names. acl_otel then shows who changed what and why the nodes flushed (no statement text, no secret: spec 069).
  An event is never a source for invalidation:
  - the audit is optional, batched and lossy;
  - it is emitted after the commit, not in its transaction;
  - a node would read another's stream from a collector, where a forged "only X changed" could hide a grant's
    change.

**Where each part lives** (the owner, 2026-12-12):

- **duckdb-acl, this spec:** the versions, the log in the write's transaction, the targeted invalidation, and the hook
  contract (both directions).
- **hugr-node and hugr-platform, specs of their own:** the delivery. A node reports `policy_written` to the
  orchestrator; the orchestrator tells the platform's nodes; each node calls `PolicyNotice`. hugr-node sets
  `acl_policy_notices` (no poll) and the batching interval.

## The stores and the sources (documentation)

- **The catalog databases** where the log runs (the owner, 2026-12-12: PostgreSQL, SQL Server, SQLite; MySQL not
  needed):
  - PostgreSQL and SQL Server have integration scenarios (`acl_catalog_postgres.test`, `acl_catalog_sqlserver.test`,
    the log section included). PostgreSQL runs in CI; SQL Server was run locally, migrated from v29 to v31.
  - SQLite was run by hand with duckdb's own v2.0.1 sqlite extension, in its one schema
    (`acl_use_db('store', 'main', true)`).
  - DuckLake cannot hold the policy: no PRIMARY KEY. policy-catalog.md said it could; it now lists the four databases
    that work.
- **The sources' own metadata caches.** A DDL through one node updates that node's source cache only; the others keep
  theirs. policy-catalog.md documents, per extension, what bounds the cache and what clears it, read from the
  extensions' sources:
  - mssql: `mssql_catalog_cache_ttl`, default 0 = manual refresh only; `mssql_invalidate_cache(db[, schema[, table]])`,
    `mssql_refresh_cache(db)`; `mssql_statistics_cache_ttl_seconds` for row counts.
  - postgres_scanner: no TTL. Its staleness check `pg_staleness_query_enabled` (registered `false` in the pin, although
    its description says on for PostgreSQL) checks `pg_class` and reloads what changed. Measured on PostgreSQL, a
    second attachment standing in for another node: without the check a table made elsewhere is found when named, but
    is missing from listings, and an altered one keeps its old columns; with the check both are seen.
    `postgres_clear_cache()` clears every PostgreSQL attachment.
  - mysql_scanner: no TTL; `mysql_clear_cache()`.
  - sqlite: per transaction.
  - ducklake: per snapshot.
  Clearing them from the log (a source's object named in `policy_changes`) is a possible follow-up; the owner chose
  TTLs and documentation for now.

## Stages

1. A and B: no bump without a write; a listing that never breaks on a version move.
2. C and D: the log, the generations, the targeted apply on every node, and the hook contract.
3. hugr-node and the orchestrator deliver the notices (their specs), then the spec 020 load runs again.

## Enforcement & security

- **Atomic.** The policy's change, its version and its log rows commit together or not at all, in one transaction of
  the store. A node reads the version and the rows in one snapshot.
- **Fail toward flushing.** Every doubt (`'all'`, a gap, too many, unreadable) is today's full flush. A wrong
  declaration can only cost a flush when a writer declares `'all'` too often. It can drop too little only if a writer
  declares `'object'` for a grant-level write, so the writers that may declare `'object'` are listed, few, and each
  carries a test that it touched only object-level tables.
- **Negative entries are dropped by name.** A principal's "not found" for `t` dies with `t`'s generation, so a created
  object is never hidden behind it.
- **Visibility is still decided at read.** A listing is a description: B lets it be up to one freshness interval old,
  as caching already does. No read is admitted by a listing.
- **Grants, roles, identity and catalogs** are changed by writers that declare nothing, so they still flush everything
  everywhere, exactly as today.

## Testing (planned)

- **A.** On the CLI scenario above, a principal's RENAME under a live alias leaves `policy_version` unchanged and emits
  no `written` event. A view's record still bumps it.
- **B.** A listing whose version moves while it runs (a write from a second connection between build and execution)
  answers, refuses nothing, and lists at the adopted version. The same holds for a prepared listing.
- **C, on one node:**
  - after a principal's CREATE of a record, the epoch is unchanged;
  - the role chunk is still the same entry (no build counted, `CountLoad`);
  - the object resolves at once, including after an earlier "not found" for its name;
  - a grant write still takes a new epoch.
- **C, another node's writes, as built** (`acl_policy_changes.test`). Two duckdb instances cannot open one store
  file, so the other node is its writes: the version and its rows put in the store by raw SQL in one commit, read with
  `acl_version_check_interval = 0`. Checked:
  - an object's row: targeted, and the role chunks stay;
  - a version with no row: the full flush;
  - a gap (two versions, one row): the full flush;
  - an `'all'` row: the full flush;
  - more than 1000 versions: the full flush.
- **The writers.** For each writer that declares `'object'`, the tables it touched are the object-level list.
- **Atomicity.**
  - A write whose log insert fails rolls back: the policy, the version and the rows all stay as they were.
  - A second connection reading in one snapshot while a write is open sees the old version and no new rows.
  - Two writers on two instances over one store get consecutive versions, each with its own rows.
- **Load.** The spec 020 run again: no listing refused, and p95 back near the run without DDL churn.

## Alternatives considered

- **A version per part** (grants and roles; objects per catalog). Fewer caches dropped than today, but it still drops
  a whole catalog for one object, and every cache key would change. The log is per object, and the writer and the
  other nodes work the same way.
- **Retry a listing at the new version.** Under steady churn it still fails, and it only hides the cost.
- **Keep the objects' facts in the chunks too**, so a listing is wholly version V. This is cleaner but larger, and B
  makes it unnecessary for correctness.
- **Derive what changed from the OTel audit** (acl_otel's records). This is rejected, for the reasons in D: the audit
  is optional and lossy, it is not in the write's transaction, and a forged event could hide a grant change. The audit
  reports the log; it does not replace it.
- **Have principals' DDL write no record at all.** Not possible for views (spec 169) or for an expansion's objects
  (spec 151), which only their records show.
