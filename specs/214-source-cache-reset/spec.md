# Spec 214: a source's metadata cache, reset on every node - scripts bound to the attached physical catalog

- **Status**: implemented (the owner, 2026-12-13: "build 214 first"). The delivery is spec 213's: notices with hugr-node
  057 / hugr-platform 023, the poll without. Not built: the `ALTER PHYSICAL CATALOG … CACHE RESET` grammar - the
  functions and platform functions write. The view `platform.source_cache_resets` is spec 215's
- **Date**: 2026-12-12
- **Author**: the owner's direction after spec 213, Claude

## Summary

Each source extension keeps its own cache of an attached database's schemas, tables and columns: mssql,
postgres_scanner, mysql_scanner. A DDL through one node updates that node's cache only. This spec binds, to each
attached physical catalog, the SQL that resets its cache at three levels: a table, a schema, the whole source. A DDL
acl sees, or an explicit command, writes a `source` row to spec 213's log, and every other node runs the bound script
when it applies that version. Each extension type has built-in defaults, so the usual case needs no script.

## Problem

Measured and documented in spec 213, policy-catalog.md "The attached sources' own metadata caches":

| extension | other nodes see another node's DDL |
| --- | --- |
| mssql | never by default: `mssql_catalog_cache_ttl` is 0 (manual refresh only); after the TTL once one is set |
| postgres_scanner | with `pg_staleness_query_enabled` (registered false): checked on each schema read. Without it, a new table is found when named but is missing from listings, and an altered one keeps its old columns, until `postgres_clear_cache()` |
| mysql_scanner | not until `mysql_clear_cache()` |
| sqlite, ducklake | at the next transaction / snapshot |

dbt on the platform creates and replaces its models through one node, the one its quack session is placed on. Every
other node then serves the old shape until a TTL expires or someone clears the cache by hand. Changes made outside
the platform (an ETL tool, a migration) reach no node at all.

## Design

### The binding: on the attached physical catalog

- **The key is the physical catalog**, the attached database's name as the nodes attach it (`ms`, `etl_pg`): the
  `phys` head acl already uses (spec 116). A virtual catalog over several sources resets each one with its own
  binding.
- **The scripts.** Three levels, each one SQL text run as the node (unprefixed, on an internal connection, as spec
  181's session scripts are):

  | level | runs when |
  | --- | --- |
  | `TABLE` | a DDL of one table (create, drop, alter, rename - both names) |
  | `SCHEMA` | a schema's DDL, or more tables of one schema in one batch than a threshold |
  | `SOURCE` | the whole source: the explicit command, or a level the extension cannot do |

- **Placeholders.** `${database}`, `${schema}` and `${table}` are substituted only as SQL string literals, quoted and
  escaped by acl. The names come from a principal's DDL, so they are never spliced as raw text.
- **Defaults by the extension type**: the attached catalog's type (`Catalog::GetCatalogType()`), when the catalog has
  no binding of its own.

  | type | `TABLE` | `SCHEMA` | `SOURCE` |
  | --- | --- | --- | --- |
  | `mssql` | `SELECT mssql_invalidate_cache(${database}, ${schema}, ${table})` | `SELECT mssql_invalidate_cache(${database}, ${schema})` | `SELECT mssql_invalidate_cache(${database})` |
  | `postgres` | none (decided; spec 216: the attachment cleared) | none (spec 216: the same) | `CALL postgres_clear_cache()` (spec 216: that attachment only) |
  | `mysql` | `CALL mysql_clear_cache()` | the same | the same |
  | `sqlite`, `ducklake`, `duckdb` | none | none | none |

- **A binding of its own** overrides the defaults per level: for a fork of an extension, an ADBC source
  (`adbc_clear_cache()`), or a level written `NONE`. It is stored in the policy, so every node uses the same:
  - table `source_cache_reset(database, level, sql)` (schema v32);
  - `ALTER PHYSICAL CATALOG <database> SET CACHE RESET (TABLE '<sql>', SCHEMA '<sql>', SOURCE '<sql>')` /
    `… DROP CACHE RESET [TABLE | SCHEMA | SOURCE]`;
  - the `policy` bundle's alone, as session scripts are (a script is the node's power);
  - `platform.source_cache_resets` lists them (spec 215).

  On the platform, `CLUSTER ATTACH … CACHE RESET (…)` may write the same binding beside the source's definition
  (hugr-node's).

### What triggers a reset

- **A DDL acl sees** (open question 2): a principal's `CREATE` / `DROP` / `ALTER` / `RENAME` whose target is physical.
  This covers objects under a live schema alias and record writers, which is dbt's case. acl knows the target
  `(database, schema, table)` where it rewrites the statement.
  - The `source` row is written after the source committed the DDL.
  - Inside a client's transaction (dbt's `BEGIN … COMMIT`), it is written at that `COMMIT`, through the same hook that
    refreshes a record's facts (`RefreshAtCommit`). If it were written earlier, the other nodes would reload before
    the change is visible.
  - An operator's `ACL ADMIN CREATE VIRTUAL …` changes no source and resets nothing.
- **The explicit command**, for a change outside acl (an ETL tool, a migration, an `ACL NATIVE` DDL):
  - `refresh_source('<database>'[, '<schema>'[, '<table>']])` for the operator and the orchestrator;
  - `platform.refresh_source(…)` for the `cluster` bundle;
  - for a principal, by virtual name - `refresh_source('<catalog>.<schema>.<table>')` - a function granted by name
    (like spec 210's `attach_lazy_sources`), so a dbt `on-run-end` can call it.

  The command writes the same row; every node runs the script, its own included.

### Delivery: through the orchestrator, one path

The owner named two ways: the policy-change notices, or a command the orchestrator runs on the nodes. They are one
path here:

- **A DDL acl sees** writes the `source` row. The version travels by spec 213's notices (hugr-node 057 / hugr-platform
  023: node → orchestrator → every node), and each other node runs the script when it applies the version.
- **The orchestrator's command** is `platform.refresh_source(…)` run on any one node. It writes the same row, and the
  same notices take it to every node, the one it ran on included.

So the orchestrator never needs to know a script or reach every node itself. It runs one command, or nothing at all
for a DDL acl saw. Without an orchestrator (several acl nodes on one store), the row travels by the poll.

### Spec 213's log, kind `source`

- **The row**: `policy_changes(version, 'source', database, '<schema>\x1f<table>')`, with an empty part for a coarser
  level. It is written in a policy transaction that bumps the version, so it travels by spec 213's notices or poll.
  Hugr-node 057 / hugr-platform 023 carry the version only and need nothing new.
- **Only an attached catalog has a cache** (the owner, 2026-12-12). A node runs a script only for a physical catalog it
  has attached now. These have nothing to reset, and their rows are skipped:
  - a lazy source not yet woken (spec 177, `NodeTraits::lazy_sources`), or one detached when idle (`LAZY IDLE`): when it
    attaches, it reads the source's metadata fresh;
  - a source outside the node's group's source set (spec 176, partial sources);
  - a catalog the node does not attach at all.

  A row that arrives while a lazy source is attaching needs nothing either: the attach reads after the DDL committed.
  The check is the database manager's (`DatabaseManager::GetDatabase`) at apply time, never a remembered list.
- **Applying it.** A node applying a version with `source` rows:
  - runs the bound script for each one whose catalog is attached, except for the rows its own DDL wrote (its extension
    already reset);
  - bumps the name generation of the table's leaf, so acl's own "not found" for the name goes too;
  - counts the version among the targeted ones: a `source` row is not "anything".
- **Folding within one batch** (everything applied together):
  - more than 32 tables of one schema become one `SCHEMA` reset;
  - more than 8 schemas of one source become one `SOURCE` reset;
  - a level whose script is the same text runs once (PostgreSQL's single `postgres_clear_cache()`).
- **Failures.** A script that fails is logged, counted (`acl.source.cache_resets{database, level, outcome}`) and
  audited (no statement text). It never blocks a statement, and nothing retries it except the next row or the TTL.

## Enforcement & security

- **The scripts are the operator's.** They are written by the `policy` bundle and run as the node. A principal
  triggers a reset only through its own DDL, which is already gated, or through a function granted to it by name. It
  never writes or chooses SQL, and the names it supplies become literals.
- **A reset changes only the cache.** It changes no data and no policy. A forged or repeated `source` row costs a
  reload, nothing more.
- **No secret** appears in the row, the metric or the audit: names of objects only.

## Decisions (the owner, 2026-12-12)

1. ~~PostgreSQL's table and schema levels~~ - decided (the owner, 2026-12-12): none by default. **Superseded by spec 216**
   (the owner, 2026-12-13, after the v0.6.0 load): no staleness check; every level clears that one attachment. A resource group's script
   turns `pg_staleness_query_enabled` on, as it sets any of the node's settings, and acl only documents it.
   `postgres_clear_cache()` remains the `SOURCE` level, for the explicit command.
2. ~~A principal's DDL resets the other nodes~~ - decided (the owner, 2026-12-12): yes - only the other nodes; the
   node the DDL ran on is reset by its extension as the DDL passes. The delivery goes through the orchestrator, by the
   policy notices or by a command it runs - one path below.
3. ~~The thresholds~~ - decided (2026-12-12): constants. Folding is an inner optimization: 32 tables of one schema in a
   batch become a `SCHEMA` reset, 8 schemas of one source become a `SOURCE` reset.

## Alternatives considered

- **Only TTLs** (documented in spec 213): no PostgreSQL / MySQL TTL exists, and a TTL is a delay for every reader.
- **A binding per virtual catalog:** one source serves many virtual catalogs, and the cache is the attachment's, so the
  owner chose the physical catalog.
- **Resetting on every node at every version:** this throws away the caches it exists to keep.

## As built

- **The rows.** `policy_changes(version, 'source', database, '<schema>[.<table>]')`, with the key built by NamePath.
  - A rename writes both names in one record (`acl_source_changed(database, schema, table, table)`), so one version.
  - Under EXPLAIN the record is dropped: an EXPLAIN runs no DDL.
- **The node's own.** The writer notes its version in `own_source_versions` before the commit. No apply of it, on any
  thread of this node, runs a script for what the DDL's passage reset already.
- **Lost rows.** Every prune - a writer's, and `acl_prune_policy_changes` - moves `meta.changes_pruned` in its own
  commit. A node whose adopted version is behind it resets every attached source and flushes.
- **When it runs.** The rows run even when the batch is not targeted (a grant in the same batch). They run after the
  backend's lock, through `RunSourceResets`.
- **The catalogs attached now** are read from `duckdb_databases()`, never the store's own database.

### The review's findings (PR #386), fixed

1. **A row that cannot be written** does not fail a principal's autocommit DDL, which has already committed in the
   source: it is counted (`acl.source.cache_resets{level: row, outcome: unwritten}`). A node inside the schema window
   writes no row.
2. **An implicit PIVOT's CTAS** under a live alias is admitted again. A source's row is no catalog record
   (`HasCatalogRecord`).
3. **EXPLAIN ANALYZE** runs the DDL, so its row stays. Only a plain EXPLAIN drops it.
4. **The prune watermark** is read after the rows, so a prune in between shows as lost, never as a quiet gap.
5. **A schema-level or source-level row** makes the version a full flush. acl's entries for every name under it, a
   "not found" included, go; its reset still runs.
6. **A principal's `refresh_source`** is resolved in the rewrite and written when the statement runs
   (`system.main.acl_refresh_source_rows(<targets>)`), so an EXPLAIN, a branch not taken or a statement refused later
   write nothing. In a view's body it is refused.
7. **More than 1000 versions behind**, the log is not read on a statement's path: a full flush, and every attached
   source resets.
8. **The operator's `refresh_source('<catalog>.<schema>.<table>')`** reads the object's record (`relations.phys`).
9. **A commit that fails** takes back its version's own-mark.
10. **A principal's schema** must be one its grants reach (a name under it resolves with `select`). An object must be
    read with `select` held; keys are compared with keys.

### The second review pass (on the fixes)

- **A principal's `refresh_source` is a record**, not an expression: the rewrite answers a constant and puts
  `acl_refresh_source_rows(database, schema, table, …)` on the decision's note, so it is written once per execution,
  after the statement - `SELECT refresh_source('c.x') FROM range(n)` is one version, not n. The arguments are flat
  VARCHARs: a record's arguments are literals, and a LIST is none.
- **No call acl emits is stored in a column's definition**: `refresh_source`, and a function granted `AS USER` (spec
  207), are refused in a principal's DEFAULT, generated column and CHECK (`in_column_definition`) - stored, they would
  run for whoever writes the table later.
- **The operator's `refresh_source`** writes once per name a chunk.
- **A catalog's name is compared as a key** in `SourceTargets`, as an object's is.

Built in PR #387 with spec 212: #386 had merged by then.

## Testing

- **`acl_source_cache_reset.test`**, with scripts that write a row so a run is seen:
  - a principal's `CREATE` / `RENAME` (one version, both names) / `DROP` under a live alias writes the rows, and its
    own node runs nothing;
  - another node's row runs the `TABLE` script with the names as literals (`it's`);
  - a catalog not attached runs nothing;
  - 40 tables in one batch run one `SCHEMA` reset;
  - `acl_refresh_source` runs on its own node too;
  - the principal's `refresh_source` is refused until granted by name; then a schema alias gives `SCHEMA`, an object
    gives `TABLE`, and an ungranted catalog gives 0;
  - a node behind the prune watermark resets every source;
  - the binding writers.
- **Integration `acl_catalog_sqlserver.test`.** Two more attachments of the SQL Server database: a table made through
  one is missing from the other (TTL 0) until a `source` row for it applies - then it is listed and read (the mssql
  default, `mssql_invalidate_cache`).
- Spec 213's tests now see the source rows: dbt's swap makes six source-only versions, and the hook is told for each.
