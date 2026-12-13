# Spec 216: a PostgreSQL source reset without the staleness check - one attachment cleared at every level

- **Status**: implemented
- **Date**: 2026-12-13
- **Author**: the owner's decision after the v0.6.0 load test (2026-12-13, option 1: "with the reset scripts this should
  work"), measured by the session that runs the platform's load; Claude

## Summary

Spec 214 left a PostgreSQL source's table and schema changes to postgres_scanner's staleness check
(`pg_staleness_query_enabled`), and policy-catalog.md told every node to turn it on. Under a PostgreSQL policy catalog
the check made reads collapse. The owner chose to drop it: spec 214's reset now covers a PostgreSQL source at every
level. The default clears the one attachment the DDL was in - `postgres_query(…, clear_catalog_cache := true)` -
never every PostgreSQL attachment.

## Problem

The platform's load test (hugr-platform main de4ae00, hugr-node v0.6.0, nodes at 250m / threads=1; 16 Flight readers, 2
metadata browsers, JDBC, quack, 2 dbt runners into a PostgreSQL source), five minutes each:

| | the check on | off, no binding | off, a TABLE / SCHEMA binding |
| --- | --- | --- | --- |
| sales_point ok / p50 / p95 | 47 / 898 ms / 63 s | 3,699 / 11 ms / 47 ms | 3,634 / 10 ms / 37 ms |
| meta_tables ok / p50 | 3 / 68 s | 88 / 296 ms | 103 / 261 ms |
| dbt runs (ok) / p50 | 16 (14) / 33.6 s | 16 (14) | 130 (128) / 4.3 s |

- **With the check on**, every lookup of a loaded schema first runs a query against `pg_class` (oid, relname, `xmin`)
  - a round trip, outside the scanner's lock, under every statement that resolves a name there - and the whole schema
  is reloaded when the answer moved (postgres_scanner 8b9d0bb: `PostgresCatalogSet::TryLoadEntries`,
  `PostgresTableSet::GetStalenessQuery`). A `pg_class` row's `xmin` moves on DDL, and also when autovacuum or ANALYZE
  rewrites the row's statistics. The policy catalog on PostgreSQL is a schema whose tables change with every policy
  write: acl's own reads paid the round trip and the reloads.
- **With it off and no binding**, two of sixteen dbt runs failed: a `dbt run` is a new quack connection, the front may
  seat it on the other node, and that node's cache of the source was stale (`Could not rename … another entry with
  this name already exists`). Spec 214 reset PostgreSQL only at the `SOURCE` level.
- **With a binding** at `TABLE` and `SCHEMA` (`CALL postgres_clear_cache()`), every run passed after the first second
  (two failures there were the previous run's left-over tables) and dbt ran eight times faster than with the check.

## Design

- **The default for `postgres`, every level**:
  `SELECT count(*) FROM postgres_query(${database}, 'SELECT 1', clear_catalog_cache := true)`.
  postgres_scanner's `clear_catalog_cache` option clears the attachment the query names when its scan initializes
  (`HandleCatalogCache`). The extension caches per attachment - every schema at once - and offers nothing finer, so
  `TABLE`, `SCHEMA` and `SOURCE` are the same clear.
- **Not `postgres_clear_cache()`**: it clears every PostgreSQL attachment of the node, the policy store's own when the
  store is on PostgreSQL, which is what the load test's binding did.
- **Once a batch**: `RunSourceResets` runs a script text once per batch (`ran`, keyed on the text after substitution);
  the three levels of one attachment substitute to one text, so a batch clears an attachment once, however many
  tables it named.
- **No staleness check.** policy-catalog.md now says not to turn `pg_staleness_query_enabled` on, and why; the
  hugr-platform demo drops it.
- A catalog's own binding still overrides the default per level (spec 214), and `platform.source_cache_resets` (spec
  215) lists the new default.

## Enforcement & security

Unchanged from spec 214: the script is acl's default, run as the node on an internal connection; the database's name is
substituted as a string literal. `postgres_query` is in the never set for a principal - only the node runs it here.

## Testing

- Integration `acl_catalog_postgres.test` (the policy store on PostgreSQL): three more attachments of the same database
  - `src2` runs the DDL (another node), `src` is this node, `src3` another attachment. A table created through `src2` is
  missing from `src`'s and `src3`'s listings; a `source` row for `src` applied as another node's version makes `src`
  list and read it, while `src3` still does not - only the attachment the row named was cleared.
- Integration `acl_postgres.test`: the three levels' default, as `acl_source_cache_resets()` lists it.
- The platform's load run with the binding in this form, before the node re-pins (that session's).

## Alternatives considered

- **`postgres_clear_cache()` at every level** (the load test's binding): works, and clears every PostgreSQL attachment,
  the policy store's included.
- **Keep the staleness check, tune it** (`pg_staleness_query`): a round trip per lookup remains, and so do the reloads
  autovacuum causes.
- **A table-level clear**: postgres_scanner has none (its catalog set clears whole).

## Follow-ups

- hugr-node re-pins; the load policy drops its explicit binding so the default is what is tested.
