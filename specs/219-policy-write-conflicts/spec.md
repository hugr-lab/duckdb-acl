# Spec 219: a policy write waits for the version row instead of losing to another node's

- **Status**: implemented
- **Date**: 2026-12-14
- **Author**: the hugr-platform load test with a catalog administrator (its spec 028, relayed by the platform session),
  Claude
- **Builds on**: spec 006 (several nodes on one policy catalog), 094 (`RequireWritableSchema`), 198 (one node's writes
  hold `write_lock`), 211 (a refusal by the store says its class), 213 (a no-op write is no version; the change log)

## Problem

Under load, 4 of 10 cycles of a catalog administrator's management statements (`CREATE VIRTUAL TABLE`, `GRANT TABLE
… RLS`, `DROP VIRTUAL CATALOG … CASCADE`) were refused with `acl: the policy store failed (Invalid) - the statement is
refused`, while dbt's DDL records were written from another node into the same PostgreSQL policy catalog. The
catalog's PostgreSQL log, every time:

```
ERROR:  could not serialize access due to concurrent update
STATEMENT:  UPDATE "acl"."meta" SET "value" = CAST((CAST("value" AS BIGINT) + 1) AS TEXT) WHERE ("key" = 'policy_version')
```

postgres_scanner's transactions are REPEATABLE READ (its default; hugr-node attaches the catalog without
`isolation_level`). Every policy write was one transaction ending in the version bump: its reads and writes first,
the `UPDATE` of the `policy_version` row last. When another node committed a write while this one ran, the bump waited
for that commit and PostgreSQL then refused it as a serialization failure; `CatalogBackend::WriteWithReads` rolled back
and refused - `write_lock` orders one node's writers only. The administrator's writes (probes and reads before the
bump) lost; dbt's records (short) won. Nothing on the node said why: the audit had only `admin allowed`, the client the
class (spec 211), the cause was in PostgreSQL's log alone.

## Design

- **The version row first** (`CatalogBackend::BeginWrite`): a write transaction's first statement takes its version row
  - the bump (`WriteWithReads`, `Write`, every version key: `policy_version`, hugr-node's `config_version`), or for the
  change log's prune (`PruneChanges`, which moves `changes_pruned`, a row the policy writers move too) the row written
  as it stands. A writer on another node then waits on the row instead of losing at its end, and everything the write
  reads after it sees what that writer committed. `RequireWritableSchema` runs after it, inside the transaction.
- **A conflict there is tried again**: under REPEATABLE READ the writer that waited is still refused once the other
  commits - but nothing of this write ran yet, so a new transaction takes the row again, up to 8 tries (by time since spec 263), after a pause
  doubling from 10 to 400 ms, jittered ±50 %. A conflict is read in the store's text (`IsWriteConflict`: PostgreSQL's
  serialization failure and deadlock, SQL Server's snapshot update conflict and deadlock victim, MySQL's deadlock,
  duckdb's own conflict - postgres_scanner throws PostgreSQL's text, no SQLSTATE). Past the tries, or any other error,
  the write is refused as before.
- **The version a write answers**: the one its bump made; a policy write that wrote nothing (spec 213 A) rolls back and
  answers the one before it. Inside a write the row holds the write's own bump: spec 154's undo, which compares the
  store's version with its own writes, reads one less.
- **What the node says** (`FailWrite`): every write the store refused - its stage (`begin` | `version` | `read` |
  `write` | `commit`), the error's class, whether a conflict - is counted `acl.policy.write_failures{stage, class,
  conflict}` and audited as a `policy` event `write_failed` at `denied` (`reason_code` `write_conflict` |
  `store_error`; the reason names the stage and class, never the store's text: it carries the SQL acl sent - policy
  values, spec 069). A retry is counted `acl.policy.write_retries{version}`.
- **Test stand-in**: `acl_debug_policy_write_conflicts` (GLOBAL, 0) makes each write's first N tries of the row fail as
  a conflict - PostgreSQL's text, the class postgres_scanner gives.

## Enforcement & security

Nothing a write admits changes: the same statements, in one transaction, judged by the same writers. A write's reads
now happen after the version row is held, so they see every commit before it - no write is built on a policy another
node replaced meanwhile. The event carries no store text.

A write holds the version row for its whole transaction: the catalog's writers on every node are ordered by it (one at a
time), so a long write (an administrator's probes) delays the others' - instead of failing itself.

## Testing

- `acl_policy_write_conflicts.test` (the stand-in): three conflicts then the write lands - one version, three retries;
  the legacy writer (a key declaration) and the prune (no new version) retry the same way; eight conflicts - refused
  with the store's text to the operator and the class to a principal, nothing written, `write_failures{stage=version,
  class=Invalid, conflict=true}` and a `write_failed` event without the store's text.
- `integration/acl_catalog_postgres.test`, spec 219's section: another attachment of the same catalog holds the version
  row for a second (a `DO` block) while this node writes a role (`concurrentforeach`) - the write lands, no failure
  counted; without the change it is refused with PostgreSQL's serialization failure (checked).
- Two processes against PostgreSQL (psql holding the row 3 s, the CLI writing): the old build refused with the load
  test's exact error, this one wrote after one retry.

## Alternatives considered

- **Retry the whole write** (the body run again on a conflict at its end): every body must then be safe to run twice -
  some fill their caller's lists, read before-images for undo - and a long write under steady writes from elsewhere
  could lose every try.
- **READ COMMITTED for the catalog's attachment**: the platform's ATTACH, not the node's; a write's reads would mix
  versions. The order and the retry work under either.
- **A lock table or advisory lock**: the version row already is the one row every writer takes.
