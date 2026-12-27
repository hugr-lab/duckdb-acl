# Spec 252: a session's temporary tables have a schema of their own

- **Status**: implemented
- **Date**: 2026-12-27
- **Author**: hugr lab

## Summary

A table a principal makes with `CREATE TEMP TABLE` (spec 050) lives in the schema `acl_session` of its connection's
temp catalog and no longer in `main`. A client writes and reads it as before.

## Problem

DuckDB puts `temp.main` first on every search path, that of a view's body and of a macro's too. So a name in the text of
a physical object could mean a table of the session's instead of the one its author meant. What a name means there is
the author's to say, not the session's. A name written whole is no way out: DuckDB takes its own database's name off a
view's text when it stores it.

## Design

- **The home.** `CREATE TEMP TABLE x` is emitted as `temp.acl_session.x`; that schema is on no search path. DuckDB's SQL
  makes no schema in the temp catalog, its catalog API does: `EnsureTempHome` makes it as DuckDB makes `main` there
  (by the system's transaction), once a connection, when a name first asks for it. A rollback leaves it.
- **Reading a name** (`TempName`): the session's own table, else one the node made in `main` - a session script's (spec
  181), `ACL NATIVE`'s -, else the session's, where a name that is not there is refused by its own name. An open
  transaction's own tables count. `x`, `temp.x` and `temp.main.x` are one table in every verb, and
  `temp.main.x.col` a column of it. Without the client's context the name is the session's own.
- **Making one** over a table the node made answers as DuckDB does for one that is there (`already exists`, IF NOT
  EXISTS); `OR REPLACE` makes the session's own over it, and dropping that shows the node's again.
- The listings say `temp`, `main` as before, each name once. What pins a session's move (spec 135) reads both schemas.

## Enforcement & security

- What the node puts into `main` itself still answers the names of physical objects: a session script's author chooses
  those names. A principal with `temp` may write into such a table, as before.
- Nothing else of a principal's gets into `temp.main`: temporary views, macros, types and sequences are not admitted
  (spec 050); a PIVOT's `__pivot_enum_*` type is the parser's.

## Testing

- `test/sql/acl_temp.test` (section spec 252): physical views and a macro read their own tables whatever the session
  made, in each spelling; reads, writes, drops, a transaction, keys between temporary tables; the node's tables.
- The Flight door's e2e: ingest into a temporary target, a script's table dropped and made again, a move.

## Limits

- `main.x.col` beside `FROM temp.main.x` no longer binds: write `x.col`.

## Alternatives considered

- **Another physical name in `main`** (a prefix): every error, listing and column qualifier would have to be said back.
- **Refusing names that physical objects use**: they are not known without reading every view of every source.
- **Taking `temp` off the search path**: it is DuckDB's, for every statement.
