# Spec 237: a principal's wrong column name leaves the sources' caches alone

- **Status**: implemented
- **Date**: 2026-12-24
- **Author**: Claude, from the load run on Azure (a PostgreSQL source of 14,000 tables)
- **Amends**: spec 216 (the PostgreSQL attachments' caches), spec 155 (a principal's errors)

## Summary

A principal's statement that names a column which is not there no longer makes a node forget its PostgreSQL sources. The
client reads the same error.

## Problem

postgres_scanner takes any "column not found" for a sign that its cache is old. It clears every PostgreSQL attachment of
the node and has duckdb plan the statement again (`PostgresExtensionState::OnPlanningError`). It does not look at which
source the statement read, or whether the name could be in one: a misspelt column of a SQL Server table does it too.

The next statement on a PostgreSQL source reads its whole schema again. On the load stand that is 1.2 s with nothing
else running (1.9 s for a read that takes 0.7 s), for every client of the node. One misspelt name costs everybody.

Columns declared in the virtual catalog do not change this: the name is refused at the node, but duckdb raises the error
and postgres_scanner answers it whatever the list came from.

## Design

duckdb calls an operator extension's `Bind` when a statement did not bind, inside the planner, before the error reaches
the extensions that may ask for another plan (`ClientContextState::OnPlanningError`; their order is a hash map's, so acl
cannot count on being asked first). acl registers one (`PrincipalErrorExtension`, `acl_profile.cpp`). For a principal's
statement - neither the operator's nor NATIVE - whose error is `COLUMN_NOT_FOUND`, it raises the same error under a
subtype of acl's, `ACL_COLUMN_NOT_FOUND`. No scanner answers that one. `ScrubPrincipalError` (spec 155) puts duckdb's
subtype back before the client reads the error.

**What this gives up**: a column added to a source outside acl used to appear at the first statement that failed on it.
It now appears when the source is refreshed (`REFRESH SOURCE`, spec 218). A principal's own `CREATE`, `DROP` and `RENAME`
reset the other nodes as before (spec 214); a principal cannot add a column.

## Enforcement & security

No decision changes and no error says more: the scrub sees the error it saw. A principal also loses a way to make a node
read its sources again at will.

## Testing

- `test/cpp/test_acl_column_error.cpp`: a watcher that acts as postgres_scanner's does. A principal's reads, writes,
  subqueries, a Prepare, a bound connection: never told; the text, `error_subtype` and the JSON form as duckdb writes them. The operator's and
  NATIVE statements: told.
- `test/sql/integration/acl_column_error_postgres.test`: the real scanner. A column added past acl stays unknown to a
  principal until the refresh, whatever wrong names it sends; the operator's statement heals itself.

## Alternatives considered

- **Advice alone** - describe the objects of a PostgreSQL source with their columns. It is in the docs for what it does
  give (the principal sees what the administrator wrote); a test on the stand showed the cache cleared all the same.
- **Resetting only the attachments the statement reads.** postgres_scanner clears all of them in one call of its own.
- **Refusing unknown columns in the rewriter.** A binder of our own beside duckdb's.
