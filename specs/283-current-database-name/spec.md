# Spec 283: the current database is a name, not a listing

- **Status**: implemented
- **Date**: 2027-01-02
- **Author**: hugr-lab
- **Builds on**: 010 part 3 (the session's identity), 114 (`USE`), 205 (one MAIN catalog), 250 (the TDS door)

## Summary

Under a principal `current_database()`, `current_catalog()` and `current_catalog` become a constant: the principal's
MAIN catalog. They used to become a query over the listing behind `SHOW SCHEMAS`.

## Problem

The listing collects every schema the role sees, and the query kept only one name of it. That took about 10 ms with one
table in the catalog. The TDS door asks for the name twice when a client resets its connection, and a driver's pool may
ask for a reset before each statement (go-mssqldb does): a point read took 21 ms instead of 0.5.

## Design

`BuildCurrentDatabaseExpr` (acl_rewriter.cpp) takes the name from `PrincipalMain()`, by which a bare name is resolved,
so the two cannot disagree. What a client reads is the same, but for one case: a MAIN catalog in which the role sees
nothing is named now, since bare names resolve in it, and was NULL. In detail:

- the catalog's name as listings show it, unquoted;
- NULL of type VARCHAR with no MAIN catalog or with several;
- after `USE`, the session's catalog (spec 114), a constant before this spec too;
- where an expression may stand: the name is a cast of the constant, since duckdb refuses a bare literal in `ORDER BY`
  and `DISTINCT ON`. `current_schema()`, and the database after a `USE`, were bare literals and were refused there;
  they are casts now too;
- with no policy catalog (the memory store): refused, as before.

## Enforcement / security

The name is of a catalog the principal holds, from its own grants, and `USE` takes the same ones. The physical default
database is still never named.

## Testing

- `acl_metadata_leak.test`: the plan of `current_database()` and of `current_catalog` holds no join, CTE, filter or
  aggregate (fails without the change); the names in `ORDER BY` and `DISTINCT ON`; a role with no MAIN
  catalog reads NULL.
- `acl_listing_one_rule.test`: two MAIN catalogs give NULL, a VARCHAR.
- Names with capitals and spaces, `USE`, view-as: the tests that were there (`acl_quoted_names.test`,
  `acl_session_use.test`, `test_acl_view_as.cpp`).
- Measured on macOS, go-mssqldb with a reset before each statement, p50: `SELECT 1` 20.7 ms before, 0.5 after; a point
  read 20.8 and 0.6.

## Alternatives

- Keeping the name in the TDS door between resets: a second copy of it, and other clients that ask would stay slow.
