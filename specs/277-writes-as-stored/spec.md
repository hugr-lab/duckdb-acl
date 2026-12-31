# Spec 277: a write is judged by what it stores, and reads only the rows it may

- **Status**: implemented
- **Date**: 2026-12-31
- **Author**: hugr-lab

## Summary

Follow-up of specs 265 and 267. A client's condition is not computed over a row the grant's filter refuses when that
filter holds a subquery; the SET of an upsert is not either; a new row is judged by the value its column stores; an
INSERT's source carries no more values than the statement names columns; a lambda's parameter takes no name that means
something else in the statement; the depth of a statement counts the queries its DDL holds.

## Problem

- duckdb turns a filter with a subquery into a join. What stands beside it in a WHERE or an ON is computed below that
  join, so over every row, a barrier included, and an error of a cast tells the value it failed on.
- `ON CONFLICT … DO UPDATE SET` is computed for every row that conflicts, before its WHERE is asked.
- The filter was asked about the value as written (1.6), the column stored it as its type has it (2).
- The projection that judges an INSERT listed the columns the statement names, so a source with one more column passed,
  and a filter's subquery could read that column.
- In a lambda, duckdb reads `p.x` as the column x of a relation p, or the field x of a column p, before it reads it as a
  field of the parameter p. The check took it as the parameter's.
- A column's DEFAULT, a partition key, an ALTER's DEFAULT hold queries whose depth was not counted.
- `RETURNING <schema>.<table>` is the whole row, as `RETURNING <table>` is.

## Design

**Conditions** (`ConfineCondition`). With a subquery in the filter, a client's condition becomes
`CASE WHEN <filter> THEN <condition> ELSE false END`, an equality with another relation keeps its join key as in spec
265 (`CASE WHEN <filter> THEN side END`). A condition that no row can make fail stands as it is and reaches the source:
a column beside a quoted constant, `IS [NOT] NULL` (`NeverFails`). A number does not: beside a text column duckdb casts
the column, and the column's type is not known here. A filter without a subquery stays as spec 265 made it.

**An upsert's SET** stands under `CASE WHEN <filter> THEN … END`; the WHERE already leaves the rows it gives NULL alone.

**The value judged** is `cast_to_type(<value>, <column>)` (`AsStored`). An UPDATE has the column at hand; an INSERT and
a merge's insert branch ask for it with a scalar subquery of no rows (`LIMIT 0`). An INSERT casts once and writes what
it judged; an UPDATE and a MERGE write the value and duckdb makes the same cast.

**The source's width**: the judging projection is `SELECT * REPLACE (…)`, so duckdb's own check of the number of values
holds.

**Lambdas**: under a grant that narrows columns, a parameter named as a relation of the statement, or as a column the
role does not read as stored, is refused, wherever the lambda stands. A read needs no such rule: its relation is a
subquery of the role's own columns.

**Depth**: `DepthWalk` walks a column's DEFAULT, partition and sort keys, options, an ALTER's expressions, an index's, a
secret's, the options of COPY and ATTACH, the arguments of CALL and EXECUTE.

## Enforcement & security

No parameter is added. An unknown name still fails at bind.

What changes for users: under a filter with a subquery, `WHERE id = 5` in an UPDATE or a DELETE is no longer a filter of
the source - `WHERE id = '5'` is; a lambda's parameter may have to be renamed; an INSERT with more values than columns is
refused under a row filter as it is without one.

**Limit**: a chain of set operations in a named WINDOW, or in a new column's or an index's expression, is copied by
duckdb's parser itself, recursively, before anyone can count it (duckdb#31102).

## Testing

`test/sql/acl_write_stored.test`: three filters (plain, `EXISTS`, `IN`) against every form of condition; the upsert; a
value the column rounds; widths; the row by its path. `test/sql/acl_write_columns.test`: lambdas in SET, WHERE, a
subquery, a merge, for the three kinds of column grants, and that a table made of a query reads the role's columns only.
`test/cpp/test_acl_statement_depth.cpp`: the DDL shapes. The refusals fail without the change.

## Alternatives considered

- **Rewriting `p.x` in a lambda as a field of the parameter**: what the reader sees and what runs would differ; a
  refusal says what to change.
- **Asking the source for the column's type** to keep a numeric comparison a source's filter: a catalog read on every
  write.

## Follow-ups

The limit above, when duckdb answers.
