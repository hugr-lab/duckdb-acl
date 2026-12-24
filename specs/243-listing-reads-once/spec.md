# Spec 243: a listing reads each part of its sources once

- **Status**: implemented
- **Date**: 2026-12-24
- **Author**: hugr-lab

## Summary

What a quack client's `ATTACH` asks for, `duckdb_tables()` and `duckdb_views()` with their `sql`, costs a third of what
it did. Found while preparing the cache of that answer (spec 240): the first computation, and every one after a change,
was mostly the same rows read again.

## Problem

The policy of the load stand (18,000 objects of one catalog, 350,000 physical columns, 3 threads, the policy in a local
Postgres, the sources in a file): 1.54 s a listing. The profile said:

- each half read all physical columns three times: for the objects' own columns, for the source columns that a declared
  list names, for the tables under live schema aliases. That catalog has no declared list and no alias: two of three
  reads met nothing;
- `duckdb_views()` read the columns of all 14,000 tables to describe 4,000 views;
- a reader made 16 values for each column, for a plan that asked for 4 to 6.

## Design

- Each join asks its reader for its own part (`sources`, `declared`, `aliases` of spec 224 A): the join conditions
  already met nothing else.
- A part may end in `/views` or `/tables`: the columns of views, or of tables, alone. The surface of the views asks for
  the first, the surface of the tables for the second. The flag is the one the listing shows a row by (`is_view`).
- `PhysicalRows` makes the values of the asked columns alone.

## Enforcement & security

Nothing about who sees what is changed: the same joins over the same grants, with fewer rows that no join could meet.

## Testing

A listing's meaning is held by the suites that exist (189 SQL files, among them the parity ones). Beside them every row
of six surfaces (`duckdb_tables`, `_views`, `_columns`, `_schemas`, `information_schema.tables`, `.columns`) was compared
by hash between the build before and the build after, for six roles over two catalogs, with 75 declared lists of every
shape (a star, a rename, a repeated column, an expression) and a live alias added: identical.

| `duckdb_tables()` + `duckdb_views()`, 18,000 objects | before | after |
| --- | --- | --- |
| the stand's catalog (its policy in Postgres) | 1.54 s | 0.50 s |
| every table with a declared list (the policy in a file) | 1.96 s | 0.82 s |
| `information_schema.columns` of the first | 0.95 s | 0.68 s |

Whole quack attaches (`ATTACH`, 14,000 tables and 4,000 views, a node of 3 threads and its clients on one machine, a
warm node; the medians):

| clients at once | before | after | the node's CPU, before | after |
| --- | --- | --- | --- | --- |
| 1 | 3.1 s | 2.1 s | 1.8 s | 0.8 s |
| 4 | 4.0 s | 2.4 s | 8.8 s | 3.6 s |
| 16 | 7.2 s | 4.0 s | 36.8 s | 15.8 s |

About 1.6 s of each is the client's own CPU (it parses 18,000 definitions).

On the stand the same listing took 5.6 s; what it takes there now is for the next run.

## Follow-ups

- One `duckdb_tables()` takes about 400 MB of the pool at its peak, for 5 MB of answer. It is the pool's to give: under a
  `memory_limit` of 120 MB the same statement spills and answers the same.
- Spec 240, the kept answer.
