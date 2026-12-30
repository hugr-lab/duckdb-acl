# Spec 265: a write reads the columns and the rows the role reads

- **Status**: implemented
- **Date**: 2026-12-30
- **Author**: hugr-lab

## Summary

An UPDATE, a DELETE or a MERGE runs on the physical table, so what the principal's own expressions read there is judged
by the rewriter, name by name. This spec makes that judgement whole: an expression whose columns are not known is
refused, the grant's row filter decides before the client's conditions look at a row, and it is judged over the row the
write leaves.

## Problem

- The walk of a write's expressions (`MapReadable`) knew the forms that name a column and passed the others: a
  reference by position, the left side of `->`, the whole row by the table's name, a merge's `USING (…)`, its INSERT
  values, a NEAREST join's ranking expression. A relation named as a column the role does not read made `name.x` that
  column's field.
- A masked column whose name is a value keyword (`user`) was not read as its mask; a mask put into a subquery could read
  the subquery's columns.
- The row filter was AND-ed after the client's condition, so an error of the client's cast could come from a row the
  filter hides.
- A filter over a struct's field (`meta.tenant`) or with a subquery was not bound to the target in every write, nor
  judged over the new row when the write set the struct or a column only the subquery reads.
- A MERGE deleted rows with `merge` alone. A principal's `CREATE TABLE` took a FOREIGN KEY over a physical name, storage
  options, and partition expressions nobody walked. A driver's relation of the form `view` or `alias` lost its own row
  filter where the grant narrowed nothing.

## Design

**Columns.** `MapReadable` holds the list of expression classes it walks; any other is refused (a later duckdb's too).

- `a -> b` is JSON's operator, both sides are walked; parameters are only a `lambda` keyword's.
- The target's alias alone is its whole row, refused unless a column has that name; `alias.*` is refused.
- A relation (or the target's alias) named as a hidden or masked column is refused. Where the grant lists columns, the
  ones left out are not known, so a guard asks before the write runs whether the target has such a column
  (`GuardRead::Kind::NO_COLUMN`; `HAS_COLUMN` for the whole row).
- A mask is qualified with the target's alias; it is refused where a relation of the subquery has that alias, or where
  the mask itself holds a subquery.
- A subquery's body is walked by spec 264's `VisitBodyNode`, its derived tables included.
- A MERGE's `USING (k)` becomes `ON target.k = source.k` first. The values of an INSERT and an ERROR are walked too,
  except under WHEN NOT MATCHED [BY TARGET], which sees the source only.
- RETURNING refuses a position and the whole row, and judges `schema.table.column` by every part that may be the column.

**Rows.** `ConfineCondition` puts the filter first and the client's conditions that are not plain comparisons behind
duckdb's `__internal_barrier`, which is evaluated after the filters beside it. A join keeps its keys: of an equality with
a computed side, the target's side is read as `CASE WHEN <filter> THEN side END`. A MERGE with a WHEN NOT MATCHED BY
SOURCE branch computes its condition and every branch's expressions over all rows of the target, so there each of them
that reads a row stands under that CASE, a plain comparison too (its implicit cast may fail).

**The new row.** `JudgeNewRow`: a column named in any part of the filter, subqueries included, counts as touched. A
filter with no subquery takes the written values in place of its columns, field steps kept. One with a subquery is
judged over `(SELECT <values>) AS __acl_new`, where its names find the new row before the target. A name under the
physical table's (`g.org`) is bound to the target, or to the new row (`BindBodyNames`). The value is computed for the
judgement and for the write, so in an UPDATE and a MERGE it may hold no subquery and no function that is volatile, a
macro or not duckdb's own. An INSERT computes its value once and judges that one.

**A merge that deletes** needs `delete`, and stays in the slice of the grants that hold it.

**CREATE TABLE** of a principal: no FOREIGN KEY (a temporary table's, to another temporary one, stays), no `WITH (…)`;
PARTITIONED BY and SORTED BY are walked as a DEFAULT is.

**A relation's own filter** is applied in every form (`CatalogBackend::ApplyGrantPolicy`).

## Enforcement & security

Everything unknown is refused: an expression class, a guard's failed probe, a function whose stability is not known. No
parameter is added. The guards run on the path writes already have (spec 200's marker); a read is not touched.

What changes for users: a merge that deletes needs `delete`; a value the filter reads takes no subquery in an UPDATE or
a MERGE; a computed condition on a filtered table is no longer pushed into the source; the DDL forms above are refused.

## Testing

`acl_write_columns.test`, `acl_write_rows.test`, `acl_create_table_limits.test`: a negative test for each form, with a
grant that leaves columns out and with one that lists them, and the forms that must keep working. The forms the previous
build admitted fail on it. `test/bench/rewrite_cost.py`: reads cost the same.

## Alternatives considered

- *Write through a filtered subquery*: duckdb's DML takes a table, not a query.
- *Refuse every cast in a write under a row filter*: refuses ordinary statements, and an implicit cast is not seen.
- *Barrier around every condition*: a join loses its keys and a source its pushdown.

## Follow-ups

- A macro of duckdb's (`nullif`, `date_add`) in a value the filter reads is refused, though its body may be stable.
