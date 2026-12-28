# Spec 262: a lineage edge names the functions behind it

- **Status**: implemented
- **Date**: 2026-12-29
- **Builds on**: 107 (edges), 261 (the node's functions in the scratch), ext-common 026 (ACLA 6)

## Problem

An edge says that a field was aggregated or transformed, not by what. The owner: lineage has to show what a
transformation was made with, and it may be an extension of our own, such as emeans.

## Design

`AuditLineageEdge::functions` (ext-common 026): `{name, extension}`, the innermost first, each once.

- **DIRECT** edges name every scalar and aggregate function between the source and the target: `round(sum(v) /
  count(v))` is `sum`, `count`, `/`, `round`. Two paths from one field stay one edge, so the edges of a statement do not
  grow with its nesting.
- **WINDOW** edges (partition and order keys) name the window function: `row_number()` has no other edge.
- **Other INDIRECT** edges - filter, join, group and sort keys, a CASE condition - name none.
- **`extension`** is the catalog entry's, empty for duckdb's own (`core_functions` included). The entry is looked up in
  the instance the plan was bound in (`LineageWalkOptions::db`); spec 261's copies carry their extension's name.
- A cast is a function named `__cast` in duckdb 2.0, and other names with `__` are the engine's own: none is named.

In the event's payload: `"functions":[{"name":"sum"},{"name":"emeans_agg","extension":"emeans"}]`, absent when there are
none. acl-otel (its spec 034) sends `description: "sum, emeans_agg (emeans)"` in OpenLineage's transformation.

## Enforcement & security

- Names only: no argument, no constant.
- A mask names nothing: `sha256` on an object's masked column would tell a receiver how it is hidden. A row filter is an
  INDIRECT edge and names nothing either. Hence no function on any filter: a policy's cannot be told from a query's.

## Known limits

- A macro is expanded before the plan is made: its functions are named, the macro is not.
- duckdb may rewrite a call while binding: `max` over a collation is `arg_max` with the collation's function.
- An overload an extension added to a function of duckdb's own is not marked: duckdb does not record whose it is.
- `acl_lineage_definitions` does not show the functions; the `DATASET` event has them.
- A table function is not named (spec 261: it does not bind).

## Coupling

The audit contract goes from 5 to 6. acl, acl-otel and tresor take the same ext-common tag, and hugr-node takes the
three at once. An acl-otel of another version is refused at load, as before.

## Tests

`test_acl_lineage_walker.cpp` (the order, once each, an extension's, window keys, none on filters and conditions),
`test_acl_lineage_loadable.cpp` (the built artifact, another extension's scalar, aggregate and window call),
`acl_lineage.test` (a mask names nothing, a window in one included).

## Alternatives

- **The expression's text**: constants and policy texts would have to be cut out of it.
- **One edge per path**: two uses of a field in each of ten nested queries would make a thousand edges.
