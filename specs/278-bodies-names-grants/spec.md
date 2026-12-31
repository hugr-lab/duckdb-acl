# Spec 278: a stored body calls what it was judged by, and an operator's view stays

- **Status**: implemented
- **Date**: 2026-12-31
- **Author**: hugr-lab

## Summary

Follow-up of specs 264, 267 and 268. A function a stored body calls is the one its author was judged for, whatever the
node's databases hold when the body is read. A type or an aggregate named by a text in a body is judged like any other
name. A role's DDL does not take away an operator's view over an object of the role's home. Roles compare exactly in
every read of the store.

## Problem

- A body is stored as written and bound anew at each read. A bare `upper(x)` finds a macro of that name in the node's
  default database first; `a.b.upper()` is a column's method call only while no function has that name.
- `make_type('T')`, `variant_to_parquet_variant(v, 'T')`, a structure given by name, a PIVOT's `IN <enum>`, the aggregate
  of `list_aggregate(l, 'name')` passed the author's check. The gate of a principal's own statement judges them.
- `platform.refresh_schema_objects` was judged by the catalog's name as typed and ran by the stored one.
  `platform.check_catalog()` without an argument passed its caller's sources in the place of the catalog.
- `CREATE OR REPLACE TABLE` replaced a view's record. Under VIRTUAL ONLY a view could be dropped and the object under it
  registered. In a transaction, a view over a table the transaction had dropped was the role's to drop, and the view's
  record does not always come back with a rollback.
- A store that compares names without case (a SQL Server collation) answers the rows of another role to an `IN`.

## Design

**Calls.**
- `PolicyStore::InstantiateSelect` / `InstantiateExpr` write each bare (or `main.`) call of a function the system catalog
  has as `system.<schema>.<name>` when they parse a template (`SystemCalls`), so bodies stored before gain it too. A
  select item whose call changed keeps the column name its text gives. A principal's own view (spec 169) is not touched:
  the rewriter reads it, its names virtual first.
- `AuthorizeBodies` refuses a column's method call written with a dot (`t.name.upper()`): the body is to say
  `upper(t.name)`. It refuses a bare name of a function that is not the system's, and names the key to write.

**Names in texts.** `TextTypes` and `NamedAggregate` judge what `GateTypeTextArguments` and `GateNamedAggregate` do: a
constant, by position. A PIVOT's enum is a type of the body.

**Calls of `platform`.** The refresh is judged by the names as the call reads them; a schema the catalog does not have is
refused. The check without a catalog passes NULL for it.

**DDL.**
- `AdmitRecordConflict` asks the record's form (`CatalogRelationIsView`): a table does not replace a view, nor a view a
  table, also where the role may not read it.
- `RelationCovers`: a view is the operator's to drop or rename when an object stands under it - of its live alias, or of
  the home a VIRTUAL ONLY role registers from - as the client's transaction sees it or as it is committed. The object is
  looked up in the catalog, not read: a remote table the transaction dropped is locked for a reader.

**Roles.** `RoleIn` adds a comparison of bytes to the `IN` the store gets (`GrantsCte`, `ManageCatalogs`, `AdminScopes`).

A policy set is asked for the caller's right before its repository is compared.

## Enforcement & security

A definition by `passthrough` and the anonymous gateway is still stored as written: its bare system calls are written
whole at the read, its method calls and its own macros are the author's to name.

## Testing

- `acl_bodies_calls.test`: every kind of body before and after macros of the same names, column names, nested queries.
- `acl_names_and_bodies.test`: method calls, types and aggregates by text, the refresh and the check, roles in a store with
  a collation.
- `acl_covering_views.test`: a live alias, an expansion, a view the role may not read, a transaction.

## Alternatives considered

- **Writing the whole names into the stored text.** Operators, `EXTRACT`, a list literal are calls without a name in the
  text, and bodies stored earlier would stay as they are.
- **Reading a method call as the function's at the write only.** The text would still be bound anew.

## Follow-ups

- None.
