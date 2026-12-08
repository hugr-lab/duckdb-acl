# Spec 201: a native connection - the physical catalog as it is, the passthrough scope's

- **Status**: implemented
- **Date**: 2026-12-08
- **Author**: the owner (2026-12-08): "Можно ставить на соединение ACL NATIVE - тогда клиент видит только физический
  каталог как есть в нативном режиме без перезаписи и без проверки прав, но для этого у пользователя должны быть
  соответствующие права иначе отказ на подключении"; DBeaver with the plugin works in a plain session, NATIVE written
  before a statement - "аварийная дверь и только тем кто может".

## Summary

A Flight connection says `x-acl-statement-mode: native` on its calls: it is a native connection. Every statement on it
is decided as `ACL NATIVE <statement>` would be - nothing rewritten, the node's physical catalog as it is, its USE too -
and the door's own catalog RPCs list the physical catalog. Only the passthrough scope opens one: a call that declares it
without passthrough is refused, so the connect of such a principal fails. Nothing is composed into a client's text.

## Problem

Since spec 200 a marker stands before one statement: a client putting `ACL NATIVE` before a whole text (the JDBC driver's
`acl.mode=native`) got the text's first statement native and the rest decided as data. And the driver's own reads - the
tree, `getCatalog` - stayed the virtual catalog, unlike the statements beside them.

## Design

- **The header.** `x-acl-statement-mode`: `native`, `data` or none (data); any other value refuses the call
  (`StatementModeOfCall`). A driver sends it on every call of a native connection - in Arrow's JDBC driver an unknown
  connection property is a header on every call.
- **The judgment, per call** (`DeclaredNative`, beside `DeclaredViewAs` in `UnderSession`): a call declaring `native`
  needs the passthrough scope - else `InvalidArgument` and a `session` refusal event (`native`); the first call being the
  connect, the connect of a principal without passthrough fails, and one that lost it is refused at its next call.
- **Statements.** `Composed` puts the mode on the call (`BoundCall::native`); `DecideBoundStatement` wraps every
  statement its client wrote no marker before in the `ACL NATIVE` form it would have had (`NativeByMode` ->
  `MakeNativeStatement`): passthrough judged per statement, audited as native, refused under view-as. A management
  statement stays one; a USE is the node's (physical). A door's own load (`ingest`) never is.
- **Catalog RPCs.** GetCatalogs / GetDbSchemas / GetTables (with or without the schemas) run their listing in the call's
  mode (`CallMode`), so a native connection lists `information_schema` / `duckdb_columns()` as duckdb answers them.
- **A plain connection** (no header, or `data`) is what DBeaver's plugin and the console use: the person writes
  `ACL NATIVE` before a statement that must be native.

## Enforcement & security

The header widens nothing a passthrough principal could not do with `ACL NATIVE` written before each statement; it is
judged on every call, never cached past one; it is read only on a door's bound session (a gateway's connection and a role
bound by `acl_bind_role` never see it); an unknown value refuses the call rather than reading it as data. GetPrimaryKeys
/ the foreign-key RPCs still answer the virtual catalog's declared keys (`acl_keys()`) - a known limit.

## Tests

- `test/cpp/test_acl_statement_mode.cpp`:
  - a native call reads the node, each statement of a batch;
  - the next call is data again;
  - a management statement stays management;
  - a native USE names a physical database (a virtual catalog is none);
  - the client's `ACL NATIVE` keeps its meaning;
  - negative tests: a role without passthrough is refused, a prefixed statement on an unbound connection stays data,
    and a door's load is never native.
- `test/e2e/flight/admin.sh`:
  - the policy bundle's native call is refused, its statement and its catalog RPC alike;
  - `data` answers, and an unknown value is refused;
  - with passthrough granted, a native connection reads a physical table and its GetCatalogs lists the node's
    databases, while the same principal without the header does not see them.

## Alternatives

- `platform.statements(text)` - the node splits, the client marks each: a round trip per text, the client composes the
  text again. Dropped.
- A session setting `acl_statement_mode` (`SET` / `SetSessionOptions`): no client left once the console kept a session
  of its own and NATIVE became the person's marker there.
- The mode on a person's statements only (the driver's own reads stay virtual): Arrow's JDBC driver sends a property's
  header on every call - and a native connection seeing the physical catalog in its tree too is what the owner asked.
