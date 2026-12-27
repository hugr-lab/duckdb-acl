---
paths:
  - "src/tds/**"
  - "src/include/acl_tds_door.hpp"
  - "test/e2e/tds/**"
  - "schema/function_categories/tsql.txt"
---

# The TDS door: duckdb-tsql built into acl

SQL Server's protocol and T-SQL are duckdb-tsql's (`third_party/tsql`, a submodule, BSL 1.1); who a client is, what it
may do and when its session ends is acl's. A fault in the protocol, the dialect or the codecs is fixed there and
re-pinned here.

**Spec 250 — the TDS door** (steps 1-3 built; the memory line, the load report and the measurement on Linux to come -
not for a node before that): `acl_sources.cmake` compiles tsql's own source list in with `TSQL_EMBEDDED`
(`ACL_TSQL_ENABLED`; without it: `ACL_NO_TSQL=1`, `ACL_NO_FLIGHT`, WASM). `RefuseBesideTsql` refuses an instance that
has tsql loaded by itself; `RegisterAclTdsDoor` loads it with `AclTdsPlatform`, the contract of
`third_party/tsql/src/include/tds_platform.hpp`. `acl_tds_serve(uri, cert, key)` (paths, never PEM; TLS always) /
`acl_tds_stop(uri)` run tsql's `tsql_serve` / `tsql_stop` as the node, refused through a TDS door itself.
- **Sign-in** (`Open`): a password is a native user's alone (`NativeSignIn`, door `tds`, the login's deadline as
  `check_wait_ms`), a token `SessionOpen`'s; at_capacity, source_error, unavailable, draining are `BUSY`. No policy
  source or anonymous admin on: refused, also when the operator called `tsql_serve` directly. `FLOWS (tds)` names the
  one client a driver without a token is sent to (`TokenSource`; a driver's flow of no other door).
- **One session, several DuckDB connections** (MARS; inside a transaction one is shared), unlike Flight and quack:
  `Bind` binds and prepares each (`BindSession`, `PrepareSession` with the session scripts). `Ended` touches a session
  with a request in flight. What the door runs itself is between `BeginInternal` and `EndInternal`.
- **`dbo`** is `main`, unless the principal holds a schema `dbo` (`DboSchema`).
- **One statement a text**: `RewriteAfterOptions` (rewriter) takes T-SQL's options before one statement (`SET NOCOUNT
  ON; SELECT ...`, kept in variables `tsql_set_<name>`), at this door only; the parts run one by one, each with a text of
  its own noted as decided. Batches come with plducksql.
- **Functions**: category `tsql` of the seed (every role); `tsql_serve`, `_stop`, `_doors`, `_connections`,
  `_transpile` are never callable.
- Tests: `make test-tds` (ODBC, FreeTDS; `ACL_TDS_MSSQL` a linked server), `acl_function_categories.test`,
  `acl_identity.test`.
