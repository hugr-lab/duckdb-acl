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

**Spec 250 — the TDS door** (duckdb-tsql 0.1.3, contract 8; one packet in a TLS record, which SQL Server 2022 needs,
and packets of 16192 for a linked server, the most in TDS 7.x: spec 257):
`acl_sources.cmake` compiles tsql's own source list in with `TSQL_EMBEDDED` (`ACL_TSQL_ENABLED`; without it: `ACL_NO_TSQL=1`, `ACL_NO_FLIGHT`, WASM). `RefuseBesideTsql` refuses an instance that
has tsql loaded by itself; `RegisterAclTdsDoor` loads it with `AclTdsPlatform`, the contract of
`third_party/tsql/src/include/tds_platform.hpp`. `acl_tds_serve(uri, cert, key)` (paths, never PEM; TLS always) /
`acl_tds_stop(uri)` run tsql's `tsql_serve` / `tsql_stop` as the node, refused through a TDS door itself.
- **Sign-in** (`Open`): a password is a native user's alone (`NativeSignIn`, door `tds`, the login's deadline as
  `check_wait_ms`), a token `SessionOpen`'s; source_error, unavailable, draining and too many
  passwords being checked are `BUSY`; after the check `wrong_resource_group` is `OTHER_GROUP` with the groups and
  `at_capacity` `NO_ROOM`, by which a front seats the client elsewhere (`test_acl_tds_sign_in.cpp`). No policy
  source or anonymous admin on: refused, also when the operator called `tsql_serve` directly. `FLOWS (tds)` names the
  one client a driver without a token is sent to (`TokenSource`; a driver's flow of no other door).
- **One session, several DuckDB connections** (MARS; inside a transaction one is shared), unlike Flight and quack:
  `Bind` binds and prepares each (`BindSession`, `PrepareSession` with the session scripts). `Ended` touches a session
  with a request in flight. What the door runs itself is between `BeginInternal` and `EndInternal`.
- **A schema is the one written**, `dbo` too: it is no name for `main`.
- **One statement a text**: `RewriteAfterOptions` (rewriter) takes T-SQL's options before one statement (`SET NOCOUNT
  ON; SELECT ...`, kept in variables `tsql_set_<name>`), at this door only; the parts run one by one, each with a text of
  its own noted as decided. Batches come with plducksql.
- **ATOMIC** (spec 276): several statements between a BEGIN and a COMMIT that tsql put there (`BeginsAtomicText`; a
  client's own are refused). `TakeAtomicText` (acl_parser_override.cpp) takes them out, `Bound` decides each before the first
  one runs, under a text of its own; BEGIN and COMMIT run under the whole text. Data statements and options only (nothing a
  later one could name), at most `MAX_ATOMIC_STATEMENTS`.
- **Functions**: category `tsql` of the seed (every role); `tsql_serve`, `_stop`, `_doors`, `_connections`,
  `_transpile` are never callable.
- **The line for memory** (`TdsRuns`, one for the node, `PolicyStore::tds_runs`): `Bind` sets the connection's
  `get_result_collector`, which finds the request by its `ClientContext` (`BeginRun` / `EndRun`; none = SET, COMMIT, the
  door's own: no wait) and takes a `MemoryPlace`. Beside another request of its session it does not wait but is counted
  (`MemoryPlace::Join`): that one may wait for the client. In a transaction it waits. `JudgeForgotten`, from `Ended`,
  marks reads nobody takes (`acl_flight_stream_idle`) and lets the longest one give way when the line is stuck.
- **A renewed certificate** (spec 140's rules): `FollowsCertificates` is true, so acl follows the files of every TDS door,
  whoever called `tsql_serve`: `DoorStarts` reads them, hands that pair over (they may have changed since the door read
  them) and starts a `DoorCertificateWatcher` (`Follow`, `TdsRuns::certificates`) with `UseCertificate` as its `apply`;
  `DoorStopped` stops it, outside the lock. A door acl does not follow (a secret `tsql_certificate`, which the door looks
  at itself; a remote file; refresh 0) is in the load report's `certificates` by its own `Read()`.
- **Reported**: `tds.doors` in the load report, rows of `platform.node_doors`, gauges `acl.tds.*`. `DoorStarts` refuses
  `tsql_serve` as `acl_tds_serve` is refused.
- Tests: `make test-tds` (`run.sh` with `crowd_client.py`, `memory.sh`, `certificate.sh`: ODBC, FreeTDS; `ACL_TDS_MSSQL` a linked server),
  `test_acl_memory_line.cpp`, `acl_function_categories.test`, `acl_identity.test`; `test/bench/tds_memory.py` (Linux).

**Spec 273 — beside another statement**: `Planned` takes a place at once for a statement beside another of its session
(`MemoryPlace::Join`, which says whether it fits); one of a user at a time may go beyond the node's room
(`TdsRuns::TakeBeyond`, spec 279), a further one is refused with 40501. A text is decided for the view-as mode it was read in
(`AclBinding::NoteDecided` / `Decided` take `BoundViewAs`), on every bound connection: a statement prepared in another mode
is refused by `StatementBegin`, which judges the right to the mode again; a kept or a door's note says its mode
(`ProfileNote::view_as`). Tests `test/e2e/tds/memory.sh`, `test_acl_doors_and_sign_in.cpp`.
