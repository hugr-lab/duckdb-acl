# Spec 257: mssql-extension and duckdb-tsql re-pinned - a linked server of SQL Server 2022

- **Status**: implemented
- **Date**: 2026-12-27
- **Author**: the agent, for the owner's run on EKS (hugr-platform spec 038), whose jobs come from a SQL Server and go back

## Problem

1. **SQL Server 2022 hangs up on longer answers.** Its MSOLEDBSQL 18 closes the connection (10054) when a TLS record holds
   more than one TDS packet: through a linked server 100 rows arrive, 300 do not. SQL Server 2025, ODBC and FreeTDS read them.
2. **mssql's pool gives out dead connections.** The pin 1a47de8 (2026-11-30) lacks its #753: a connection that the server
   closed is used again, and the statement fails.
3. **A query timeout over TLS is told as a closed connection** (its #966): the job that waits for its own open
   transaction ends after `mssql_query_timeout` with a text that names another cause.

## Design

- `third_party/tsql`: 9701e42, duckdb-tsql's main with its PR 60 (one packet in a TLS record) and PR 61 (its own
  logins' scrypt in DuckDB's memory). The door's code here does not change.
- `mssql` in `extension_config.cmake`: c13cfce, its main. Its sources need its submodule `duckdb-ext-common` now, so the
  load names it (`SUBMODULES`); hugr-node takes the block as it is. Its openssl override is 3.6.0 still (spec 186).
- `website/docs/clients/sql-server.md`: the linked server's options that were found to be needed, a join on text, `N'...'` in
  a `UNION ALL`, and a job whose data are in the SQL Server that the node has attached.

## Enforcement & security

Nothing of the gate changes. mssql's `*_query` / `*_execute` functions stay in the never set.

## Testing

- The SQL suite, `make test-cpp`, `make test-tds`; the SQL Server scenarios of `test/sql/integration`.
- Through a linked server of SQL Server 2022 to the door, 50 s of jobs at once: reads, `OPENQUERY`, `INSERT ... EXEC AT`, joins, the
  loop, refusals, the job that waits for itself.

- Run on macOS: the SQL suite (191 cases), test-cpp, test-tds, the three SQL Server scenarios; the jobs for 60 s against SQL Server
  2022: 1,054 of 1,054 right.
- `memory.sh` failed in 4 of 30 runs: a client that the door had disconnected in the middle of an answer got 70 thousand rows and
  no error. Not the door's: the same driver (mssql_python 1.20.0) behind a proxy that cuts a real SQL Server 2022's answer did it
  in 2 of 24, FreeTDS in none. The test asks the connection with a statement now, and the page for clients says it.

- `linked_server.py`, by hand (it needs a SQL Server): what the principal may not reach is refused through a linked server too - a
  table without a grant, a physical one, the policy store, a file, a prefix of its own, `USE`, a delete, a table made, DuckDB's
  own SQL (`QUACK`) among them - and a role without the door does not sign in. A failed login no longer counts as a refusal.
  All held with SQL Server 2022.
- The mapping of logins on the page, with SQL Server 2022: without `User ID` in `@provstr` a mapped login that is no
  administrator is refused (7416); with it the mapped one goes out and an unmapped one is refused.

## Alternatives considered

- **`tsql_send_buffer_size = '1KB'`**: works without the fix, and makes every client's answers slower.

## Addendum, 2026-12-28: duckdb-tsql 4991cb1

duckdb-tsql with its PR 62 and PR 63. PR 62: a client with MARS that leaves the packet's size to the server - every linked server does -
gets 16192 instead of 4096. It lets four packets be on their way, so over a network the size is its speed (theirs, with 1 ms
added to a round trip: three to four times the rows a second). The largest packet of TDS 7.x is 16192 now, not 16383, which
Microsoft's drivers fail to encrypt. PR 63: a process that exits with a door open and a client connected no longer crashes (the
door's threads wrote through a static OpenSSL object that was destroyed already). The contract is version 8 still, and nothing
here changes with either.

Run on macOS: the SQL suite, test-cpp (69), test-tds; the jobs for 55 s against SQL Server 2022, on
24a9b38 (without PR 63): 972 of 972 right.

## Addendum, 2026-12-29: duckdb-tsql 6d74672

duckdb-tsql with its PR 66. A driver of Microsoft that fetches its token from Entra itself (`FLOWS (tds)`: a linked server of
SQL Server 2025, ODBC) ends it with a zero and counts it; the door passed it on, and acl refused what was no JWT (18456). A token
the client brings had none and was accepted. The contract is version 8 still. The rest of that range is its documentation.

`test/e2e/tds/token_source.py` sends the zero as the driver does. With the real Entra it was run by duckdb-tsql's side, on
acl 5ba0545 with this fix: an application signs in by ODBC and by a linked server; a token for Azure SQL or Graph, a damaged one
and a role without the door are refused. The managed identity of an Azure machine signs in by a linked server of SQL Server
2025 too, with a client of its own in the policy (the page `clients/sql-server.md`); another application's token for the same
audience is refused by `AZP`. Both ran with `TrustServerCertificate=Yes`, as the door's certificate was
self-signed; the page leaves it out, and with a trusted certificate Entra has not been run.

Run on macOS: the SQL suite, test-cpp (71), test-tds; with 4991cb1 the changed test fails at the driver without a token.
