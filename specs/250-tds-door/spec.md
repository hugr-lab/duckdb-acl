# Spec 250: the TDS door - duckdb-tsql built into acl

- **Status**: accepted (the owner, 2026-12-27)
- **Date**: 2026-12-27
- **Author**: hugr lab
- **Other side**: duckdb-tsql specs 002 (the door), 004 (`TSQL <literal>`), 010 (memory), 011 (sign-in), 012 (embedding)

## Summary

acl gets a third door: SQL Server's protocol, so that SSMS, `sqlcmd`, ODBC / JDBC / SqlClient and a linked server reach
a node with T-SQL. duckdb-tsql is a submodule compiled into acl; acl implements its platform contract
(`tds_platform.hpp`). The door reads the protocol and checks nobody; acl signs the client in, binds its connections and
decides every statement, as at its other doors.

## Problem

Clients that speak only TDS cannot reach a node. duckdb-tsql serves them on its own, but there a login has the rights of
the whole instance. Its door was tried inside acl with a platform that refuses everybody; the real platform is missing.

## Design

### Build

- Submodule `third_party/tsql`, included by its `tsql_sources.cmake` with `TSQL_EMBEDDED`; of its submodules only
  `third_party/mssql-extension` is checked out. `openssl` and `simdutf` are named in `vcpkg.json`.
- On by default; `ACL_NO_TSQL=1` leaves it out, and so do `ACL_NO_FLIGHT` (its OpenSSL) and WASM.
- `tsql::IsLoaded` is asked before acl registers anything: a `tsql` loaded beside is a refusal as a whole.
- acl's `src/tds/` holds the platform; one seam, `RegisterAclTdsDoor`.

### Opening a door

`acl_tds_serve(uri, cert, key)` / `acl_tds_stop(uri)`: `RefuseUnlessServable` first (a policy source, no anonymous
admin), then tsql's own `tsql_serve`. TLS always, there is no cleartext mode. `tsql_*` door functions are in the never
set. An operator who calls `tsql_serve` directly gets the same platform, and it lets nobody in without a policy source.

### Sign-in (`Open`)

| The client presents | acl does |
| --- | --- |
| a login and a password | `NativeSignIn(login, password, "tds")`: a native user (spec 192), nothing else. An unknown login is refused, never sent to an IdP |
| a token | `SessionOpen(token, "tds")`: any issuer of the policy (spec 095), our own audience only |

- Then one path for both: placement (096), limits (085), drain (066), the cap, the audit. `at_capacity`, draining and a
  store that cannot answer are `BUSY` (the driver tries again), everything else `REFUSED` without a reason.
- `NativeSignIn` takes the login's deadline instead of its own 10 s.
- **Entra**: `TokenSource` tells a driver without a token where to get one. A `CLIENT` of the policy says it serves this
  door by a new flow, `FLOWS (tds)`: the authority is its issuer's URL without `/v2.0`, the resource its first `api://`
  audience, else its `CLIENT ID`. Several such clients: a driver is sent to none, it has to
  bring its token (picking one by the login's domain is step 6). No secret is involved. An Entra token for Azure SQL (`https://database.windows.net/`) is
  refused.
- `exp` is judged at the sign-in (`acl_session_token_binding = 'connect'`); with `every_use` the session ends at `exp`.

### Session and connections

- One TDS connection is one acl session with **several DuckDB connections**, unlike Flight and quack, where a session
  has one: each MARS session that runs beside another has its own, inside a transaction they share one. All are bound to
  the one session. `Ended` answers kill, idle and expiry; `Close` ends the session.
- `Bind` (each DuckDB connection: the first, a MARS session's, one after a reset): `BindSession`, the session's resource
  limits, the session scripts (spec 181) and the memory hook below. Scripts run again for each connection, since what
  they set belongs to a connection. A pool resets at every checkout, so the cost of `Bind` is measured.
- `BeginInternal` / `EndInternal` are `DoorInternalScope`.
- `USE` is spec 114's; it and `DB_NAME()` have to pass for every role, or nobody signs in.
- `#t` needs the `temp` capability (spec 050), as a temporary table does at the Flight door.

### A batch of several statements: not here

The door serves a linked server first, and with Entra Elastic Query; both send one statement a text. A text of several
is refused, as acl refuses every `MultiStatement`.

One shape is taken, because clients cannot do without it: **options before one statement** (`SET NOCOUNT ON; SET
ANSI_NULLS ON; SELECT ...`). Elastic Query writes about nine before each query, and FreeTDS's clients as they connect.
tsql keeps an option in a variable `tsql_set_<name>` of the connection, which nothing else reads
(`RewriteAfterOptions`). Every part is decided before the first runs, so only an option with a constant value may stand
before the statement, and a statement that needs a record or another one in its place has to be sent alone. At this door
only. The next step (the owner, 2026-12-27) is plducksql: a T-SQL batch
becomes an anonymous block, one new statement of DuckDB, which acl decides by its spec 235.

### Which doors a role may use

A right of its own, for every door and not for this one alone (spec 251): a role says which doors it may come through.
A role that states none has the node's `acl_default_doors` (`flight`). Judged where every door opens a session.

### Functions

T-SQL is rewritten to functions of tsql (`tsql_add` for `+` of texts, `tsql_sum`, about 30). They compute and read
nothing, so they are a category `tsql` of the seed that every role holds, as `json` or `h3` is. As with every seed, a
catalog that exists already does not get it by itself; the docs have the statement. The operator's `tsql_serve`,
`tsql_stop`, `tsql_doors`, `tsql_connections` and `tsql_transpile` are in the never set.
`acl_function_categories.test` fails when a function of tsql is in neither.

### Memory

What went wrong at the quack door (specs 187, 244-248), and what holds here:

| At quack | Here |
| --- | --- |
| an extension's own default allocator, a second jemalloc on Linux | `OneAllocator` (246) covers tsql's code, as it is in the same binary |
| batches kept ahead of the client, not counted | the door holds one piece (1 MB) for a client that does not read; its buffers are counted under `EXTENSION` (tsql 010). No `StreamBudget` here |
| rows encoded through malloc | **still so here**: the encoder of mssql-extension writes into a `std::vector`. Counted, but glibc's arenas keep it |
| no line for what a plan needs | the shared `MemoryLine` (247, 248) |

- **The line for memory.** `Admit` comes before there is a plan, so it cannot know what a statement asks. `Bind` sets
  the connection's `get_result_collector`: after planning and before a worker starts it takes a `MemoryPlace` for a
  read, as Flight's `SubmitStream` does, and returns DuckDB's own collector (another one is refused beside the door's
  result format). The place goes at the statement's end (`QueryEnd`). The hook captures no connection: the door copies
  `ClientConfig`, the hook in it, between the connections of a session.
- Only reads of a batch or a call wait. What the door runs itself, the login's `USE` and `DB_NAME()`, and BEGIN / COMMIT
  / ROLLBACK never do: a COMMIT in the line would hold what it is about to give back.
- The hook has to know the request it works for, and with MARS that cannot be guessed. The contract tells which ticket
  is on which `ClientContext`, whether it was cancelled (an interrupt before `Submit` is lost), and takes the wait into
  `TdsUsed::queued`.
- `Ended` never waits for a lock of the hook: the thread that asks it also accepts clients.
- While it waits: the cancel of the client, the end of the session, `SessionTouch`; the refusal comes after
  `acl_stream_queue_timeout` as error 40501.
- **MARS and transactions**: a request beside another of its session (`BesideAnother`) must not wait for that one, whose
  rows wait for the client; nor one inside an open transaction, which holds the connection the others take turns on.
  They take their place without waiting, counted.
- `Admit` judges what needs no plan: the session lives, the node's cap of requests.
- **A client that does not read**: `Unread()` past `acl_flight_stream_idle` marks the place forgotten; when the line is
  stuck, `YieldPlace` ends it, the longest first, by the keeper the other doors have.
- **The encoded rows** are the codecs' of mssql-extension, which duckdb-tsql compiles in. The change is prepared there;
  duckdb-tsql re-pins when it is in that main, and acl re-pins duckdb-tsql. The risk is accepted while this stays on its
  branch (the owner, 2026-12-27); the measurement of step 5 comes **before the merge into main**.
- No environment variables for allocators (the owner's decision for the images).

### What is reported

The load report and `platform.node_load` get the door (`TdsDoorView`: connections, running, waiting, bytes held); gauges
`acl.tds.*`; audit events of the door `tds`, never a statement's text or a credential.

### License

duckdb-acl stays MIT; tsql is under the BSL 1.1. The README and the description of the package get tsql's note (its spec
012, the owner's decision of 2026-12-26), `NOTICE` names both and mssql-extension, the package's license is
`MIT AND BUSL-1.1`. A build with `ACL_NO_TSQL=1` contains nothing under the BSL.

## Enforcement & security

- There is no way around the platform: with acl loaded one is always registered, and what fails or throws refuses.
- A statement runs only after acl decided its tree; the door reads no SQL text of its own.
- The door's own statements run as the node, and only those: `BeginInternal` is C++, never SQL.
- Passwords and tokens stay in `Open`; no event, log line or error carries them.
- Guessing is limited by acl's `SignInLimits` (5 failures in 5 minutes for a login, 4 checks at once).

## Testing

- C++ with tsql's own test client: every row of the sign-in table, refusals, kill, idle, drain, a wrong group; `Close`
  once.
- Negative tests as a restricted principal, by batch, `sp_executesql`, `sp_prepare`, and in MARS sessions: rows, masks,
  hidden tables, writes, functions; a text of several statements is refused whole.
- One session on several bound connections: `USE`, `#t`, `BEGIN`, a reset, a script.
- `make test-tds` (`test/e2e/tds/run.sh`): Microsoft's ODBC driver and FreeTDS; with `ACL_TDS_MSSQL` a real SQL Server
  reads the door as a linked server (`linked_server.py`, by hand). Its four-part `INSERT` opens a server cursor, which
  tsql does not have; a write goes by `EXEC (...) AT`.
- Real clients in Docker: go-mssqldb, ODBC, JDBC, `sqlcmd`. Entra with tokens of a test issuer; the real Entra by hand,
  with the owner's word.
- **Memory on Linux** (macOS has no second allocator), in a container of 9 GB and 4 CPU as for spec 244: the cgroup's
  `anon` beside `duckdb_memory()`; 1, 8 and 32 clients, fast ones and ones that do not read, wide rows, a value of 100
  MB; the peak, and what stays after they left. The Flight door with the same queries is the reference.
- The whole gate with and without `ACL_NO_TSQL`; `mssql` loaded beside on Linux.

## The contract, version 5

duckdb-tsql's to write and its owner's to accept; what acl asks for: the ticket of a `ClientContext`,
its `Cancelled()` and a mark for a wait after `Admit`; `DoorStarts` that may refuse; a certificate read again while the
door runs (acl's spec 140; today the door has to be restarted). Steps 1 and 2 need none of it: version 4 is enough.

## Steps

All local, nothing is pushed until the owner says so.

1. The build: submodule, CMake, `IsLoaded`, a platform that refuses, the license files; Linux and macOS.
2. Sign-in and session: native users, tokens, `Bind`, `Ended`, `Close`, `acl_tds_serve`, functions.
3. MARS, prepared handles, `#t`, a linked server; the right to a door (spec 251).
4. The memory line, forgotten reads, the load report.
5. The measurement on Linux, with the codecs' new buffer.
6. Entra: `FLOWS (tds)`, `TokenSource`.
7. Docs, the rules file `tds-door.md`.

Then, each with a spec of its own: hugr-node (whether the door is open, its port and certificate are the node's
configuration), and the front.

### The front (hugr-platform), in outline

The front ends TLS and the login on its side, repeats the login at a node of the default group with the same password or
token, and follows `wrong_resource_group` to a node of the group named, as for the other doors. After that it copies
bytes: one connection of the client is one connection to a node, so no table of sessions and no label is needed.
Balancing is by connection; pools keep theirs, so a drain and a rebalance close idle ones and the client signs in again.
The groups of a refusal need a form a program can read, and a node shows them to the front only, which it has to
recognise by proof and not by a name. The front is Go and needs the client's side of the login.

One to one comes first (the owner, 2026-12-27: not many connections are expected). The pool of duckdb-tsql's
`docs/design.md` 6 may follow.

## Alternatives considered

- **A loadable `tsql` beside acl**: two files whose versions have to fit; the contract would allow it.
- **A copy of the sources with renamed functions, as quack's**: quack is somebody else's and may be loaded beside.
- **Deciding a batch part by part here**, with a call of the contract before each: a second way beside the blocks of
  plducksql, which take whole batches with their logic.
- **The place in the memory line taken in `Admit`**: the plan does not exist yet, so it would be a guess.
- **A pool of connections between the front and the nodes**, many clients on one: cheaper for idle clients, but a
  protocol of our own inside TDS. Later, if the number of connections asks for it.

## Follow-ups

- The system catalog for SSMS's object tree, bulk load, OUTPUT parameters: duckdb-tsql's specs.
- Batches, procedural ones too: with spec 235 and plducksql.
