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
  bring its token (picking one by the login's domain is step 6). No secret is involved. An Entra token for Azure SQL
  (`https://database.windows.net/`) is refused unless a client names that audience. A linked server with a managed identity
  brings no other one: its client has `AZP` with the identity and `ROLES CONSTANT` (2026-12-29, run by duckdb-tsql's side).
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
| rows encoded through malloc | the encoder of mssql-extension writes into the door's buffer, which DuckDB's allocator gives (tsql 407e143); measured on Linux below |
| no line for what a plan needs | the shared `MemoryLine` (247, 248) |

- **The line for memory.** `Admit` comes before there is a plan, so it cannot know what a statement asks. `Bind` sets
  the connection's `get_result_collector`: after planning and before a worker starts it takes a `MemoryPlace` for a
  read or a computation, as Flight's `SubmitStream` does, and returns DuckDB's own collector (another one is refused
  beside the door's result format). The place goes with `EndRun`. The hook captures no connection: the door copies
  `ClientConfig`, the hook in it, between the connections of a session.
- Only reads of a batch or a call wait. What the door runs itself, the login's `USE` and `DB_NAME()`, and BEGIN / COMMIT
  / ROLLBACK never do: a COMMIT in the line would hold what it is about to give back.
- The hook has to know the request it works for, and with MARS that cannot be guessed. `BeginRun` / `EndRun` tell which
  ticket is on which `ClientContext` (`TdsRuns`, one for the node); the ticket says whether it was cancelled (an
  interrupt before `Submit` is lost) and takes the wait into `TdsUsed::queued` (`Waited`).
- `Ended` never waits for the line: the thread that asks it also accepts clients. `TdsRuns`' lock is held over no wait.
- While it waits: the cancel of the client, the end of the session, `SessionTouch`. The refusal comes after
  `acl_stream_queue_timeout`, with the line's words, as error 40501, "busy, try again" (`TdsTicket::Refuse`; 50000
  when another statement of the same request has run already). The hook throws `RESOURCE_IN_USE`, which leaves an open
  transaction alive: nothing has run.
- **MARS**: a request beside another of its session (`BesideAnother`) must not wait for that one, whose rows wait for
  the client. It takes its place without waiting, counted (`MemoryLine::Join`), also when it comes to stand beside
  another while it waits. One inside a transaction does wait: drivers open one by default (autocommit off), so without
  it most reads would pass the line.
- `Admit` has nothing to judge: what needs no plan is the session's life, and `Ended` watches that.
- **A client that does not read**: `Unread()` past `acl_flight_stream_idle` marks the place forgotten; when the line is
  stuck, `YieldPlace` ends the longest forgotten one. The sessions' `Ended` looks, one of them for all, at most every
  200 ms: no keeper of its own. Such a client is disconnected after a second, as only that frees the thread that writes
  to it; one that reads by then hears why its answer ends.
- `max_result_rows` is a Flight stream's cap, not applied here, as at the quack door.
- **The encoded rows** are the codecs' of mssql-extension, which duckdb-tsql compiles in; they go into memory of DuckDB's
  allocator (tsql 407e143, its main).
- **Measured on Linux** (`test/bench/tds_memory.py`; glibc, 7 CPUs, `memory_limit` 1 GB, 8 clients, 2026-12-27): the
  process's anonymous memory less what the pool counts and less what it was before the first client. A round is fast
  readers, clients that do not read, clients that come and go, and two at once with a value of 60 MB.

  | | highest | 5 s after a phase | rounds |
  | --- | --- | --- | --- |
  | as it is | 551 MiB | 77-551 MiB | 5: 506, 464, 530, 551, 446 after the last phase |
  | `allocator_background_threads = true` | 505 MiB | 77-325 MiB | 2 |
  | `MALLOC_ARENA_MAX=1` | 238 MiB | 10-231 MiB | 2, for comparison |

  It is a height, not a growth: five rounds of 7 M rows end where the first did, no request failed, and the pool was
  back at 6-9 MiB after every phase. Flight and quack left 552-987 MiB in spec 246's measurement (at 2 GB, other
  queries). A node leaves room for it by `acl_node_memory_reserve`, as for the other doors.

  **Whose it is**: free memory of glibc's malloc (small objects: strings, vectors, OpenSSL's). After the short reads 312
  of the process's 408 MiB were resident in glibc's arenas, 19 of them in use; the rest is duckdb's allocator, whose own
  peak (the value of 60 MB) goes back by itself. `malloc_trim`, which duckdb calls, returned nothing: it leaves the free
  end of a thread's arena alone, and glibc raises the size from which it gives that end back by itself (up to 64 MiB an
  arena) as big blocks are freed. With that size fixed at its own default, `mallopt(M_TRIM_THRESHOLD, 128 KiB)`, the
  same phases left 25, -11, 213 (the big value, gone by the next phase) and 24 MiB instead of 76, 277, 436 and 312, in
  the same time. It is a setting of the process for every door, so not one of this spec: the owner's to decide.
- No environment variables for allocators (the owner's decision for the images).

### What is reported

The load report has `tds.doors` (`TdsDoorView`: address, connections, running, bytes held), `platform.node_doors` a row
for each, `sessions.by_door` a `tds`; its statements are among `streams`. Gauges `acl.tds.connections`, `.running`,
`.held_bytes`; audit events of the door `tds`, never a statement's text or a credential.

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
- The line for memory: `test/e2e/tds/memory.sh` (wait, refusal, cancel, a forgotten read, MARS, a transaction, the load
  report), `test_acl_memory_line.cpp` (`Join`).
- `test/e2e/tds/token_source.py`: a driver without a token, the whole exchange, with the fixture's tokens; an issuer named
  as Entra names its own. MARS: statements prepared once and executed on two sessions beside an open read.
- CI's flight job runs `make test-tds`.
- `make test-tds` (`test/e2e/tds/run.sh`): Microsoft's ODBC driver and FreeTDS; with `ACL_TDS_MSSQL` a real SQL Server
  reads the door as a linked server (`linked_server.py`, by hand). Its four-part `INSERT` opens a server cursor, which
  tsql does not have; a write goes by `EXEC (...) AT`.
- Real clients in Docker: go-mssqldb, ODBC, JDBC, `sqlcmd`. Entra with tokens of a test issuer; the real Entra by hand,
  with the owner's word.
- **Memory on Linux** (macOS has no second allocator), in a container of 9 GB and 4 CPU as for spec 244: the cgroup's
  `anon` beside `duckdb_memory()`; 1, 8 and 32 clients, fast ones and ones that do not read, wide rows, a value of 100
  MB; the peak, and what stays after they left. The Flight door with the same queries is the reference.
- The whole gate with and without `ACL_NO_TSQL`.
- `mssql` loaded beside: `ACL_TDS_BESIDE=<mssql.duckdb_extension> test/e2e/tds/run.sh`, on Linux and macOS. tsql had
  taken the name of its type, `MSSQL_VARCHAR`, and mssql did not load after acl; tsql no longer registers it (its PR 56).
  By hand (2026-12-27, macOS): mssql reads SQL Server 2025 beside acl, and a TDS client reads that table through the
  door - `varchar`, `nvarchar`, `decimal`, NULLs, a grant's RLS.
- Why a sign-in was refused: `test_acl_tds_sign_in.cpp`, each answer of `Open`; `run.sh`, the numbers and states.

## The contract, version 6

duckdb-tsql's spec 013 (407e143, its main): `BeginRun` / `EndRun` with the ticket, its `Cancelled()` and
`Waited()`, `Refuse()` for a planned statement, and `DoorStarts` that may refuse, so that `tsql_serve` called directly is refused as `acl_tds_serve` is.
A renewed certificate came with its spec 014, version 7 (below, "A renewed certificate at this door").

Its spec 015, version 8, tells a front why a sign-in was refused. All but `BUSY` come after the login was checked:

| acl | `Open` | the client gets |
| --- | --- | --- |
| `wrong_resource_group` | `OTHER_GROUP` with the groups | 50100 with the groups as in `x-acl-resource-groups`, then 18456 |
| `at_capacity` of `SessionOpen`: the node's or the group's `max_sessions` | `NO_ROOM` | 40501, state 2 |
| too many passwords being checked, `source_error`, `unavailable`, `draining` | `BUSY` | 40501, state 1 |
| anything else | `REFUSED` | 18456 |

## Steps

All local, nothing is pushed until the owner says so.

1. The build: submodule, CMake, `IsLoaded`, a platform that refuses, the license files; Linux and macOS.
2. Sign-in and session: native users, tokens, `Bind`, `Ended`, `Close`, `acl_tds_serve`, functions.
3. MARS, prepared handles, `#t`, a linked server; the right to a door (spec 251).
4. The memory line, forgotten reads, the load report.
5. The measurement on Linux, with the codecs' new buffer.
6. Entra: `FLOWS (tds)`, `TokenSource`.
7. A renewed certificate, with the contract's version 7; the reasons of a refusal, with version 8.
8. Docs, the rules file `tds-door.md`.

Then, each with a spec of its own: hugr-node (whether the door is open, its port and certificate are the node's
configuration), and the front.

### The front (hugr-platform), in outline

As for quack (the owner, 2026-12-27): the front moves a client to another node only when its resource group is another
one, or when the node refuses for want of room.

- The front ends the client's TLS, reads its LOGIN7 and repeats the login, with the same password or token, at a node of
  the default group, over TDS 8. The two refusals above come before a session exists; the front then tries another node,
  as often as for the other doors. Every other refusal goes to the client.
- A group with no node is woken as for quack (the owner, 2026-12-27; hugr-platform spec 011). The client is held a few
  seconds and then answered 40613, as Azure SQL answers for a database that sleeps: JDBC, SqlClient and mssql try that
  login again. The front's own spec is hugr-platform's 037.
- After the login it copies bytes: one connection of the client is one connection to a node, so there is no table of
  sessions and no label. A node that is gone ends the connection, and the client signs in again.
- A node that drains is left as at quack: the Lease keeps new clients off it, those it has go on until the operator ends
  them.
- The node tells the groups in a form a program can read, as `x-acl-resource-groups` does, and only once the password or
  the token was checked: any client may read them, so the node need not recognise the front. A wrong login says no more
  than today. The want of room is told apart from the other reasons of a 40501.
- The front holds the password or the token in memory until the login is over, and logs neither.
- The client's address is not passed on, as at the other doors.
- Before it knows a node it answers PRELOGIN: MARS always, FEDAUTHREQUIRED as any node answers it. A client of TDS 7.x
  gets packets of 16383 bytes at most, TDS 8 allows a node 32767: the front lowers what LOGIN7 asks for.
- The two refusals reach it as 50100 and as 40501 with state 2 (above, version 8). It goes by the numbers.

**Certificates in the cluster** (the owner, 2026-12-27): two TLS connections, each with a certificate of its own, as for
Flight and quack. cert-manager renews both, and nobody does it by hand.

| | client to front | front to node |
| --- | --- | --- |
| checked by | the client's driver | the front, against the platform's internal CA, by the group's name |
| issued by | the organisation's CA: cert-manager, or a Secret it brings (who brings it renews it) | the internal CA, by cert-manager's csi-driver for each pod |
| the key | a Secret mounted into the front's pod | made in the node's pod, in memory, never in etcd |
| life | the installation's | 720 h, renewed at two thirds |
| a renewed one is taken by | the front, which watches its files already | the node's door: spec 140 at Flight and quack, below here |

- A renewed pair serves new connections; open ones go on with theirs. Doors of one node take it each at its own time.
- The door may use the pair of the node's other doors: it names the group's Service. The front may show its public one.
- The front has to end the client's TLS itself: before TDS 8 it runs inside PRELOGIN. A balancer before the front works
  on TCP only.
- A SQL Server whose linked server this is has to trust the front's public certificate.
- The front reads the internal CA at its start only, for every door: a new root needs both roots in the bundle and a
  restart of the front before the old one goes.

### A renewed certificate at this door

duckdb-tsql's spec 014 (its contract's version 7). acl follows the files, as for its other doors:

- `FollowsCertificates()` is true. `DoorStarts` gets the paths, whoever called `tsql_serve`, and starts a
  `DoorCertificateWatcher` whose `apply` is `UseCertificate`; `DoorStopped` stops it. The interval, the audit's
  `certificate_refresh_failed` and `certificates` of the load report are spec 140's.
- `DoorStarts` reads the files itself and hands that pair over at once: files renewed between the door's reading and the
  watcher's would else count as served already.
- A certificate from a DuckDB secret (`tsql_serve(..., secret := ...)`) is allowed and followed by the door itself. The
  cluster does not use it: a node has files.
- A door acl does not follow - a secret, a remote file, an interval of 0 - is in the load report by what the door says.
- Test: `test/e2e/tds/certificate.sh`, for TDS 7.x and TDS 8.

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
