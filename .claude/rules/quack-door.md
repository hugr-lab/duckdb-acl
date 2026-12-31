---
paths:
  - "src/quack_embed/**"
  - "src/oidc/acl_quack_auth.cpp"
  - "src/include/acl_stream_budget.hpp"
  - "test/e2e/door/**"
  - "test/sql/**/acl_quack_door*.test"
  - "test/sql/integration/acl_quack*.test"
  - "test/cpp/test_acl_quack_*.cpp"
  - "test/cpp/test_acl_stream_budget.cpp"
  - "test/bench/door_*.py"
---

# The quack door: the embedded quack server

quack's server compiled into acl (`src/quack_embed/`, `sync.py`): authentication and authorization callbacks, TLS and
discovery, the fetch window, the node's seats, the stream budget, streamed ingest. Spec 084 (the doors' registries at
exit) is in flight-door.md; the batches' memory in pool.md.

**Spec 041 — the quack door**: quack calls an authentication function per connection and an authorization function per
statement **whose VARCHAR return replaces the executed SQL**, so serving under the ACL is two thin wrappers over the
contract: `acl_quack_authenticate(session_id, client_token, server_token)` opens a session and binds it to the
connection, `acl_quack_authorize(connection_id, query)` answers the client's text (the connection is bound to the
session, spec 200) or NULL, which quack turns into a refusal. `acl_quack_serve(uri, token)` installs both and starts the
listener, refusing an instance a client could step out of (no server token; and, as every door - `RefuseUnlessServable`:
no policy source, `acl_allow_anonymous_admin` on, cleartext off loopback without `plain` or a certificate);
`acl_quack_stop(uri)` closes the door and sweeps the sessions it served. quack's own functions are in spec 072's never
set — refused under a principal whatever the data says.

**Spec 063** (062's loopback front superseded): the door is quack's **server compiled into acl** (`third_party/quack`
submodule, the server object graph in `src/quack_embed/`). `AclQuackServer` binds the public address itself, terminates
TLS (`acl_quack_serve(uri, token[, cert, key][, mode])`, inline PEM or read through the filesystem), and answers `GET
/.well-known/quack-auth` from the live policy — so `ISSUER` in a provider secret (spec 061) is optional when its SCOPE
names the door. Its SQL surface is `acl_quack_*`-named (settings and the `acl_quack_scan_data` drain), so a standalone
quack co-loads without a clash; `mode := 'plain'` raises a bare, discovery-less (still acl-gated) server for
TLS-terminating-upstream deployments. The server's token/session RNG comes from an OpenSSL-backed `EncryptionUtil` acl
registers at serve time (only-if-empty, flight builds), so it needs neither `LOAD httpfs` nor `force_mbedtls_unsafe` —
duckdb's bundled mbedtls RNG is a non-crypto PRNG, unfit for auth tokens. A namespace-alias shim
(`acl_quack_httplib_ns.hpp`) lets quack's `duckdb_httplib::` sources compile in the OpenSSL httplib namespace; `sync.py`
regenerates the few acl_-renamed TUs on a submodule bump - from a copy carrying duckdb's own quack patches, plus the
embed's one patch: two calls around quack's own statement driver - spec 074's profile arming before the statement, spec
069's audit hook after it. The driver is quack's delegated collector (`MakeQuackFetchCollector`: the executor's parallel
sink encodes batches and a full stream buffer parks the producing task). Our default **`acl_quack_target_batch_bytes` =
8 MiB** (quack's is 32): a quack client keeps 64 FETCHes in flight and waits for all of them before its CANCEL on a
LIMIT met (duckdb-quack #277), so the first answer of a big result costs 64 batches (measured in spec 063,
`test/bench/door_stream.py`).

**Spec 077 - the fetch window** bounds that from the server's side within the protocol: past the window's batches with
rows above the client's ack, a FETCH is answered at once with an EMPTY batch (a zero-row chunk the client's scan skips)
and the produced batches move to the next indices - decided in index order whatever the arrival order
(`AclFetchWindowPlan`, header-only, simulated in `test/cpp/test_acl_quack_fetch_window.cpp`), the terminal total
counting the empties and no empty after the first terminal, so the client's own batch-count check holds; a FETCH > 65536
above the ack is refused. An empty answer is HELD while a batch with rows below it is unacknowledged - until it is
produced (a pop wakes it; only when that batch's own FETCH has arrived - one shed at the connection cap is waited for on
the timer), then until the ack moves or 20 ms (doubling to 500 ms while the ack stays stuck): the client's scan threads
each claim their own index, and without the hold they spin empty FETCHes for as long as a batch takes (a sort: seconds,
then MAX_AHEAD fails the query). A failed stream answers its error to a held
FETCH too (spec 244). The window starts at `acl_quack_fetch_window` (8; 0 = quack's behaviour) and doubles
per window acknowledged up to `acl_quack_fetch_window_max` (0 = no cap; equal = fixed): LIMIT 1 over 1B rows 0.126 s /
+55 MiB, the full read unchanged, where a fixed 8 halves it (the client decodes a batch per thread). Four hunks of the
FETCH handler in `sync.py`, the window per stream on the session's connection. GLOBAL; a resource group's `window_start`
/ `window_max` set it per session (spec 085). Many clients at once (`test/bench/door_concurrent.py`): the door seats ~16
quack clients (`acl_quack_server_max_connections` 1024 / a client's 64 keep-alive connections, one per FETCH in flight);
past that quack's pool sheds connections and queries fail, with or without the window.

**Spec 266 - client data is checked before use**: a load's chunks are read by `AclQuackLoadReader::Next(context, types)`
over `AclQuackWireReader` (`acl_quack_wire.hpp`: duckdb's `Deserializer` bounded by the received bytes, one encoding per
vector, 256 levels, lists by the session's `operator_memory_limit`) into one reused chunk of the STATEMENT's types in
the session's `BufferAllocator`; `CheckVector` then asks every value of a type with invalid bit patterns (ENUM, BOOLEAN,
DECIMAL, TIME*, text, BIT, BIGNUM, GEOMETRY, UNION, VARIANT whole). A type duckdb adds needs its rule there. Text is
asked of a vector's bytes at once (`acl_value_check.hpp`: simdutf under `ACL_TSQL_ENABLED`, else duckdb's). A client's
numbers: the ack counts no further than what was answered, `AclQuackDenseIndex` does not wrap, `inline_rows` only lowers
`acl_quack_prepare_inline_rows`; PREPARE copies a stream's types only when `Bound()`. Tests `test_acl_quack_load.cpp`
(`ACL_FUZZ_ROUNDS`), `test_acl_quack_fetch_window.cpp`.

**Spec 079 - the node's seats**: the connect handler (a `sync.py` patch) sweeps lapsed leases, counts live connections
and asks `AclQuackSeatClaim` (seated + clients still authenticating, under the store's `quack_seat_lock`) against
`acl_quack_server_max_connections / acl_quack_client_depth` (64; 0 = off) - past it the connect is refused BEFORE
authentication with `acl: node at capacity ...` (session refused, `at_capacity`); a DISCONNECT or a lapsed lease ends
the bound acl session at once (`SessionEndBound`, reasons client / idle). `acl_node_load()` (`acl_node_load.{hpp,cpp}`)
is the load report - sessions per door, each quack door's seats, draining, admit flags - also `GET
/.well-known/acl-node` and the Flight Handshake payload `node-load`, both behind `acl_metrics_endpoint` and (spec 097)
an `observe` bearer.

**Spec 080 - the stream budget**: a producing quack statement takes a slot (`AclQuackStreamSlot` in the driver patch,
inside the `try` around `Query()`, released when it returns), admitted when nothing is producing or when (producing + 1)
x its promise ((threads + 1) x batch) fits `acl_node_stream_budget` (`AclQuackStreamRoom`, specs 187, 254: a full pool holds no statement back - memory is
the memory line's, and a batch waits for the pool itself);
nothing stays reserved; a full budget makes the statement WAIT in arrival order (`StreamBudget`, header-only, tickets; a lone oversized stream is admitted; an abandoned ticket is skipped) up to
`acl_stream_queue_timeout` (25 s - under the quack client's 30 s http_timeout), then fail with the reason as the
stream's error, which PREPARE answers; the load report's `streams` + `admit.new_stream`, gauges `acl.streams.*`. Once
a statement is planned, `AclQuackStreamSlot::Planned` (the collector hook, a sync.py patch) waits for its memory in the
line both doors share, within the same deadline (spec 247, pool.md); the sweep of silent clients (`AclQuackEndForgotten`,
`StreamPool::Unread(stream, idle)`) ends a result nobody takes for `acl_flight_stream_idle` s when that line is stuck. The slot clears a
cancel left by the statement before it and reads its own from the stream (spec 254: only a waiting statement looks at the
flag, and duckdb clears it at the query's start, after the wait).

**The embed and streamed ingest** (specs 042, 056): the embed is default-on (escape hatch `ACL_NO_QUACK_EMBED`).
Streamed ingest (`SEND_DATA`): the drain statement is composed by the **client** — `INSERT INTO t SELECT * FROM
scan_data_from_quack_client('<id>', NULL::STRUCT(…), ordered := …)` — and arrives through the door's authorization like
any statement, under the session; spec 042's exemption is keyed by the exact stream id the statement carries (the
registry is the session's own connection), and the rewriter retargets the call to `acl_quack_scan_data`. The unprefixed
fence stays for a stock quack's server-generated drain: it carries no principal and is refused. Staging on quack is a
**granted schema** (spec 056): a client's `CREATE TEMP` is its own local catalog and an attached catalog cannot hold
one, so the Flight door's server-side temp (spec 050) is unreachable from here by construction —
CREATE/drain/promote/DROP through specs 016/042/051 is the pattern instead.

**Also in this door's code**, documented with their areas: spec 084's registries at exit (flight-door.md), spec 085's
resource limits on the door connection (sessions.md), spec 187's batches in the pool (`AclQuackPoolGrowth`,
`AclQuackPoolAdmit` - pool.md), spec 192's `POST /acl/token` (identity.md).

**Spec 217 — a statement in flight keeps its connection while the client is silent**: quack's silence timeout (it calls
it a heartbeat lease: `LeaseExpiredLocked`, `RenewConnectionLease` in the generated acl_embed_server.cpp) closes a
connection once the client's timeout passed since its last message - lazily at its next message and in every CONNECT's
seat sweep (spec 079), which interrupts the running statement. Now (three `sync.py` hunks): while `query_state` is
`ACTIVE` (PREPARE to the stream's end or a cancel) the timeout is `max(client's, acl_quack_running_silence_max)`
(`acl::AclQuackSilenceSeconds`, acl_quack_door.cpp; GLOBAL, 3600, 0 = while it runs - the bound frees a client that died
mid-stream); a request ending counts as a sign of life too (`DispatchMessage`, after `HandleMessageInternal`; quack's
latched expiry stays); the messages stay (the owner's choice): `acl: this connection's lease ran out on this node -
connect again` (spec 135) and quack's `connection heartbeat lease expired` at a sweep's abort - hugr-node's pool matches
them. Test knobs (GLOBAL): `acl_quack_debug_heartbeats_ignored` (a heartbeat counts as no message),
`acl_quack_debug_statement_delay_ms` (a fixed wait in `AclQuackStatementStarting`, the connection ACTIVE). Test
`test_acl_quack_embed.cpp` (a 1 s timeout, sweeps during a 3 s statement: closed with the bound at 1, completed with the
default; an idle connection still closes).

**Spec 269 - before a client is known, and after its session**: the listeners (`acl_quack_door_http.hpp`:
`AclQuackHttpListener` / `AclQuackHttpsListener`) run httplib's connection loop themselves - a connection waits 10 s for a
whole request, TLS handshake included, until a request of a seated connection was read on it (`AclQuackStrangers`, ended by
a timer of their own); `AclQuackReceiver` (`acl_quack_load.hpp`) reads a request's header first (4 KiB), refuses an unknown
connection by it, bounds a CONNECT and `/acl/token` at 64 KiB, counts the body in the pool as it comes and reads the
message once with 266's bounded reader before quack's own. A refusal answers 200 with an `ErrorResponse`: the client reads
no other status. `acl_quack_heartbeat_max` (GLOBAL, 300 s) lowers what a client asks for. The door's timer
(`AclQuackServer::Sweep`, each second at most) takes out a connection whose acl session is gone (`AclQuackSessionLives`,
`AclQuackEndStatement`); FETCH / SEND_DATA touch the session, a running statement whose rows are taken does too;
DISCONNECT stops the statement. A load's batches without room: `StreamPool::Decide(..., load)`, `LOAD_AHEAD`. Tests
`test_acl_quack_embed.cpp`, `test_acl_quack_load.cpp`, `test_acl_stream_pool.cpp`.

**Spec 280 - strangers of one address**: `acl_max_unidentified_per_address` (GLOBAL, 0 = off; both doors, each its own
count): `StrangerCount` (`acl_stranger_count.hpp`) holds a `Place` per quack connection until `Known()` - a request of a
seated connection, or its CONNECT answered - and per Flight call (`CookieMiddleware::stranger`) until `SessionFor` verified
the token (`Identified`). An address counts by `SignInLimits::NetworkOf`. The quack listener closes the socket unread, TLS
included; the audit hears `connect_refused` once a second. A `Connection` leaves the list before its socket is closed.
Tests `test_acl_sign_in_limits.cpp`, `test_acl_quack_embed.cpp`, e2e `flight/checked.sh` (`strangers`).

**Spec 273 - the Quack log**: a connection is `<label>.#<16 hex of its id's sha-256>` (`AclQuackLogId`), a statement's text
its hash (`AclQuackLogText`), both `sync.py` patches; a client of an invalidated database is not told the cause. Test
`test_acl_quack_embed.cpp`.

**Spec 230 - parked producers wait**: a batch steps aside from its own build account for the pool's decision without
waking anybody (`StreamPool::StepAside`, `AclQuackPoolGrowth::StepAside`), so producers without room do not wake each
other; an abort closes the stream for the pool (`StreamPool::Close` by `AclQuackPoolClosed`, a `sync.py` patch of
`AbortDetachedStatement`), its producers woken and their batches dropped (`Admit::CLOSED`). A client silent (no message, no heartbeat) for
`acl_quack_unread_silence_max` (GLOBAL, 300 s, 0 = off; never sooner than the client's own timeout) loses its unread
result, not its connection: the door's own timer (`AclQuackServer::Sweep`, `AclQuackReleaseUnread`) aborts that
stream by name (`AclQuackAbortStream`), the statement still counting as `ACTIVE` for spec 217's bound; counted by
`acl.streams.released`; a result kept for a reconnect is left to its TTL. Test `test_acl_stream_pool.cpp`.
