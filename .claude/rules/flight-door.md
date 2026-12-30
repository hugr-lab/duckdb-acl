---
paths:
  - "src/flight/**"
  - "src/acl_catalog_rpc.cpp"
  - "src/acl_door_common.cpp"
  - "src/include/acl_flight_door.hpp"
  - "src/include/acl_catalog_rpc.hpp"
  - "src/include/acl_door_certificate.hpp"
  - "src/include/acl_door_common.hpp"
  - "src/include/acl_result_rows.hpp"
  - "test/e2e/flight/**"
  - "test/sql/**/acl_flight_serve.test"
  - "test/sql/**/acl_ingest_gate.test"
  - "test/cpp/test_acl_catalog_rpc.cpp"
  - "test/cpp/test_acl_flight_exit.cpp"
  - "test/cpp/test_acl_statement_mode.cpp"
  - "test/cpp/test_acl_ingest_prefix.cpp"
  - "test/cpp/test_acl_concurrency.cpp"
  - "test/sql/**/acl_temp.test"
  - "test/sql/**/acl_secure_views.test"
---

# The Flight SQL door

`acl_flight_serve`: reservations, sessions as connections, where a statement runs, streaming, ingest (and by key), DDL
as text, the native mode, the Arrow schema's comments and tags, certificates, exit.

**Specs 045–053 — the Flight SQL door**: `acl_flight_serve(uri[, cert, key])` / `acl_flight_stop(uri)` serve the
protocol ADBC and JDBC drivers speak. A statement is a single-use **reservation** (spec 047): parsed, rewritten and
bound once at GetFlightInfo, redeemable at DoGet only by the principal that made it (`PrincipalIdentity`, spec 227). The catalog RPCs
answer the principal's catalog (spec 046), bulk ingest appends as the door's own load, set on the session's bound connection
(spec 049; spec 200: no text form). **Spec 050**: a session IS a duckdb connection — identified by the door's own CSPRNG
cookie (a cookie-less call gets a per-call session - ending with the call, or with the stream of its result, spec 207's addendum: `KeepTransient` / `HoldTransient`; a client has a durable one from its second call on), held as a
`Connection` per session and executed on under a per-session lock. On it, **session temp tables**: `CREATE TEMP TABLE`
under the explicit `temp` capability of the MAIN catalog grant (never in the unstated default), bare names resolve
virtual-first then via a direct no-transaction read of the connection's temp catalog (the thread-local exec-context seam
the door sets around Prepare; without it — quack — the rewriter temp-qualifies and the bind decides), DML/DROP are
symmetric (**spec 252**: a principal's temp tables live in `temp.acl_session` - `TEMP_HOME`, made by `EnsureTempHome`
through the catalog's API, on no search path of duckdb's -, not in `temp.main`, where a script's and `ACL NATIVE`'s stay;
every name goes through `TempName` / `TempWritten`: the session's own, else the node's; test `acl_temp.test`),
`SHOW TABLES`/tables listings include the session's own temps, and ingest `temporary = true` stages into a
session temp the client then moves with plain SQL. duckdb reclaims everything with the connection; `acl_sessions()` /
`acl_session_kill(id)` are the ops surface (each session also shows its door, the audit level in force and which of
instance / policy / override decided it - spec 069's addendum, and the answer to acl_otel's spec 004). **Spec 051**:
ingest `mode=create`/`replace` builds/replaces a table in a granted physical home, and `CREATE OR REPLACE` is priced at
`create`+`drop` (REPLACE is a drop). **Spec 052**: EXPLAIN is the explicit `explain` capability (a plan names physical
objects); the rest of the leak-audit surfaces are confirmed fail-closed. **Spec 053**: `acl_flight_serve(uri, cert,
key)` serves over TLS (`grpc+tls`, cert/key inline-PEM or read through duckdb's filesystem) and may bind any address;
the one-arg form stays cleartext-localhost. **Spec 054**: `acl_session_reason(handle)` tells a client why a session is
gone (live/expired/idle/unknown), read-only so it survives the NULL from `acl_session_sql`. **Spec 055**: transactions
live on the session's connection - `BeginTransaction`/`EndTransaction` open and end one, `transaction_id` is validated
against the session's own, so a driver with autocommit off (DBeaver, ADBC manual-commit) works; ingest still owns its
own transaction. **Spec 064**: auth discovery + the IdP-gated password handshake - the Handshake payload `discover-auth`
answers issuers (name, URL), their OIDC endpoints and their clients with a driver flow (spec 095: `clients[]` - name,
client_id, flows) unauthenticated (FlightSqlServerBase seals DoAction), and a BasicAuth handshake becomes the OAuth
password grant run as each client with `FLOWS (password)` (its `CLIENT_SECRET` read from the secrets service for the
call), the IdP's token verified offline and returned as the connection's bearer; no flow toggle of ours - the IdP's
refusal is the gate; TLS-only by refusal.

**Spec 070 — the Flight door streams**: `DoGet` submits the statement (`PreparedStatement::Submit`, a handle; a
statement the door does not stream - `StreamsAtDoor`, duckdb's rule for a reader that may stop: anything but a read-only
SELECT, so a write is never undone by a client that stops reading - runs to completion instead) and hands gRPC a
`RecordBatchStream` over `AclResultReader`, which pulls Arrow batches through the `QueryResultStream<DoorArrowFormat>`
opened on the handle. **Spec 256**: `SubmitStream` submits with it, so the query's workers convert, a batch of about
`acl_flight_batch_bytes` (2 MiB, session-scoped, never a client's) each as the appender counts them - duckdb's
`ArrowFormat` counts rows, and a batch is outside the pool; `NextPiece` keeps a message under `FLIGHT_MESSAGE_BYTES`
(3 MiB); a result that does not stream is converted by the reader. A read of no rows can end before its stream is
opened: duckdb then asks the format for a collection (`CreateCollection`), which must not throw - an
`InternalException` there invalidates the database. The Arrow schema is made inside a transaction
(`SchemaFor`, `SchemasFor`): duckdb looks a `GEOMETRY`'s coordinate system up in the catalog; stream.sh checks
geoarrow and the other extensions. The stream lives in a slot (`FlightDoorState::ResultStream`) the reader and the
session connection share: every pull takes `SessionConn::exec` + `stream_lock` and releases them, so the session's
next statement (`LockForStatement`, every former `lock_guard(exec)` site) can end a stream that sat unpulled for `acl_flight_stream_idle` seconds (30; 0 = never, the statement waits) from
its own thread — interrupt, `Close()` (what releases duckdb's active query; the destructor does it too since the unified
`QueryResult`, but the slot outlives its reader, so it is done where the outcome is known), drop the result, mark the
slot `superseded` — while one being pulled makes it wait. A pull touches the session (`SessionTouch`) and a
killed/expired durable session ends its stream at the next pull. Whatever ends the stream interrupts and closes the
query (duckdb's own LIMIT rule): consumed, cancelled (gRPC destroys the reader — its destructor — or `is_cancelled()`
between pulls), superseded, capped (`acl_max_result_rows`, 0 = unlimited: exactly N rows out, then the refusal, reason
`at_capacity`), failed (`source_error`; the client gets the text, the audit its class; a partial result is an error,
never a short one). Schema and batches are built from ONE `ClientProperties` snapshot taken under `exec` at execute. One
`door` event `stream_<outcome>` with rows per stream, counter `acl.door.streams` (also `ingest_cancelled`), gauge
`acl.door.streams_open`. Ingest mirrors it: `IngestGetNext` checks `is_cancelled()` between batches AND at end of stream
(a dead client reads as a clean half-close), a client that dies rolls the load back (`ingest` event
`denied/unavailable`, `door` event `ingest_cancelled`). The e2e is `test/e2e/flight/stream.sh` (pyarrow client; server
answers read through its own stdin) — the 200M-row view, the ms to the first batch, and each outcome.

**Spec 247 — a statement waits for its memory**: `SubmitStream` submits a statement whose result streams with a result
collector hook: there the plan is made and no worker runs, so it takes a `MemoryPlace` (the line both doors share,
pool.md); the place is the `ResultStream`'s and goes with `Close()`. No room within `acl_stream_queue_timeout`:
UNAVAILABLE, audit `stream_refused` / `at_capacity`; in an open transaction the failure ends it. The keeper judges the
open results (`JudgeForgottenReads`): unpulled for `acl_flight_stream_idle` s is no demand, and is ended while the line
is stuck, the longest first (`gave_way`). Writes and loads take no place. Test: `stream.sh`.

**Spec 226 — a pull that computes is watched**: a pull blocks until its chunk exists, so `AclResultReader` cannot look at
its own call while an aggregate computes its first one. The door's `PullWatch` (one thread, started with the first
stream, a look each 100 ms at the streams being pulled) interrupts a pull whose call is cancelled (`stream_cancelled`) or
whose session ended (`stream_superseded`, "the session ended"), and touches the session of the others - a client waiting
for its result is no idle one. Only a stream is watched: a statement that writes runs to its end whatever its client
does (spec 123). What runs for a user on its pool's connection does so under `ActingRun` (a `BoundCallScope` with
`acting`) in GetFlightInfo, DoGet and the update of a prepared statement: duckdb binds a statement with an untyped
parameter again, and the decided-text gate knows the text by the user. Tests: `stream.sh` (compute), `act_as_client.py`
(untyped_*).

**Spec 084**: the doors' registries (quack's `Servers()`, Flight's `ServedDoors`) are never destroyed - a door's
connections hold its instance, and a static map tore the instance down among the static destructors (an attached quack
client's curl destructor on a dead mutex, abort; Flight: a serving thread still joinable, `std::terminate`); at exit an
`atexit` stops accepting (Flight: `Shutdown` with an immediate deadline, the thread joined; not on Windows, where a
DLL's exit handlers run after every other thread is gone), nothing more, so an unstopped door's instance gets no final
checkpoint - stop the doors before closing.

**Spec 111 — where a Flight statement runs** (Flight SQL's own rule, "GetFlightInfo: execute the query"): a statement
that answers only a count (DML without RETURNING, DDL - `AnswersOnlyCount`: the bound return type, or for a parameter
duckdb could not type the statement kind + the client's text) runs AT GetFlightInfo (ad-hoc and prepared), its result
kept on the reservation for the DoGet; a DBAPI `execute` never fetched (ADBC cancels the DoGet) used to lose the write
silently. So does a write whose columns duckdb knows only once it is bound (a grant's predicate over a bound value),
RETURNING included; what ran there is announced by its result's own schema. A prepared count is announced with an empty dataset schema (JDBC then takes DoPut); Flight SQL's `is_update`
when the Arrow pin carries it. Rows still stream lazily at DoGet.

**Spec 238 — how long a prepared statement runs as it was decided**: as long as the session it was prepared on lives and
for `acl_flight_prepared_lifetime` s (GLOBAL, 0 = no limit); past either `CurrentReservation` prepares its text again under
the policy of now, bound parameters kept, another result shape refused. Every path that runs or binds a reservation goes
through `LockCurrent` (never `FindReservation` + `LockForStatement` alone: a write run on a replaced record would run
again at its DoGet). A session's end is its connection's: the door's keeper thread (`FlightDoorState::Keep` /
`ReleaseEnded` / `Release`) sees `PolicyStore::SessionsEnded` move, ends the stream, rolls back, strips the session's
records (`StrippedOf`: `conn` and `stmt` are null then) and interrupts a killed session's statement (`SessionKilled`); a
record with `executed` is kept for its DoGet. A client's own close retires the connection the same way (`RetireConn`).
Tests: `test/e2e/flight/prepared.sh`.

**Spec 140 — a door picks up a renewed certificate**: a pair given as LOCAL files (`IsLocalCertificatePath`; the
csi-driver's, hugr-platform spec 005) is re-read every `acl_door_certificate_refresh` s (GLOBAL, 60; 0 = once) by a
`DoorCertificateWatcher` (`src/flight/acl_door_certificate.cpp`, OpenSSL: `CheckCertificatePair` judges the pair whole,
a refusal gets a second look a check later). Flight: Arrow's location is an unlinked unix socket in a `0700` dir, the
public port is added by `builder_hook` with gRPC's certificate-config FETCHER (`FlightCertificateFeed`: a new config
only for a checked pair, UNCHANGED otherwise - gRPC's FileWatcherCertificateProvider took a mismatched pair and every
handshake failed); quack: `SSLServer::update_certs_pem`. Status per door in `acl_node_load()`'s `certificates`, a
refusal is a `door` event `certificate_refresh_failed`. e2e `test/e2e/flight/certificate_reload.sh`.

**Spec 241 — a catalog statement is watched**: every catalog RPC runs its statement by `WatchedCatalogQuery` - under
`PullWatch` (spec 226), interrupted when the call is cancelled or past its deadline, the call's next statement not begun;
the answer is CANCELLED. `ObjectTags` (its own connection) is not. Tests: stream.sh (`tables` mode).

**Spec 143 — comments and tags in the Arrow schema** (Flight; quack later): GetTables `include_schema` reads
`duckdb_columns()` (comment + tags), a `DESCRIBED_TABLES` listing (the object's comment after the protocol's columns,
`BatchFrom`'s `trailing`) and `PolicyStore::ObjectTags` (the listed objects' tags, C++); a field's comment is
`ARROW:FLIGHT:SQL:REMARKS`, the object's `duckdb:comment` on the schema, a tag `duckdb:tag:<key>`. Never
`duckdb_tables()` on these paths: its shape costs a planner pass per call. The internal surfaces `tables_tagged` /
`columns_tagged` (MetadataListingSql, no SQL name maps to them) keep the hidden tags. A result's columns: the rewriter
notes `ResultOrigin`s (with each item's name) off a copy of the statement as written, after the rewrite decided it
(`ResultOrigins`, a Flight batch only - `AuditTrail::origins`; a column reference to one virtual relation, a star = a
span, never an expression / CTE / union / a second star) onto the profile note; the door reads
`PolicyStore::DescribeObject` (spec 242 below) at Prepare onto the reservation, and `WithOrigins`
writes CATALOG_NAME / SCHEMA_NAME / TABLE_NAME +
`duckdb:comment` (never REMARKS on a result) + tags - only when every item lands on its named field, a star's span is
its object's columns (a star over no virtual object only beside plain references), and the description lists the column
(labelled with its spelling). A grant's column list is split as the read splits it (`ParseColumnList`, constants per
stored list in the listing SQL - never a SQL split on commas). A relation with no column list (alias, RLS-only) takes a
virtual column comment (`column_comments`, schema v23; `IS ''` clears a kept one first; check `comment_column_missing`).
Tags are the PHYSICAL catalog's for now (`tags` on `acl_physical_tables` / `_columns`, `acl_physical_schemas(keys)` for
a live alias schema; a declared column by the spec 039 read-by-name rule; none for views / functions / computed
columns), in the duckdb_* surfaces, never information_schema (hidden `acl_tags`, EXCLUDEd). A grant's projection keeps
the column's comment and tags. No SQL sets a tag: tests make them through the catalog API (`test_acl_physical_tags.cpp`)
or DuckLake's metadata.
`SchemasFor` (spec 260) reads each distinct type text once and writes the objects' schemas in tasks (`DescribeTask`,
`COLUMNS_A_TASK`); the columns listing must come ordered by object. Test: run.sh's 40 wide tables.

**Spec 242 — a description is no listing** (`PolicyStore::DescribeObject`, `acl_metadata_listing.cpp`): what an object
is said to be - its row, its columns' snapshot, its source's comments and tags - is read by its key
(`CatalogBackend::DescribeRelation` / `DescribePhysical`: the policy's rows of one name, the physical readers with one
key) and kept per OBJECT (`acl_description`: epoch + the name's generation, `KeptOnce`, `acl_policy_cache_ttl`), so a
role's grant describes nothing again. What the principal sees of it is asked at each call from the kept listing rows
(`ListingObjectRows` / `ListingAliasRows`; held while they are read - the pool may drop them): no row - no
description, and `AdmittedColumns` drops the columns no reading grant's list admits - never skip it: a lateral alias
may carry a hidden column's name. `DescribeListed` is the old way through the listing: the platform catalog's views,
and the parity test's other side (`test_acl_physical_tags.cpp`). The rule of a column read by name is one SQL text for
both (`ReadsByNameSql`, `ReadNameSql`).

**Spec 153 — a client's DDL over Flight runs as text**: `acl::ClientTextIsDdl` (acl_admin_sql, beside
`ClientTextIsMgmt`: past the client's markers, ONE CREATE - not a SECRET, which answers a row -, DROP or ALTER, no
placeholder) -> `RunDdlText`: `Connection::Query` on the session's connection under its lock and guards (the parse
decides it once, as on a gateway). A reservation `ddl_text` (no `stmt`): ad hoc GetFlightInfo runs it (`DdlTicketInfo`),
DoPut update runs it (duckdb's own count), a prepared one keeps its text and is decided at each execution on the CALLING
session (`RunPreparedDdl`: `ConnFor(caller)`, the old answer reset first), a bound parameter refused; `FindReservation`
skips a single-use ticket. So a table's CREATE / DROP / RENAME in an expansion (DDL + record = two statements, which
Prepare refused) works over Flight. Tests `test_acl_client_mgmt.cpp`, e2e run.sh + adbc_client.py (expansion `c.made`).

**Spec 238 — how long a prepared statement runs as it was decided**: a policy change does not reach it (the owner's
decision). `CurrentReservation` (the four redemptions: GetFlightInfo, DoGet and the update of a handle, a ticket's
DoGet) prepares its text again when the session it was prepared on ended (killed, idle, expired) or
`acl_flight_prepared_lifetime` seconds passed since it was decided (GLOBAL, 0 = no limit; use does not prolong it): on
that session's connection while it lives, else on the caller's. The record is replaced, never edited; bound parameters
carry; another result shape is refused; what already ran (spec 111) is answered. A handle made in a per-call session
becomes the client's session's at first use. e2e `test/e2e/flight/prepared.sh`.

**Spec 173 — a bulk load by key, and `ingest`**: `CommandStatementIngest.options["acl.mode"]` = `merge` | `remove` (any
other `acl.` option refused; the protocol's mode must be append, not temporary) composes `MERGE INTO t AS __acl_target
USING (SELECT … FROM arrow_scan() QUALIFY row_number() OVER (PARTITION BY acl_ingest_key() ORDER BY "__acl_ingest_row"
DESC) = 1) AS __acl_ingest ON acl_ingest_key() …` / `DELETE FROM t AS __acl_target USING (…) AS __acl_ingest WHERE
acl_ingest_key()`; the door's load (spec 200: set on its bound connection) admits INSERT / CREATE TABLE / MERGE /
DELETE. The door numbers the stream's rows (`__acl_ingest_row`, appended to each batch; a stream naming it refused) so
the last row of a key wins; the rewriter expands the marker (`ExpandIngestKey`, under `arrow_ingest` only) from the
target's declared PRIMARY KEY (`PolicyStore::DeclaredRelationKey`; none refuses), drops the key's columns from the SET
(all key = DO NOTHING), refuses a key column the role reads masked or not at all (`RequirePlainKey`: a mask in the ON
matched by its value) and keeps every NULL-key row (`QUALIFY … OR k IS NULL`); elsewhere `acl_ingest_key` is an `acl_*`
name, gated. A quack drain is admitted only as an INSERT's direct source. The count check is the stream read to its end
(the door reads what a join left). `ingest` is explicit-only, judged on top of the verb wherever a door streams rows:
`ResolveDmlTarget` (Flight), the CREATE's home (`ResolveDdlTarget(…, "ingest")`), the MAIN grant for a temp
(`RequireIngestOnMain`), the quack drain's INSERT target (`in_insert_source`); in the platform caps STRUCT. Tests
`test_acl_ingest_prefix.cpp`, `integration/acl_quack_ingest.test`, e2e run.sh.

**Spec 174 — a Flight ingest whose client goes silent lets its session go**: Arrow's `FlightMessageReader::Next()`
cannot be interrupted, so from the statement's execution on the stream is read on a thread of its own (`IngestPump`) and
the scan waits for each batch in 200 ms steps (`IngestNextChunk`: cancelled call, `SessionAlive`, the clock; a batch is
`SessionTouch`): past `acl_flight_ingest_idle` (GLOBAL, 300 s; 0 = none) or once the session is killed the load rolls
back (`door` events `ingest_idle` / `ingest_session_ended`), every other scan thread answered at once; the pump lives in
the ingest's state, declared before the session's lock, so the session is free before the read's thread is joined (that
waits for the client). e2e `stream.sh` (`stream_client.py stall`).

**Spec 266 — a client's batches are checked before duckdb reads them**: `CheckClientBatch` (`acl_flight_catalog.cpp`)
for an ingest's batch and for bound parameters - Arrow's `ValidateFull` (on a view with integers for times and bytes for
text, `Plain`), the text a column at once (`TextRun`, simdutf), duckdb's opaque `bit` / `bignum` / `time_tz` by the
FIELD's metadata (vcpkg's Arrow has no `arrow.opaque` type registered), times to 24:00:00; the refusal names the column,
never a value. Parameters are `BoundRows`: counted in the pool while kept by the reservation, each value before it is
made (`BoundBytes`), refused past the session's `operator_memory_limit`. A numbered load (spec 173) goes on in parts of
122,880 rows (`IngestNumberedPart`), the numbers in duckdb's memory. The check runs under the scan's lock, so its cost
is the load's: measure with non-ASCII text. e2e `checked.sh`.

**Spec 269 - a call's first message**: a Handshake, DoPut or DoExchange holds a thread until it comes, so
`FlightFirstMessages` (`acl_flight_first_message.hpp`: a gRPC interceptor for bidirectional calls, one thread per door) ends
the call after 10 s without it; `PasswordHandshakeFactory` refuses a DoPut / DoExchange without a token before the wait.
Reservations: one principal's share (sessions.md). e2e `checked.sh` (`silent_calls`).

**Spec 273 — a statement runs on a live session**: `LockLive(session, conn)` is `LockForStatement` and then
`SessionAlive` (a session may end while its statement waits); `LockCurrent` judges the reservation's session the same way
unless its answer is kept; the count run at GetFlightInfo validates its transaction again. `Composed` reads what the
client SET under `conn.exec`. `BindingOf(cookie)` = `flight:<cookie>`: the doors share the store's bindings, each under
keys of its own. `GetSqlInfo` runs `UnderSession`. No door shares its port (`GRPC_ARG_ALLOW_REUSEPORT` 0; quack's
`set_socket_options`; `RequirePortFree`, acl_door_port.cpp: taken on any address of the host): a taken one is an IO error
at serve - two test runs at once fail there. `CookieMiddlewareFactory`, the first middleware, holds the
instance weakly and gives each call a strong reference: a door that outlived its database answers UNAVAILABLE. Tests
`test/e2e/flight/run.sh`, `test_acl_flight_exit.cpp`.

**Spec 201 - a native connection**: `x-acl-statement-mode: native` on a Flight connection's calls
(`StatementModeOfCall`; the JDBC driver's `acl.mode=native`) - judged per call by `DeclaredNative` (passthrough, else
the call and so the connect refused); every statement its client wrote no marker before becomes `ACL NATIVE`
(`NativeByMode` in `DecideBoundStatement` -> `MakeNativeStatement`), its USE too, a management statement stays one; the
catalog RPCs list in the call's mode (`CallMode`), the key RPCs the node's constraints (`BuildNative*KeyListing`); `ACL
ROLE "r" …` there is read as an ordinary connection reads it (`ParseAsOrdinary`) - the CLI's way, its event carrying the
native session. Tests `test_acl_statement_mode.cpp`, `admin.sh`.

**Also in this door's code**, documented with their areas: spec 115's tool metadata (`WithTypeNames`, GetXdbcTypeInfo -
listings.md), spec 135's session move (`SessionFor`, `TakeOverState`, `MovedTxnGuardLocked` - sessions.md), spec 188's
ingest batches in the pool (`IngestPool` - pool.md), spec 192's Basic sign-in (`NativeSignIn` - identity.md).
