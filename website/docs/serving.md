# Serving clients directly

How one node serves clients that connect for themselves: the two doors, what each does with the sessions behind
them, capacity, and graceful shutdown. The per-client connection recipes live in [clients/](index.md#reference) and
are linked, not repeated; the token model and the sessions themselves are [authentication.md](authentication.md); the
one-page shape of a node is [deployment.md](deployment.md); the audit and the metrics are
[observability.md](observability.md); the invariants a served deployment must hold are the security model's
[hardening checklist](security.md#9-hardening-checklist).

## Overview

There are two ways a principal reaches the ACL:

- **The gateway deployment** (spec 001). A trusted component owns the DuckDB connection and prepends
  `ACL ROLE "r"` or `ACL TOKEN '<jwt>'` to every statement - one statement each, the last of its text - or binds a
  connection it holds per user to a role (`acl_bind_role('<role>'[, claims])`, spec 200), batches included. The node
  keeps no state per client; only the gateway connects to DuckDB.
- **The doors** (specs 040 onward). A client with an ordinary driver connects to the node itself. It
  cannot prefix its own statements, so the node turns its token into a **session** once, and the door
  binds the connection it serves that client on to the session (spec 200): every statement on it is
  the session's - the client's text runs as written, batches included, and a principal written in it
  (`ACL ROLE | TOKEN | SESSION | INGEST | ADMIN …`) is refused. The client's own markers stay, each
  before one statement: `ACL NATIVE <statement>` and `ACL <management statement>`. A **native connection** says
  `x-acl-statement-mode: native` on its calls instead (spec 201; the JDBC driver's `acl.mode=native`): it sees the
  node's physical catalog as it is - every statement decided as `ACL NATIVE` would decide it, its `USE` too, the
  catalog and key RPCs answer the physical catalog and its constraints, and a principal named in its text (`ACL ROLE
  "r" …`) is decided under it, as the node's CLI does; a management statement stays one. Only the passthrough scope
  opens one:
  a call declaring it without passthrough is refused, so is that principal's connect. `data` or no header is a plain
  connection; any other value refuses the call.

Both doors stand on the same session contract (spec 040; [Authentication](authentication.md#sessions-and-token-binding)):
`acl_session_open(token)` turns a token into a session, `acl_session_close(handle)` ends it, and
`acl_session_sql(handle, sql)` is a gateway's way to use one. A door binds its connection instead and runs the
client's text as written, refusing once the session is no longer usable. The door decides nothing about policy: rights are resolved per statement in the rewriter, exactly as for a
gateway-prefixed statement, and only identity is cached in the handle. The handle is minted from the
OS CSPRNG, never derived from the token, never handed to a client (a Flight client sees a cookie, a
quack client its connection id), and useless outside this instance.

Two doors ship in the extension (built by default on every non-WASM target):

| door | protocol | clients | build switch |
| --- | --- | --- | --- |
| Flight SQL (`acl_flight_serve`) | Arrow Flight SQL over gRPC, TLS native | ADBC, JDBC/DBeaver, Fabric notebooks | `ACL_NO_FLIGHT=1` leaves it out; the function is then absent |
| quack (`acl_quack_serve`) | DuckDB's own client/server protocol, quack's server compiled into acl | a duckdb process with `ATTACH ... (TYPE quack)` | `ACL_NO_QUACK_EMBED=1` leaves it out; the function then refuses by name |

A build without the Flight door has no `acl_flight_serve` at all; the e2e scripts test for it with
`SELECT count(*) FROM duckdb_functions() WHERE function_name='acl_flight_serve'`.

## Who may use a door

An open door serves the principals whose roles may use it (spec 251). A role names its doors with
[`ALTER ROLE … SET DOORS`](management-sql.md#roles); one that names none has those of `acl_default_doors`, which is
`flight` alone. **A node that serves quack or TDS to such roles has to say so:**

```sql
SET GLOBAL acl_default_doors = 'flight,quack';
```

This changed with spec 251: before it any role came through any door, so a node that serves quack sets this at the
upgrade. A client refused for it gets `PERMISSION_DENIED` at the Flight door and a failed sign-in at the others; the
audit has a `session` / `refused` event with the reason code `door`.

## Preconditions to open any door

Both `acl_flight_serve` and `acl_quack_serve` run the same check (`RefuseUnlessServable`) before a
socket is touched, so the refusal names the thing to fix. In order:

1. **A policy source is configured** - `acl_use_db(...)` or the function driver.
2. **`acl_allow_anonymous_admin` is off.**
3. **Cleartext binds loopback only.** Without TLS material the door may bind `localhost`,
   `127.0.0.1`, `::1` or `[::1]` and nothing else. A certificate lifts this rule; so does the quack
   door's explicit `'plain'` mode (a TLS-terminating proxy upstream).

The three refusals, `<fn>` being `acl_flight_serve` or `acl_quack_serve`:

```text
<fn>: no policy source is configured - a served instance resolves every statement against one, so `acl_use_db` (or the function driver) comes first
<fn>: `acl_allow_anonymous_admin` is on, so a served client could administer the ACL with a bare `ACL ADMIN` - turn it off before opening the door
<fn>: without a TLS certificate the door serves in the clear, so it binds only localhost - pass a cert and key to serve a non-local address, or put a TLS-terminating proxy in front
```

The first two stand regardless of TLS (a served connection is bound to its session and parses with acl's grammar,
whatever DuckDB's `allow_parser_override_extension` says - spec 200): TLS secures the wire, it does not make an unsafe instance
safe. A typical bootstrap therefore ends its admin block with
`SET GLOBAL acl_allow_anonymous_admin=false;` and only then serves
(`test/e2e/flight/bootstrap.sql`).

## The Flight SQL door

```sql
SELECT acl_flight_serve('grpc://localhost:32700');                        -- cleartext, loopback only
SELECT acl_flight_serve('grpc://0.0.0.0:32700', '/etc/acl/cert.pem', '/etc/acl/key.pem');  -- TLS, any address
SELECT acl_flight_serve('grpc://0.0.0.0:32700', read_text('cert.pem'), read_text('key.pem'));  -- inline PEM
SELECT acl_flight_stop('grpc://localhost:32700');
```

- `acl_flight_serve(uri)` returns the uri it serves. `acl_flight_serve(uri, cert, key)` serves
  `grpc+tls` whatever scheme the uri was written in - the certificate is the intent. Each of `cert`
  and `key` is either inline PEM (recognised by the `-----BEGIN` armor) or a path/URI read through
  duckdb's own filesystem (`read_text`, so an object-store URI rides httpfs). Nothing is written to
  disk. Both arguments are required together: `acl_flight_serve: TLS needs both a certificate and a
  key - acl_flight_serve(uri, cert, key)`. A location that yields nothing is
  `acl_flight_serve: the certificate location "<loc>" holds no single document`; a file that is not
  PEM is `acl_flight_serve: the certificate at "<loc>" is not PEM (no -----BEGIN marker) - pass a PEM
  file/URI or inline PEM text`. A bracketed IPv6 literal (`grpc://[::1]:32700`) parses correctly.
- A port has one door. One another process listens on is refused (`IO Error: acl_flight_serve: …`), as the quack and TDS
  doors refuse it; within a process it is `acl_flight_serve: a door is already listening on <uri>`. A door left
  behind by a database instance that closed without stopping it is reclaimed by the next serve on the
  same uri.
- `acl_flight_stop(uri)` shuts the listener down synchronously, drops every held session connection
  and closes every session of the instance, and returns `<uri> (N session(s) closed)`. It refuses a
  uri nobody serves (`acl_flight_stop: no door of ours is listening on <uri>`) and a door another
  instance opened in the same process (`acl_flight_stop: the door on <uri> belongs to another
  database instance`).
- mTLS is not offered; the token is the client's identity, the certificate is the wire's.
- **A renewed certificate is picked up** (spec 140). When `cert` and `key` are local file paths, which is how
  cert-manager's csi-driver hands them to a pod, both doors re-read the files every
  `acl_door_certificate_refresh` seconds (default 60). A renewed pair whose key matches its certificate serves the
  new connections; open connections carry on. A pair that does not parse or does not match is not taken: the door
  keeps serving the last good one, records a `door` event `certificate_refresh_failed` (its class only), and
  `acl_node_load()` shows it under `certificates` (`not_after`, `refreshed_at`, `error`). Inline PEM and remote
  locations are read once, as is everything while the setting is `0`. A Flight door that cannot watch its files (no
  writable `TMPDIR` for its private socket, as in a pod with a read-only root) serves as before, reading its pair once,
  and its `certificates` entry says `anchor_unavailable`.

What the door serves, every RPC authenticated per call from the `authorization: Bearer <jwt>` header:

- **Statements as single-use reservations** (spec 047). A query is parsed, rewritten and bound once at
  `GetFlightInfo`; the ticket is an opaque id, redeemable at `DoGet` only by the principal fingerprint
  that made it - a stolen ticket earns nothing. Prepared statements carry the same owner rule, and the
  client's `$1`/`?` are the only parameters in the composed statement (the rewriter adds none), so
  parameter batches bind one-to-one. Text DML rides `DoPut(CommandStatementUpdate)` (JDBC
  `executeUpdate`); `executemany` runs as one batch, rolled back whole on a mid-batch refusal.
- **Where a statement runs** (spec 111), as Flight SQL defines it: "GetFlightInfo: execute the query".
  - **Rows.** A statement that returns rows (SELECT, `... RETURNING`) is planned at `GetFlightInfo` and
    streamed lazily at `DoGet`. Nothing is held for a client that never pulls.
    - A `DML ... RETURNING`, and a write inside a CTE (`WITH w AS (INSERT … RETURNING …) SELECT …`),
      is one of these. It runs at `DoGet`, when its rows are fetched: a client that writes in this form
      reads its rows, and one that never fetches never writes.
    - A parameter that decides a result column of such a write is given its type
      (`SELECT id, ?::VARCHAR AS tag FROM w`). Untyped, its column has no type before execution, and the
      door does not execute a write to learn one (spec 112) - a driver that needs the schema up front
      (ADBC) refuses the statement. A read with an untyped parameter is unaffected.
  - **A count.** A statement that answers only a count (INSERT / UPDATE / DELETE / MERGE without
    RETURNING, DDL) **runs at `GetFlightInfo`**. Its count waits for the `DoGet`, and a refusal is the
    execute call's own error.
    - DBAPI's `cursor.execute("INSERT ...")` sends DML down the query path and never fetches. The ADBC
      driver cancels the unread `DoGet`, which used to lose the write silently; it no longer does.
    - A schema without execution is `GetSchema`, which runs nothing.
  - **DoPut.** It is the main path for DML and DDL: one RPC, nothing left behind on the node.
    - A prepared DML or DDL is announced with an **empty dataset schema**, which JDBC reads as an update
      and executes through `DoPut`.
      - JDBC's `executeQuery("INSERT …")` therefore writes the row and then throws `Statement did not
        return a result set`, as JDBC defines for a statement that is not a query. The exception does
        not mean nothing was written.
    - Flight SQL's `is_update` flag (Arrow ≥ the release carrying apache/arrow#49498) will be set too,
      once the Arrow pin carries it.
    - A **management statement** (the grammar, or a top-level `platform.<op>(…)` call) also runs at
      `GetFlightInfo`, but its prepared form is announced with its answer's schema, `ok` and `message`:
      JDBC executes it as a query and reads the answer at the `DoGet` (spec 179).
  - **DDL runs as text** (spec 153). A `CREATE` (not of a secret, which answers a row), `DROP` or `ALTER`
    with no placeholder is not prepared: the door runs it through `Query` on the session's connection, as
    quack and a gateway do. A principal's table DDL in a schema that records its objects is the DDL and its
    catalog record, two statements, which no prepared path takes.
    - A prepared one keeps its text and is decided at each execution, on the session that executes it.
    - A parameter bound to it is refused: "a DDL statement takes no parameters". A DDL whose text has a
      placeholder (`AS SELECT ?`) stays prepared - in a schema that records its objects it still fails.
    - `executeUpdate` of a DDL answers DuckDB's own count (a `CREATE TABLE … AS` its rows): its record is
      written at its end, no statement after it (spec 200).
    - Inside a client's transaction (`BeginTransaction`), a `ROLLBACK` takes back the catalog records its DDL
      wrote, as on every door ([management SQL](management-sql.md#a-record-follows-the-clients-rollback), spec 154).
- **The catalog RPCs** (spec 046): `GetCatalogs`, `GetDbSchemas`, `GetTables` (with
  `include_schema`), `GetTableTypes`, `GetPrimaryKeys` (declared virtual keys, spec 048),
  `GetImportedKeys`/`GetExportedKeys`/`GetCrossReference` (declared references, spec 022). Every one
  is a `SELECT` over the principal's own `information_schema`, run on the session's own connection as
  its statements are - there is no second path from the door to the physical catalog. A hidden column is absent
  from the promised schema; a masked column keeps its column's type (a mask is stored cast to it, spec 158).
  `GetSqlInfo` answers build-time constants only (`duckdb-acl`, the version, transactions supported, bulk ingestion
  supported), to a caller with a token as every other call.
- **Bulk ingest** (specs 049/051): `DoPut(CommandStatementIngest)` - ADBC `adbc_ingest`. The stream
  becomes a server-composed `INSERT <named columns> SELECT ... FROM arrow_scan(...)`, run as the door's
  own load - set on the session's bound connection by the door's C++, never a text form (spec 200) - so capabilities, the grant's predicate and injected
  columns apply row by row; a refusal anywhere fails the whole statement and nothing lands. Modes:
  `append` (into an existing writable virtual table), `create` (`CREATE TABLE ... AS`, needs `create`
  on a granted schema with a physical home), `replace` (`CREATE OR REPLACE`, priced at
  `create`+`drop`); `create_append` is refused as ambiguous. `create` and `replace` work only where the
  catalog keeps no record of the table - a live alias's schema or a session temp (`temporary = true`):
  into an expansion or a `VIRTUAL ONLY` schema they are refused before anything runs (spec 151) - `CREATE`
  the table with SQL there, then `append` into it. `acl_max_ingest_rows` caps the rows one
  ingest may stream, enforced while reading. A `transaction_id` on ingest is refused, and so is an
  ingest inside a client's open transaction (the refusal says `inside an open transaction`): the
  ingest owns its own transaction so the row-count cross-check decides before commit.
  Every load needs the explicit **`ingest`** capability on what it writes, on top of the operation's own
  (spec 173): `insert` for append, `create` (+ `drop`) on the home for create / replace, `temp` for a temporary
  target; a role that may insert a row may not stream a table unless granted `ingest`.
- **A load by key** (spec 173): the backend option `acl.mode` in `CommandStatementIngest.options` - `merge`
  upserts the stream by the target's declared `PRIMARY KEY` (`MERGE … ON <key>`: a row whose key exists is
  updated, the others inserted; priced at `ingest` + `merge`), `remove` deletes the rows whose key the stream
  carries (`DELETE … USING`; `ingest` + `delete`). Both write into a table that exists - the protocol's mode must be
  append - and refuse a target without a declared key or a temporary one. A key that appears twice in one stream
  takes the stream's last row; a key holding a NULL matches nothing (a merge inserts each such row). A key column the
  role reads masked or not at all refuses the load: the key is compared as stored. RLS joins the key (a row outside the grant is
  never matched), the grant's predicate confines what a merge writes, and the object's `ON INSERT` / `ON UPDATE`
  values (spec 172) are computed on both branches. The answer is the rows the statement affected. Any other
  `acl.` option is refused by name. ADBC's Flight SQL driver sends no `options`; Java's
  `FlightSqlClient.executeIngest` does.
- **Results stream, and a client that stops is heard** (spec 070). `DoGet` executes the statement
  lazily: the threads that read the rows put them into Arrow batches of about `acl_flight_batch_bytes` (2 MiB; spec 256),
  a few of them wait for the client and then the threads do, whatever the result's size, and the first batch of a
  200M-row scan is on the wire in tens of milliseconds. A long query that finds few rows sends them when a batch is full or
  the thread has read its part. The stream's end interrupts the query the way duckdb's own
  `LIMIT` stops a pipeline: *consumed* (the last chunk), *cancelled* (the client closed the reader,
  cancelled the call, applied its own LIMIT or died - gRPC tears the call down and the door
  interrupts what still runs, a query still computing its first row included), *superseded* (the session's next statement found the stream unpulled
  for `acl_flight_stream_idle` seconds - default 30 - and ended it before running; a driver that
  consumes sequentially never sees this, a statement arriving while the stream is being pulled waits
  for it; a session the operator kills, or one that expires, takes its stream with it at once
  - `acl: the session ended` - while a pull itself counts as the session's activity, however long it computes), *capped*
  (`acl_max_result_rows`, default 0 = unlimited: exactly N rows go out, then the stream ends in
  `acl: the result exceeds acl_max_result_rows (N)` - the mirror of `acl_max_ingest_rows`),
  *ended* (the node was short of memory: `Out of Memory Error: the node is short of memory ...`) or
  *failed* (a source error mid-stream reaches the client as an error, never as a short result; the
  audit keeps only the error's class). Whatever ends a stream also closes the query, so its
  operators' state (a sort's runs, a hash table) is released then, not at the session's next
  statement. Each end is one `door` event `stream_<outcome>` with the rows that went out.
  In the other direction a `DoPut` ingest whose client cancels or dies mid-stream is seen between
  batches and at the end of the stream (a dead client reads as a clean half-close to gRPC): the load
  fails as `acl: the client cancelled the ingest`, rolls back whole (nothing lands), its ingest event
  reads `denied` / `unavailable`, and a `door` event `ingest_cancelled` says which side stopped.
  A client that stops sending without ending the call (spec 174) would hold its session - its lock and
  its transaction - for as long as it stays silent: past `acl_flight_ingest_idle` seconds with no batch
  (default 300; `0` = no limit) the load rolls back as `acl: the ingest stream sent nothing for N s`
  (a `door` event `ingest_idle`) and the session's next statement runs; an operator's `KILL SESSION`
  ends such a load at once, and one that keeps sending at its next batch (`ingest_session_ended`). The
  client reads `TIMED_OUT` / `UNAVAILABLE` when it next acts. Each batch is the session's activity, so a long
  load never idles its session out - and a silent one with no limit still ends with its session
  (`acl_session_idle_timeout`).
  A batch is bounded and counted (spec 188):
  - **Its size.** A message larger than `acl_flight_max_message_bytes` (default 64 MiB) is refused by gRPC
    (`RESOURCE_EXHAUSTED`, `Received message larger than max`) before the door reads it. Arrow itself sets no
    bound, so a client could make the node hold a 2 GB batch. A client loading a large table sends it in
    smaller batches (pyarrow's `max_chunksize`, a record reader that yields chunks).
  - **Its memory.** A received batch is the buffer pool's (tag `EXTENSION` in `duckdb_memory()`) until duckdb
    lets go of it after writing its rows. The pool evicts its caches to make room. A batch it has no room for
    is still counted, since it has already arrived, and nothing waits.
  - **Its values.** Every column is checked against its type before a row is written: offsets, indices, UTF-8, decimals
    and times within their range. One that does not hold fails the whole load with
    `acl: the client's data does not hold together: column "c" is not of its type`. The same check reads the parameters
    bound to a prepared statement, and those are counted in the buffer pool while they are kept: past the session's
    `operator_memory_limit` they are refused.
  - **Visibility.** The gauges `acl.ingest.held_bytes` (what the loads hold now) and `acl.ingest.forced` (batches
    counted over the pool).
- **Sessions are cookie-identified connections** (spec 050). The first call of a connection is
  handed a session cookie (Arrow's `arrow_flight_session_id`, minted by our CSPRNG); a client that
  returns it has a durable session backed by a duckdb `Connection` the door holds for the session's
  life. A cookie-less call gets a per-call session closed on the way out - single-call RPCs still
  work, session resources honestly refuse. The token is verified on every call before the cookie is
  honoured; a cookie presented with a different principal's token closes the old session and opens a
  fresh one.
- **Session temp tables**: `CREATE TEMP TABLE` under the explicit `temp` capability of the MAIN
  catalog grant (never in the unstated default). They live in the held connection's private temp
  catalog, resolve by bare name (a virtual name always wins), appear in the session's own
  `SHOW TABLES`/`GetTables`, and are reclaimed by duckdb when the session ends. `adbc_ingest(...,
  temporary=True)` stages into one; a cookie-less call is refused (`lives in the session`). `x`, `temp.x` and
  `temp.main.x` name the same table; a column is `x.col`. A physical view or macro never reads a session's temp table:
  a name in its text is the one its author meant.
- **Transactions** (spec 055): `BeginTransaction` opens one on the session's connection and mints a
  `transaction_id`; statements carrying it are validated against the session's own (`acl: unknown
  transaction - it belongs to no open transaction of this session (begin one, or omit the id for
  autocommit)`); `EndTransaction` commits or rolls back. Needs a cookie session (`acl: a transaction
  needs a connection-long session - echo the door's session cookie (a client has one from its second
  call on)`); one at a time (`acl: a transaction is already open on this session - commit or roll it
  back first (savepoints are a follow-up)`). A session that ends mid-transaction is rolled back by
  connection teardown. Use either the protocol's actions or raw `BEGIN`/`COMMIT`, not both.
- **Session options** (spec 068): `SetSessionOptions`/`GetSessionOptions` for `TimeZone` and
  `Calendar` - see [Client-local settings](#client-local-settings).
- **Auth discovery and the password handshake** (specs 064, 095): a `Handshake` whose payload is `discover-auth`
  answers, without credentials, the issuers the node trusts and the clients a driver can run a flow as - the same
  document the quack door serves at `/.well-known/quack-auth`. A `Handshake` carrying `authorization: Basic
  <user:password>` signs a native user in, or runs the IdP's password grant as the node's one client with
  `FLOWS (password)`, and answers the token in the response header `authorization: Bearer <token>` - on a TLS door
  only. `x-acl-sign-in: native | idp` and `x-acl-issuer` / `x-acl-client` name the account and the password
  client (spec 206). See [Authentication](authentication.md#discovery-and-the-password-handshake-on-the-flight-door).

A call the door gives no session answers what to do about it (spec 227); the reason itself is in the
audit's `session` / `refused` event:

| gRPC code, text | cause (`reason_code`) | what helps |
| --- | --- | --- |
| `UNAUTHENTICATED` `acl: authentication failed` | no token, one that does not verify or had expired at open (`principal`), a policy that does not route it (`policy_error`) | another token |
| `PERMISSION_DENIED` `acl: this principal may not use the Flight door` | none of its roles may (`door`) | the right: `ALTER ROLE … SET DOORS`, or `acl_default_doors` |
| `UNAVAILABLE` `acl: node at capacity - it seats no new session now; try another node` | `acl_max_sessions`, or the resource group's `max_sessions` (`at_capacity`) | another node, or later |
| `UNAVAILABLE` `acl: too many calls from this address before a sign-in - try again` | `acl_max_unidentified_per_address` is set and reached (`at_capacity`, a `connect_refused` event, one a second at most) | later |
| `UNAVAILABLE` `acl: the node cannot decide now - try again` | the policy source or the issuer's keys could not be read (`source_error`) | later |
| `UNAVAILABLE` `acl: node is draining - not accepting new sessions` | the node is in drain (`draining`) | another node |
| `UNAVAILABLE`, naming the resource groups | the node serves other resource groups (`wrong_resource_group`) | a node of those groups |

A caller whose token does not verify is never told that the node is full. A session that ends while a
call is on its way answers `acl: this session is no longer usable - reconnect`.

Other refusals: the rewriter's own sentences for policy refusals (`no access to
object ...`, `... does not satisfy the grant ...`, `EXPLAIN needs the explain capability`). A duckdb
exception under any RPC is turned into a named status; `Unexpected error in RPC handling` never
appears (spec 046).

Clients: [DBeaver / JDBC](clients/dbeaver.md), [ADBC (python)](clients/adbc.md),
[Microsoft Fabric](clients/powerbi-fabric.md). The cookie middleware
(`DatabaseOptions.WITH_COOKIE_MIDDLEWARE` in ADBC) is what makes a connection one session.

### What a tool reads

A database tool (DBeaver, DataGrip, an ADBC or JDBC driver) builds its tree and its SQL from the
door's metadata, all of it answered for the connected principal (spec 115):

- **GetSqlInfo** - `"` as the identifier quote, `catalog` / `schema` / `function` as the terms, the
  catalog at the start of a name, `\` as the search escape, transactions supported, and the reserved
  words (duckdb's and the management grammar's: `ACL`, `NATIVE`, `VIRTUAL`, …).
- **Type names** - every field the door describes (GetTables `include_schema`, a statement's result,
  a prepared statement's parameters) carries Flight SQL's `ARROW:FLIGHT:SQL:TYPE_NAME` with duckdb's
  type text (`STRUCT(city VARCHAR)`, `INTEGER[]`, `DECIMAL(9,2)` plus precision and scale) - what the
  role reads (a grant hides or masks a whole column, never a struct's field - spec 158).
- **GetXdbcTypeInfo** - the system catalog's types (a principal names no other, spec 099).
- **Functions** - Flight SQL has no RPC for them; a tool reads `duckdb_functions()` (every catalog
  the principal holds, a table function's result as `TABLE(…)`) and `acl_function_columns()`
  (parameters and result columns). `duckdb_schemas()` names each nested schema's `parent_schema`
  and lists a schema that holds only functions, so the tree can be built - every schema listing
  (`information_schema.schemata`, SHOW SCHEMAS, Flight GetDbSchemas) takes those nodes too. A table
  function's result columns are the ones the call returns to the role (a grant's hidden column is
  not listed).
- **Cost at scale** (spec 119) - a listing reads the physical facts only of the sources it answers
  about: the constant `=` / `IN` / wildcard-free `LIKE` conditions on the catalog, schema and name
  columns of the WHERE above a metadata surface (what the Flight catalog RPCs and DBeaver write) choose
  which sources are read - the answer is the same with or without them. Expanding one schema or one
  table costs what it holds, whatever else is attached (measured: 200 sources x 150 tables - one
  schema's tables 0.04 s, one table's columns 0.2 s). A source whose catalog fails is left out of the
  listing instead of failing it - and **says so** (spec 136): an object over it stays listed in
  `information_schema.tables` (and so in Flight GetTables, without the comment) as a `BASE TABLE` whose
  comment begins `acl: source <database> could not be read (<class>)` - the exception's class (`IO`,
  `Binder`, `not attached`, ...), never its text; the database is named only to a principal that may read
  the object - with no physical columns; `duckdb_tables()` leaves a column-less object out (spec 065); an
  alias schema over it and an admin's `platform.attached.<alias>` carry the same mark in
  `duckdb_schemas()`. Only those surfaces read for the mark, and one statement reads a failing database
  once, however many schemas and subqueries. The node records `policy` / `source_unreadable` (once per
  source and class a minute) and counts `acl.listing.sources_unreadable{class}` - a database that is not
  attached is marked, never counted. An answer above `acl_metadata_max_rows` (1,000,000 - a safety bound: a quack client loads a catalog whole) is **refused**, never
  cut: `acl: more than N rows of <surface> - narrow by catalog, schema or name` - a quack catalog load
  falls under it too. A session may lower the bound (`SET acl_metadata_max_rows = 100`); a value above the
  node's is refused, and the node's lower bound always holds (a `RESET` or the default written back changes
  nothing). A **page** of one level costs the page (spec 224): `SELECT <columns> FROM information_schema.tables
  WHERE table_catalog = 'c' [AND table_schema = 's'] [AND table_name > 'x'] [AND table_name LIKE 'p%'] ORDER BY
  [table_schema,] table_name LIMIT n [OFFSET m]` - constants as written, the ORDER BY over the columns the WHERE leaves
  open - builds only the rows of the page's names, walked when the statement runs (a prepared one at each execution,
  in its transaction), so the next page by a name bound costs a page and fits under the bound however big the schema.
  Any other statement is answered from the whole listing (one without the ORDER BY too), and so is a catalog with a
  live alias schema in the scope and a page past 1,000 names (page by the name, not by a deep OFFSET).

### Descriptions and tags in the Arrow schema

Flight SQL has no remarks column: a description travels as Arrow metadata (spec 143), and the door writes the virtual
catalog's into every schema it describes - always the principal's own listings' (a hidden column is no field, a
physical name never appears):

- **GetTables `include_schema`** - each field carries its column's comment as Flight SQL's
  `ARROW:FLIGHT:SQL:REMARKS` (what JDBC's `getColumns` shows); the schema's own metadata carries the object's
  comment as `duckdb:comment` (spec 136's unread mark rides in it).
- **A statement's result** (at GetFlightInfo, CreatePreparedStatement and DoGet alike) - a column that is a plain
  reference to a virtual object's column (`id`, `o.amount`, `amount AS paid`; a bare name only when the FROM has
  one relation) or comes from a star over one object carries `ARROW:FLIGHT:SQL:CATALOG_NAME` / `SCHEMA_NAME` /
  `TABLE_NAME` - the virtual names - and its comment as `duckdb:comment` (never `REMARKS`: arrow-java makes it the
  column's label). When every column is one object's, the schema carries that object's comment. An expression, an
  aggregate, a subquery's, a CTE's or a set operation's column has none, and when the columns cannot be matched to
  the statement's items for certain (an item that makes several columns beside a star) none is labelled. What an
  object says is read once per role set and object (the first statement over it pays the column listing, ~0.3 s)
  and kept until the policy changes, at most ten minutes.
- **Tags** - one key per tag, `duckdb:tag:<key>`, wherever the comment goes (a field's, the schema's). The virtual
  catalog has no tags of its own yet: they are the source's (a DuckLake table's, say), where a virtual object has
  one physical counterpart - an alias relation's table and columns, a declared list's columns by the source column
  each reads (a computed one has none), a live alias schema's schema, tables and columns, a masked column's. A
  virtual view, a table function, a computed column and a catalog carry none, and nothing is read off the query
  that defines them - they carry only what `COMMENT ON VIRTUAL …` gives them. The same tags are in the listings'
  `tags` (`duckdb_tables`, `duckdb_views`, `duckdb_columns`, `duckdb_schemas`); `information_schema` keeps
  duckdb's shape and has none.

A quack client reads none of this yet: its protocol has no per-column metadata.

### Administering through the door

An administrator connects like any client and manages the node without `ACL NATIVE` (spec 117). The
[platform catalog](platform-catalog.md) answers the catalog RPCs like any other catalog: GetCatalogs
lists `platform` to a principal holding a bundle, a catalog's `manage` or a point grant on it,
GetDbSchemas its schema `main`, GetTables its views (with `include_schema`, their typed columns) - and
only the objects that principal holds; a principal without administration sees no `platform` at all.
Its views are read with plain `SELECT` (`SELECT * FROM platform.sessions`), its operations are called at
the top level (`SELECT platform.grant_catalog('analyst', 'sales', caps := ['select'])`), and the
management grammar is written [without the `ACL` marker](management-sql.md#without-the-acl-marker) (`GRANT
CATALOG sales TO ROLE analyst WITH (select)`), ad-hoc or prepared; a prepared call may bind its payload arguments (`comment := ?`), never
the ones that carry authorization. A management statement or call is a change, not a query: like a
DML without `RETURNING` (spec 111) it runs at GetFlightInfo, its answer kept for the DoGet, so a client
that executes and never fetches (a DBAPI `execute`, ADBC) keeps the change. In
DBeaver or DataGrip over the JDBC driver `platform` is one more catalog in the tree, its views under
*Views* and its functions under *Functions*.

## The quack door

```sql
SET GLOBAL acl_default_doors = 'flight,quack';  -- a role that names no doors has Flight alone (spec 251)
SELECT acl_quack_serve('quack:localhost:31700', 'live-server-token');                 -- embedded, discovery on, cleartext, loopback only
SELECT acl_quack_serve('quack:0.0.0.0:31700', token, '/etc/acl/cert.pem', '/etc/acl/key.pem');  -- embedded + TLS, any address
SELECT acl_quack_serve('quack:0.0.0.0:31700', token, 'plain');                        -- bare quack server, cleartext, TLS terminated upstream
SELECT acl_quack_serve('quack:0.0.0.0:31700', token, cert, key, 'embedded');          -- the five-argument form
SELECT acl_quack_stop('quack:localhost:31700');
```

The door is quack's own server compiled into acl (spec 063, `third_party/quack`); it binds the public
address itself, terminates TLS, and speaks the quack protocol with no proxy in between. Argument
shapes: `(uri, token)`, `(uri, token, mode)`, `(uri, token, cert, key)`, `(uri, token, cert, key,
mode)`; `mode` is `'embedded'` (default) or `'plain'`. The uri is quack's `quack:<host>:<port>`
(`:0` picks a free port; the function returns the uri actually bound).

The [platform catalog](platform-catalog.md) is **absent on this door** (spec 117): quack loads a
catalog whole at `ATTACH`, so `platform` is neither listed nor readable over a quack session; an
administrator here manages with the grammar (`GRANT …`, `CREATE ROLE …`, no `ACL` marker needed), and
reads the policy and the node through the Flight door.

- **The server token is required**, and it is quack's own shared token, not what admits a client -
  the client's JWT is. `acl_quack_serve: pass a server token explicitly. It is not what admits a
  client - their JWT is - but a default-configured quack accepts whatever a caller sends, and this is
  the outer fence around that`.
- **TLS** takes cert and key together (`acl_quack_serve: TLS needs both the certificate and the
  key`), each inline PEM or a location read through duckdb's filesystem, exactly as the Flight door.
  TLS needs a build that carries OpenSSL: `TLS needs a build that carries OpenSSL (the flight build)
  - this build serves cleartext only`. A remote quack client speaks https by default; a loopback one
  stays plain.
- **`mode := 'plain'`** drops the discovery route for a bare, still acl-gated server. It is
  cleartext-only and is the explicit opt-out of the loopback rule for a deployment whose proxy
  terminates TLS; cert/key with it are refused: `acl_quack_serve: 'plain' mode is a cleartext server
  - terminate TLS upstream, or drop the mode to serve TLS here`. Anything else:
  `acl_quack_serve: unknown mode "<m>" (expected 'embedded' or 'plain')`.
- **Discovery**: `GET /.well-known/quack-auth` (http or https, per the door) answers the spec-064
  document, composed from the live policy per request - an issuer added or dropped after the serve is
  advertised at once. While the node drains it answers **503** with body `draining`. A `TYPE quack,
  PROVIDER oidc` secret whose `SCOPE` names the door may omit `ISSUER` and read it from here, unless its flow sends a
  password or a client secret
  ([clients/quack.md](clients/quack.md)).
- **Bind failures** are named: `acl_quack_serve: a server is already listening on <host:port>`,
  `acl_quack_serve: failed to bind <uri> (address in use, permission denied, or invalid host/port)`.
- **Randomness**: the server mints tokens and session ids from a crypto module. A Flight build serves
  as is (acl registers an OpenSSL-backed `EncryptionUtil` at serve time, only if none is set); a build
  without OpenSSL answers ``acl_quack_serve: the server needs a writable crypto module for its
  token/session RNG - `LOAD httpfs` (the usual choice, also used for JWKS) or `SET
  force_mbedtls_unsafe='true'` before serving. (...)``.
- A build without the embed: `acl_quack_serve: this build was compiled without the embedded door
  (ACL_NO_QUACK_EMBED or WASM)`.
- **Types a client must bind** (spec 099): a quack client builds its tables from the served DDL
  (`duckdb_tables().sql`) and reads the server's vectors as they come, so one type it does not know
  fails its whole ATTACH. An extension's alias type (`MSSQL_VARCHAR(n)` over an mssql source) is
  therefore served as its base type by default (`acl_alias_types = 'base'`) - a client without mssql
  attaches and reads it; ENUMs are served as they are unless `acl_enum_types` / `SET TYPES (enums =
  varchar)` says otherwise. The description and the stream always agree
  ([management SQL: column types](management-sql.md#column-types)); the Flight door needs
  nothing - its Arrow schema is the result's (a kept ENUM goes out as a dictionary, a cast one as
  utf8).

How it enforces: quack calls `acl_quack_authenticate(session_id, client_token, server_token)` once
per connection (it opens a session with the client's JWT and binds it to quack's connection id; a
NULL or false answer is quack's own authentication refusal) and `acl_quack_authorize(connection_id,
query)` per statement, whose VARCHAR return **replaces the executed SQL** - the client's own text, run
on the client's connection, which the door bound to the session when it was made (spec 200) - or NULL,
which quack turns into its refusal. Both are the defaults of `acl_quack_authentication_function`
/ `acl_quack_authorization_function`, so a plain serve needs no `SET`. quack's own functions
(`quack_serve`, `quack_query`, `quack_active_connections`, `scan_data_from_quack_client`,
`acl_quack_scan_data`, ...) are in the function gate's never set (spec 072): refused under a principal
whatever the policy says. Streamed bulk ingest (`SEND_DATA`) is drained by an `INSERT … SELECT * FROM
scan_data_from_quack_client('<id>', …)` the client composes (quack f4328c5): it arrives on the bound connection like
any statement, the write is the session's, and the scan reads only that exact stream (spec 042). A stock quack's
server-generated drain, unprefixed, is recovered from the stream id or refused (the fence, spec 042). A drain into a
table is a bulk load: it needs the `ingest` capability on the target beside `insert` (spec 173). quack streams every insert into
an attached table, `VALUES (1)` included, so on this door `ingest` goes with any write of rows; the stream drains only
into the source of an INSERT (what the client composes).

**Staging on quack is a granted schema** (spec 056): a quack client's `CREATE TEMP TABLE` is its own
local catalog and an attached catalog cannot hold a temporary object, so the Flight door's session
temp is unreachable from here by construction. Grant a live schema alias `select, insert, create,
drop`; the client creates a table in it, drains into it, promotes with plain SQL, drops it.

**`acl_quack_stop(uri)`** frees the port synchronously and returns a status string rather than an
error: `Stopped listening on <uri> (N session(s) closed)`, or `No server found listening on <uri>
...` when nothing served that uri. The **last-door rule**: quack does not say which listener a
connection arrived at, so sessions are closed only when the instance has no quack door left; with
another still open the answer is `Stopped listening on <uri> (another quack server is still open, so
its sessions stay)`. A stop naming a uri nobody serves is the `No server found` note and nothing
else - nothing of ours closed, so nothing is swept. A door of another instance is refused: `acl_quack_stop: the server on <uri> belongs to
another database instance`.

Client recipe: [clients/quack.md](clients/quack.md) (`ATTACH 'quack:<host>:<port>' AS remote (TYPE
quack, TOKEN '<token>')`, or a secret).

The embedded server's settings (registered with the door; UBIGINT unless noted):

| setting | default | scope | meaning |
| --- | --- | --- | --- |
| `acl_quack_authentication_function` | `acl_quack_authenticate` | GLOBAL | callback the server SELECTs per connection |
| `acl_quack_authorization_function` | `acl_quack_authorize` | GLOBAL | callback the server SELECTs per statement |
| `acl_quack_server_max_connections` | 1024 | GLOBAL | max concurrent connections |
| `acl_quack_server_keep_alive_timeout` | 300 | GLOBAL | seconds an idle keep-alive connection is kept |
| `acl_quack_cache_max_rows` | 100000 | GLOBAL | rows retained in the result cache (0 = unlimited) |
| `acl_quack_result_ttl` | 3600 | GLOBAL | seconds an idle cached result is kept (0 = never) |
| `acl_quack_prepare_inline_rows` | 24576 | any | rows returned inline in a PREPARE response, at most: a client may ask for fewer |
| `acl_quack_target_batch_bytes` | 8388608 | any | target size of one wire batch (quack's own is 32 MiB; spec 063) |
| `acl_quack_rebalance_buffer_bytes` | 0 | any | pending bytes before producers are gated |
| `acl_quack_fetch_producer_buffer_bytes` | 268435456 | any | server-side fetch-ahead cap |
| `acl_quack_fetch_window` | 8 | GLOBAL | batches with rows a client may have in flight when its result starts (0 = no window) |
| `acl_quack_fetch_window_max` | 0 | GLOBAL | the most the window grows to while the client keeps reading (0 = no cap) |
| `acl_node_memory_reserve` | 0.15 | GLOBAL | the share of the container's memory limit kept free: past the rest the node seats no new session and frees memory (spec 259), and the load report admits no new session or stream; outside 0..0.9 refused (spec 236) |
| `acl_node_admit_memory` | 0.95 | GLOBAL | the share of `memory_limit` (working memory) or of `max_temp_directory_size` past which the load report admits no new session or stream; `0` = never, and the node does nothing about its container's memory; outside 0..1 refused (spec 175) |
| `acl_node_stream_budget` | 0 | GLOBAL | bytes the node's quack streams may hold together in the buffer pool (0 = half the memory limit) |
| `acl_stream_queue_timeout` | 25 | GLOBAL | seconds a statement waits for room for its stream and for memory, then is refused (0 = at once) |
| `acl_quack_client_depth` | 64 | GLOBAL | workers one quack client reserves (its read-ahead); the door seats `acl_quack_server_max_connections` / this many clients and refuses the next at connect (0 = no seat accounting) |
| `acl_quack_enable_reconnects` (BOOLEAN) | false | any | keep the last result until acknowledged |
| `acl_quack_debug_emit_delay_ms` | 0 | any | debug: random delay before a batch is published |

### The fetch window

A quack client keeps its whole read-ahead of FETCHes in flight
(64 on a 16-core client). When its query stops early, on a `LIMIT` or a cursor closed, it waits for
all of them before it cancels. Without a window, one `LIMIT 1` over a large result makes the server
produce and send 64 batches.

The door answers a FETCH past the window with an empty batch: a chunk of zero rows that the client
skips. The produced batches move to the indices after it, so the client still reads every row once,
in order. The window starts at `acl_quack_fetch_window` and doubles each time the client acknowledges
a full window of batches. It stops at `acl_quack_fetch_window_max`, or keeps growing when that is 0.
So an early stop costs the window a result starts with, while a long read reaches the client's full
parallelism within a few windows.

- **A fixed window.** Set both settings to the same value to hold a client to that many batches in
  flight for the whole result. Below the client's cores, a full read slows down, because the client
  decodes one batch per thread.
- **No window.** `acl_quack_fetch_window = 0` is quack's own behaviour.

An empty answer waits while a batch with rows below it is still on its way: first until it is
produced, then until the client acknowledges it or 20 ms pass. Without that wait, the client's scan
threads would spin on empty answers for as long as a slow batch takes.

The window works within the protocol and needs nothing from the client. Measurements are in spec 077.

### Seats and the load report

The door keeps a worker thread per keep-alive connection (spec 079),
and a quack client keeps one connection per FETCH in flight, which is its read-ahead: 64 by default.
So the door seats `acl_quack_server_max_connections / acl_quack_client_depth` clients, 16 by default.
The next client is refused at connect with the reason: `acl: node at capacity - 16 of 16 quack
clients seated (...); try another node`. A client that disconnects, or stays silent too long, frees its seat, and
its session ends with it. How long a client may stay silent is its own timeout (60 s by default - quack calls it a
heartbeat lease; the client sends a heartbeat every third of it) up to `acl_quack_heartbeat_max` (300 s, the node lowers
a longer one), and every message counts: a heartbeat, a request as
it arrives and as its answer goes. A client silent longer is taken as gone: its next message is answered `acl: this
connection's lease ran out on this node - connect again`, and another client's connect closes it meanwhile (a running
statement ends `connection heartbeat lease expired`). While the connection's statement runs - from its PREPARE until the client fetches the stream's
end - it may stay silent up to `acl_quack_running_silence_max` (an hour; `0` = as long as it runs), so a statement on a
node too busy to answer heartbeats in time is not closed under it (spec 217).

A client that is gone in the middle of a read leaves the rest of its result in the node's memory. After
`acl_quack_unread_silence_max` seconds (300; `0` = off) without any message from it, heartbeats included, the node releases
that result (`acl.streams.released` counts them). Only the read ends: the session and the connection stay as long as they
would have (`acl_quack_running_silence_max`). A client that comes back reads `acl: the client was silent for 300 s, so the
rest of its result was released` and may run its next statement. A client that reads slowly is not affected: its heartbeats
arrive while it pauses. One that asked for a longer timeout of its own is given that long.

**One principal's share** (spec 269). While a node has room nobody is limited: a service opens as many sessions as it
needs. The last quarter of the quack seats, and of `acl_max_sessions`, goes only to principals who hold less than a quarter
themselves - of 16 seats, one principal alone takes 12. It reads `acl: the node is nearly full and the principal holds its
share of it - a new session is refused` in the audit (`at_capacity`), and its client is refused as at a full node. The
Flight door keeps the last quarter of its records of statements to be fetched in the same way.

A quack connection ends with its session: `acl_session_kill`, a dropped user, the idle timeout, or under
`acl_session_token_binding = 'every_use'` the token's end stop its statement and free its seat within seconds. Reading a
result and sending a load count as using the session.

**Before a client is known** the door gives it little: 10 seconds for a request, on Flight for the first message of a
call too, and 64 KiB of a quack connect or a password sign-in.

`acl_max_unidentified_per_address` bounds how many of one address may be in that state at once, at each door: a quack
connection until its client is seated, a Flight call until its token is verified, so also a password sign-in. Past it a
new quack connection is closed, and a Flight call answers `UNAVAILABLE`. Clients that are signed in do not count. It is
off by default: behind a front or a NAT all clients have one address, and one of them could use up the number for the
others. Set it where clients come to the door directly, and above what one machine opens at once: a driver's parallel
calls each count for a moment. The TDS door has [a setting of its own](clients/sql-server.md).

Clients that set `quack_fetch_read_ahead = 8` let a node seat eight times as many. Setting
`acl_quack_client_depth = 8` to match makes the door count them that way.

`acl_node_load()` answers the numbers admission decides with: sessions against `acl_max_sessions`,
each quack door's seated clients against its seats, draining, the node's resource group (spec 096),
and whether a new session or quack client would be admitted. Since spec 175 it also says:

- `memory`: `used` (the buffer manager's memory), `working` (that, less the cache duckdb drops whenever it needs
  room: a persistent table's blocks it has read, the object cache, the file cache of remote reads - a node that read a
  lot sits at its limit with nothing running), `limit` (`memory_limit`; `null` with none), `extension` (the pool's
  `EXTENSION` tag: what the doors hold for their clients, specs 187 / 188, and what the node's registries and the audit's
  queue and rings keep, spec 190), `object_cache` (the `OBJECT_CACHE` tag:
  duckdb's object cache, acl's own caches in it - spec 189), `temp_used` (what it
  spilled to `temp_directory`) and `temp_limit` (`max_temp_directory_size`; `null` with none, or until duckdb has
  opened its temp directory), `container_used` and `container_limit` (what the node's container holds of memory the
  kernel cannot take back, and its limit - more than the pool: `null` outside a container or with no limit, spec 236),
  `container_reserve` (what `acl_node_memory_reserve` keeps free of that limit),
  `critical`. Past `acl_node_admit_memory` (GLOBAL, default 0.95; 0 = never) of the working memory's limit or of
  the spill's, or once the container's memory reaches its reserve, the node is critical: `admit.new_session`, `admit.new_quack_client` and `admit.new_stream` are false,
  so a front seats a new client on another node while the running queries keep what is left. An in-memory table
  (a session's temp table, staging) is working memory: it leaves RAM only for the spill. For the pool and the spill the
  report only says it - a client that connects to the node directly is still seated. For the container's memory the
  node acts itself ([a node short of memory](#a-node-short-of-memory)): `limit_set` is `memory_limit` as it was set,
  while a lower one is in force (`null` otherwise), and `stuck` says that the node gave way and got no memory back;
- `cpu.wait_percent`: the share of the last minute in which a thread of the node's container was ready to run and had no
  CPU (the kernel's `some avg60` of `cpu.pressure`); `null` outside a container, with cgroup v1, or on a kernel without
  pressure accounting. The CPU's use says little, as DuckDB takes every thread it is given: one big query fills all cores
  and waits for nothing. The wait grows with the statements that share the cores, and their time with it, so scale by it.
  A node with more threads than cores waits with one query already;
- `sessions.idle_since`: since when the node has had no live session (unix seconds; `null` while it has one) - the
  latest end of a session (one that lapsed idle: its last use) or `last_used` of a lingering one, the node's start
  before any. An autoscaler stops a node idle long enough. A cookie-less SQL read of the report (one session per
  call) ends a session each time, so a poller reads it through the Handshake or the well-known route instead.

An orchestrator reads the same document in two places while
`acl_metrics_endpoint` is on:

- `GET /.well-known/acl-node` on the quack listener;
- the Flight Handshake payload `node-load`.

**Who may read it** (spec 097). Both places - and `GET /metrics` - answer only a bearer token whose
roles hold the **`observe`** scope (`GRANT ADMIN observe TO ROLE r`), or `passthrough` / an
unrestricted `manage`, which imply it. `observe` reads; it administers nothing. The token travels as
`Authorization: Bearer <jwt>` (on the Flight Handshake: its `authorization` header, `Bearer` or the
bare token) and is verified like a session's, offline; no session is opened. The answers: 404 while
`acl_metrics_endpoint` is off (Flight `NotImplemented`), 401 with `WWW-Authenticate: Bearer` for no
token or one that does not verify (Flight `Unauthenticated`), 403 for a principal without the scope
(Flight `Unauthorized`, gRPC PERMISSION_DENIED), 503 when the node cannot decide - its policy source or
keys do not answer, or its identity policy cannot be applied (Flight `Unavailable`). A refusal says no more than its status; the audit records it
(a `door` event `observe_<surface>`), and every read is counted (`acl.door.observe{door,surface,result}`).
Like every privileged role, an `observe` role is reached only through a client's own mapping
(`MAP CLAIM … FROM CLIENT c TO ROLE r`). For a standalone node scraped by a Prometheus without
credentials, `SET GLOBAL acl_observe_unauthenticated = true` opens all three to anyone who reaches
the port; the report says which mode is in force (`"observe": "token" | "open"`). The setting is the
node's - never a cluster profile item.

```yaml
# prometheus.yml - a scrape with the observer's token
scrape_configs:
  - job_name: acl-node
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /var/run/secrets/acl-observer-token
    static_configs:
      - targets: ["node-1:8815"]
```

### The streams in the buffer pool

A quack stream's batches live in duckdb's buffer
pool (specs 080, 187), so `memory_limit` bounds them with everything else.

- **Admission.** Each sealed batch takes its bytes from the pool before the client can fetch it. The pool evicts
  its caches to make room. The bytes go back when the batch's memory is freed.
- **The streams' share.** `acl_node_stream_budget` is the share of the pool the streams may hold together.
  It defaults to half the memory limit, and is held to three quarters at most: the rest is the queries' own.
- **No room.** A batch with no room waits: the statement slows down, nothing fails. The batch a client waits
  for next is always admitted, so every stream makes progress, and the stream keeps one batch in flight to its
  client until there is room again.
- **Bulk loads.** The rows a client loads wait for its `INSERT` in the same share. A batch with no room keeps its
  request open, so the client sends more slowly; the batch the `INSERT` reads next is always admitted.
- **Starting.** Each producing stream is promised what it holds at least: a batch being built on each worker, and
  one for the client. A new statement starts when its promise fits the streams' share beside the others', or when
  nothing else produces. Memory that computations use does not hold it back. It waits on the node,
  by priority then arrival, for up to `acl_stream_queue_timeout`. It then fails with the reason: `acl: node at
  capacity - no room for another stream ...`.
- **Memory.** Before a statement of either door starts, it may wait for memory too: see
  [How the pool is divided](#how-the-pool-is-divided).
- **Visibility.** The load report's `streams` section and `admit.new_stream` show this, and so do the
  `acl.streams.*` gauges:
  - `held_bytes`: what the streams hold;
  - `promised_bytes`: what the running statements count for: the reads' buffers and the computations' limits;
  - `reading`: the reads among them (`producing` counts quack's statements);
  - `queued`: the statements that wait, of both doors;
  - `demand_percent`: how much of the room for statements is asked for: what the running ones hold, if their clients
    take the rows, plus what the waiting ones ask, averaged over about 30 seconds. A read counts against its session's
    `acl_read_max_percent`, once it has warmed up only for what it holds; a computation's limit counts against
    `memory_limit`. Above 100 statements wait, so scale by it.
    Unlike `queued`, it also shows waits that came and went between two looks;
  - `parked`: batches that waited for room;
  - `forced`: batches admitted over the room as their stream's next one;
  - `released`: results released because their client went silent.
- **Reconnects.** With `acl_quack_enable_reconnects`, a result whose stream ran out of room is not kept for a
  reconnect.

### How the pool is divided

Computing - sorts, joins, aggregations - is a node's main work, and duckdb divides the memory among computations and
spills what does not fit. A read, a statement that hands a table's rows to its client as the client takes them, is
different: duckdb cannot spill the buffers of its scan, and a slow client holds them long. So reads wait for each other
within a part of the pool, and a computation waits only if its session has an `operator_memory_limit` that does not fit
`memory_limit` beside all that was promised. The statement's plan says which it is:

| the statement | what it asks before it starts |
| --- | --- |
| its rows come from a table's scan as they are taken: `SELECT * FROM t WHERE ...`, the big side of a join | `acl_read_buffers_per_thread` for one thread, and as much for each more it is given |
| it sorts, joins or aggregates | the session's `operator_memory_limit`, if it has one; else nothing |
| both, such as a join over a big table | both |
| anything else: `SELECT 1`, a listing, a table of less than one row group (122,880 rows) | nothing |

A read starts when there is room for one thread: that much memory is free, and the running reads, it included, count for
at most `acl_read_max_percent` of `memory_limit`. How many threads it gets is decided then, once:

- alone on a node that computes nothing, all that its scan can keep busy;
- beside other reads, as many as fit `acl_read_free_percent` of what is left for reads, so there is room for the next
  ones;
- one at least.

So a busy node runs more reads with fewer threads each, and a small query does not wait for the large ones. A long read
that started on a busy node keeps its few threads to its end. A read counts for all its threads in its first
`acl_read_warmup` seconds, while its buffers fill. After that the running reads count together for the memory in use,
at most for what they asked. The caches duckdb evicts by itself count as free. A
read always runs when no other does. Otherwise it waits, by the group's `queue_priority` and then arrival among the
reads with the same `acl_read_max_percent`, for up to `acl_stream_queue_timeout`; then it fails with `acl: node at
capacity ...` (`UNAVAILABLE` at the Flight door). An open transaction outlives that failure: nothing of the statement has
run.

These are defaults, not limits of the product. Set your own for the node with `SET GLOBAL`, or for the sessions of a
role or a resource group in its [session script](management-sql.md#session-scripts):

| setting | default | raise it | lower it |
| --- | --- | --- | --- |
| `acl_read_buffers_per_thread` | `100MB` | tables with many or wide columns; reads fail with `Out of Memory` | narrow tables; reads wait while memory is free |
| `acl_read_free_percent` | `25` | few large reads run at once and are to get more threads | many reads come at once and some still wait |
| `acl_read_max_percent` | `25` | the node mostly serves reads | the node mostly computes |
| `acl_read_warmup` | `5` (seconds) | a slow source fills a read's buffers later than that | many short waits before reads of narrow tables |

```sql
ACL ADMIN ALTER RESOURCE GROUP dashboards SET SESSION SCRIPT
  'SET acl_read_buffers_per_thread = ''50MB''; SET acl_read_max_percent = 50';
```

**How many reads run at once.** That depends on what they hold. The most is the reads' share of the pool divided
by what one thread asks, each with one thread: with the defaults 20 on a node with an 8 GB pool, 10 on one with 4 GB. The first ones
have more threads, so somewhat fewer start at once. That is the case of wide tables, whose reads hold all they ask. Reads
of narrower tables hold less, and once they are warm more of them run. To size a node for it, turn it around:
`memory_limit` = reads at once x threads for each x buffers per thread x 100 / `acl_read_max_percent`.

**When to set `operator_memory_limit`.** It bounds one session's sorts, joins and aggregations, and they spill earlier.
Computations that have it wait for each other when their limits together do not fit `memory_limit`, so a limit that is too
large makes them run one by one. Without it they all start at once. That is right for many small ones, and wrong when
many heavy ones come together: they spill, or fail for memory.

By default there is none. For a group whose roles run heavy sorts, joins and aggregations, let the node work it out:

```sql
ACL ADMIN ALTER RESOURCE GROUP reports SET SESSION SCRIPT 'SET acl_operator_memory_limit = ''auto''';
```

`auto` is `memory_limit` divided by the node's threads: 1 GB on a node with an 8 GB pool and 8 threads. So as many heavy
statements run together as the node has threads, and the rest wait. A size (`'2GB'`) says it yourself, `SET GLOBAL` sets it
for all sessions of the node, and an `operator_memory_limit` that a script sets outright wins. It is worked out when the
session opens: a later change of `memory_limit` reaches new sessions only.

**A result nobody takes.** A client that has taken no row for `acl_flight_stream_idle` seconds keeps its result while
nobody needs the memory. When another statement waits for it, the result is ended, at both doors, and its client is told
so. Writes and bulk loads of the Flight door do not wait here.

### Memory that functions take

Some memory of a running statement is neither under `memory_limit` nor in `duckdb_memory()`:

- **Long values inside an expression.** The strings and lists a function makes for another function to read, as in
  `length(repeat(...))`. A vector is 2048 rows, so values of 200 KB take about 400 MB per thread
  ([duckdb#31101](https://github.com/duckdb/duckdb/issues/31101)).
- **What a few functions work with.** `approx_top_k(x, k)` keeps room for `k` values in every group: with `k` = 900,000
  one group took 880 MB. `damerau_levenshtein` keeps a table of both lengths multiplied: two texts of 10,000 characters
  took 780 MB.
- **Libraries of extensions**, which allocate for themselves: GEOS, PROJ and GDAL in `spatial`, for example.

What `spatial` took in our measurements (duckdb 2.0.1, one thread), beside the data itself:

| Statement | Memory beside the pool |
| --- | --- |
| a function of one row: `ST_Buffer`, `ST_Intersection`, `ST_MakeValid`, `ST_Transform` and others | up to 13 MB with geometries of 100 vertices, up to 100 MB with 20,000 |
| `ST_Union_Agg`, `ST_CoverageUnion_Agg` over one group | 12 to 16 times the size of the geometries (as WKB): 65 MB took 1 GB |
| `ST_Union_Agg` over 100 groups | 3 times their size |
| `ST_MemUnion_Agg` | more than 5 GB for 96 MB: use `ST_Union_Agg` |
| `ST_Node` | grows with the crossings: 2 GB for a grid of 1,000 by 1,000 lines |
| `ST_Read`, and `COPY ... (FORMAT gdal)`, files of 80 to 220 MB | up to 100 MB |

GDAL's block cache (`GDAL_CACHEMAX`, 5 % of the memory) is one for the whole process and holds rasters. `spatial` reads
vector data only, so it needs no room for it.

To size a node for such work:

- **Add it up.** Where unions of geometries are ordinary work, keep free beside the pool 15 times the size of the
  geometries of one statement, times the statements that run at once. Set `memory_limit` lower by that much.
- **Give it a resource group of its own**, so that it shares no node with other work.
- **Grant the aggregates only to roles that need them.** The `ST_..._Agg` functions are in no category, so no role has
  them until you [grant them by name](management-sql.md#function-categories). `ST_Read` is in `readers`, which nobody has
  until granted. The other functions here are in `spatial`, which every role has from the start.
- **Deny what a role does not need.** A deny by name wins over any category the role holds.

### A node short of memory

`memory_limit` bounds duckdb's buffer pool. A process holds more than that: what extensions keep (the list of a
PostgreSQL source's tables, a lake's snapshots), connections, and pages that were freed but not yet returned to the
system, and [what functions take](#memory-that-functions-take). In a container the kernel counts all of it. A node close
to the container's limit does not fail - it stops answering. So a node in a container with a memory limit watches what
the container holds and acts before that:

| The container holds | What the node does |
| --- | --- |
| what would leave no room if the pool filled up to `memory_limit` | lowers `memory_limit`, to a quarter of what was set at the lowest, returns freed memory to the system every five seconds while it is lowered, and raises it again after ten seconds of room. Statements spill earlier, or fail with `Out of Memory` |
| more than the limit less the reserve (`acl_node_memory_reserve`, 15 %) | refuses new sessions at every door (`at_capacity`; one that holds the node's own rights gets in) and returns freed memory to the system, at most every five seconds |
| more than the limit less half the reserve | ends statements, one each half second: the one that started last first, then the one before it, a write last. The client reads `Out of Memory Error: the node is short of memory`; its session and temp tables stay, an open transaction is lost |

`memory.stuck` in the load report says that the node gave way and the container still holds the memory: something beside
the queries keeps it, and a restart returns it. `acl.memory.gave_way` and `acl.memory.statements_ended` count what
happened. Both should stay at zero in ordinary work: if they grow, give the pool less or the container more.
`SET GLOBAL acl_node_admit_memory = 0` turns all of it off.

For a node with little memory to spare:

- **Leave room beside the pool**: a `memory_limit` of about two thirds of the container's. Sources with tens of thousands
  of tables need more room.
- **`SET GLOBAL allocator_background_threads = true`** (duckdb's setting, off by default) returns freed memory within
  seconds instead of half a minute, all the time. In our measurements it cost no speed; try it on your own load.
- **Limit what one statement takes** with `acl_operator_memory_limit`, so that the line for memory knows what it asks for
  (see [how the pool is divided](#how-the-pool-is-divided)).

## Resource groups

A group is a set of named limits, bound to roles (spec 085)
([management-sql.md](management-sql.md#resource-groups)).

- **When it applies.** A session takes its groups' limits when it opens and keeps them until it ends.
  A grant or a drop applies to the sessions opened after it.
- **quack.** A group's `window_start` / `window_max` shape the fetch window, and `batch_bytes` is the
  batch target on the door's connection. A statement's promise is priced by that batch, and it
  waits in the line by `queue_priority`. A waiting statement gains one level
  per 5 s, so nothing waits past the timeout because of priority alone.
- **Flight.** `max_result_rows` caps the session's streams.
- **Everywhere.** `max_sessions` refuses a new session of the group at open, with `at_capacity`.
- **In the load report.** `sessions.by_group` counts the group's live sessions against its max. That
  names the groups to whoever may read the report, so do not name a group after anything secret.
- **Placement** (spec 096 - a platform node's: the node's group is set by [hugr-node](https://github.com/hugr-lab/hugr-node);
  an open node has none and serves everyone). A node set to a group with `acl_node_group` serves only principals that
  hold the group (or, bound to none, the default group's members), with that group's limits only.
  Anyone else gets a refusal a front acts on: Flight answers `UNAVAILABLE` with `acl: this node serves
  resource group "g" - your roles are served by "h"`, quack refuses the connect (its client shows the
  same sentence inside its authentication error),
  and the session event's `reason_code` is `wrong_resource_group`. For a front, the refusal also names the
  groups that serve the principal in `x-acl-resource-groups` (percent-encoded names joined by commas) - a trailer
  of the refused Flight call, a header of quack's answer to the connect. The load report says `group`,
  `group_known` (a group the policy does not have admits nobody: `admit.new_session` is false),
  `group_default` (the node's group is the policy's default: where a principal bound to no group is served) and
  `config` - the profile version the node targets and the one its agent reported applied. A node
  without a group serves everyone, exactly as before.

## Sessions

A door's session is the one [Authentication](authentication.md#sessions-and-token-binding) describes: opened when the
client's token verifies, ended by a close, the idle timeout, an operator's kill or - under `every_use` - its token's
`exp`, capped by `acl_max_sessions` (refused at the cap, never evicted), and listed and killed with `acl_sessions()` /
`acl_session_kill`. What a door adds:

- **A door closes its sessions** when the driver sends `CloseSession`, when quack re-authenticates the same
  connection, and when the door stops.
- **On the Flight door each session holds a duckdb connection**, so the cap bounds held connections too. When
  `acl_session_kill(id)` ends one, its connection goes with it within a second, whether the client comes back or not: a
  running statement is interrupted, an open transaction rolled back, temp tables dropped. The client's next call is a new
  session - refused while draining - and what it had prepared is decided again there.
- **Session scripts** (spec 181): when a door opens a session it first runs, on the session's own connection and as
  the node, the SQL the policy keeps for it - its resource group's, each of its roles', each grant of the group to its
  roles - with the variables `acl_session_roles`, `acl_session_groups`, `acl_session_group` and `acl_session_subject`
  set before them. A script that fails `ON ERROR FAIL SESSION` (the default) refuses the session ("the session could not
  be prepared"); one that fails `CONTINUE` is recorded and the session served. On Flight a cookie-less call runs them
  for its one-call session, and a moved session runs them before its carried settings are restored; on quack they run
  right after authentication. A gateway's own sessions (`acl_session_open`) and per-statement prefixes run none. See
  [Session scripts](management-sql.md#session-scripts).

Settings of the doors (all GLOBAL - the store reads them through the instance, so a session-scoped `SET` would
report success and change nothing); the session, token and key settings are
[Authentication's](authentication.md#settings), `acl_version_check_interval` the
[policy catalog's](policy-catalog.md#staleness-policy_version-and-acl_version_check_interval):

| setting | default | meaning |
| --- | --- | --- |
| `acl_max_ingest_rows` | 0 | rows one Flight ingest may stream; `0` = unlimited |
| `acl_flight_ingest_idle` | 300 | seconds a Flight ingest may wait for its next batch before the load rolls back and the session is free; `0` = no limit (spec 174) |
| `acl_flight_max_message_bytes` | 67108864 | the largest message (one batch) a Flight door receives; a bigger one is refused by gRPC; `0` = no limit; read when the door is served (spec 188) |
| `acl_flight_batch_bytes` | 2097152 | bytes of rows in one Arrow batch of a streamed read; more is faster for big reads, and each thread of the read holds that much. The node's, or a role's or a group's session script's (spec 256) |
| `acl_metadata_max_rows` | 1000000 | rows a metadata surface (information_schema, duckdb_*, SHOW, the Flight catalog RPCs, quack's catalog load) answers a principal; above it the statement is refused, never cut; `0` = unlimited; a session may lower it for itself, never raise it (spec 119) |
| `acl_max_result_rows` | 0 | rows one Flight statement may hand out: exactly that many go out, then the stream ends in a refusal; `0` = unlimited (spec 070) |
| `acl_door_certificate_refresh` | 60 | seconds between a door's re-reads of its certificate and key when they were given as local files; a renewed pair that checks serves the new connections; `0` = read once, at serve. GLOBAL (spec 140) |
| `acl_flight_stream_idle` | 30 | seconds a Flight result stream may sit unpulled (since its last pull returned) before the session's next statement ends it and runs, or another session's statement that waits for its memory (both doors, spec 247); a stream being pulled is never ended - the statement waits; `0` = never - the statement waits for the stream's own end (spec 070) |
| `acl_flight_prepared_lifetime` | 0 | seconds a Flight prepared statement runs as it was decided at its Prepare, whatever the policy became; past them its next execution prepares it again, under the policy of then, and is refused if the right is gone; `0` = as long as its session lives. To cut it off at once end the session (`acl_session_kill`): the client's next execution is decided anew. That reaches a client that sends the session cookie back. One that does not has no session to end, and only this setting bounds its statements: where such clients connect, set it, for example to 3600. GLOBAL (spec 238) |
| `acl_allow_anonymous_admin` | false | a bare `ACL ADMIN` with no principal; must be off to serve |

## A pool acts for its users

A service connected to the node - an MCP server for agents, a GraphQL interface - keeps a pool of Flight connections
of its own and runs its users' statements over them (spec 223). The pool's principal holds the right to act for named
roles (`ALTER ROLE <pool> SET ACT FOR ROLES (…)`, [management SQL](management-sql.md#roles)); each call that runs for
a user carries that user's token:

```
x-acl-act-as: <the user's token>
```

- **The user is proven by the token**, verified on every call as a bearer is (its issuer, client, audience, `exp`; a
  native user's ticket too). Nothing the service asserts names a user.
- **The user's roles are cut** to those the pool's roles may act for, their default claims loaded after the cut; none
  left, or a kept role that administers, refuses the call.
- **It is one statement, not a session**: decided as the user's - grants, RLS, masks, claims, the function gate, the
  catalog listings, writes, ingest, lineage, calls in the user's context - and run on the pool's connection, in the
  pool's resource group, with the pool session's limits. USE, SET, temporary tables, transactions, `SET SESSION TRACE`
  and view-as are the pool session's and refused under the header; the statement reads no temporary table of the
  pool's, none of its variables or settings (`getvariable`, `current_setting` and the functions that list them or its prepared statements are refused), and never runs inside the
  pool's transaction.
- **A record per user**: the pool's session keeps, per user, a record in the node's session list - no connection, no
  state - that holds the user's delegation in the secrets service and what a call in the user's context binds to.
  It ends at its token's `exp` (the pool's next call brings a fresh token and the next record), when the user's roles
  or claims change, idle, with its pool's session, or by `acl_session_kill`. A pool session holds at most
  `acl_max_acting_records` (256) of them - at the cap its own oldest idle one ends; records take no seat of
  `acl_max_sessions`. `acl_sessions()` / `platform.sessions` show a record's pool as `actor_session`.
- **Every RPC of a statement carries the header** - GetFlightInfo and its DoGet, a prepared statement's calls. A
  ticket or a prepared statement made for a user is redeemed only by a call acting for the same user on the same
  pool session. The pool's own calls carry none and run as the pool, whose role should hold no data grants.
- **Refused**: the header on a call with no session cookie (a pool acts from a session of its own), with
  `x-acl-view-as` or `x-acl-statement-mode`, twice with two users, and on the session RPCs (transactions, session
  options, `CloseSession`). The quack door refuses a request carrying it: a quack client sends one header set per
  connection.
- **Audit**: every event of an acting statement names the pool (`actor_subject`, `actor_session` in
  `acl_audit_events()` / `platform.audit_events`, `actor_*` fields in the file); a refusal's `reason_code` is `act_as`,
  and names the pool too - alone, when the user's token did not verify.

Through a front the pool's connections behave as any client's: a warm-up call gets the cookie and the pool's
session on a node of its group; a ticket or a prepared handle (`<label>.<hex>`) goes to its holder, which judges the
header again; a node that drains refuses a new record `UNAVAILABLE` "draining" before any work, and the front seats
the pool elsewhere.

## Graceful shutdown

A serving node can be put into **drain** (spec 066): it stops seating new clients while every established session
keeps working, so in-flight statements, transactions, ingests and fetch streams finish naturally.

```sql
SELECT acl_drain();         -- enter drain; sweeps, then returns the live-session count (BIGINT)
SELECT acl_drain_status();  -- 'serving' | 'draining'
SELECT acl_resume();        -- leave drain; true if it was draining, false if it already served
```

`acl_drain()` is idempotent and **sweeps before counting**: the automatic sweep rides `SessionOpen`,
which drain turns off, so the drain call pays instead and the count it returns is what genuinely
remains. Repeating `acl_drain()` is the watch loop.

What a draining node refuses - every path that turns a stranger into a session goes through one
flag, so a door that forgot to check still could not seat anyone:

- Flight: a new client, and a seated connection re-authenticating as a *different* principal, get
  `acl: node is draining - not accepting new sessions` (UNAVAILABLE - a load balancer and a driver
  both read it as "go elsewhere"). A swap opens the new session *before* it ends the old one, so a
  refusal - this one or any other - never ends a session. The password handshake is refused the same
  way.
- quack: the authentication callback answers NULL, which quack turns into its own refusal;
  `GET /.well-known/quack-auth` answers **503** `draining` - the health-check shape a load balancer
  already watches.
- The contract: `acl_session_open` returns NULL.

One call is seated anyway: a **cookie-less Flight call of a principal who holds the node's own rights** - a view of
the node's (the `observe` bundle, a point grant) or one of its operations (the `operate` bundle, a point grant; a deny
wins). Its session closes on its way out, so a person holding no session on a draining node (a console acts with such
calls) watches the drain, ends its stragglers or runs `RESUME NODE` as their rights allow, and nothing new holds the
drain. A connection-long session - a driver that keeps the door's cookie, a
quack connection, `acl_session_open` - is refused to an operator too, before anything is verified (but on the
session-state cookie's path, spec 135, which matches a verified token first). For the cookie-less
call the node verifies the token; whoever else makes one gets the same draining answer - but a node of another
resource group, which tells an operator so (spec 096) - and the seated call's
`session` event (a decision, on record at the default level) says it was seated while draining. `acl_drain()` counts
what remains to be drained - not the session of the call that asks - and `platform.sessions`, `platform.drain`
(`acl_session_count()`) and the load report leave that session out too. A draining node hands out no session cookie, so a driver that keeps cookies stays
cookie-less there and is answered call by call; a cookie it brings is refused.

What keeps working, deliberately: statements, `BEGIN`, ingest, reservations and stream drains on
established sessions; `ACL TOKEN`/`ACL ROLE` prefixed statements (in the gateway deployment the
gateway is what drains; refusing its statements mid-flight would turn a graceful stop into an outage);
policy administration; `acl_sessions()`, `acl_session_kill`, the serve/stop functions - draining is
when the ops surface is needed most.

The supported stop sequence:

```text
acl_drain()                                  -- new clients now land elsewhere
repeat acl_drain() until 0                   -- the watch loop, or the orchestrator's deadline
acl_session_kill('<id>') ...                 -- stragglers, if the deadline came first
acl_flight_stop(uri) / acl_quack_stop(uri)   -- synchronous teardown
close duckdb / terminate the process
```

Stopping a door closes **every session of the instance**, not only the ones that door served -
sessions are not attributed to a door - so with both doors open, stop them together at the end of
the drain, not one of them mid-way. Stop the doors before closing duckdb. A door left serving on an
instance that closed keeps that instance until the process ends (a later serve on that uri reclaims
it). At exit such a door stops: its calls are cancelled - a client reading a result gets `unavailable`
- and the port is released, but the instance behind it is not closed, so a persistent database is not
checkpointed and its WAL replays at the next open (spec 084). The node **never times out by itself**: the deadline belongs to the
orchestrator that is stopping it (`terminationGracePeriod`, `TimeoutStopSec`, a script), which
already has one - a second timer inside the node would add a race, not safety. Drain is runtime
state, not configuration: a restarted node serves; a node that must come up draining calls
`acl_drain()` in its init script before serving. All three functions are denied to a principal.

## Client-local settings

`SET` is refused under a principal (spec 068) except for the two ICU rendering settings, `TimeZone` and
`Calendar` - a `TIMESTAMPTZ` rendered in the server's zone is a wrong answer, not a cosmetic one - the
trace and lineage context settings, and `acl_metadata_max_rows` (spec 119: lowered only) - and
only where the principal owns its connection. The gate checks four things, and the refusal says which
failed:

- the name is on the allowlist (`SET`, `RESET` and `SET VARIABLE` alike): `SET "<name>" is not
  permitted under ACL: only the client-local rendering settings (TimeZone, Calendar) may be set, and
  only on a session of the client's own`;
- the scope is not GLOBAL: `SET GLOBAL "<name>" is not permitted under ACL: a global setting changes
  the node for every principal - set it for the session`;
- the statement runs on a session of the client's own - a door's bound connection, or `ACL SESSION` - whose
  session **is** a connection:
  `SET "<name>" needs a session of the client's own (a door's ACL SESSION): a per-statement prefix
  runs on a connection the gateway shares, where a setting would leak to the next principal`;
- the value is a constant: `SET "<name>" takes a constant value under ACL`.

A setting that bounds what a statement may cost is never on the list: `operator_memory_limit` - the session's memory
budget - is the node's, set by a session script (management-sql.md, Session scripts) or the operator, and a principal
may neither raise it, lower it, nor `RESET` what a script set. The same goes for what its reads ask
(`acl_read_buffers_per_thread`, `acl_read_free_percent`, `acl_read_max_percent`, `acl_read_warmup`) and for
`acl_operator_memory_limit` and `acl_flight_batch_bytes`.

The gateway path may never set one: a gateway shares connections between principals, and a
per-statement `SET` is exactly how one principal's time zone becomes the next principal's wrong
answer. A gateway that wants per-client settings gives its clients sessions.

On the Flight door the protocol's `SetSessionOptions` lands on the same allowlist and the same session
connection (ADBC: `adbc.flight.sql.session.option.TimeZone`); an unlisted name answers
`kInvalidName`, a non-string value or a value duckdb rejects `kInvalidValue`, and it needs a cookie
session (`acl: a session option needs a connection-long session - echo the door's session cookie (a
client has one from its second call on)`). `GetSessionOptions` reads the two back on the session's
connection - the door's read; `current_setting` stays denied to principals. On quack a client's
`SET TimeZone = 'Asia/Tokyo'` is plain SQL through `acl_quack_authorize` and the gate is the whole
mechanism. duckdb autoloads `icu` for the settings themselves.

## The session's catalog and schema

A short name (`orders`, `dbt_home.m`) resolves in the role's MAIN catalog (spec 114). A client chooses another for
its session with plain SQL:

```sql
USE mart;              -- the default catalog: `facts` is mart.facts, `out.t` is mart.out.t
USE SCHEMA out;        -- the default schema in it: a bare `t` is mart.out.t, the root is main.<x>
USE mart.out;          -- both at once (duckdb's own form)
USE SCHEMA out.deep;   -- a nested schema by its parts (`USE mart.out.deep` too); "out.deep" quoted whole is
                       -- another, one-part schema whose name holds a dot
USE SCHEMA main;       -- back to the catalog's root
USE sales;             -- the role's MAIN catalog: back where the session began
```

- Only on a session of the client's own (a door's bound connection, or `ACL SESSION`) - a gateway's
  per-statement prefix is refused, as a `SET` is - and only a catalog or schema the principal holds a grant on; it
  grants nothing, a short name reaches what the full one does. A name whose first part is a catalog
  the principal holds stays that catalog's; if that part is also a schema of the session's catalog,
  the statement is refused as ambiguous.
- It is kept on the session, so every door carries it: on Flight `USE` is a statement like any other
  (it runs at `GetFlightInfo`, so ADBC's unfetched `execute` keeps it); on quack a plain `USE` is the
  client's own catalog - send it to the node with `FROM quack_query_by_name('<alias>', 'USE mart')`.
- `current_database()` / `current_schema()` answer the session's catalog and schema; a bare `SHOW
  TABLES` lists the session's schema. `information_schema.*` still lists every catalog you hold.
- A `USE` in a batch applies to the statements after it; `USE SCHEMA s` (and a `USE` of three parts or more - a
  nested schema) must be a request of its own.
  A `USE` is not undone by `ROLLBACK`.
- A schema is `USE`d only when you hold a grant on it (`GRANT SCHEMA`); function names still resolve in
  the MAIN catalog. Under `USE <catalog>.<schema alias>` a session temp table is `temp.main.<name>` -
  the alias claims every bare name in it.

## Audit and metrics

Every decision a door makes - a session opened, refused or moved, a ticket, a result stream's end, an ingest, the
password handshake - is an audit event, and the node's counters and gauges are derived from them; the load report and
`GET /metrics` answer an `observe` token ([above](#seats-and-the-load-report)). The events, the levels, the sinks and
the metrics are in [Observability](observability.md#the-audit).

## Troubleshooting

| you see | it means |
| --- | --- |
| `<fn>: no policy source is configured ...` | serve before `acl_use_db(...)` (or the function driver); configure the policy source first |
| ``<fn>: `acl_allow_anonymous_admin` is on ...`` | the bootstrap escape hatch is still open; `SET GLOBAL acl_allow_anonymous_admin=false` |
| `<fn>: without a TLS certificate the door serves in the clear, so it binds only localhost ...` | a non-loopback uri with no cert/key; pass both, or (quack) `'plain'` behind a TLS proxy |
| `acl_flight_serve: TLS needs both a certificate and a key ...` / `acl_quack_serve: TLS needs both the certificate and the key` | one of the two was NULL or empty |
| `... the certificate location "<loc>" holds no single document` / `... at "<loc>" is not PEM ...` | the path is wrong, or points at a non-PEM file |
| `acl_flight_serve: a door is already listening on <uri>` / `acl_quack_serve: a server is already listening on <host:port>` | this process already serves that uri; stop it first |
| `acl_quack_serve: pass a server token explicitly ...` | the second argument is empty |
| `acl_quack_serve: 'plain' mode is a cleartext server ...` | cert/key together with `'plain'`; drop the mode to serve TLS here |
| `acl_quack_serve: the server needs a writable crypto module ...` | a build without OpenSSL; `LOAD httpfs` before serving |
| `acl_*_stop: ... belongs to another database instance` | two instances in one process; stop it from the instance that opened it |
| `acl_flight_stop: no door of ours is listening on <uri>` / `No server found listening on <uri>` | nothing served on that uri (the uri must match what was served); the quack form is a status, not an error, and closes nothing |
| client: `acl: authentication failed` | no `authorization: Bearer` header, a token that does not verify (issuer, signature, audience, `nbf`), an expired token at session open, or a password the node or the IdP refused; the door says no more by design - the audit's `door` or `session` event has the reason (`... refused the password grant: ...`, `OIDC discovery against ... failed`) |
| client: `acl: node at capacity - it seats no new session now; try another node` | `acl_max_sessions` or the resource group's `max_sessions` is reached; raise it, or connect to another node |
| client: `acl: the node cannot decide now - try again` | the node could not read its policy source or the issuer's keys; the `session` / `refused` event with `source_error` says which |
| client: `acl: node is draining - not accepting new sessions` / quack discovery `503 draining` | the node is in drain; connect to another node, or `acl_resume()` |
| client: `acl: the password handshake needs a TLS door ...` | BasicAuth on a cleartext Flight door |
| client: `acl: no client here runs the password flow ...` | no client has `FLOWS (password)` and a client id; add one, or use a bearer |
| client: `acl: several clients run the password flow (...)` | the door cannot tell whose IdP a password is for; keep the flow on one client |
| client: `acl: too many failed sign-ins - try again later` | the login's failures within five minutes, a native user's or an IdP account's ([the limits](authentication.md#native-users)) |
| client: `acl: unknown transaction ...` | a stale or foreign `transaction_id`; begin one, or omit it |
| client: `acl: a transaction needs a connection-long session ...` / `acl: a session option needs a connection-long session ...` | the client does not echo the session cookie (ADBC: enable the cookie middleware) |
| client: `no access to object ...` | a physical name, a name outside the grant, or another session's temp table |
| client: `acl: the session moved to another node and lost its ...` / `... could not restore its ...` | the client's node went away (or its session died there) while the session held a transaction, temp tables or the view-as mode, or its `USE` / a setting no longer passes; the statement did not run, the next one works on a new session (spec 135) |
| quack client: `acl: this connection is not known on this node - connect again` / `acl: this connection's lease ran out on this node - connect again` | the connection's node restarted, another node got the request, or the client was silent past its timeout (no heartbeat got through, and no statement of it was running - spec 217); ATTACH again (hugr_node's federation client reconnects by itself) |
| client: `acl: this connection's session viewed the catalog as a role and is gone - connect again` | a session in the view-as mode ended (here, or on the node it moved from) and the client only SET the mode; declare it with `x-acl-view-as`, or open a new connection |
| client: `EXPLAIN needs the explain capability` | grant `explain` on the MAIN catalog grant, by name |
| client: `... is not permitted under ACL: only the client-local rendering settings ...` | `SET` of anything but `TimeZone`/`Calendar` |
| client: `SET "<name>" needs a session of the client's own ...` | a `SET` through a gateway prefix; give the client a session |
| `function "acl_session_open" is not allowed` (any `acl_*` control function) | called under a principal; these are the node's, use the node's own connection or `ACL NATIVE` as a passthrough admin |
| `acl_rewrite: session unknown|expired|idle` | a handle in a gateway's `ACL SESSION` prefix that is dead; a door's client whose session ended connects again (or fetches a fresh token when `expired`) |
| `acl_session_idle_timeout=0 would leave no automatic session reaper ...` | switch the binding to `every_use` first, or keep idle > 0 |
| `acl_session_token_binding is global - use SET GLOBAL` | the setting is GLOBAL-only |
