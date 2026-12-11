# Spec 207: calls in the user's context

- **Status**: draft (part 1 built: the mechanism, `acl_user_call`, `acl_user_call_scalar`; part 2 built: the grant
  AS USER)
- **Date**: 2026-12-10
- **Author**: duckdb-acl (research: design/084-user-secret-calls)

## Summary

A principal's statement reads with the node's secrets. Some reads must use the user's own: a remote file the user
may read and the node may not, a service that must see which user asked. A secrets service that acts for sessions
(tresor's delegation) gives a session's lookups the user's secrets. This spec makes the place where it does explicit and
narrow: a **call in the user's context** runs on a connection of its own, which acl marks the user's context (the
acl_connection contract, ACLC 4) - the only connection so marked - and returns its rows to the statement that made it.
The service delegates there and reads with the node's secrets on every other connection, a session's door connection
included. Two ways lead
to one: an administrator writes it into a virtual object's definition (`acl_user_call`, `acl_user_call_scalar`), or a
grant says a function (a reader, `COPY`) is called in the user's context and the rewriter routes the principal's call
there. Everything else - DuckLake's data files, attached sources, a reader granted the ordinary way - reads with the
node's secrets.

## Problem

Today acl publishes the session on the connection of every statement under it (spec 078), and tresor delegates every
lookup there. A statement that reads a DuckLake table under a session then looks up the lake's data-file secret as
the user: the user needs a grant of the node's secret in the secrets service besides the grant in acl, and without it
the read fails. The same statement may also read a file that only the user may read: that one needs delegation. Which
lookup is which depends on the query, not on the session; acl must say where the user's context begins.

A call on another connection must keep what a read through the statement has: the shape known at bind, streaming,
order, filters and projections pushed down, a LIMIT that ends it, the caller's interrupt, errors as the function
threw them.

Two caches in front of a remote file are node-wide and keyed by the path alone (design 084, measured):
duckdb's file cache (`enable_external_file_cache`, on by default - the bytes) and httpfs's metadata cache
(`enable_http_metadata_cache`, off by default - what a HEAD answered). The only check of the reader's access is the
HEAD httpfs sends with the reader's credentials when it opens the file. It is skipped when the metadata cache is on,
and when the call's own arguments carry the file's metadata - a file given as a struct with `file_size`, `etag`,
`last_modified` (and `validate_external_file_cache: false`, which lets the last two be made up): the bytes another
reader cached are then served with no request at all.

## Design

### The call in the user's context

One mechanism (`acl_user_call.{hpp,cpp}`), whichever way a call reaches it:

- **Its connection.** It is **bound to the reader's session** the way a door binds the connection it serves (spec 200,
  `BindSession`), marked a call's connection (`AclBinding`, set by acl's code only - no statement, door or gateway sets
  it): whatever runs there acl decides as the reader's own statement - the reader's function gate, the reader's virtual
  names, never the operator's rights. A statement there publishes the session with `user_context` set (below) and the
  caller's trace; `enable_http_metadata_cache` and the credential settings httpfs falls back to without a secret
  (`s3_access_key_id`, `s3_secret_access_key`, `s3_session_token`, …) are set off / empty there (`SET SESSION`, before
  anything runs: a connection's settings take no lock, so they are never changed while a query runs).
- **Its lifetime is a scope** (RAII, `UserCallConnection`): the bind takes one for the prepare (a reader lists and opens
  its files to know the shape) and drops it when the bind returns; an execution takes its own in the call's global
  state and drops it when the state goes - the end, a LIMIT, an error, an interrupt, an exception thrown while it
  starts. Dropping one interrupts what still runs there, closes its stream, unbinds it and destroys the connection, in
  that order, never throwing. A prepared statement keeps no connection between its executions. The instance keeps a
  registry of the open ones (by session; gauge `acl.user_calls.open`): a session that closes or is killed interrupts
  its calls. A call's connection is no session of its own: not counted (`acl_max_sessions`, a group's
  `max_sessions`), not listed (`acl_sessions()`), never moved or given a cookie, no session script runs there; it reads
  the session's record (USE, view-as refused) but none of the door connection's state (temp tables, variables, SETs).
- **A session is required.** A gateway's per-statement prefix (`ACL ROLE`, `ACL TOKEN`) carries no session, so no
  user to act for: a call there is refused. Whose secrets a call then reads is the node's configuration: the service
  resolves the user's secrets only where it acts for sessions AND the connection is the user's context (tresor spec
  056: both conditions); a node whose secrets service does not act for sessions - or that has none - reads a call
  with its own secrets, as it reads everything (acl does not second-guess how the node is set up; a check of
  "someone observes sessions" would not say which service serves a lookup). A native user's session has no IdP
  token: the service's refusal is the call's error.
- **One level.** On a call's connection an `AS USER` grant admits as a plain grant (the call is already in the
  user's context: a reader's `read_*` there is not routed again), and a call's connection never opens another: an
  object read inside a call's text that is itself defined with a call is refused ("calls do not nest"), so a call
  cannot recurse. Expanding such a call in place (the rewriter splicing its text, rewritten as the reader's) is a
  follow-up.
- **What runs there** is never the client's text: an administrator's call text (case 1) or the call the rewriter
  built from the principal's (case 2), its arguments as values (prepared parameters), wrapped as `SELECT <columns>
  FROM (<call>) WHERE <pushed predicates>`. The arguments are evaluated by the caller's binder.
- **Table form** (`acl_user_call`): the result's names and types from the prepare; projection and the comparisons of a
  column with a constant pushed into the built statement (the caller keeps applying its filters); rows streamed by one
  pump that participates in the call's execution as duckdb's own consumer does (`ExecuteTask`, `WaitForTask` when
  BLOCKED) and queues chunks, the caller's threads taking them in parallel and parking while the queue is empty (an
  async task / a taskless BLOCKED - their workers are the call's workers); each chunk a batch index, so duckdb's
  order-preserving operators keep the call's order.
- **Scalar form** (`acl_user_call_scalar`): its text is `SELECT <one expression>` with no FROM and no subquery; the
  expression's `$n` become columns (`p1, …`, on duckdb's parse) of `SELECT (<expr>) FROM (SELECT unnest($1::T1[]) AS
  p1, …)`, prepared once per thread on its own call connection (made at the thread's first chunk) and executed once
  per input chunk with the chunk's argument columns as lists - the order of rows kept, NULLs passed in; volatile and
  fallible (never folded on the caller's connection); its type from the prepare with the arguments' types. Its
  arguments come from rows: the per-row (LATERAL) form. The caller's interrupt is carried for the thread's whole call.
- **Ending.** A LIMIT closes the call (its stream closed, its statement rolled back, no error); the caller's interrupt
  is carried to the call's connection until its first rows (a bind, a first open may take long) and seen between
  chunks after; an error of the call is raised as the function raised it (`ErrorData::Throw`, its type kept), an
  interrupt of the caller as an INTERRUPT.
- **Audit.** The statement on a call's connection is decided as the reader's and has its own decision and profile
  events, with the caller's session and trace (spec 204); the caller's decision names the object it read.

### Case 1: in a virtual object's definition

An administrator writes the call in the body of a virtual view, table function or scalar function:

```sql
ACL ADMIN CREATE VIRTUAL TABLE FUNCTION lake.files(path VARCHAR)
    AS SELECT * FROM acl_user_call('SELECT * FROM read_parquet($1)', acl_arg(1));
ACL ADMIN CREATE VIRTUAL VIEW lake.mine
    AS SELECT * FROM acl_user_call('SELECT * FROM read_json(''https://svc.example/api/mine'')');
-- an extension's scalar that calls a service, per row of the caller's statement
ACL ADMIN CREATE VIRTUAL SCALAR lake.fetch(url VARCHAR) RETURNS VARCHAR
    AS acl_user_call_scalar('SELECT http_get($1)', acl_arg(1));
```

The text is written in the reader's terms - virtual names and the functions a reader may call - and runs as the
reader's statement on the call's connection: an object using it does nothing for a reader the reader could not do
itself, whoever wrote the definition. Unlike the rest of a virtual object it is no facade: the reader needs the rights
to what is inside (the readers it calls, the objects it reads). Where written, the text must parse as ONE `SELECT`
(no DML, DDL, ATTACH, COPY, PRAGMA, SET). The values passed in are the reader's: a file struct with `file_size`,
`etag`, `last_modified` or `validate_external_file_cache` among them is refused (below). A definition using a call declares its result (`RETURNS`): its shape is the reader's, so it cannot be probed where it
is written (with no session the call refuses; the policy-store check judges such a body by its text). `acl_user_call`
/ `acl_user_call_scalar` are in the never set for a principal's own text; the body judge
(`AuthorizeBodies`) admits them in an administrator's definition and the stored body carries them as a marker the
rewriter expands only from a template (as `acl_guard`); a principal's own view (spec 169) refuses them. The text
inside is the administrator's, read by duckdb's parser where written (it must prepare); its `$n` are the values after
it - here the object's own arguments (`acl_arg(n)`) or the caller's row values (the scalar form).

### Case 2: a grant that calls in the user's context

```sql
ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE analyst AS USER;
ACL ADMIN GRANT FUNCTION read_json TABLE TO ROLE analyst AS USER;
ACL ADMIN GRANT COPY TO 's3://exports/analyst/' TO ROLE analyst AS USER;
```

A function grant `AS USER` (`function_grants.context = 'user'`, a category grant likewise; schema v30, `min_reader`
30 - an older build would admit it as an ordinary grant, wider than granted; `acl_grant_function[_category](role, x,
allowed, 'user')`; a deny takes no context) admits the call as today and marks the decision
(`FunctionDecision::user_context`, the model's `keys_user` / `categories_user`). The rewriter routes a table call
admitted so into `acl_user_call_routed('SELECT * FROM <key>($1, …, name := $k)', args…)` - the same call, its first
value a remote path - and a scalar into `acl_user_call_scalar('SELECT <key>($1, …)', args…)` (a plain scalar only: an
aggregate's FILTER / ORDER BY / DISTINCT is refused). A `FROM '<path>'` that names no virtual object is resolved as
duckdb's binder does (`Binder::BindWithReplacementScan`: the connection's replacement scans, then the database's; the
alias as the binder sets it) into the function call it stands for (`parquet_scan`, `read_csv_auto`, …), which the
function gate then judges like a written one - a routed call, a plain read, or a refusal naming the function (it was
refused as an unknown object). Roles differing (one AS USER, one not)
unite to AS USER: the user's context is never widened into the node's. A function without such a grant runs as today,
with the node's secrets.

The reader writes these values, so they are judged before they reach the call - at the bind of the table form, per
chunk in the scalar form, here and for the values passed into an administrator's call: an argument
holding a file struct with `file_size`, `etag`, `last_modified` or `validate_external_file_cache` - a STRUCT with a
`filename` field, duckdb's own test (`OpenFileInfo::FromValue`), inside a LIST or a VARIANT too - is refused (with it
the open sends no request, and the bytes another reader cached are served); under an AS USER grant a path must be
remote (`FileSystem::IsRemoteFile`, duckdb's own judgment) - a local path is the node's disk, which no user's secret
guards. The arguments of a table call are constants (a scalar subquery the rewriter moves out first).

- **COPY FROM** under a principal (refused today) becomes `INSERT INTO <t> SELECT * FROM <call of read_<format>(path,
  options)>`: the read in the user's context when its reader is granted AS USER; the insert through the ordinary path
  (`insert`, the grant's predicate - spec 024).
- **COPY TO** needs a `GRANT COPY TO '<prefix>'` (`role_copy_targets`): the target must start with a granted prefix.
  `AS USER` - a file target, not transactional: the client's query runs on a reading connection bound to the reader
  but not marked the user's context (its reads are the node's, as on the door's connection), and `COPY (SELECT * FROM
  acl_user_rows('<id>')) TO <target>` on the call's connection - marked - pulls its rows (no queue, the writer drives
  the reader's tasks); the node's secrets never write it. `acl_user_rows` is admitted only on a call's connection, for
  a channel its call opened; both connections are scopes, as above. Without `AS USER` - a transactional target
  (an attached database): the statement runs on the client's connection, in its transaction. A COPY with no granted
  prefix stays refused; `EXPORT DATABASE` stays refused.

### A Flight call's session lives as long as its stream (addendum, 2026-12-10)

Found on the platform demo once the IdP granted the nodes' delegation: a call read through the Flight door by a client
that keeps no cookie failed with `acl_user_call: the session is gone`. Such a client gets a session per call. Its
`DoGet` redeems the statement reserved at `GetFlightInfo` and names its own session to it (spec 066's addendum). The
call's execution scope is made as the rows are pulled, when the table function's state initializes. That is after the
`DoGet` handler returned, and the per-call session ended with the handler. Its secrets service's grant was revoked with
it, so even a handle kept from the bind would have read with nothing. Before the delegation worked, the call failed
earlier, at the bind's read of the file, and the gap did not show.

- A per-call session now ends with its call, or, when the call hands out a stream of its result, with the stream.
- `UnderSession` keeps the session's closing scope by handle while the call runs (`FlightDoorState::KeepTransient`).
  `StreamStatement` hands it to the stream's reader (`HoldTransient`, `AclResultReader::KeepSession`), and the reader
  releases it last, after its `End`.
- While kept, a pull touches the session like a durable one's. A session the operator killed, or one past its
  lifetime, ends its stream at the next pull.
- Test: the Flight e2e reads `c.who_calls()` (an `acl_user_call` in a definition) with the cookie-less client. It
  failed without this.

### A routed call keeps its named parameters (fix, 2026-12-11)

hugr-platform's load test (spec 020) found it: `read_parquet('s3://…', hive_partitioning = true)` granted AS USER
failed with `Invalid named parameter "hive_partitioning" for function acl_user_call_routed`. duckdb's parser leaves a
table function's named parameter an unnamed argument - `name = value` a comparison with an unqualified column on the
left, `name => value` the value's alias - and its binder reads it as a name. `RouteToUserCall` kept only the named
arguments named, so the comparison went to `acl_user_call_routed` as a value and its binder took the name for the
routed call's own. It now reads the three forms as duckdb's table function binder does: the name stays in the call's
text, the value goes alone. A scalar's `name = value` is a comparison: `RouteScalarToUserCall` is unchanged. Test
`acl_user_context_grants.test` (both forms reach "needs a session").

### The user's context in the contract (ACLC 4)

acl publishes the session on a statement's connection as today (spec 078) - the secrets service still sees who runs
it (its own calls, the owner of a secret a principal creates, its audit). duckdb-ext-common adds one field to what is
published, `AclSessionView::user_context` (contract version 4): true only for a statement on a call's connection.
The secrets service acting for sessions (tresor's `ACT_FOR_SESSIONS`) answers a lookup with delegation only where it
is true, and with the node's secrets on any other connection - a door's included, so DuckLake's data files and
everything else a session reads outside a call are the node's. Outside an acl node nothing is published and tresor
is what it is for any client. The order: duckdb-ext-common (ACLC 4) first, then acl and tresor re-pinned to it (and
acl-otel, the headers kept identical), tresor's rule in its own spec.

## Enforcement & security

- The user's context is opt-in by the administrator, per object or per grant; the default is the node's, as today.
- Nothing runs with the operator's rights on a call's connection: it is bound to the reader's session and every
  statement there is decided as the reader's. Arguments are values, never text (no injection; the rewriter adds no
  parameter to the client's statement - the call's are its own statement's); a principal cannot name
  `acl_user_call*` / `acl_user_rows`; a call's connection opens no other call (one level, no recursion).
- The metadata cache is off where the user's secrets resolve, so every open asks the server with them; in a
  principal's call (case 2) a file struct that would skip that request is refused, and a local path; an
  administrator's call (case 1) is the administrator's to write. duckdb's file cache stays on and shared: a read
  that passed the HEAD with the user's credentials may be served bytes another reader fetched - the user may read
  that object.
- Settings a call's connection reads are the node's GLOBAL ones (`s3_*` keys included, which httpfs falls back to
  without a secret): the call's connection sets them empty locally.
- A call's connection never outlives its call: a scope that interrupts, closes, unbinds and destroys it whatever
  ended the call; a session that ends interrupts its calls; no prepared statement holds one.
- No session, no user's context: under a gateway's prefix a call is refused, never run with the node's secrets.

## Testing

`test/cpp/test_acl_user_call.cpp` (from the research prototype): a recording secret storage (every lookup's session and
connection) and an httplib server serving one file to one token:

- a call's lookups are the user's, on the call's connection; the statement's other reads (an attached file, a reader
  without AS USER) the node's, on its own;
- a fake service reading the contract sees `user_context` false on the statement's connection (a session's door
  connection included) and true only on the call's;
- the connections come back to what they were (duckdb's connection manager) after a call that ended, a LIMIT, an
  error, an interrupt, a bind that threw, a prepared statement executed twice and dropped; a killed session interrupts
  its running call; `acl_sessions()` and the session counts do not see a call's connection;
- a call under `ACL ROLE` / `ACL TOKEN` refused;
- schema, streaming, projection / filter pushdown, order (`LIMIT … OFFSET`, `row_number()`), LIMIT closes without an
  error, interrupt as INTERRUPT (also before the first rows), the function's error type kept;
- the metadata cache on globally: the call still asks the server (a 401 for a reader without the token); a file
  struct with `file_size` / `etag` / `last_modified` / `validate_external_file_cache` among a call's values refused,
  and (AS USER) a local path;
- a call's text runs as the reader: a reader without the readers it calls is refused inside, an object of another
  catalog not held is not found; an administrator's definition cannot exceed the reader;
- one level: an object defined with a call read inside another call's text is refused; no second call connection is
  opened; (part 2) a reader's `read_*` under an AS USER grant inside a call is not routed again;
- COPY FROM / COPY TO: the target's lookups the user's, the source's the node's; a prefix not granted refused.

sqllogictest: the grant forms (`AS USER`, `GRANT COPY TO`), the never set, a principal's view refusing the call, the
rewrite of `read_*` / `FROM '<url>'` / COPY in `EXPLAIN`.

## Alternatives considered

- Pin a named secret per file in the call's arguments (variant A of design 084): depends on each function's argument
  forms.
- One flag per statement (the whole statement in the user's context): a statement reading a DuckLake table and a
  user's file at once needs both secrets.
- A marker on the executing thread around the function's callbacks: a file may be opened on another thread.
- acl publishing the session only on a call's connection (tresor unchanged): the service would lose the user on the
  door's connection - its own calls, a created secret's owner, its audit.
- Switching the metadata cache off for every statement under a session: the decision depends on the query.
- A sink of our own for COPY TO (a queue fed by the client's connection): keeps the client's transaction, but the
  queue's writer cannot BLOCK; kept for later if the transaction matters.
- LATERAL table calls (a path from a table row): duckdb's readers take constants; the scalar form is the per-row one.

## Follow-ups

- Upstream: duckdb's file cache and httpfs's metadata cache keyed by the path and a fingerprint of the request's
  credentials - then every reader's requests reach the service, and the file-struct refusal is no longer needed.
- DuckLake passing etag / last-modified with a data file's size: no HEAD per file per query.
- Strings through a call cost what duckdb's result stream costs (40M rows of (s, id): 443 ms against 74 for two
  numbers); a call returning many wide rows is slower than a direct read.
