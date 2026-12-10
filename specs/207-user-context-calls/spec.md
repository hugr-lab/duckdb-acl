# Spec 207: calls in the user's context

- **Status**: draft
- **Date**: 2026-12-10
- **Author**: duckdb-acl (research: design/084-user-secret-calls)

## Summary

A principal's statement reads with the node's secrets. Some reads must use the user's own: a remote file the user
may read and the node may not, a service that must see which user asked. A secrets service that acts for sessions
(tresor's delegation) gives a session's lookups the user's secrets, but only for what runs where acl publishes the
session. This spec makes that place explicit and narrow: a **call in the user's context** runs on a connection of its
own, the session published there and nowhere else, and returns its rows to the statement that made it. Two ways lead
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

- **Its connection.** Made at the call's bind, kept by its bind data for the call's life: the bind (a reader lists and
  opens its files) and the execution run there. It is **bound to the reader's session** the way a door binds the
  connection it serves (spec 200, `BindSession`), marked a call's connection (`AclBinding`, set by acl's code only - no
  statement, door or gateway sets it): whatever runs there acl decides as the reader's own statement - the reader's
  function gate, the reader's virtual names, never the operator's rights. The binding publishes the session (tresor
  delegates there) with the statement's trace; `enable_http_metadata_cache` is set off there (`SET SESSION`, before
  anything runs: a connection's settings take no lock, so they are never changed while a query runs). acl publishes
  the session on no other connection of a statement (below).
- **One level.** On a call's connection an `AS USER` grant admits as a plain grant (the call is already in the
  user's context: a reader's `read_*` there is not routed again), and an `acl_user_call*` reached there (a virtual
  view defined with one, read inside another's text) expands in place as a subquery: a call's connection never
  opens another, so a call cannot recurse; opening one from a call's connection is an internal error.
- **What runs there** is never the client's text: an administrator's call text (case 1) or the call the rewriter
  built from the principal's (case 2), its arguments as values (prepared parameters), wrapped as `SELECT <columns>
  FROM (<call>) WHERE <pushed predicates>`. The arguments are evaluated by the caller's binder.
- **Table form** (`acl_user_call`): the result's names and types from the prepare; projection and the comparisons of a
  column with a constant pushed into the built statement (the caller keeps applying its filters); rows streamed by one
  pump that participates in the call's execution as duckdb's own consumer does (`ExecuteTask`, `WaitForTask` when
  BLOCKED) and queues chunks, the caller's threads taking them in parallel and parking while the queue is empty (an
  async task / a taskless BLOCKED - their workers are the call's workers); each chunk a batch index, so duckdb's
  order-preserving operators keep the call's order.
- **Scalar form** (`acl_user_call_scalar`): volatile (never folded on the caller's connection), one execution per
  input chunk - `SELECT <expr>(p1, …) FROM (SELECT unnest($1) AS p1, …)` with the chunk's argument columns as lists -
  the order of rows kept; its type from the prepare with the arguments' types. Its arguments come from rows: the
  per-row (LATERAL) form.
- **Ending.** A LIMIT closes the call (its stream closed, its statement rolled back, no error); the caller's interrupt
  is carried to the call's connection until its first rows (a bind, a first open may take long) and seen between
  chunks after; an error of the call is raised as the function raised it (`ErrorData::Throw`, its type kept), an
  interrupt of the caller as an INTERRUPT.
- **Audit.** The call's statement is acl's own work for the principal's statement: it carries the statement's trace
  (spec 204), and the decision event of the statement names the call (the function and its capability, never a path
  or an argument value).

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
`etag`, `last_modified` or `validate_external_file_cache` among them is refused (below). `acl_user_call` /
`acl_user_call_scalar` are in the never set for a principal's own text; the body judge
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

A function grant `AS USER` (`role_function_grants.context = 'user'`, a category grant likewise; schema step) admits
the call as today and marks it: the rewriter replaces the principal's `read_*(…)` - and `FROM '<url>'`, which it
resolves as duckdb's binder does (`Binder::BindWithReplacementScan`: the connection's replacement scans, then the
database's; the alias as the binder sets it) - with the table form of the call. Roles differing (one AS USER, one not)
unite to AS USER: the user's context is never widened into the node's. A function without such a grant runs as today,
with the node's secrets.

The principal writes these arguments, so they are judged before the call runs (here, and for the values passed into an
administrator's call): an argument
holding a file struct with `file_size`, `etag`, `last_modified` or `validate_external_file_cache` - a STRUCT with a
`filename` field, duckdb's own test (`OpenFileInfo::FromValue`), inside a LIST or a VARIANT too - is refused (with it
the open sends no request, and the bytes another reader cached are served); a path must be remote (a URL scheme a
secret type serves) - a local path is the node's disk, which no user's secret guards. The arguments are constants (a
scalar subquery the rewriter moves out first).

- **COPY FROM** under a principal (refused today) becomes `INSERT INTO <t> SELECT * FROM <call of read_<format>(path,
  options)>`: the read in the user's context when its reader is granted AS USER; the insert through the ordinary path
  (`insert`, the grant's predicate - spec 024).
- **COPY TO** needs a `GRANT COPY TO '<prefix>'` (`role_copy_targets`): the target must start with a granted prefix.
  `AS USER` - a file target, not transactional: the client's query runs on a reading connection under the principal's
  policy, `COPY (SELECT * FROM acl_user_rows('<id>')) TO <target>` on the call's connection pulls its rows (no queue,
  the writer drives the reader's tasks); the node's secrets never write it. Without `AS USER` - a transactional target
  (an attached database): the statement runs on the client's connection, in its transaction. A COPY with no granted
  prefix stays refused; `EXPORT DATABASE` stays refused.

### Where the session is published

`AclProfileState::QueryBegin` publishes the statement's trace on its connection as today, the session only for the
statements that act on the secrets service as the user (`ACL CREATE / DROP SECRET`, `ACL GRANT / REVOKE SECRET`, spec
082 - the service records the user as the owner). Every other statement's lookups are the node's: a session is
published for a lookup only on a call's connection. tresor is unchanged - "a session published, so delegate" - and
works as before for clients outside an acl node.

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

## Testing

`test/cpp/test_acl_user_call.cpp` (from the research prototype): a recording secret storage (every lookup's session and
connection) and an httplib server serving one file to one token:

- a call's lookups are the user's, on the call's connection; the statement's other reads (an attached file, a reader
  without AS USER) the node's, on its own;
- a DuckLake-like read under a session resolves as the node (no session published on the statement's connection);
- schema, streaming, projection / filter pushdown, order (`LIMIT … OFFSET`, `row_number()`), LIMIT closes without an
  error, interrupt as INTERRUPT (also before the first rows), the function's error type kept;
- the metadata cache on globally: the call still asks the server (a 401 for a reader without the token); a file
  struct with `file_size` / `etag` / `last_modified` / `validate_external_file_cache` among a call's values refused,
  and (AS USER) a local path;
- a call's text runs as the reader: a reader without the readers it calls is refused inside, an object of another
  catalog not held is not found; an administrator's definition cannot exceed the reader;
- one level: a reader's `read_*` under an AS USER grant inside a call is not routed again; a view defined with
  `acl_user_call` read inside another call expands in place; no second call connection is opened;
- COPY FROM / COPY TO: the target's lookups the user's, the source's the node's; a prefix not granted refused.

sqllogictest: the grant forms (`AS USER`, `GRANT COPY TO`), the never set, a principal's view refusing the call, the
rewrite of `read_*` / `FROM '<url>'` / COPY in `EXPLAIN`.

## Alternatives considered

- Pin a named secret per file in the call's arguments (variant A of design 084): depends on each function's argument
  forms.
- One flag per statement (the whole statement in the user's context): a statement reading a DuckLake table and a
  user's file at once needs both secrets.
- A marker on the executing thread around the function's callbacks: a file may be opened on another thread.
- tresor deciding by a new contract field (ACLC 4): tresor is universal; acl decides where the session is published.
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
