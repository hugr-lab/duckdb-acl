# Deployment: one node

A node is a DuckDB instance with the acl extension loaded, a policy catalog, and one or both doors:

```sql
LOAD acl;
SELECT acl_use_db('store', 'acl', true);          -- the policy catalog
-- ... issuers, virtual catalog, roles, grants (see Management SQL) ...
SELECT acl_flight_serve('grpc://localhost:32700');            -- Arrow Flight SQL door
SELECT acl_flight_serve('grpc://0.0.0.0:32700', cert, key);   -- ... over TLS (spec 053)
SET GLOBAL acl_default_doors = 'flight,quack';                -- who names no doors: Flight alone by default
SELECT acl_quack_serve('quack:localhost:31700', server_token); -- quack door (cleartext; proxy-terminate TLS)
```

- The Flight door speaks the protocol ADBC and JDBC drivers use; TLS is native (`grpc+tls`,
  cert/key inline-PEM or read through duckdb's filesystem). The one-arg form deliberately binds
  cleartext-localhost only.
- The quack door is quack's own server compiled into acl (spec 063): `acl_quack_serve(uri,
  token[, cert, key][, mode])` binds the public address itself, terminates TLS natively, and answers
  `GET /.well-known/quack-auth` - the issuers the node trusts, live from the policy - so clients can
  discover where to authenticate from the door address alone (503 `draining` while the node drains).
  `mode := 'plain'` is a bare cleartext server for a TLS-terminating proxy upstream. Details:
  [serving.md](serving.md).
- Sessions: each held session is a duckdb connection; `acl_max_sessions` (default 1000) bounds them,
  `acl_session_idle_timeout` (default 900s) reaps abandoned ones, `acl_sessions()` /
  `acl_session_kill(id)` are the ops surface ([authentication](authentication.md#sessions-and-token-binding)).
- A ready-made demo node with seeded policy and tokens: `test/live/serve.sh [flight|quack|all]
  [--tls]` and the walk-through in `test/live/RUNBOOK.md` - a validation rig, not a deployment template.
- Before a node serves anyone, go through the security model's
  [hardening checklist](security.md#9-hardening-checklist): the deployment invariants and the settings to check.

## A node from one file

A node is a DuckDB CLI that reads one file and then waits (spec 199):

```sh
duckdb -init node.sql          # in memory; the file attaches what the node serves
```

```sql
-- node.sql
INSTALL acl FROM community;
LOAD acl;
ATTACH 'policy.duckdb' AS store;
SELECT acl_use_db('store', 'acl', true);
ATTACH 'warehouse.duckdb' AS phys;
SET GLOBAL acl_allow_anonymous_admin = true;
ACL ADMIN CREATE VIRTUAL CATALOG c;
ACL ADMIN CREATE VIRTUAL TABLE c.orders AS phys.main.orders;
ACL ADMIN CREATE ISSUER 'https://login.example.com/realm' AUDIENCES ('duckdb') ROLE CLAIM 'roles';
SET GLOBAL acl_allow_anonymous_admin = false;
SELECT acl_flight_serve('grpc+tls://0.0.0.0:31337', '/certs/tls.crt', '/certs/tls.key');
PRAGMA acl_wait_term;                                 -- until SIGTERM or Ctrl-C
SELECT acl_drain();                                   -- then whatever the file says: seat no one new,
SELECT acl_flight_stop('grpc+tls://0.0.0.0:31337');   -- end the sessions, release the port
```

- **Each `ACL …` statement is a line of its own.** The CLI sends a line's statements together, and a prefix covers one
  statement, the last of its text (spec 200): `ACL ADMIN a; b; c` on one line is refused whole - write `ACL ADMIN a;`,
  `ACL ADMIN b;`, `ACL ADMIN c;` on lines of their own.
- **`PRAGMA acl_wait_term`** blocks until the process gets SIGTERM (it answers `sigterm`) or Ctrl-C (it ends as an
  interrupted statement). It does nothing else; the lines after it run, and the CLI exits. A door still serving then
  stops at exit (spec 084). The SIGTERM handler is the wait's alone - outside it SIGTERM terminates as before - and one
  statement waits at a time. On Windows the console's Ctrl-C and Ctrl-Break end it (`console`).
- **Start in memory and attach.** The wait holds the transaction DuckDB opens for it, and only on the default
  database. With the databases attached, their commits checkpoint and their old row versions are cleaned up as
  always. A file as the default database (`duckdb node.duckdb -init node.sql`) is held: there a commit that updated
  or deleted does not checkpoint by itself until the wait ends.
- **In a container** the CLI's input is closed: without the wait it would read the end of its input after the file
  and exit. With it, the pod's SIGTERM ends the wait, the file's last lines drain and stop, and the process exits
  inside the grace period - or is killed at its end, which loses nothing committed (the WAL replays).
- A build from a GitHub release instead of community-extensions is unsigned: `duckdb -unsigned -init node.sql`, and
  `LOAD '/path/to/acl.<version>.<platform>.duckdb_extension'` in place of the first two lines.

## Several nodes behind a front

**The fleet** (many nodes behind a front that routes, reconciles configuration, and can terminate
authentication) is a separate product; nodes are identical either way, which is the point.

What a front must keep:

- **A session stays on one node while that node serves it.** Its connection, its transaction, its temp
  tables and its Flight tickets live on the node that opened it. When the node goes away, the session
  moves ([below](#a-session-moves-to-another-node)).
  - `GetFlightInfo` and its `DoGet` must reach the **same node**. A front that spreads one session
    over nodes breaks the ticket (`acl: unknown or already fetched ticket`).
  - A quack client opens several HTTP connections per logical connection, one per FETCH in flight,
    and all of them must reach the same node.
- **The node names its sessions** when `acl_node_label` is set. A front then routes by the name alone
  and keeps no table of sessions.
  - Both doors send the cookie `acl_node=<label>` to a client that does not carry it yet. A front
    routes every call carrying it to that node. The Flight session cookie, `acl_flight_session_id`,
    is unchanged.
  - The quack connection id the node mints starts with `<label>.`. Every request carries it in the
    message header at the start of its body. A quack client that keeps cookies per connection
    (duckdb/duckdb-quack#297) also sends the `acl_node` cookie and `X-Quack-Connection-Id`.
  - A Flight ticket and a prepared statement's handle start with `<label>.` too, so a front routes a
    client that keeps no cookies (ADBC's default) by them. Behind an L4 balancer such a client is kept on
    one node by its connection.
  - The label is a DNS label (`[a-z0-9-]`, at most 63 characters), GLOBAL only, set in the bootstrap
    before the doors serve, for example the pod's name. The load report shows it as `"label"`.
  - It is a routing hint and never an authority. A client that rewrites it only reaches another node,
    which verifies its token like any other and refuses a principal of another resource group.
- **DML is safest over `DoPut`.** It is one RPC, so there is no window between two calls. `JDBC
  executeUpdate`, prepared DML (announced as an update), `executemany` and `adbc_ingest` all take it.
- **A retried write may double** (spec 111). DML sent through the query path runs at `GetFlightInfo`.
  If the node dies, or the answer is lost, before the `DoGet`, the write may already be committed
  while the client sees an error.
  - Any DML RPC whose answer is lost after the commit is in the same position, `DoPut` included.
  - Writes a client may retry must be idempotent (MERGE, a key) or held in the client's own
    transaction (`BeginTransaction`), which the node rolls back with the session.
- **Draining** (`acl_drain()`) keeps established sessions, unfetched tickets included, until they end
  or their idle timeout passes. The orchestrator owns the deadline.

### A session moves to another node

A session can move to another node (spec 135) when its node goes away (a roll, a drain, a scale-down) or its
session died there. The Flight door sets a third cookie, `acl_session_state`, holding the session's `USE` and the
client-local settings the client `SET` (`TimeZone`, `Calendar`, `acl_metadata_max_rows`, the trace and lineage
context), a tag of its principal, and whether something cannot move: an open transaction, a temp table, the view-as
mode. The cookie is the client's own context, not a credential: it is unsigned on purpose, because it grants nothing.

- On a node that does not know the session, its context is restored before the call runs. Each item
  is judged again as if the client sent it now, so a `USE` of a catalog the principal no longer holds is
  refused, and a setting goes through the same allowlist and validators as a `SET`. A long-lived read-only
  connection simply carries on.
- The decoder admits only the client-local settings (spec 068's eight), each once, within 4 KiB: anything else is
  refused, never read partly.
- Anything not carried refuses the call once and names all of it: `acl: the session moved to another
  node and lost its temp tables; the statement did not run, the connection works on`. The next call
  works on the new session, with whatever context did carry. Dropping a pin loses only the client's own transaction
  or temp tables.
- A lost transaction stays aborted on the new node until the client's `ROLLBACK` (or `EndTransaction`). The
  catalog records its DDL wrote stay in the policy store until the old node ends that session and takes
  them back (spec 154) - a created record then goes, but a dropped one usually stays dropped: other
  writes reached the store meanwhile.
  Every statement in between is refused (`… ROLLBACK to go on`), the catalog RPCs that run SQL on the
  connection fail too, and a `COMMIT` is answered `… nothing of it was committed`. No part of it runs in
  autocommit. A cookie the node cannot read is treated the same way.
- A session that was in the view-as mode is not seated afresh, unless the call declares the mode
  (`x-acl-view-as`).
- Another principal's token with the cookie carries nothing of it (a pin it states still refuses once).
- A session that carries a full lineage context and a USE can pass the cookie's 1 KiB; its moves then
  refuse once, honestly.
- The move verifies the token again, as any new session does: a connection that has lived for months
  must present a valid token.
- A front needs nothing for this. It routes by the label, and a label that is gone goes to any node of
  the group.
- quack authenticates only at CONNECT, so a connection never moves by itself. A node that does not
  know a connection id answers `acl: this connection is not known on this node - connect again`.
