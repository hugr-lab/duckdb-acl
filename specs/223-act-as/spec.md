# Spec 223: a service's pool runs a statement as its user

- **Status**: draft
- **Date**: 2026-12-19
- **Author**: hugr lab (the owner's request of 2026-12-18; decisions below)
- **Related**: duckdb-ext-common spec 023 (`Principal::actor`, ACLA 5 / ACLC 5, TRSA 2); tresor spec 061 (delegation for
  a pool's user, nothing kept between statements); spec 040 (sessions), 047 (reservations), 050 (a Flight session is a
  connection), 068 (settings only on a session of the client's own), 078 (session observers), 085 / 096 (resource
  groups), 120.3 (view-as and its per-call declaration), 207 / 212 (calls in the user's context); hugr-platform's MCP
  service (its own spec, later)

## Summary

A service connected to the platform - an MCP server for agents first, a GraphQL interface later - keeps a pool of
Flight connections of its own and runs its users' statements over them. A call says whose statement it is:
`x-acl-act-as: <the user's token>`. The node verifies the token as a door does and decides the statement as the
user's - the user's grants, RLS, masks, claims, function gate, catalog listings, lineage, and calls in the user's
context with tresor's delegation - and runs it on the pool's connection, in the pool's resource group. It is a
statement, not a session: USE, SET, temp tables and transactions stay the pool session's. The pool's role holds the
right to act for named roles (`ALTER ROLE pool SET ACT FOR ROLES (…)`); the audit names both the user and the pool.

## Problem

On the platform the nodes are closed: a service reaches them through the front, as a client of a door, and the door
binds the connection to the service's own principal (spec 200). Nothing on such a connection can run as somebody else:
the prefixes (`ACL TOKEN`, `ACL SESSION`) are an operator connection's and refused on a bound one, and view-as (spec
120.3) shows only metadata. So a service has two choices today, both wrong for an agent platform:
- run its users' statements under its own principal - the users' rights are lost, and the service holds the union of
  everything its users may read;
- open a connection per user with that user's token - a TLS channel, a handshake and a session per agent session, and
  each user's session placed by the user's own groups, not the service's.

The owner (2026-12-18): impersonation for a pool a service holds; the catalog's visibility and every right are the end
user's; the resource group is the pool owner's role's; the right to act is granted for specific roles; delegation and
the user's context work as the end user's; Go and Python clients manage the pool.

## Decisions (the owner, 2026-12-19)

1. The user is proven by a token the node verifies (an IdP's JWT, or a native user's ticket) - never by a role or a
   login the service asserts. Claims (RLS) come from the token, and tresor exchanges it for delegation.
2. Under it the user holds **all** of its rights, writes included: the pool is only a channel. What a service lets an
   agent do (read-only tools) is the service's choice.
3. Delegation and the user's context work from the first version (tresor spec 061 keeps nothing of the user's between
   statements).
4. **A statement, not a session**: «use работает только в сессии (соединении пула), а имперсонализация - это скорее
   выполнить запрос от пользователя». No session state of the user's.
5. Native users are no special case (their ticket is a token the node already accepts) and no priority.
6. The resource group is the pool's.

## Design

### The right

```sql
ALTER ROLE <pool role> SET ACT FOR ROLES (<role>, …)
ALTER ROLE <pool role> DROP ACT FOR
```

- Stored as rows `role_act_for(role, target)` - schema v34, **min_reader 34**: a build that does not know the right
  must not serve a catalog where a role holds it (it would run an acting call as the pool's own principal).
- The `policy` bundle's alone (`PolicyBundleOnly`, like session scripts and view-as: running statements as others is
  the node's power). A target role that holds administration is refused where written and never taken at use
  (`AuthorizeRoleTargets`' rule).
- Read by `platform.roles` (`act_for`); a change is a `role` policy change (spec 220) of the pool role.

### A call

A Flight call on the pool's session carries `x-acl-act-as: <token>`. The door, after the pool's own session is found
and judged as today (`UnderSession`):
1. verifies the token exactly as it verifies a bearer (issuers, clients, mappings, `aud`, `exp`; a native ticket by
   spec 192) - on every call, so an expired token is refused and the pool refreshes it;
2. cuts the user's roles to those the pool's roles may act for (the union of their `ACT FOR` sets); none left, or a
   kept role holding administration - refused (`act_as`, Flight `PERMISSION_DENIED`; the reason names no role the
   user holds);
3. takes the **user's record** of the pool session (below), opening it at the user's first call;
4. decides the call's statement with the user's principal (`principal.actor` = the pool's) on the pool session's
   connection, under its `exec` lock - as a gateway's per-statement prefix is decided (`session_connection` false).

Every call: GetFlightInfo and its DoGet, a prepared statement's create / execute / close (a reservation is redeemable
only by the principal fingerprint that made it, spec 047 - so only by a call acting for the same user), the catalog
RPCs (the user's catalog), DoPut ingest (the user's `ingest`).

Refused under the header:
- on a per-call session (no cookie): the user's record would open and close with each call;
- with `x-acl-view-as` or `x-acl-statement-mode: native`: one mode per call;
- inside the pool session's open transaction: one transaction, one principal;
- session state: `USE`, `SET` / `RESET`, `CREATE TEMP` and a temp ingest, `BEGIN` / `COMMIT` / `ROLLBACK`
  (Flight's BeginTransaction / EndTransaction), `SET SESSION TRACE`, `SET SESSION VIEW AS` - each is the pool
  session's, and the user has none;
- the quack door refuses a request carrying the header: its client sends one header set per connection.

An acting statement reads no temp table: the door does not set the temp-catalog seam for it (a bare name never finds
the pool's temps), and the pool session's `USE` does not apply - the user's names resolve as the user's (its MAIN
catalog), as under a gateway's prefix.

### The user's record (an acting session)

Not a session of the user's - no connection, no state - but the store needs one thing that lives longer than a
statement: the tresor delegation grant (made from the user's token, revoked when it ends) and the session a user call
binds its connection to (spec 207). So the pool session keeps, per user, a record in the store's session map
(`PolicyStore::Session`):
- keyed by (issuer, subject) within the pool session; a call whose principal differs (roles or claims changed) opens
  a new record first and ends the old - the door's swap rule;
- `principal` = the user's (cut roles), `principal.actor` = the pool's (ext-common spec 023), `acting_for` = the pool
  session; door `act-as`;
- **no placement** - the statement runs where the pool's session runs, with the pool session's limits; no session
  scripts (the pool's connection is scripted as the pool's session);
- opened through `SessionOpenBody`, so the observers hear it with the user's token (tresor exchanges it and
  delegates, tresor spec 061); counted against `acl_max_sessions` and the pool group's `max_sessions`;
- ends with the pool session (close, idle, kill, the door's stop), idle (`acl_session_idle_timeout`), on a swap, on
  `acl_session_kill(<its ops id>)`, on `SessionKillPrincipal` (a native user's new password or drop) - each end a
  `SessionClosed`: tresor revokes the grant, spec 207's calls are interrupted.

A draining node (spec 066) opens no user record - the call is refused `UNAVAILABLE` "draining" and the client takes
another pool connection.

For an acting statement the connection publishes the user's record (`AclConnection`, ACLC 5: the principal with its
actor), so what the statement does is the user's - a user call (`acl_user_call` binds its own connection to the
record and is the user's context; tresor delegates there, specs 056 / 061), lineage, the audit.

### What runs as the user

The rewriter (grants, RLS, masks, claims, computed columns, function gate, never set), the listings (spec 025 / 046 /
098 / 115 - the MCP service's lazy introspection), `DESCRIBE`, `EXPLAIN` (`explain`), writes and ingest (the user's
grants, decision 2), lineage (the user; the call's `x-openlineage-*` headers), user-context calls with delegation.

What stays the pool's: the connection and its settings (the pool session's scripts and its allowlisted SETs), the
resource group and limits, USE, temps, transactions, the trace mode. A client trace (spec 222) is a session's, so an
acting statement is not traced by it; the audit records it.

### Audit

- Every event of an acting statement and of a user record carries `principal.actor` (ACLA 5); the record's open
  event says `acting`.
- Refusals: reason code `act_as` (no right, no role left, an administering role, a per-call session, a mode combined,
  session state, a pool transaction, the quack door) - one event naming the pool's principal and the user's subject,
  never the token.
- `acl_sessions()` / `platform.sessions` list user records with `actor_session` (the pool's ops id); gauges
  `acl.sessions.acting{door}`, counter `acl.act_as.refused{reason}`.

### The clients

The Go and Python clients (acl-clients, their own spec): ADBC Flight SQL with the pool's token (client credentials /
workload identity, refreshed), the cookie middleware on, and `act_as(token)` setting
`adbc.flight.sql.rpc.call_header.x-acl-act-as` on each statement (ADBC sets call headers per database, connection or
statement). Every RPC of a statement must carry it - GetFlightInfo and its DoGet, a prepared statement's calls (the
e2e checks that both ADBC drivers send a statement's headers on its DoGet). The pool's connections are
interchangeable: nothing of a user lives on one.

## Enforcement & security

- **Proof**: the user's token, verified by the node - the service asserts nothing. A service that holds a token could
  connect as the user anyway; the right only lets it do so over its pool, for the roles named, in its group.
- **Least privilege**: the user's roles are cut to the pool's `ACT FOR` set; administration never crosses.
- **Fails closed**: no header - the pool's own principal (a role with no data grants, normally); a header the node
  cannot use - refused, never the pool's rights in its place; an older build cannot serve the catalog (min_reader 34).
- **Per call, never a SET**: a pooled connection is handed to anyone - a mode set once would run the next borrower's
  statement as the previous user (the 120.3 addendum's lesson).
- **The shared connection**: an acting statement changes nothing on it (session state refused, spec 068's rule for a
  shared connection) and reads nothing of it but the settings (no temps, no USE); a policy body that reads session
  variables (`getvariable('acl_session_subject')`) sees the pool's - RLS reads claims, which are the user's.
- **No nesting**: one `x-acl-act-as` per call (different values refused); a user record is never a pool.
- **No secret on an event**: the token is never logged, stored or put in a state cookie.
- **Caches**: acl's are keyed by role set and version - the same as for the user's own session; tresor keeps nothing
  of a user record between statements (its spec 061); duckdb's http metadata cache stays off on a user call's
  connection (spec 207).

## Testing

- sqllogictest `acl_act_for.test`: the grammar, the writer (policy bundle only; an administering target refused; an
  unknown role refused), `platform.roles.act_for`, the policy change of the role.
- C++ `test_acl_act_as.cpp` (the Flight door in process, as `test_acl_view_as.cpp`):
  - with `x-acl-act-as` the user's slice (RLS by claim) and the user's catalog listings; without it the pool's (none);
  - roles cut to `ACT FOR`; none left - refused; an administering role - refused;
  - two users alternating on one pool connection; a write under the user's grant; ingest;
  - a prepared statement / ticket redeemed by another user's call or without the header - refused;
  - USE, SET, temp, transactions, trace under the header - refused; a pool temp table is not read by a bare name;
    the pool's USE does not apply; inside a pool transaction - refused;
  - the record: opened at the first call, the open notice with the actor and the user's token, a user call bound to
    it, a swap when the roles change, idle, ended with the pool session, `acl_session_kill`;
  - placement: a user whose roles hold no group of the node is served under the pool;
  - with view-as / native, on a per-call session, an expired token - refused;
  - audit: `actor` on the events, `act_as` refusals, the gauges.
- e2e `test/e2e/flight/run.sh`: an ADBC (Python) pool acting for two users at once; both drivers' DoGet carry the
  header.
- quack: a request with the header refused.

## Alternatives considered

- **A session of the user's per pool session** (this spec's first draft): USE, temps, transactions, scripts and a
  connection per user - state a pool's user does not need (decision 4), and more to keep: a move's pins, a second
  connection per user.
- **No record, delegation per statement**: an IdP exchange, a grant and its revocation for every statement with a
  user call; and spec 207's binding needs a session to bind to.
- **The service asserts a role or a login** (`ACT AS ROLE r`): no claims (RLS by claim breaks, or the service writes
  them - spec 200's lesson), no token for tresor to exchange, and a compromised service acts for anyone in its set
  with no user present.
- **A session mode set once** (`SET SESSION ACT AS …`): a pool's connection is reused; a forgotten reset runs the
  next statement as the previous user.
- **`ACT FOR` naming clients** (only tokens issued to the service): a service holding a user's token can connect as
  that user anyway; the roles set is the limit that matters.

## Rollout and estimate

| Step | Repository | Work | Estimate |
| --- | --- | --- | --- |
| 1 | duckdb-ext-common | spec 023: `Principal::actor`, ACLA 5 / ACLC 5, TRSA 2, tag v0.20.0 | 0.5 day |
| 2 | duckdb-acl | this spec: the right (schema 34), the header in the Flight door, the user records, the refusals, audit, listings, tests, the docs page | 3 days |
| 3 | tresor | spec 061: delegation for a user record, nothing kept between statements, the actor in its audit; re-pin | 1–2 days |
| 4 | acl-otel | re-pin; the actor's attributes | 0.5 day |
| 5 | hugr-node | re-pin all three; e2e; a release | 1 day |
| 6 | acl-clients | Go and Python pool clients (their spec) | 2 days |
| 7 | hugr-platform | the MCP service (OAuth per MCP auth, the token exchange, the tools, its chart, Keycloak, a demo check) - its spec | 4–6 days |

Steps 1–5 (the node side) are about 6–7 working days with CI and reviews; steps 6–7 about 6–8 more. Steps 1–5 can ship
without 6–7: a service can act for users with ADBC alone.

## Follow-ups

- The MCP service and the GraphQL interface: hugr-platform specs.
- The console: show and edit `ACT FOR` on a role (SQL is enough for the first version).
- A client trace of a pool's acting statements, if the users want to see what an agent ran (the audit has it).
