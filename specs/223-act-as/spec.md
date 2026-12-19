# Spec 223: a service's pool acts for its users

- **Status**: draft
- **Date**: 2026-12-19
- **Author**: hugr lab (the owner's request of 2026-12-18; decisions below)
- **Related**: duckdb-ext-common spec 023 (`Principal::actor`, ACLA 5 / ACLC 5); tresor spec 061 (an acting session's
  delegation, no caches); spec 040 (sessions), 050 (a Flight session is a connection), 085 / 096 (resource groups and
  placement), 120.3 (view-as and its per-call declaration), 135 (a session moves), 181 / 212 (scripts), 207 (calls in
  the user's context); hugr-platform's MCP service (its own spec, later)

## Summary

A service connected to the platform - an MCP server for agents first, a GraphQL interface later - keeps a pool of
Flight connections of its own and runs its users' statements over them. Each call says whose it is:
`x-acl-act-as: <the user's token>`. The node verifies the token as any door does and runs the call in a session of
that user's, which the pool's session opens and holds: the user's grants, RLS, masks, claims, function gate, catalog
listings, trace, lineage, session scripts and user-context calls with delegation - everything as if the user had
connected, on the node and in the resource group of the pool's session. The pool's role holds the right to act for
named roles (`ALTER ROLE pool SET ACT FOR ROLES (…)`); the audit names both the user and the pool.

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
3. Delegation and the user's context work from the first version (tresor spec 061 makes them safe for a session a pool
   holds: nothing cached).
4. Native users are no special case (their ticket is a token the node already accepts) and no priority.
5. The resource group is the pool's.

## Design

### The right

```sql
ALTER ROLE <pool role> SET ACT FOR ROLES (<role>, …)
ALTER ROLE <pool role> DROP ACT FOR
```

- Stored as rows `role_act_for(role, target)` - schema v34, **min_reader 34**: a build that does not know the right
  must not serve a catalog where a role holds it (it would run an acting call as the pool's own principal).
- The `policy` bundle's alone (`PolicyBundleOnly`, like session scripts and view-as: the right to open sessions for
  others is the node's power). A target role that holds administration is refused where written and never taken at
  use (`AuthorizeRoleTargets`' rule).
- Read by `platform.roles` (`act_for`), and a change is a `role` policy change (spec 220) of the pool role.

### A call

A Flight call on the pool's **durable** session (the cookie; a per-call session refuses the header - its sub-session
would open and close with every call) carries `x-acl-act-as: <token>`. The door (`UnderSession`, after the pool's own
session is found and judged as today):
1. verifies the token exactly as `SessionFor` verifies a bearer (issuers, clients, mappings, `aud`, `exp`; a native
   ticket by spec 192) - every call, so an expired token is refused and the pool refreshes it;
2. takes the user's roles that the pool's roles may act for (the union of their `ACT FOR` sets) and drops the rest;
   none left, or a kept role holding administration - refused (`act_as`, Flight `PERMISSION_DENIED`, the reason
   names no role the user holds);
3. finds the pool session's **acting session** for that user - keyed by (issuer, subject) within the pool session:
   - none: opens one (below);
   - one with the same principal (`PrincipalFingerprint`): it;
   - one with another (the roles or claims changed): opens the new one first, then closes the old - the door's swap
     rule;
4. runs the call's body under the acting session's handle - its connection, its `exec` lock, its transaction (spec
   055), its temp tables, its prepared statements and tickets.

`x-acl-act-as` with `x-acl-view-as` or `x-acl-statement-mode: native` is refused: one mode per call. The quack door
refuses a request carrying the header (`act-as is the Flight door's`): its client sends one header set per
connection, and a pool needs per-call identity.

### The acting session

A real session of the user's in the store's map (`PolicyStore::Session`), opened by `SessionOpenBody` with:
- `principal.actor` = the pool session's principal (subject, issuer, client, roles, ops id) - ext-common spec 023;
- **no placement**: it runs where the pool's session runs, in the pool's group, with the pool session's
  `ResourceLimits`; its `max_sessions` charged to that group (spec 085), beside `acl_max_sessions`;
- its session scripts as any session's (spec 181): the group's (the pool's node), the user's roles', the grants'
  (role, that group);
- the observers notified with the user's token (spec 078) - tresor exchanges it and delegates (tresor spec 061);
- its own audit level and profile level by the `SessionPolicy`, as any session's;
- `acting_for = <pool session handle>` on the record; the pool's record keeps its acting sessions.

It ends:
- with the pool session (close, idle, kill, drain's end, the door's stop) - each acting session first;
- idle (`acl_session_idle_timeout`), as any session;
- on a swap (above), on `acl_session_kill(<its ops id>)`, on `SessionKillPrincipal` (a native user's new password or
  drop).

Every end is a `SessionClosed`, so the observers hear it (tresor revokes the grant) and spec 207's calls of the session
are interrupted.

A draining node (spec 066) opens no acting session - the call is refused `UNAVAILABLE` "draining", as a new session
is, and the client takes another pool connection; the acting sessions already open keep working until their pool
session ends.

### What runs as the user

Everything the session decides, because it is the user's session: the rewriter (grants, RLS, masks, claims, computed
columns, function gate, never set), the listings (spec 025 / 046 / 098 / 115 - the MCP service's lazy introspection),
`DESCRIBE`, `USE`, `SET` of the allowlist (spec 068), temp tables (`temp`), `EXPLAIN` (`explain`), `SET SESSION TRACE`
(`trace`) and `platform.traces` (the user's `<iss>|<sub>`), lineage (the user, the session's job / parent), ingest
(`ingest`), user-context calls (`acl_user_call` binds its connection to the acting session; tresor delegates there,
ACLC 4's `user_context`). Writes are the user's grants' (decision 2).

### What the pool sees

- The pool's own statements (no header) run as the pool's principal - normally a role with no data grants.
- `acl_sessions()` / `platform.sessions` list acting sessions with `actor_session` (the pool's ops id); the pool's
  principal does not see its users' sessions unless it may see sessions (OBSERVE).
- spec 135: the state an acting call answers (`acl_session_state`) is the pool session's, never the acting
  session's - a user's USE or SETs never reach the pool's cookie jar. An acting session holding a transaction or a
  temp table pins the pool session (`pinned` gains `acting`), so a move refuses once. Otherwise a moved pool session
  opens its acting sessions again on the next node, at each user's next call.

### Audit

- Every event of an acting session carries `principal.actor` (ACLA 5); the session's open event says `acting`.
- Refusals: reason code `act_as` (no right, no role left, an administering role, a per-call session, a mode combined,
  the quack door) - one event, the pool's principal and the user's subject named, never the token.
- Counters `acl.sessions.acting{door}` (gauge: live acting sessions), `acl.act_as.refused{reason}`.

### The clients

The Go and Python clients (acl-clients, their own spec): ADBC Flight SQL with the pool's token (client credentials /
workload identity, refreshed), the cookie middleware on, and `act_as(token)` setting
`adbc.flight.sql.rpc.call_header.x-acl-act-as` on each statement (ADBC sets call headers per database, connection or
statement). Every RPC of a statement must carry it - GetFlightInfo and its DoGet, a prepared statement's calls,
BeginTransaction / EndTransaction (the e2e checks that both ADBC drivers send a statement's headers on its DoGet). A
user's state lives on one pool connection (its acting session is that connection's session's), so a client that needs
state keeps a user on one connection (affinity by subject).

## Enforcement & security

- **Proof**: the user's token, verified by the node - the service asserts nothing. A service that holds a token could
  connect as the user anyway; the right only lets it do so over its pool, for the roles named, in its group.
- **Least privilege**: the user's roles are cut to the pool's `ACT FOR` set; administration never crosses.
- **Fails closed**: no header - the pool's own principal (which holds nothing); a header the node cannot use -
  refused, never the pool's rights in its place; an older build cannot serve the catalog (min_reader 34).
- **Per call, never a SET**: a pooled connection is handed to anyone - a session mode set once would run the next
  borrower's statement as the previous user (the 120.3 addendum's lesson).
- **Handles**: a reservation (spec 047) is redeemable only by the principal fingerprint that made it - an acting
  session's ticket or prepared statement, only by a call acting as the same user on the same pool session.
- **No nesting**: an acting session is never a pool - a header on a call already acting is one header (refused if
  repeated with different values).
- **No secret on an event**: the token is never logged, stored or put in a state cookie; the record keeps the
  principal, as every session does.
- **Caches**: acl's caches are keyed by role set and version - the same for an acting session as for the user's own;
  tresor keeps nothing of an acting session (its spec 061); duckdb's http metadata cache stays off on a user call's
  connection (spec 207).

## Testing

- sqllogictest `acl_act_for.test`: the grammar, the writer (policy bundle only; an administering target refused; an
  unknown role refused), `platform.roles.act_for`, the policy change of the role.
- C++ `test_acl_act_as.cpp` (the Flight door in process, as `test_acl_view_as.cpp`):
  - a pool session with `x-acl-act-as` reads the user's slice (RLS by claim), the pool's own call reads nothing;
  - roles cut to the `ACT FOR` set; none left - refused; an administering role - refused;
  - an acting session's temp table, transaction and prepared statement; a ticket redeemed by another user's call, or
    without the header - refused;
  - a swap when the user's roles change; idle; the pool's close ends its acting sessions; `acl_session_kill`;
  - placement: a user whose roles hold no group of the node is served under the pool;
  - the open notice carries the actor and the user's token; a user call binds to the acting session;
  - the header with view-as / native refused; on a per-call session refused; an expired token refused;
  - audit: `actor` on statement events, `act_as` refusals; counters.
- e2e `test/e2e/flight/run.sh`: a pyarrow / ADBC pool acting for two users at once, a move refused while a user holds
  a transaction.
- quack: a request with the header refused.

## Alternatives considered

- **The service asserts a role or a login** (`ACT AS ROLE r`): no claims (RLS by claim breaks, or the service writes
  them - spec 200's lesson: claims never from the untrusted side), no token for tresor to exchange (no user context),
  and a compromised service acts for anyone in its set with no user present.
- **A session mode set once** (`SET SESSION ACT AS …`): a pool's connection is reused; a forgotten reset runs the
  next statement as the previous user.
- **A connection per user**: works today, but it is what the service must not do - and the session would be placed by
  the user's groups, not the pool's.
- **The acting session keyed by the token**: a refreshed token would open a new session (and a new delegation) every
  few minutes and lose the user's state; keyed by the user, a refresh keeps it unless the roles or claims change.
- **`ACT FOR` naming clients** (only tokens issued to the service): a service holding a user's token can connect as
  that user anyway; the roles set is the limit that matters.

## Rollout and estimate

| Step | Repository | Work | Estimate |
| --- | --- | --- | --- |
| 1 | duckdb-ext-common | spec 023: `Principal::actor`, ACLA 5 / ACLC 5, tag v0.20.0 | 0.5 day |
| 2 | duckdb-acl | this spec: the right (schema 34), the Flight door's acting sessions, audit, listings, tests, the docs page | 4–5 days |
| 3 | tresor | spec 061: an acting session's delegation, no caches, the actor in its audit; re-pin | 1–2 days |
| 4 | acl-otel | re-pin; the actor's attributes | 0.5 day |
| 5 | hugr-node | re-pin all three; e2e; a release | 1 day |
| 6 | acl-clients | Go and Python pool clients (their spec) | 2–3 days |
| 7 | hugr-platform | the MCP service (OAuth per MCP auth, the token exchange, the tools, its chart, Keycloak, a demo check) - its spec | 4–6 days |

Steps 1–5 (the node side) are about 7–9 working days with CI and reviews; steps 6–7 about 6–9 more. Steps 1–5 can ship
without 6–7: a service can act for users with ADBC alone.

## Follow-ups

- The MCP service and the GraphQL interface: hugr-platform specs.
- The console: show and edit `ACT FOR` on a role (SQL is enough for the first version).
- A per-pool cap of acting sessions, if the group's `max_sessions` proves too coarse.
