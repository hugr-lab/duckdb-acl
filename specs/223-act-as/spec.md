# Spec 223: a service's pool runs a statement as its user

- **Status**: implemented (accepted 2026-12-19, after two independent reviews against the code; see *As built*)
- **Date**: 2026-12-19
- **Author**: hugr lab (the owner's request of 2026-12-18; decisions below)
- **Related**: duckdb-ext-common spec 023 (`Principal::actor`, `AclSessionView::statement`; ACLA 5 / ACLC 5 / TRSA 2);
  tresor spec 061 (delegation for a pool's user, nothing served across statements); spec 040 (sessions), 044 (session
  ends), 047 (reservations), 050 (a Flight session is a connection), 066 (drain), 068 (settings), 078 (observers),
  085 / 096 (resource groups, placement), 120.3 (view-as, per-call declaration), 134 / 135 (labels, moves), 181 / 212
  (scripts, a call's carried state), 200 (the principal on the connection), 207 (calls in the user's context);
  hugr-platform spec 002 (the front); the MCP service and the clients - their own specs, the next step

## Summary

A service connected to the platform - an MCP server for agents first, a GraphQL interface later - keeps a pool of
Flight connections of its own and runs its users' statements over them. A call says whose statement it is:
`x-acl-act-as: <the user's token>`. The node verifies the token as a door does and decides that one statement as the
user's - grants, RLS, masks, claims, function gate, catalog listings, lineage, and calls in the user's context with
tresor's delegation - on the pool's connection, in the pool's resource group. For the user it is stateless: USE, SET,
temp tables and transactions are the pool session's and refused under the header. The pool's role holds the right to
act for named roles (`ALTER ROLE pool SET ACT FOR ROLES (…)`); the audit names both the user and the pool.

## Problem

On the platform the nodes are closed: a service reaches them through the front, as a client of a door, and the door
binds the connection to the service's own principal (spec 200). Nothing on such a connection can run as somebody else:
the prefixes (`ACL TOKEN`, `ACL SESSION`) are an operator connection's and refused on a bound one, and view-as (spec
120.3) shows only metadata. A service either runs its users' statements under its own principal (the users' rights
lost, the service holding the union of what its users may read) or opens a connection per user (a channel, a handshake
and a session per agent session, placed by the user's groups, not the service's).

The owner (2026-12-18): impersonation for a pool a service holds; visibility and every right are the end user's; the
resource group is the pool owner's role's; the right to act is granted for specific roles; delegation and the user's
context work as the end user's; Go and Python clients manage the pool.

## Decisions (the owner, 2026-12-19)

1. The user is proven by a token the node verifies (an IdP's JWT, or a native user's ticket) - never a role or login
   the service asserts.
2. The user holds **all** of its rights, writes included: the pool is only a channel.
3. Delegation and the user's context work from the first version; the user's context lives inside the user's
   statement.
4. **A statement, not a session** - stateless for the user: USE works only in the pool's session.
5. Native users are no special case and no priority. The resource group is the pool's.
6. In the release: this mechanism (duckdb-acl, the contracts, tresor, acl-otel, hugr-node). The Go / Python clients
   and the MCP service are the next step.

## Design

### The right

```sql
ALTER ROLE <pool role> SET ACT FOR ROLES (<role>, …)
ALTER ROLE <pool role> DROP ACT FOR
```

- Rows `role_act_for(role, target)` - schema v34, **min_reader 34** (a build that does not know the right must not
  serve a catalog where a role holds it: it would run an acting call as the pool's own principal).
- The `policy` bundle's alone (`PolicyBundleOnly`). A target role holding administration is refused where written and
  never taken at use (`AuthorizeRoleTargets`' rule).
- `platform.roles.act_for`; a change is a `role` policy change (spec 220) of the pool role.
- The pool's role should hold no data grants (the docs say so): a call that forgets the header then reads nothing.

### A call

A Flight call on the pool's **durable** session carries `x-acl-act-as: <token>`. In `UnderSession`, after the pool's
session is found and judged as today and **before** `DeclaredViewAs` / `DeclaredNative`:
1. refused if the pool's session is per-call (no cookie), is in view-as or native mode, or the call declares either
   mode too; refused for the session RPCs (BeginTransaction / EndTransaction, SetSessionOptions, CloseSession) and
   inside the pool session's open transaction;
2. the token verified as a bearer is (issuers, clients, mappings, `aud`, `exp`; a native ticket by spec 192) - on
   every call;
3. the user's roles cut to the union of the pool's roles' `ACT FOR` sets; none left, or a kept role holding
   administration - refused; the roles' default claims loaded **after** the cut (a cut role's defaults never stay);
4. the user's **record** found or opened (below);
5. the call's body runs with **two handles**: the connection's (the pool session's - its connection, `exec` lock,
   result stream) and the principal's (the record's). Every door path that decides, owns, profiles, traces, touches
   or publishes takes the principal's handle (`OwnerOf`, `ArmProfile`, `DescribeResult`, a reader's capability and
   touch, ingest, `RunPreparedDdl`, the catalog RPCs, …); only the connection is the pool's. A call with the header
   and no record handle in place is refused.

On the connection the principal is set **per call, under `exec`**: `BoundCall::acting` (the record's handle), set and
cleared where `BoundCallScope` sets the call's trace / lineage / load (spec 200) - never on the shared binding, which a
concurrent call of the pool's own would read. `Bound()` decides with the record's principal when it is set;
`principal.session_connection` is false for it (spec 068: `SET`, `USE` refused), `principal.actor` the pool's.

Refused under the header (one `act_as` reason): `USE`, `SET` / `RESET`, transaction statements (`BEGIN` / `COMMIT` /
`ROLLBACK` - the rewriter passes them for any principal, so this is an explicit gate), `SET SESSION TRACE`, `SET
SESSION VIEW AS`, and everything temporary: `TempAllowed()` is false when `principal.actor` is set (as under view-as) -
`CREATE TEMP`, a temp ingest, temp DML / DROP, the temp listings, and a bare name never resolving to a temp table (the
rewriter's temp fallback answers yes when no seam is set, so the capability is what must say no). `GRANT` / `REVOKE
SECRET` and tresor's management functions are the user's (the user's `secrets` capability, decision 2).

The session's environment is the pool's: its scripts set `acl_session_*` and other variables, its allowlisted SETs.
So under the header a statement whose rewrite holds `getvariable` or `current_setting` - the principal's call or a
policy body's - is refused (it would read the pool's values).

The quack door refuses a request carrying the header: its client sends one header set per connection.

### The user's record (an acting session)

Not a session of the user's - no connection, no state. The store needs one thing longer than a statement: tresor's
delegation grant (made from the user's token at the record's open, revoked at its end) and the session a user call
binds its connection to (spec 207). So the pool session keeps, per user, a record in the store's session map:
- **keyed** by (issuer, subject) within the pool session; opened single-flight per key;
- **opened** by `SessionOpenActing` (not `SessionOpenBody`): no placement, the pool session's `ResourceLimits`
  copied, no session scripts, the observers notified with the user's token (tresor exchanges it); door `flight`,
  acting marked by `principal.actor` and the detail `act_as`;
- **ends** at its token's `exp` - judged on every use, whatever `acl_session_token_binding` says: the next call
  carries a fresh token and opens a new record (a new grant; tresor spec 061 - a grant's ttl is the token's `exp`).
  A call whose token lives longer opens the new record as soon as the held one's `exp` is over, not only when the
  clock skew is too: kept on the skew alone, the record ended under a result being read (`acl: the session ended`,
  the load of 2026-12-25, one statement in 28,000);
  on a call whose principal differs (roles or claims changed: the new record first, then the old ends); idle
  (`acl_session_idle_timeout`); with the pool session (close, idle, kill, the pool's token swapped to another
  principal, the door's stop - every removal site of the pool session ends its records first); on `acl_session_kill`
  of its ops id; on `SessionKillPrincipal`. Each end is a `SessionClosed` (observers: tresor revokes; spec 207's calls
  interrupted; a stream in flight under it ended);
- **capacity**: records do not count against `acl_max_sessions` and are kept out of `sessions.by_group` (they are not
  connections and must not starve the node's seats or drive autoscaling); a pool session holds at most
  `acl_max_acting_records` (GLOBAL, default 256) - at the cap its own oldest idle record ends (the pool's own; never
  another's session);
- **liveness**: a stream pull and an ingest touch and check both handles - a record swept or killed ends its
  in-flight stream.

A draining node (spec 066) opens no record - refused `UNAVAILABLE` "draining" before any work, the signal the front
re-seats on.

### What the statement publishes and carries

- The connection publishes the record for the statement (`AclConnection`: its principal with the actor) and
  `AclSessionView::statement` - acl's id of the decided statement (ACLC 5), the same on every connection its work runs
  on (a user call's bind and execution, a scalar call per chunk, a call script), so tresor can keep per statement.
- The decided-text gate (`acl_binding.hpp`) is keyed by (record, hash): a text decided for one user passes for that
  user only.
- A user call (spec 212's `CarrySessionState`) under a record carries the pool's memory budget and the call's trace /
  lineage - no `user_variables`, no other setting; `acl_session_*` on the call's connection are the record's (the
  user's subject and roles, the pool's group).
- Trace and lineage come from the call's own headers (`traceparent`, `x-correlation-id`, `x-openlineage-*`) - never
  the pool session's SET values. A client trace (spec 222) is a session's: not applied to acting statements; the audit
  records them.

### Reservations

An acting call's reservation (a ticket, a prepared statement - spec 047) is owned by (the user's fingerprint **with its
issuer**, the pool session, `act_as`): only a call on the same pool session acting for the same user redeems it - not
the user's own session, not another pool, not the pool without the header. A record's swap (a refreshed token, the
same principal) keeps it redeemable. It runs on the pool's connection (`Reservation::conn`).

### Through the front

A pool's connection goes through the front (hugr-platform spec 002) like any Flight client's:
1. its first call has no cookie: a warm-up call (`GetSqlInfo`) gets the pool's session on a node of the pool's group,
   and the front's cookie;
2. `GetFlightInfo` or `CreatePreparedStatement` with the header: the front forwards the header (every non-transport
   header, `forwarded()`) on the cookie's route; the node decides as the user and answers a ticket / handle
   `<label>.<hex>` (spec 134);
3. `DoGet`, `ExecuteQuery` on the handle, a prepared statement's close - each with the same header: the front sends a
   call naming a handle only to its holder; the holder verifies the token again and judges the owner (above);
4. a refusal before any work for placement or drain is re-seated by the front as today (the act-as checks run after
   the pool's session is seated; an `act_as` refusal is final, never re-seated);
5. a pool session that moved (spec 135) carries no record - each user's next call opens one on the new node; the
   state an acting call answers (`acl_session_state`) is the pool session's, never the user's.

### Audit

- Every event of an acting statement and of a record carries `principal.actor` (ACLA 5); the record's open / close
  events say `act_as`.
- Refusals: reason code `act_as` - one event naming the pool's principal and the user's subject, never the token.
- `acl_sessions()` / `platform.sessions` list records with `actor_session`; gauge `acl.sessions.acting`, counter
  `acl.act_as.refused{reason}`.

## Enforcement & security

- **Proof**: the user's token, verified by the node. A service that holds a token could connect as the user anyway;
  the right only lets it do so over its pool, for the roles named, in its group.
- **Least privilege**: roles cut to the pool's `ACT FOR` set, their default claims after the cut; administration
  never crosses.
- **Fails closed**: no header - the pool's own principal (no data grants); a header the node cannot use - refused,
  never the pool's rights in its place; a call with the header and no record handle - refused; an older build cannot
  serve the catalog (min_reader 34).
- **Per call, under the connection's lock, never a SET**: a pooled connection is handed to anyone; the principal is
  the call's, set and cleared under `exec`.
- **The shared connection**: an acting statement changes nothing on it (session state refused) and reads nothing of
  it - no temps (`TempAllowed`), no USE, no session variables (`getvariable` / `current_setting` refused), no carried
  variables into a user call.
- **Reservations**: owned by user (with issuer) + pool session + mode.
- **No nesting**: one `x-acl-act-as` per call; a record is never a pool.
- **No secret on an event**: the token is never logged, stored or put in a state cookie.
- **Caches**: acl's are keyed by role set and version; tresor serves nothing across statements (its spec 061);
  duckdb's external file cache - spec 207's known limit, unchanged.

## Testing

- sqllogictest `acl_act_for.test`: grammar, writer (policy bundle only; an administering target refused),
  `platform.roles.act_for`, the policy change.
- C++ `test_acl_act_as.cpp` (the Flight door in process; JWT fixtures; a fake observer):
  - the user's slice (RLS by claim) and listings with the header; the pool's (none) without;
  - acting and non-acting calls interleaved on one pool session, and two users alternating - no call decided as the
    other's;
  - roles cut; none left / an administering role refused; a cut role's default claims gone;
  - a pool temp table unreadable by a bare or a `temp.` name; USE / SET / transactions / trace / view-as refused;
    `getvariable` in a policy body refused; inside a pool transaction refused; the session RPCs refused;
  - reservations: redeemed by the same user on the same pool; refused for the user's own session, another pool, the
    pool without the header; kept across a record swap;
  - the record: open notice with the actor and token; ends at the token's `exp` (the next call opens a new one); swap
    on changed roles; idle; with the pool session; the per-pool cap evicting its own oldest idle; a stream ended by its
    record's kill;
  - placement: a user whose roles hold no group of the node is served under the pool; a draining node refuses before
    work;
  - a user call: bound to the record, no pool variables carried, `acl_session_*` the user's, `statement` the same on
    bind, execution and each chunk;
  - audit: `actor` on events, `act_as` refusals, gauges.
- e2e `test/e2e/flight/run.sh`: an ADBC pool acting for two users; a prepared statement then its DoGet with the header
  (ADBC's Python driver wraps the Go one - one code path); through `test/front/run.sh`-style routing where available.
- quack: a request with the header refused.

## As built

- The right, the records, the door and the refusals as designed; the schema step is v34 with min_reader 34.
- `RefuseConnectionReads` lets one call through: acl's own `current_setting('acl_metadata_max_rows')`, the bound the
  listings it generates read (spec 115) - a node setting, never a principal's text.
- The door is proven end to end by a third-party client (`test/e2e/flight/act_as_client.py`, pyarrow, every RPC of a
  statement with the header): two users alternating on one pool connection, the pool's temps / variables / transaction
  unreachable, writes, a prepared statement and a ticket per user, the cut, every refusal, the records' cap, a token's
  expiry opening the next record, and a pool's end taking its records. Each regression check was seen failing without
  its fix (the temp capability: the user read the pool's temp table).
- Whether ADBC's drivers send a statement's headers on its DoGet is the clients' spec (acl-clients), the next step.
- duckdb-ext-common v0.20.0 (spec 023: ACLA 5, ACLC 5, TRSA 2), tagged on the owner's word 2026-12-19.

## Alternatives considered

- **A session of the user's per pool session** (the first draft): state a pool's user does not need (decision 4).
- **No record, delegation per statement**: an exchange, a grant and a revocation per statement with a user call; and
  spec 207's binding needs a session to bind to.
- **The service asserts a role or a login**: no claims, no token for tresor, a compromised service acts for anyone.
- **A session mode set once**: a forgotten reset runs the next borrower's statement as the previous user.
- **Setting the principal on the binding**: shared by concurrent calls of the pool session - a race.
- **`ACT FOR … ONLY`** (the pool runs nothing without the header): a pool role with no data grants does the same.

## Rollout and estimate

| Step | Repository | Work | Estimate |
| --- | --- | --- | --- |
| 1 | duckdb-ext-common | spec 023: `Principal::actor`, `AclSessionView::statement`, ACLA 5 / ACLC 5 / TRSA 2, tag v0.20.0 | 0.5 day |
| 2 | duckdb-acl | this spec: the right (schema 34), the two handles in the door, records, refusals, the user-call carry, reservations, audit, listings, tests, docs | 6–8 days |
| 3 | tresor | spec 061: delegation for a record, views per statement, fail closed, audit; re-pin | 2–3 days |
| 4 | acl-otel | re-pin; the actor's attributes (ACLA 5, TRSA 2) | 0.5 day |
| 5 | hugr-node | re-pin all three; e2e; a release | 1 day |
| 6 | acl-clients | Go and Python pool clients - the next step | 2 days |
| 7 | hugr-platform | the MCP service - the next step | 4–6 days |

Steps 1–5 (in the release) are about 10–13 working days with CI and reviews; steps 3–4 run beside step 2 once step 1
is tagged.

## Follow-ups

- The clients (acl-clients): a warm-up call for the cookie; the header on every RPC of a statement (DoGet included);
  catalog RPCs as SQL listings, not connection-level headers; a connection handed back only after its stream ends;
  on "draining" the front re-seats.
- The MCP service and the GraphQL interface: hugr-platform specs.
- The console: `ACT FOR` on a role.
- `PrincipalFingerprint` has no issuer (two IdPs' same subject with the same roles and claims fingerprint alike) - a
  pre-existing gap for every reservation, fixed separately.
