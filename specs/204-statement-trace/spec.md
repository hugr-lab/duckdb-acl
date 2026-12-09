# Spec 204: one trace from a statement to the secrets service - the statement's trace on its connection

- **Status**: accepted (the owner, 2026-12-09: option A - acl mints a trace a statement lacks); acl's side implemented
- **Date**: 2026-12-09
- **Author**: the owner (2026-12-09, reviewing the stand: "an OTel trace to follow the chain" - who created a native
  user and how it reached tresor) and the agent

## Summary

A statement's trace context (`traceparent`, correlation id) goes on to tresor and tresor-server only when the statement
runs under an acl session. Work the node does as itself for a statement carries no trace, so the chain stops at
tresor. Spec 192's addendum makes this concrete: the node writes a native user and grants it as itself.

This spec publishes the statement's trace on its connection apart from any session (the `acl_connection` contract,
ACLC 3). acl carries the trace onto the internal connection that does the statement's work. tresor sends it on for the
node's own calls too. Then one trace runs from the client, through acl's statement span, to tresor-server's span, and
every hop's audit keeps the same `trace_id`.

## Problem

What exists (checked 2026-12-09):
- **acl** takes a statement's trace from the `TRACE '<id>' [PARENT '<traceparent>']` prefix markers, or from the doors'
  `traceparent` / `x-correlation-id` headers and settings. It keeps the trace on the decision's note
  (`proto.traceparent`, `proto.correlation_id`) and on every audit event (spec 069).
- **acl-otel** makes spans from those events. With `acl_otel_traces = linked`, spans hang under the caller's
  `traceparent`. With `all`, a decision without one gets a root of its own (`TraceIdFor(node, decision_seq)`).
- **tresor** reads the statement's session from `AclConnection` (`tresor_storage.cpp`) and sends its `traceparent` to
  tresor-server as a header (`tresor_actor.cpp`). It also puts the trace on its own events.
- **tresor-server** continues a sampled `traceparent` with its spans and keeps the `trace_id` in its audit and logs
  (its `observability.md`).

The gap: the trace reaches tresor only through `AclSessionView`, which exists only under a session ("not under an acl
session: the node itself"). Two kinds of work have no such view:
- the node's work for a statement on acl's own internal connection (spec 192's addendum: `WriteNativeUser` writes the
  user's secret and calls `grant_secret`);
- any statement of a gateway that prefixes it with `ACL ROLE` / `ACL TOKEN`.

tresor-server then records the node's write with a `trace_id` of its own or none, and nothing joins it to acl's
`admin` event for the `CREATE USER` that caused it.

## Design

### 1. The contract: the statement's trace, apart from its session (duckdb-ext-common, ACLC 3)

`contracts/acl_connection.hpp`, a PR in duckdb-ext-common first (its charter R4: a layout change bumps `VERSION`):

```cpp
struct AclStatementTrace {
	string traceparent;     // W3C, as acl took it (validated), or minted (below); '' none
	string correlation_id;  // the TRACE marker / x-correlation-id, '' none
	bool minted = false;    // acl made the traceparent: the caller sent none
};
// AclConnection, beside the session view:
void PublishTrace(AclStatementTrace trace);        // acl's, at the statement's QueryBegin
bool CurrentTrace(AclStatementTrace &out) const;   // anyone's: the running statement's trace, or false
// Withdraw() takes the trace away with the session
```

`AclSessionView::traceparent` / `correlation_id` stay, so a session's readers keep working. acl fills them with the
same effective trace it publishes, minted included, so the two never differ. The trace is the
statement's: a gateway's shared connection publishes each statement's trace and withdraws it at QueryEnd, as it does
the session.

### 2. acl: publish the trace and carry it

- **At QueryBegin**: every statement acl decided (`has_note`) publishes `AclStatementTrace` from its note, with or
  without a session.
- **On acl's own internal connections**: a scope (`StatementTraceScope(context, trace)`) publishes the caller's trace
  for work done for the caller's statement, and withdraws it when the scope ends. acl's QueryBegin on that connection
  withdraws only what it published itself, so the scope stays in charge. First users: `WriteNativeUser` and
  `DropNativeUser` (the secret's write, `grant_secret`). An issuer's secret read at a token's verification has no
  statement and carries none.
- **Bump and re-pin**: acl, tresor and acl-otel on the same day; hugr-node compares the three headers byte for byte.

### 3. A statement the caller sent no trace for: acl mints one (the owner's choice, A)

- **A - acl mints one.** A decided statement with no `traceparent` gets a W3C traceparent made by acl: random trace and
  span ids, flags as below. It is published with `minted = true` and carried on the statement's audit events with the
  same mark (`acl_audit.hpp`, a `CONTRACT_VERSION` bump).
  - acl-otel, `linked`: a minted trace is not the caller's, so no span.
  - acl-otel, `all`: the root span takes the minted trace id instead of `TraceIdFor`, so acl's span and tresor-server's
    share one trace.
  - Open: the sampled flag. 01 makes tresor-server emit spans for every minted trace; 00 keeps only the `trace_id` in
    its audit, which is enough to join the audits.
- **B - no minting.** The chain exists when the client sends a `traceparent`. The JDBC driver and the console send one
  per statement (acl-clients, hugr-platform). Without one, the audits join only by time and object.

**Decided: A, with flags 00** (the owner, 2026-12-09). Every write the node does into tresor carries the statement's
trace id, the audits join on it, and spans stay as `acl_otel_traces` and the caller's sampling say. B's driver and
console `traceparent` remains a follow-up.

### 4. tresor (its spec 054)

Agreed with tresor's session, 2026-12-09:
- **One source**: tresor takes the trace from `AclConnection::CurrentTrace` for every call, the node's own or a
  session's, and falls back to the view's fields only when nothing is published (`CallerFor`). `Caller::Call` already
  sends `traceparent` for every caller, and `Audited::For` copies the trace onto tresor's event. So lookups, writes,
  `grant_secret` and mint are all covered.
- **No `minted` on tresor's event**: that would change `tresor_audit.hpp`'s layout and bump its contract. acl's own
  event carries `minted` for the same `trace_id`, and with flags 00 acl-otel's tresor lane records without a span.
- **Coupling**: a connection state of another ACLC version makes tresor refuse every call made for a statement on that
  connection, the node's own included ("cannot tell whose statement this is"). So the same-day re-pin of acl, tresor
  and acl-otel is mandatory, and tresor's next release goes out with acl's.

### 5. tresor-server

No change is needed to carry the trace. Confirmed by tresor-server's session on 2026-12-09, against its main 4802758:
- The service reads a version-00 `traceparent` whatever its flags (`internal/api/observed.go`).
- Unsampled, it makes no span, but the audit event keeps the caller's `trace_id`, and `span_id` is the caller's parent
  span. Sampled, `span_id` is the service's own span.
- The request's log line carries `trace_id` and `parent_span_id`.
- None of this depends on an actor, a delegation or `telemetry.traces`. Test
  `TestAuditKeepsAnUnsampledTraceOfAService`: a service identity with no actor writes `acl_user_ann` and grants
  `group:nodes` `use` under an unsampled `traceparent` (hugr-lab/tresor-server#125: a test only, no service
  change).
- In that audit a service's principal is `subject:<issuer>|<sub>`, with its `client:<id>` among the roles.

**The correlation id goes too** (the owner, 2026-12-09). tresor's `protocol.md` (Tracing) names a second optional
header, `X-Correlation-Id`: never trusted, 1-128 characters of `[A-Za-z0-9._:-]`, anything else neither sent nor
logged. tresor sends it from the same single source (`CurrentTrace().correlation_id`). tresor-server keeps it in the
audit as `correlation_id`, beside `trace_id` (a protocol change in tresor and a spec in tresor-server).

## Enforcement & security

- A trace context is no credential and grants nothing. acl validates a `traceparent` where it takes one (W3C form, the
  length bounds of spec 069), and tresor validates it again (`ValidTraceparent`).
- No claim value, handle or statement text goes into the trace.
- The trace is withdrawn at QueryEnd, so a gateway's shared connection never shows one principal's trace to the next
  statement.
- A minted trace id is random and per statement, never derived from a principal or a session.

## Testing

- acl, `test_acl_secrets.cpp`: the fake service records the `CurrentTrace` it sees on each call.
  - `ACL ROLE "r" ACL CREATE USER …` with `TRACE '<id>' PARENT '<tp>'` (role with the policy bundle): the
    `grant_secret` call carries that traceparent.
  - The same with no trace: a minted one (A), or none (B).
  - The next statement on the same connection sees none.
- acl, `acl_audit.test`: a minted trace on the statement's events, marked (A).
- tresor (its #108, spec 054): its test stub publishes a trace with or without a session (`acl_stub_traceparent` /
  `acl_stub_correlation`; `acl_stub_publish_trace = false` for the case with only a session view); `audit.test` checks
  the header and the event on a node's call, and nothing when nothing is published. tresor-server: the audit keeps the
  incoming `trace_id`.
- Stand: `CREATE USER` from DBeaver. acl's `admin` event, tresor's `write` / `grant` events and tresor-server's audit
  show one `trace_id`.

## As built (acl, 2026-12-09)

- duckdb-ext-common pinned to v0.18.0 (its spec 021: ACLC 3, ACLA 4).
- **Minting**: `MintTraceWhenMissing` (acl_parser_override.cpp) runs where a decision takes its trace, on both the
  prefix path and the bound path. The prefix path first takes the connection's `acl_correlation_id` /
  `acl_traceparent` for what the prefix leaves out, as the bound path and the profile already did; otherwise a minted
  trace would have hidden a gateway's setting from the profile. A missing `traceparent` becomes
  `MintTraceparent(store.trace_ids)` (acl_session_hooks.cpp: `00-<32 hex>-<16 hex>-00`, lowercase, never all
  zeros). The ids come from the instance's `RandomEngine` (seeded from the OS, its own lock): a `random_device` per
  statement cost two opens of it on the query path, and a client's engine follows its `setseed`. `trace_minted` is
  set on the batch's proto, so every event of the statement and its note carry both.
- **Publishing**: `AclProfileState::QueryBegin` publishes `AclStatementTrace` for every statement with a note
  (`PublishStatementTrace`) and withdraws what it published at the next QueryBegin and at QueryEnd
  (`published_trace` beside `published_session`; `Withdraw()` takes both). A caller's `traceparent` that is not
  well formed (`WellFormedTraceparent`) is published as none. Its event keeps it as given (spec 069's bound).
- **Carrying**: `StatementTraceScope` publishes the caller's trace on acl's own connection and withdraws it when the
  scope ends. `WriteNativeUser` and `DropNativeUser` take the calling statement's trace (`CallerTrace` in the four
  user scalars), so the secret's write and `grant_secret` carry it. That connection's own QueryBegin withdraws only
  what it published itself.
- **Seeing it**: `acl_audit_events()` and `platform.audit_events` have a `trace_minted` column; the JSON line carries
  `"trace_minted": true` when set. Documented in website/docs/observability.md and platform-catalog.md.
- **Known limit**: a prepared statement keeps the trace it was decided under (its note), minted or given, for each
  execution - as a caller's trace already was.
- **Tests**: `acl_audit.test` - minted traces well formed, unsampled, marked, distinct; the caller's never marked; a
  prefix without markers takes the connection's settings and mints nothing. `test_acl_secrets.cpp`, against the fake
  service, which records the trace each call sees.
  - The caller's `TRACE` / `PARENT` reach the grant.
  - With no trace sent, a minted, unsampled one does, and it equals the `traceparent` of the statement's event marked
    `trace_minted`.
  - An operator's direct call sees none.

## Alternatives considered

- **Write the user as the administrator's session**: the session path already carries the trace. Rejected by the owner
  (spec 192's addendum): an administrator may be a native user, whose ticket tresor cannot delegate.
- **A trace field in `AclSessionView` with an empty session**: tresor reads a session view as a session (a delegation
  grant, or a refusal), so an empty one would be misread. A field of its own is unambiguous.
- **Joining the audits by time and object only**: fragile under load and across nodes.

## Follow-ups

- acl-clients: the JDBC driver and the plugin send a `traceparent` per statement (needed under B, still useful under A
  for the client's own span).
- The parent span: under A, tresor-server's span is a sibling of acl's statement span under the minted or the caller's
  parent. Making it a child needs acl-otel's span id for the statement in the published trace.
