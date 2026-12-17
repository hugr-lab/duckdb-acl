# Spec 222: a client traces its own statements

- **Status**: draft (for the owner to accept)
- **Date**: 2026-12-17
- **Author**: the owner's request (2026-12-11, into the release 2026-12-17), Claude
- **Builds on**: spec 052 (`explain`), 069 (no text on an audit event), 074 (the execution profile), 129 (a
  capability-gated surface substituted under a principal), 135 (a session moves), 155 (a principal's error), 181
  (session scripts), 190 (registries in the buffer pool), 200 (the client's own text)

## Summary

A client that holds the new explicit capability `trace` switches its own session into a tracing mode. For a limited
time the node then records each of that session's statements: the text as the client wrote it, what acl decided, how
long each stage took, and how many rows came back. A principal that also holds `explain` also gets how each statement
ran: the plan tree with the time and rows of each operator, in virtual names. The client reads its records back itself,
from any session of its own on that node, through `platform.traces`. The operator's `observe` reads everyone's
records there, with literals redacted. Records live only in a bounded registry in the node's memory. They never enter the audit
stream, which keeps spec 069's rule: no statement text on an event.

## Problem

Debugging ETL on the platform (the spec 020 load test, dbt over quack) runs into two gaps. The audit shows only acl's
decisions about a statement, with no text (spec 069 forbids it). Timings are only in the operator's `profile` event
(spec 074), which the client cannot read. A dbt developer whose model is slow or refused cannot see which of the
statements dbt generated it was, how long it took, or where the time went. All of that exists on the node for the
length of a statement, and none of it is the client's to read today.

## Design

### The capability: `trace`

- `trace` is an explicit capability of the MAIN catalog grant, like `explain` (spec 052), `temp` (050) and `secrets`
  (082). It is never part of the unstated default and never inherited (CLAUDE.md, spec 012). It is granted with
  `GRANT CATALOG c TO ROLE r WITH (…, trace) MAIN`. A principal holds it when one of its roles' MAIN grants does.
  The platform views' caps STRUCT (`CAPABILITIES`, `acl_platform_caps`) gains a `trace` field, which the plugin's
  grant editor shows. A node of an older build keeps the stored word without acting on it (an unknown capability is
  kept as written, design 004), so no schema step is needed.
- How a statement **ran** - the operator tree, per-object rows scanned, the source's pushdown - is also what `EXPLAIN
  ANALYZE` shows. Those fields are recorded only when the principal also holds `explain`. Holding `trace` alone gives
  only what the client sees for itself anyway (§ the record).

### Switching it on

One statement family, the session forms' (`SET SESSION … VIEW AS`, `SET SESSION '<id>' AUDIT LEVEL`):

```sql
SET SESSION [ '<ops id>' ] TRACE [ FOR <n> MINUTES ]
RESET SESSION [ '<ops id>' ] TRACE
```

| who | form | right |
| --- | --- | --- |
| the principal, its own session | `SET SESSION TRACE FOR 30 MINUTES`: on any door, written as any statement - Flight, a gateway's `ACL SESSION '…'`, quack through `FROM quack_query_by_name('<alias>', 'SET SESSION TRACE FOR 30 MINUTES')` (dbt's `on-run-start`) | the `trace` capability (a `PlatformRight` of its own: OPEN, then the capability) |
| a role's or group's session script (spec 181) | `SET SESSION TRACE …` in the script: the session being opened | the session's principal must hold `trace` |
| an operator, another session | `SET SESSION '<ops id>' TRACE …` / `RESET …` | the `operate` bundle (spec 118, as `KILL SESSION`, `PROFILE SESSION`); still only a principal that holds `trace` |

- It compiles to `acl_session_trace(<id or current>, minutes)` (`platform.session_trace`) and answers spec 179's
  `(ok, message)`: the time until which the session is traced, or for `RESET` how many statements the trace recorded.
  A principal without `trace` is refused (`tracing needs the trace capability`). The right stays the role's: no
  operator and no script can trace a session whose principal does not hold it.
- `TRACE` is a reserved module word already (the prefix's `ACL … TRACE '<id>'` marker), so the statement follows
  `SESSION` and never heads one. `SET SESSION trace = …` (a duckdb setting by that name) is not captured; the form
  needs `TRACE` followed by `FOR` or nothing, and the tests pin both readings.
- **A trace is per session**, as the owner put it: a quack `ATTACH` is one node session (the catalog's connection id),
  so dbt's `on-run-start` covers its models. A re-`ATTACH` opens a new session, untraced. A per-statement prefix with no
  session (`ACL ROLE …` alone) cannot be traced: it has no session.
- **Bounded in time**: default 15 minutes, capped by `acl_trace_max_minutes` (GLOBAL, 60). After that the session stops
  recording by itself. `SET SESSION TRACE` again extends the trace, up to the cap.
- The switch rides on the session record (`trace_until`), beside spec 074's `profile_override`. It is shown by
  `acl_sessions()` (`trace_until`), and it travels in spec 135's session state, so a session that moves keeps tracing.
  Its records stay on the node that ran the statements.
- While a session is traced, its connection profiles every statement (spec 074's `ProfileConnectionFor`: the doors
  before each execution, the state's `QueryBegin` on a gateway session). This is independent of `acl_profile_level`
  and of whether a `profile` event is emitted.

### The record

One record per decided statement of a traced session, refused ones included. The record is completed in
`AclProfileState::QueryEnd` from the decision's note and the profile (spec 074's correlation: one per statement of a
batch, one per execution of a prepared statement, and a stream's when it closes).

| field | `trace` | `+ explain` | meaning |
| --- | --- | --- | --- |
| `ts`, `session`, `door`, `seq` | ✓ | ✓ | when, the session's ops id, the door, the order within the session |
| `text` | ✓ | ✓ | the statement **as the client wrote it** (spec 200's client text, never the prefix: no token, no handle). One statement of a batch is its own text. Capped at 256 KiB, with `text_truncated` |
| `statement` | ✓ | ✓ | the class, as on the decision event |
| `outcome` | ✓ | ✓ | `ok` / `error` / `denied` |
| `error` | ✓ | ✓ | the message the client received: denied = acl's refusal, error = duckdb's, after spec 155's scrub. It is exactly what the client was told, nothing more |
| `objects` | ✓ | ✓ | the virtual objects it named, each with the capability used (`c.orders: select`) |
| `decide_us` | ✓ | ✓ | acl's own time: grammar and rewrite (the decision's `rewrite_us`) |
| `plan_us`, `exec_us`, `total_us` | ✓ | ✓ | bind and optimize; execution (`query.total_time`); and the wall time until the client consumed the result (a stream includes its fetches) |
| `rows_out` | ✓ | ✓ | rows the client received |
| `params` | ✓ | ✓ | how many parameters a prepared execution bound - never their values |
| `rows_scanned`, `bytes_read`, `peak_memory` | | ✓ | the statement's totals from the profiler |
| `objects_profile` | | ✓ | per virtual object read: `{object, scans, rows_scanned, rows, timing_us, filters, projections, dynamic_filters}` (spec 074's rollup, attributed by the physical names the rewrite resolved, back to the **virtual** name) |
| `plan` | | ✓ | spec 074's tree (≤ 256 nodes, depth ≤ 32): operator type, rows, cumulative time, the pushdown counts. A scan is named by its virtual object. A scan of something the client did not name (a row policy's lookup, a guard) is `policy` with no name |

`trace` alone carries no per-object `rows_scanned`: rows scanned against rows kept is a count of the rows the
principal may not read. That number is `EXPLAIN ANALYZE`'s, so it is `explain`'s.

### Where it lives, and who reads it

- **A registry in the store** (`TraceRegistry` on `PolicyStore`, the instance's): records keyed by the principal's
  fingerprint (`PrincipalFingerprint`, spec 135), so every session of the same principal on the node reads them.
  Bounded three ways:
  - `acl_trace_keep_minutes` (GLOBAL, 60): how long records outlive the trace that made them;
  - `acl_trace_max_records` (GLOBAL, 10000): per session;
  - `acl_trace_max_bytes` (GLOBAL, 64 MiB): the whole node, weighed into the buffer pool (spec 190, like the principal
    texts).

  The oldest go first, counted in `acl.trace.dropped`. Nothing is written to disk, the policy catalog or another node.
  A node's restart drops them.
- **One view, `platform.traces`**, narrowed by who reads it (spec 117's one authorizer, a view class of its own). It
  reads the operator's table function `acl_traces()`, which is in the never set like every `acl_*` name.
  - **A principal holding `trace`**: the records of its own fingerprint on this node, newest first, `seq` ordering a
    session. It needs `trace` at the read, so a role that lost `trace` reads nothing more. The view's read takes a key
    the decision registered (spec 157's way), so the statement carries no fingerprint and adds no parameter. The read
    itself is never recorded.
  - **A principal with no subject** (a role a gateway asserts): a role is not a person -
    two people behind one role must not read each other's statements - so it reads only the records of the session it
    reads from.
  - **`observe`**: every principal's records on the node, with the principal as the audit names it (subject and roles,
    never a claim value). For `observe`, string and number literals in `text` are
  replaced by `?` (read by duckdb's tokenizer, `SqlTokens`), and `error` is its class only. The client's own read keeps
  its text as written: it is the client's.
- **What it is not**: never an audit event, never in the audit ring, the file sink or acl-otel (spec 069 holds). The
  audit gets the lifecycle only: a `session` event `trace_on` / `trace_off` (who, until when, who switched it), and
  the counters `acl.trace.records`, `acl.trace.held_bytes`, `acl.trace.dropped`, gauge `acl.trace.sessions`.

### Interaction

- **spec 074**: the profile is computed once per statement. A traced statement's profile feeds the record, and the
  `profile` event as well if the node's level asks for it. Each consumer reads it independently.
- **spec 135**: the switch moves with the session, the records do not. `acl_traces()` reads the node it runs on (quack
  is sticky to its node; a Flight session that moved reads the new node's records from then on).
- **spec 181**: a session script's own statements run as the node, so they are not traced.
- **Management statements** (`ACL ADMIN …` and management forms) are traced like any other statement.
- **A statement that carries a credential is recorded with its literals replaced**, even for the client's own read,
  because the registry is readable later and by `observe`. Such statements are `CREATE SECRET` / `ALTER SECRET`
  (spec 082), and `CREATE USER … PASSWORD | VERIFIER` / `ALTER USER … SET PASSWORD | VERIFIER`. They are known by their
  class and form, never by searching the text.

## Enforcement & security

- **Never another principal's**: the principal's read is narrowed to its own fingerprint (and to its own session when it
  has no subject), and a session is traced only when its own principal holds `trace`. The operator's form cannot trace
  someone without the right.
- **Never more than the principal may know**:
  - The text is the client's. The error is what the client was told.
  - The objects are virtual names it wrote.
  - The plan and the per-object rows are `explain`'s, at virtual names, with policy scans unnamed.
  - Never the rewritten SQL, a physical name, a policy predicate or mask, a claim value, a token, a session handle, or
    a parameter's value.
- **Never in the audit** (spec 069): records are a store of their own with their own access. The audit sees only that a
  session is traced.
- **Bounded**: time (the cap), count (per session), bytes (node-wide, in the buffer pool), text (256 KiB) and plan
  (spec 074's limits). A record that cannot be built (an exception in `QueryEnd`) is dropped and counted. It never fails
  the statement.
- **The golden rule**: the substitution adds no parameter (a registered key).
- **Fail closed**: no `trace` means `SET SESSION TRACE` is refused and `platform.traces` answers none of the
  principal's rows. An unknown session id is an error. A store that cannot judge the capability refuses the call (spec 211).

## Testing

- `test/sql/acl_trace.test` (memory mode, an attached source under RLS and a mask):
  1. without `trace`: `SET SESSION TRACE` refused, `platform.traces` empty for the principal, `acl_traces()` refused (the
     never set);
  2. with `trace`: a SELECT, a refused read, a duckdb error and a batch → one record each, in order, with text as
     written, outcome, the client's error, objects, timings > 0, `rows_out`; no `plan` / `objects_profile`;
  3. with `trace` + `explain`: `plan` and `objects_profile` in virtual names, the row policy's lookup as `policy`; no
     physical name, predicate literal or claim value in any column (the spec 074 redaction test, over the record);
     a `CREATE USER … PASSWORD` recorded with `?` in place of the password;
  4. another principal's `platform.traces` sees none of them; two `ACL ROLE` sessions of one role see only their own
     session's; `observe`'s sees them all with literals as `?`;
  5. the time cap stops recording; `RESET SESSION TRACE` stops; records stay readable until `acl_trace_keep_minutes`;
  6. per-session and node-wide limits drop the oldest and count them;
  7. `CREATE SECRET`'s literals replaced; a prepared execution records the parameter count, not values;
  8. `SET SESSION '<id>' TRACE` (`operate`) on a principal with and without `trace`; `ACL TRACE '<id>' …` still the
     prefix's marker and `SET SESSION trace = …` still duckdb's; a session script's `SET SESSION TRACE`;
     `acl_sessions().trace_until`; the `trace_on` / `trace_off` events.
- `test_acl_trace.cpp`: a session's trace across `QueryBegin` / `QueryEnd` on a Flight-like session (prepared + executed,
  a stream ended early), and spec 135's state carrying `trace_until`.
- e2e: quack (`quack_query_by_name(…, 'SET SESSION TRACE FOR 5 MINUTES')`, a query over the attached catalog, then
  `platform.traces` through `quack_query_by_name`), Flight (`stream.sh`: a stream's record arrives when it closes).

## Alternatives considered

- **Text on an audit event, read through the audit**: rejected. Spec 069 keeps the audit free of statement text,
  because it goes to sinks the operator ships elsewhere. A trace is the client's, with its own access and retention.
- **`SET acl_trace = …`** (a setting): rejected. Spec 068's allowlist holds render-only settings, and a right is a
  capability checked where it is used, not a setting.
- **Functions `acl_trace_start()` / `acl_traces()` for the principal**: rejected for one statement family and one view.
  The operator's form is the same statement with an id, it answers like every management statement, and the view is
  narrowed as the platform's views are.
- **Per principal instead of per session**: the switch is per session (the owner's "на своей сессии"), and the read is
  per principal, so a later session reads an earlier one's records.
- **Records in the policy catalog, or shipped between nodes**: rejected for the release. That is write load and
  statement text in the policy database. Reading across nodes is a follow-up (below).
- **The rewritten statement**: rejected. It is the policy itself: physical names, predicates, claim values.

## Follow-ups

- **Across nodes**: the console (or hugr-node) reads `platform.traces` on each node, or acl-otel exports records as
  spans with the text, as an operator's opt-in. The latter needs a hook of its own in duckdb-ext-common's contract, not
  the audit's.
- Parameter values, as the client's opt-in.
- The plugin: a "Trace" view on a connection (start / stop / the records).
