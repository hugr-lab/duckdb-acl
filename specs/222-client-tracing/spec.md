# Spec 222: a client traces its own statements

- **Status**: implemented
- **Date**: 2026-12-17
- **Author**: the owner's request (2026-12-11, into the release 2026-12-17; accepted 2026-12-17), Claude
- **Builds on**: spec 052 (`explain`), 069 (no text on an audit event), 074 (the execution profile), 117 (the platform
  catalog), 155 (a principal's error), 157 (a key in place of a value), 179 (what a management statement answers), 190
  (registries in the buffer pool), 200 (the client's own text)

## Summary

A client that holds the new explicit capability `trace` can switch its own session into a tracing mode. For a limited
time the node then records each statement of that session:
- the text as the client wrote it;
- what came of it, and the error the client was told;
- the virtual objects it named;
- how long the decision and the execution took;
- how many rows came back.

A principal that also holds `explain` also gets how each statement ran: the plan tree, with the time and rows of each
operator, in virtual names.

The client reads its records back itself, from any session of its own on that node, through `platform.traces`. The
operator's `observe` reads everyone's records there, with literals replaced by `?`.

Records live only in a bounded registry in the node's memory. They never enter the audit stream, so spec 069's rule
holds: no statement text on an event.

## Problem

Debugging ETL on the platform (the spec 020 load test, dbt over quack) runs into two gaps:
- The audit shows only acl's decisions about a statement, with no text: spec 069 forbids it.
- Timings exist only in the operator's `profile` event (spec 074), which the client cannot read.

So a dbt developer whose model is slow or refused cannot see which of dbt's generated statements it was, how long it
took, or where the time went. All of that exists on the node while the statement runs. None of it is the client's to
read today.

## Design

### The capability: `trace`

- `trace` is an explicit capability of the MAIN catalog grant, like `explain` (spec 052), `temp` (050) and `secrets`
  (082). It is never part of the unstated default and never inherited.
  - It is granted with `GRANT CATALOG c TO ROLE r WITH (…, trace) MAIN`, and read by
    `PolicyStore::PrincipalMainCap(principal, "trace")`.
  - The platform views' caps STRUCT (`CAPABILITIES`) gains a `trace` field. The plugin reads its fields by name, so
    an extra field is harmless to it.
  - A node of an older build keeps the stored word without acting on it: an unknown capability is kept as written
    (design 004), so no schema step is needed.
  - The memory store holds no MAIN grant, so it answers no.
- How a statement **ran** - the operator tree, the rows scanned, the source's pushdown - is also what
  `EXPLAIN ANALYZE` shows. Those fields are recorded only when the principal also holds `explain`. Rows scanned against
  rows kept would be a count of the rows the principal may not read.

### Switching it on

The form follows the session family's (`SET SESSION … VIEW AS`, `SET SESSION '<id>' AUDIT LEVEL`):

```sql
SET SESSION [ '<ops id>' ] TRACE [ FOR <n> MINUTE[S] ]
RESET SESSION [ '<ops id>' ] TRACE
```

| who | form | right |
| --- | --- | --- |
| the principal, its own session | `SET SESSION TRACE FOR 30 MINUTES`, on any door: Flight, a gateway's `ACL SESSION '…'`, or quack through `FROM quack_query_by_name('<alias>', 'SET SESSION TRACE FOR 30 MINUTES')` (dbt's `on-run-start`) | the `trace` capability, judged in place of an administration scope (`Kind::TRACE` in the override, as `GRANT SECRET` is judged by `secrets`); a batch of its own |
| an operator, another session | `SET SESSION '<ops id>' TRACE …` / `RESET …`, or `platform.session_trace(session, minutes)` | the `operate` bundle (spec 118, as `KILL SESSION` and `PROFILE SESSION`) |
| a session script (spec 181), the node's own code | `SELECT acl_session_trace('', <minutes>)`: `''` is the session the statement runs under | the node |

- **How it runs.** Both forms compile to `acl_session_trace(<id>, minutes)`: -1 means the default, 0 means no longer
  traced.
- **The answer** is spec 179's `(ok, message)`: the time until which the session is traced, or for `RESET` how many
  statements the session's trace left. Asked to reset a session that is not traced, it says `the session was not
  traced`.
- **The right stays the role's.** The function refuses a session whose principal does not hold `trace` (`tracing needs
  the trace capability`), whoever calls it: the principal, an operator or a script.
- **`FOR <n> MINUTES`** takes a whole number above zero.
- **Never a marker's word.** `TRACE` is the prefix's own marker word (`ACL … TRACE '<id>'`), so the statement never
  starts with it.
- **A word duckdb does not have.** The routing reads `SET SESSION TRACE` and `RESET SESSION TRACE` as acl's. duckdb
  has no setting by that name.
- **A trace is per session**, as the owner put it ("на своей сессии").
  - A quack `ATTACH` is one node session (the catalog's connection id), so dbt's `on-run-start` covers its models.
  - A re-`ATTACH` opens a new session, which starts untraced.
  - A statement with a per-statement prefix and no session (`ACL ROLE …` alone) cannot be traced: there is no session.
- **Bounded in time.** The default is 15 minutes, capped by `acl_trace_max_minutes` (GLOBAL, 60; a longer request gets
  the cap, and the answer says so). The session stops recording by itself when the time is up. `SET SESSION TRACE`
  again restarts the clock.
- **Where it is kept.**
  - The switch rides on the session record (`Session::trace_until_us`, copied by `SessionRefOf`). It is shown by
    `acl_sessions()` (`trace_until_us`) and `platform.sessions` (`trace_until`).
  - It stays on the node: spec 135's session state does not carry it, because an older node refuses an unknown key.
    A session that moves is untraced on the new node until it is switched on again.
- **A traced session's statements are profiled** whatever `acl_profile_level` says. The level alone decides the
  `profile` event.
  - The doors pass `traced` to `ProfileConnectionFor` before each execution.
  - On the gateway path, `AclProfileState::QueryBegin` switches it.
  - This also covers a gateway's `ACL SESSION` statements (door `session`) and the anonymous `ACL ADMIN`. Until now
    `QueryBegin` left both to a door that never switched them, so spec 074's level never reached them: only Flight and
    quack switch for themselves.

### The record

There is one record per traced statement. Each statement of a batch gets its own record, each execution of a prepared
statement gets its own, and a stream's record is made when the stream closes. A PREPARE is not an execution, so it
leaves no record.

- **An execution** is recorded in `AclProfileState::QueryEnd` (`RecordTrace`), after spec 155's scrub, so the error is
  the one the client reads. The decision's note carries what it needs: the client's text, the session's trace deadline,
  the decision's time, the parameter count, and each physical name with its canonical virtual name. Flight refreshes the
  deadline on a prepared statement's note before each execution.
- **A refusal never runs**, so it is recorded where it is decided (`StatementAudit::RecordRefusal`).
- **The read of the records** (`platform.traces`) is not recorded.

| field | `trace` | `+ explain` | meaning |
| --- | --- | --- | --- |
| `ts`, `seq`, `session`, `door`, `subject`, `roles` | ✓ | ✓ | when, the node's order, the session's ops id, the door, who |
| `text`, `text_truncated` | ✓ | ✓ | the statement **as the client wrote it**: on a bound connection its text, under a prefix the text past the head (never a token or a session handle); cut at 256 KiB |
| `statement`, `objects` | ✓ | ✓ | the class, and the virtual objects with the capability each needed, as on the decision event |
| `outcome`, `error` | ✓ | ✓ | `ok` / `error` / `denied`; the message the client was told: duckdb's error after spec 155's scrub, acl's refusal as raised (a store's failure by its class, spec 211) |
| `decide_us`, `exec_us` | ✓ | ✓ | acl's decision (`rewrite_us`); and the execution from its begin to its end, a stream's fetches included |
| `rows_out` | ✓ | ✓ | the rows the client received (the top operator's) |
| `params` | ✓ | ✓ | how many parameters the statement takes - never their values |
| `explained` | ✓ | ✓ | whether the fields below were recorded |
| `rows_scanned`, `bytes_read`, `peak_memory` | | ✓ | the statement's totals from the profiler |
| `objects_profile` | | ✓ | per object read: `{object, scans, rows, rows_scanned, timing_us, filters, projections, dynamic_filters}` |
| `plan`, `plan_truncated` | | ✓ | spec 074's tree (≤ 256 nodes, depth ≤ 32): operator type, rows, cumulative time, the pushdown's counts. A scan is named by the virtual object whose physical name it reads (`TraceWalk`, over the pairs `NotePhysical` noted). A scan of a table the client did not name (a row policy's lookup, a guard's read) is `policy`, with no name |

### Where it lives, and who reads it

- **A registry in the store.** `TraceRegistry` on `PolicyStore` belongs to the instance, and its bytes count in the
  buffer pool (`PoolHeld`, spec 190). Records are keyed by the principal's identity, `TraceIdentity` =
  `<issuer>|<subject>`, so every session of the same person on the node reads them. Three bounds, all GLOBAL settings:
  - `acl_trace_keep_minutes` (60): how long a record outlives the trace that made it;
  - `acl_trace_max_records` (10000): per session, the session's oldest dropped first;
  - `acl_trace_max_bytes` (64 MiB): the node's, its oldest dropped first.

  Nothing is written to disk, to the policy catalog or to another node. A restart drops the records.
- **One view, `platform.traces`** (`PlatformTracesSql`). It is a node view, and the rewriter builds it for its reader:
  - **`observe`** (or a point grant on the view; never on the quack door) reads every principal's records. Literals are
    replaced by `?` (`RedactLiterals` on duckdb's tokens; a comment goes too, and what the tokenizer cannot read is `?`
    from there), and `error` is only its class: the refusal's reason code, or the exception type.
  - **A principal holding `trace`** reads its own, on every door, quack included: there the platform catalog is
    otherwise hidden, and dbt reads its records through `quack_query_by_name`. The text is as written, because it is
    the client's.
  - **A principal with no subject** (a role a gateway asserts) reads only the session it reads from. A role is not a
    person: two people behind one role must not read each other's statements.
  - **Anyone else** gets `no access to object platform.traces`.

  The reader's scope is kept under a random key (`TraceRegistry::NoteScope`). The SQL carries the key
  (`acl_traces('<key>')`), never an identity, and adds no parameter. `acl_traces()` with no argument is the operator's
  own unredacted read. Like every `acl_*` name, it is in the never set.
- **What it is not**: an audit event, the audit ring, the file sink or acl-otel. Spec 069 holds. The audit gets the
  switch only:
  - a `session` event `trace_on` / `trace_off` at DECISIONS level, with the principal and session, never a text;
  - the counter `acl.trace.switched{door, to}`;
  - the gauges `acl.trace.held_bytes`, `acl.trace.records` and `acl.trace.dropped`.

### A statement that carries a credential

`CarriesCredential` reads, on duckdb's tokens, each statement's head and the functions it names:
- `CREATE [OR REPLACE] [PERSISTENT | TEMPORARY] SECRET`;
- `CREATE` / `ALTER USER` (the `ACL` marker allowed in front);
- `ATTACH` (a connection string, an option's password);
- `SET` / `RESET` of a setting whose name holds `secret`, `password`, `token`, `key` or `credential`;
- a call of `create_user`, `reset_user_password` or their `acl_` names.

Such a statement is stored with its literals replaced, even for its own writer: the registry outlives the call, and
`observe` reads it.

## Enforcement & security

- **Never another principal's.** A principal's read is narrowed to its own identity, or to its own session when it has
  no subject. A session is traced only when its own principal holds `trace`.
- **Never more than the principal may know.**
  - The text is the client's, and the error is what the client was told.
  - The objects are the virtual names it used.
  - The plan and the per-object rows are `explain`'s, in virtual names, with policy scans unnamed.
  - Never the rewritten SQL, a physical name, a policy predicate or mask, a claim value, a token, a session handle, or
    a parameter's value.
- **Never in the audit** (spec 069). Records are a store of their own, with their own access.
- **Bounded**: time (the cap), count (per session), bytes (node-wide, in the buffer pool), text (256 KiB) and plan (spec
  074's limits). A record that cannot be built is dropped and never fails the statement: `RecordTrace` and
  `RecordRefusal` catch everything, and the gauge readers never throw (spec 221).
- **Fail closed.**
  - Without `trace`, `SET SESSION TRACE` is refused, and `platform.traces` does not exist for the principal.
  - An unknown session id is an error.
  - A key no longer kept reads nothing.

## Testing

- `test/sql/acl_trace.test` (a policy catalog, JWT sessions of the test IdP) covers what is decided:
  - without `trace`: `SET SESSION TRACE` and `platform.traces` are refused; `acl_traces()` is refused (the never set);
  - the switch and `acl_sessions()`'s `trace_until_us`;
  - a refusal as a record (its text, its error);
  - the read of the records is no record;
  - `CREATE USER … PASSWORD` stored with `?`, even for its writer;
  - another principal reads none of them;
  - `observe` reads them with literals as `?` and errors by class;
  - the per-session limit drops the oldest;
  - `RESET` and the records that stay;
  - the operator's form, on a principal with and without `trace`;
  - the time cap; `FOR 0 MINUTES` refused; a batch refused; the prefix's own `TRACE` marker still the marker;
  - the `trace_on` events, and no text anywhere in the audit.
- `test/cpp/test_acl_trace.cpp` covers executions, as top-level statements; a `query()` subquery runs nested, so its
  execution meets no note:
  - an ok and an error record, in order, with text, rows, timings and the client's error, and no plan without
    `explain`;
  - a prepared statement: one record per execution, `params` 1, none for the PREPARE;
  - with `explain`: the plan and the per-object profile in virtual names, the row policy's scan as `policy`, no
    physical name, policy text or literal;
  - `observe`'s redaction of an executed statement;
  - nothing recorded after `RESET`.
- Spec 074's `test/sql/acl_profile.test` still passes now that a gateway's session statements are profiled.
- As merged, `acl_trace.hpp` declared `class PolicyStore;` for a struct, and main's distribution build failed to
  link on windows_amd64 only. Fixed with the other two such declarations (`DBConfig`, `CompiledGrammar`); the
  lint job's `scripts/ci/check_forward_decls.py` now refuses a forward declaration whose class-key is not its
  definition's.

## Alternatives considered

- **Text on an audit event, read through the audit**: rejected. Spec 069 keeps the audit free of statement text,
  because the audit goes to sinks the operator ships elsewhere. A trace is the client's, with its own access and
  retention.
- **`SET acl_trace = …`** (a setting): rejected. Spec 068's allowlist holds render-only settings, and a right is a
  capability checked where it is used, not a setting.
- **Functions for the principal** (`acl_trace_start()` / `acl_traces()`): rejected in favour of one statement family
  and one view. The operator's form is the same statement with an id, it answers like every management statement, and
  the view is narrowed as the platform's views are.
- **`TRACE SESSION …`** (as `PROFILE SESSION`): rejected. `TRACE` begins the prefix's marker.
- **Per principal instead of per session**: the switch is per session, as the owner put it. The read is per principal,
  so a later session reads an earlier one's records.
- **Records in the policy catalog, or shipped between nodes**: rejected for the release. That would be write load, and
  statement text in the policy database.
- **The rewritten statement**: rejected. It is the policy itself: physical names, predicates, claim values.

## Follow-ups

- **Across nodes**: the console (or hugr-node) reads `platform.traces` on each node, or acl-otel exports records as
  spans with the text, as an operator's opt-in. The latter needs a hook of its own in duckdb-ext-common's contract, not
  the audit's.
- **The switch in spec 135's session state**, once every node of a cluster reads the new key.
- **`SET SESSION TRACE` as a session script's statement**: a script runs as the node, and its management statements are
  refused today.
- **Parameter values**, as the client's opt-in.
- **The plugin**: a "Trace" view on a connection (start, stop, the records), and `trace` in the grant editor.
