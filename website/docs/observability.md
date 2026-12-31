# Observability: the audit, the metrics and the execution profile

Three questions an operator asks about a node, and the signal that answers each:

| question | signal | where it comes from |
| --- | --- | --- |
| *what was decided* about a statement, and why | the **audit** (spec 069): one event per decision, refusal, session, ingest, door, policy and keys occurrence | acl's grammar, where it decides the statement (spec 200) |
| *how much* of everything is happening | the **metrics** (spec 069): counters derived from the events, gauges the owners register | `acl_metrics()`, `GET /metrics` on the quack listener |
| *what then happened* when the statement ran, and where the time went | the **execution profile** (spec 074): one `profile` event per decided statement executed | a per-connection hook duckdb calls when the query ends |

All three are the operator's. No function hands any of it to a principal; the ring, the file sink and
the registered sinks (acl_otel) are the only readers. This page describes the three in that order.

## The audit

Every decision the node makes about a principal is one **event** (spec 069): a statement admitted or refused
(with the objects it touched and the capability judged for each), a management statement, a session
opened / closed / refused / moved / refused a move (spec 135: the items it carried or lost, by name - never a value,
reason codes `session_pinned`, `session_unrestorable`, `session_unreadable`), an ingest completed with its row count, a Flight ticket issued / redeemed /
expired / presented by somebody else, a Flight result stream ended (consumed, cancelled, superseded,
capped, failed - with the rows that went out) or an ingest its client cancelled, the password
handshake, a policy reload or source error, a source a listing could not read (`source_unreadable`, spec 136), a
principal's roles uniting into cells none of them reads (`role_union_widens`, spec 146 - see
[security](security.md)), a record a client's `ROLLBACK` could not take back (`record_not_undone`, spec 154 - see
[management SQL](management-sql.md#a-record-follows-the-clients-rollback)), a write the policy store refused
(`write_failed`, spec 219: its stage and class, `reason_code` `write_conflict` or `store_error`), a keys refresh. An event carries who (subject, roles - never a claim value), where (`door`, the session's ops
id - never the handle), what (the statement class - never the text), the verdict, and on a refusal
one `reason_code` from a bounded taxonomy (`no_access`, `capability`, `read_only`, `function_denied`,
`statement_type`, `unchecked_predicate`, `setting_denied`, `parse`, `principal`,
`mgmt_unauthorized`, `ddl_home`, `draining`, `at_capacity`, `wrong_resource_group`, `door` (no role
of the principal may use the door - spec 251), `session_script` (a session
script refused the session, or failed under `CONTINUE` - spec 181), `source_error`,
`unavailable`, `write_policy`, `policy_error`, `write_conflict`, `store_error`, `act_as` (a pool's call acting for a
user that cannot be run as the user - spec 223)) plus the refusal text. An event of a statement a pool ran for a user
names the pool too (`actor_subject`, `actor_session`; the file adds `actor_issuer`, `actor_client`), and the gauge
`acl.sessions.acting` counts the pools' records of their users.

- **Levels** - `SET GLOBAL acl_audit_level = 'off' | 'denied' | 'decisions' | 'all'` (default
  `decisions`): refusals only (and the warnings that refuse nothing: spec 146's `role_union_widens`, spec 154's
  `record_not_undone`); every statement/admin/ingest decision (and a session seated on a draining
  node, spec 066's exception); plus the session, door, policy and keys lifecycle. `acl_session_audit_level(<ops id>, <level>)` overrides it for one live session
  (the operator's call, never the principal's). Whatever the level, the **counters count**: metrics
  are a state of the node, audit is a record of it.
- **Profiles** - one `profile` event per decided statement executed, under `acl_profile_level` (default `off`),
  carrying what the execution cost - see [the execution profile](#the-execution-profile).
- **Where it goes** - a ring of the last `acl_audit_buffer` events (default 10000), read with
  `acl_audit_events()`; optionally one JSON line per event appended to `acl_audit_sink` (a path or
  URI through duckdb's filesystem, so an object store rides httpfs); and any sink an extension
  registers through `acl_audit.hpp` (the [`acl_otel`](https://github.com/hugr-lab/acl-otel) extension
  ships OTel logs and metrics; loaded beside `acl`, either order). Delivery
  is off the decision path: a bounded queue (`acl_audit_queue`) and one audit thread; when a sink is
  slow the queue drops and **counts** (`acl_audit_dropped()`, `acl.audit.dropped`) - a statement is
  never slowed by its own audit.
- **Its memory** (spec 190) - what the queue and the ring keep is counted in duckdb's buffer pool (the `EXTENSION`
  tag of `duckdb_memory()`, gauge `acl.audit.held_bytes`), so `memory_limit` sees it, and bounded in bytes beside
  the counts: `acl_audit_queue_bytes` and `acl_audit_buffer_bytes` (GLOBAL, 64 MiB each; 0 = the count alone) - past
  the queue's bytes an event is dropped, past the ring's the oldest go. An event is reserved in the pool where it is
  emitted: when the pool has no room for it (nothing left to evict), it is dropped and counted
  (`acl.audit.dropped{where=pool}`) - the audit never takes the memory a query needs.
- **Tracing** - a statement's trace is `TRACE '<correlation id>'` and `PARENT '<W3C traceparent>'`:
  in a gateway's prefix (a gateway calling `acl_session_sql` sets `acl_correlation_id` /
  `acl_traceparent` on its connection first), and on a door's bound connection the door's call
  context - a Flight client's `x-correlation-id` and `traceparent` headers, else what the client set on
  its session (`SetSessionOptions`, a quack client's `SET` - spec 068's allowlist), else the session's
  record (spec 200); a gateway's prefix without them takes its connection's `acl_correlation_id` /
  `acl_traceparent`. Every event of that statement carries both. A statement with no `traceparent` from any
  of these gets one the node makes (random ids, flags `00`, not sampled), marked `trace_minted` on its
  events (spec 204), so an exporter can tell it from a caller's. The statement's trace goes on with the work
  it causes: tresor sends it to its service as the `traceparent` header, also for what the node writes as
  itself (a native user and its grant), so acl's event and the secrets service's audit carry one
  `trace_id`. A prepared statement keeps the trace it was decided under for each execution.
- **Node identity** - `acl_node_id` (default `<hostname>:<pid>`) is on every event and metric row, so
  a fleet's streams merge without ambiguity. Nodes never share audit state; a central view is the
  collector's job (spec 069, "In a fleet"). The routing name a front reads, `acl_node_label`, is a
  separate setting (spec 134; see [deployment.md](deployment.md)).
- **What a refusal's text may carry** - our own message, which names virtual objects and nothing
  else, with three exceptions the audit closes itself: a `parse` refusal is a fixed sentence (the
  parser would echo the statement's text, and a literal in it could be a secret); a `principal`
  refusal has its quoted values blanked (the issuer or algorithm of a token nobody verified is the
  caller's to make up); an `ingest` failure that is the physical source's keeps only the error's
  class (`acl: the source refused the write (Constraint Error)`), never the row it refused. Reasons
  are cut to 512 bytes, trace ids to 128.
- **One source cannot drown the others** - at most `acl_audit_denials_per_second` (default 100)
  refusals per second per source (a session, else a principal, else a door) are recorded; the rest
  are counted exactly like the recorded ones (`acl.denials` stays true) and show as
  `acl.audit.dropped{where=rate_limit}`. Allowed decisions are not limited. `0` disables the limit.
- **Each trace marker once** - a second `TRACE` or `PARENT` written in the SQL text behind a gateway's
  prefix is a parse refusal, not a replacement of the one the gateway composed; on a bound connection the
  markers are the door's call context and no statement of the client's text.

### What the audit guarantees

- **Emitted after the decision, off its path.** acl's grammar emits one event per statement it decides (or one for
  its refusal), the store one per session opened / closed / refused, the doors one per ingest completed, ticket and
  password handshake, the catalog backend one per reload, write and source error. A slow or throwing sink costs
  dropped events, counted, never a slower statement; a level of `off` still counts.
- **No secret in an event.** An event never carries a claim value, a session handle or statement text - the subject
  and roles, the session's ops id and the statement class stand in for them - and the JSON-lines file sink writes
  exactly those fields.
- **Bounded.** A refusal names one code of a bounded taxonomy: every refusal site names its own, and a failure nobody
  noted falls to the phase it escaped from (`parse`, `principal`, `mgmt_unauthorized`, `policy_error`). Metric
  attributes are drawn from bounded sets, so a metric row can never name a role, a subject or an object
  (`acl_audit.test` pins it). With reasons cut to 512 bytes and trace ids to 128, a caller cannot grow the ring.
- **No flood pushes the others out.** With at most `acl_audit_denials_per_second` refusals recorded per source (all
  are counted), a flood of cheap refusals cannot push other principals' records out of the ring, the queue or a
  sink.
- **The operator's alone.** The audit surface is refused to a principal like every other operator function; the
  Prometheus route and the load report are opt-in (`acl_metrics_endpoint`) and answer only a bearer token whose
  roles hold the `observe` scope (spec 097) - `acl_observe_unauthenticated` is the operator's explicit opt-out for a
  private address. They publish counts and states, never a principal, a handle or an object name.

## The metrics

`acl_metrics()` answers every counter and gauge with its attributes as JSON:
`acl.decisions{verdict,kind,door,statement}`, `acl.denials{reason_code,door}`,
`acl.sessions.opened/refused/closed`, `acl.sessions.moved/move_refused` (spec 135), `acl.sessions.live`,
`acl.door.handshakes`,
`acl.door.tickets{outcome}`, `acl.door.streams{door,outcome}` (result streams ended, by outcome,
plus `ingest_cancelled` - the stream in the other direction) and the gauge
`acl.door.streams_open{door}` (result streams pulling right now) - spec 070,
`acl.ingest.statements`, `acl.admin.statements{scope}`,
`acl.policy.version/staleness/reloads/writes/source_errors`, `acl.policy.write_retries{version}` (a write that took
its version row again after another node's commit - spec 219), `acl.policy.write_failures{stage,class,conflict}` (a
write the store refused), `acl.policy.cache_loads{kind}` (the keys read from the
policy store into the node's caches - `role`, `names`, `object`, `function` chunks, and the `listing` / `callable` sets
built from them, a listing page's `listing_order` / `listing_schemas`, and `listing_keys` - the sources a listing's scope
reads, asked of the store when the scope does not name its tables' schema and name; concurrent statements asking for
one key load it once), `acl.policy.checks{cache}` and `acl.policy.check_us{cache}` (statements whose rights were checked, and the microseconds it
took: `hit` = nothing was read from the policy store, `miss` = something was), `acl.policy.read_us` (time spent reading the
store), `acl.policy.cache_evictions` (entries dropped over `acl_policy_cache_limit`), `acl.policy.memory_waits` (reads of
the store that waited for memory), `acl.streams.queue_passed{ask,line,outcome}` and `acl.streams.queue_wait_us{ask,line}`
(statements that passed the doors' memory line - `at_once`, `admitted` after a wait, `refused`, `interrupted` - and the
time they waited), `acl.listing.sources_unreadable{class}` (a
source schema a listing could not read, by the exception's class - spec 136), `acl.jwks.refreshes/age`,
`acl.audit.events/dropped/sink_errors/queue_fill/ring_fill/held_bytes`, `acl.memory.gave_way` and
`acl.memory.statements_ended` ([a node short of memory](serving.md#a-node-short-of-memory); in a container with a memory
limit), `acl.container.cpu_wait_percent` (in a container whose kernel says it: the share of the last minute a thread waited for a CPU), `acl.registries.held_bytes` (what the
node's principal texts and write guards keep in the buffer pool, spec 190), `acl.node.draining/uptime/info`.
Attribute values come from bounded sets only - never a role, a subject or an object name.
`acl.door.observe{door,surface,result}` (reads of the load report and the metrics, spec 097).
`acl.lineage.events{event_type}`, `acl.lineage.approximate`, `acl.lineage.dropped`,
`acl.lineage.errors`, `acl.lineage.parent_invalid{door}` (see [Lineage](lineage.md)).
`SET GLOBAL acl_metrics_endpoint = true` adds `GET /metrics` (Prometheus text) to the quack door's
listener, for a bearer token holding `observe` (spec 097; see
[the load report](serving.md#seats-and-the-load-report)); 404 while off.
A node running `acl_otel` exports the same counters and gauges over OTLP and needs neither.

The whole surface - `acl_audit_events()`, `acl_metrics()`, `acl_session_audit_level`,
`acl_session_profile`, `acl_audit_flush`, `acl_audit_dropped`, the settings - is the operator's:
denied to a principal.

## The execution profile

duckdb-acl decides a statement, hands it to duckdb, and duckdb runs it. duckdb's own profiler measures
that run, per connection, and throws the measurement away when the query ends. The extension keeps it:
a `ClientContextState` on every connection of the instance reads the profiler's tree in `QueryEnd`
once and emits one event, kind `profile`, through the same bounded audit pipeline as every other
event. Nothing on the decision path changes; the walk runs after the query, on the ending thread,
and a failure in it never fails the statement.

The event carries:

- `decision_seq` - the `seq` of the statement event whose execution this is. The two are one
  statement: the decision says what was allowed and what it cost to decide, the profile says what
  it cost to run.
- `exec_us` - wall time, the statement's begin to its end. The one interval duckdb measures.
- `cpu_us` - thread time summed over the operators. A scan on eight threads for one second is
  eight seconds here; the number may exceed the wall time and that is not a bug, it is what the
  number is.
- `rows_scanned`, `rows_out`, `bytes_read`, `bytes_written` - the statement's totals.
- `peak_memory` - the buffer pool's peak while the statement ran; `memory_allocated` - what it
  allocated in total; `blocked_us` - thread time spent blocked.
- `sources[]` - one entry per attached source the statement read, rolled up over its scans:
  `source` (the attached database the rewrite resolved the scan to: `pg`, `lake`, `memory`),
  `kind` (the scanner: `postgres_scan`, `ducklake_scan`, `table_scan`, `read_parquet`, ...),
  `scans`, `rows`, `rows_scanned`, `timing_us`, `bytes`, and the **shape of the pushdown**:
  `filters` (how many predicates the scanner took on itself), `projections` (how many columns),
  `dynamic_filters` (a join filter reached the scan). A file scan has no catalog: `source` is
  empty, `kind` says the format, `scans` counts the files.
- `plan[]` - the whole tree, preorder, each node with `id`, `parent`, `depth`, `type` (duckdb's
  operator type), the same numbers, and `peak_memory_observed` - the pool's peak seen while that
  operator ran, named so because it is not the operator's own allocation.
- `truncated` - the plan was cut at the extension's limits (256 nodes, depth 32); the rollup is always
  over the whole tree.
- `error` - the execution failed; `detail` carries the error's **class** (`Conversion`, `Binder`,
  `IO`, ...), never its text. A result closed before it ended (a stream superseded or cancelled) is
  no error: `detail` = `aborted`.

How a scan is attributed to a source: duckdb's scanners write a table name into the profile, never
the attached database. The rewriter knows the database, because it resolved every virtual name to a
physical one before the statement ran; the profile matches the scanner's table name against the
tail of a physical name the rewrite resolved. No scanner-specific string is parsed.

### What never leaves

The rules of the audit hold (spec 069): no statement text, no literal, no path, no claim value, no
session handle. The profiler's `query.sql` is never read. The texts of `Filters`, `Projections`,
`Conditions` and `Aggregates` carry the literals of a row-level-security predicate and the claim
values baked into it, so they are **counted**, never quoted; `Filename(s)` carries presigned query
strings, so it is ignored. What is read: the operator type, the scanner's function name, the table
name for attribution only, the numbers. The tests pin it: an RLS predicate with a literal and
`acl_claim('tenant')` appears in no byte of any event.

### What duckdb does on a failure

An execution that fails still profiles: outcome, class, wall time, linked to its decision. Since duckdb
v2.0.1 the profiler keeps a failed statement's tree, in autocommit too (v2.0.0 reset it at the rollback, before
any hook - spec 185), so the tree of the failed execution is in the event. A failure at bind - an allowed
statement duckdb then refused - has no tree either way, and is the one place the audit records that
the allowed statement did not run.

A result closed before anything ended it - a client that stops reading, a stream the session's next
statement supersedes - is aborted by duckdb: in autocommit it is rolled back, so its profile is like
a failure's (outcome, wall time, its tree) with `detail` = `aborted`.

## Switching the profile on

Profiling costs the profiler's own bookkeeping per chunk, measured as noise on a 30M-row join and a
400M-row pipeline, and one event per statement into the bounded pipeline. It is off by default: a
node produces nothing nobody asked for.

The level in force for a statement is decided by whoever runs it, before it runs, first answer
wins:

1. **The operator's switch on the session** - `acl_session_profile(<ops id>, 'off' | 'sampled' |
   'all')` (`''` clears), or the management form `PROFILE SESSION CURRENT | '<ops id>' ON | ALL |
   SAMPLED | OFF` under the `operate` bundle (spec 118; `passthrough` carries it). `CURRENT` is the session the statement runs
   under, so an administrator connected through a door switches their own session; another session
   is named by its ops id from `acl_sessions()`. In force from the session's next statement.
2. **A registered policy's rule** - `SessionPolicy::ProfileFor` (acl_otel answers it from its
   level rules, JSON or the central table, with a `profile` field beside `level`).
3. **The connection's own setting** - `SET SESSION acl_profile_level` on an operator's own
   connection (no session), which outranks the node's GLOBAL there. A principal cannot SET it.
4. **The node** - `SET GLOBAL acl_profile_level = 'off' | 'sampled' | 'all'`.

`sampled` profiles the statements whose trace context carries the sampled flag - the `TRACE ...
PARENT '<traceparent>'` markers of a gateway's prefix, a door's call context (a Flight client's `traceparent`
header) or the session's `acl_traceparent` - so the
caller's tracer decides, the OpenTelemetry way. `acl_sessions()` shows, per live session, the level
in force (`profile_level`) and which of the four decided it (`profile_source` = `override` /
`policy` / `instance`).

A statement nobody decided - the operator's own reads, a door's `BEGIN` - is never profiled, so
`acl_audit_events()` cannot feed itself and a gateway's unprefixed traffic costs nothing.

## Where a profile goes

- **The ring**: `acl_audit_events()` carries the profile's numbers as columns (`decision_seq`,
  `exec_us`, `cpu_us`, `rows_scanned`, `rows_out`, `bytes_read`, `bytes_written`, `peak_memory`,
  `memory_allocated`, `blocked_us`, `truncated`) and `sources` / `plan` as JSON columns; the
  `verdict` of a profile reads `ok` / `error`. NULL on every other kind.
- **The file sink** (`acl_audit_sink`): the event as it is, one JSON line, the profile fields
  present on `profile` records only.
- **The counters**: `acl.exec.statements{door,statement,result}`, `acl.exec.rows{source,kind}`,
  `acl.exec.time_us{source,kind}` - derived from the events, whatever the level records, with
  attribute sets bounded by the doors, the statement classes, the attached catalogs and the
  scanners.
- **acl_otel** (its spec 009): the execution span beside the decision span under the caller's
  request, linked to it; the sources and the operators as span events; a log record whose body is
  the profile whole; histograms per source. Its README says how.

### Reading the numbers honestly

- `exec_us` is the only interval. Operator times are thread time, cumulative, not intervals: two
  operators' times can add up to more than the statement's wall time, and a waterfall drawn from
  them would lie. acl_otel draws operator spans only when asked to, and labels them.
- `peak_memory` is the statement's; `peak_memory_observed` on a node is what the pool showed while
  that node ran, which includes everything else running then.
- "Which source is slow" is a question over nodes as well as over time: catalog names are the same
  across a fleet, so read the per-source numbers beside the node (`node` on every event; the
  resource in OTLP).

## Tracing your own statements

The audit and the execution profile are the operator's. A client that wants to see its own statements - which of the
statements dbt generated was slow or refused, and where the time went - traces its session (spec 222):

```sql
-- the role holds the trace capability (and explain, for the plans)
ACL ADMIN GRANT CATALOG mart TO ROLE etl WITH (select, insert, update, delete, trace, explain) MAIN;

-- the client, on its own session (Flight, a gateway's ACL SESSION; quack: through quack_query_by_name)
SET SESSION TRACE FOR 30 MINUTES;
-- ... its statements ...
SELECT ts, outcome, exec_us, rows_out, text, error FROM platform.traces ORDER BY seq;
```

dbt over quack switches it in `on-run-start` and reads the records afterwards the same way:

```yaml
on-run-start:
  - "FROM quack_query_by_name('hugr', 'SET SESSION TRACE FOR 30 MINUTES')"
```

```sql
FROM quack_query_by_name('hugr', 'SELECT seq, outcome, exec_us, text FROM platform.traces ORDER BY seq');
```

What a record holds:

- `text`: the statement as the client wrote it. Under a prefix, only the text after the head - never a token or a
  session handle. Cut at 256 KiB.
- `outcome` and `error`:
  - `ok`;
  - `error`: duckdb's error, as the client got it;
  - `denied`: acl's refusal, as raised.
- `objects`: the virtual objects it named, each with the capability it needed.
- `decide_us`: acl's decision.
- `exec_us`: the execution from its start to its end, including a stream's fetches.
- `rows_out`: the rows the client received.
- `params`: how many parameters the statement takes - never their values.
- **With `explain` as well** (`explained`): `rows_scanned`, `bytes_read`, `peak_memory`, then:
  - `objects_profile`: per object read, its scans, rows, rows scanned, time and pushdown counts;
  - `plan`: the operator tree as JSON, with the limits and meanings of the [execution profile](#the-execution-profile).

  A scan is named by its virtual object. A scan of a table you did not name (a row policy's lookup) is `policy`, with
  no name. These need `explain` because rows scanned against rows returned counts rows you may not read - the same
  thing `EXPLAIN ANALYZE` shows.

What a record never holds: the rewritten SQL, a physical name, a policy's predicate or mask, a claim value, a
parameter's value. Of a statement that carries a credential only its beginning and the object's name are kept, even for
its writer - `CREATE SECRET sales_s3 (redacted)`: `CREATE SECRET`, `CREATE` / `ALTER USER`, `ATTACH`, a `SET` of a setting
named like a secret, password, token or key, a call of `create_user`, `reset_user_password` or an `acl_*` function.

**Who reads what.**
- A principal reads its own records: those of its identity (issuer and subject), from any of its sessions on the node.
- A role a gateway asserts (no subject) reads only the session it reads from.
- `observe` reads everyone's, with string and number literals as `?` and an error by its class.
- Reading the records is not recorded.

**Where they live.** In the node's memory, counted in its buffer pool, and nowhere else: not the audit, not the sinks,
not acl-otel. The audit sees only that a session was traced: a `session` event `trace_on` / `trace_off`, and
`acl.trace.switched{door,to}`. The records are bounded by:

| setting (GLOBAL) | default | what |
| --- | --- | --- |
| `acl_trace_max_minutes` | 60 | the longest a trace runs |
| `acl_trace_keep_minutes` | 60 | how long a record stays after its trace ends |
| `acl_trace_max_records` | 10000 | a session's records; its oldest go first |
| `acl_trace_max_bytes` | 64 MiB | the node's records; the oldest go first |

The gauges `acl.trace.records`, `acl.trace.held_bytes` and `acl.trace.dropped` show what they hold. A restart drops
the records.

**Per node.** A trace and its records are the node's. quack is sticky to its node, so dbt reads its own. A Flight
session that moved to another node is untraced there until it is switched on again.

## Examples

```sql
-- the node profiles every decided statement
SET GLOBAL acl_profile_level = 'all';

-- the newest profile: how long, how many rows, and which source took the time
SELECT decision_seq, exec_us, cpu_us, rows_out, sources
FROM acl_audit_events() WHERE kind = 'profile' ORDER BY seq DESC LIMIT 1;

-- the decision it belongs to
SELECT p.exec_us, s.statement, s.objects, s.rewrite_us
FROM acl_audit_events() p JOIN acl_audit_events() s ON s.seq = p.decision_seq
WHERE p.kind = 'profile' ORDER BY p.seq DESC LIMIT 5;

-- one session, switched on by the operator, off again when done
SELECT acl_session_profile('62F31C2A7615', 'all');
SELECT acl_session_profile('62F31C2A7615', '');

-- the same, by an administrator connected through a door, for their own session
PROFILE SESSION CURRENT ON;

-- the operator's own connection, without touching the node
SET SESSION acl_profile_level = 'all';
```
