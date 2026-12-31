---
paths:
  - "src/acl_audit.cpp"
  - "src/acl_profile.cpp"
  - "src/acl_lineage*.cpp"
  - "src/acl_session_hooks.cpp"
  - "src/acl_trace.cpp"
  - "src/include/acl_trace.hpp"
  - "src/include/acl_audit_pipeline.hpp"
  - "src/include/acl_profile.hpp"
  - "src/include/acl_lineage*.hpp"
  - "src/include/acl_attach_lineage.hpp"
  - "src/include/acl_session_hooks.hpp"
  - "duckdb-ext-common/contracts/**"
  - "test/sql/**/acl_audit.test"
  - "test/sql/**/acl_profile.test"
  - "test/sql/**/acl_lineage*.test"
  - "test/sql/**/acl_trace.test"
  - "test/cpp/test_acl_trace.cpp"
  - "test/cpp/test_acl_audit_*.cpp"
  - "test/cpp/test_acl_lineage_walker.cpp"
  - "test/cpp/test_acl_session_hooks.cpp"
---

# Audit, the execution profile, lineage, a client's trace

Every decision an event (the audit contract in duckdb-ext-common, the pipeline, sinks, metrics), the execution profile
per statement, the acl_connection contract, OpenLineage events and definition lineage, a client's trace of its own
session (spec 222).

**Spec 069 — audit and metrics, layered**: every decision is an event (`AuditEvent`, header-only contract in
`acl_audit.hpp` - since spec 076 in `duckdb-ext-common/contracts/`, with `Principal` beside it in `acl_principal.hpp`):
statement/admin (emitted by the parser override after the decision, with the objects the rewrite touched and the
capability judged for each, `rewrite_us`, and on a refusal one `reason_code` of a bounded taxonomy — the `Reason` enum
every `Deny` site names, carried to the override's catch by a thread-local note), session (open/close/refuse, with door
and duration), ingest (rows, from both doors; quack's drain outcome comes through a `sync.py` patch of the generated
server TU), door (Flight tickets and the password handshake), policy (reloaded/written/source_error, from the catalog
backend's `on_policy`), keys (JWKS refreshed/refresh_failed). The `AuditPipeline` (`acl_audit_pipeline.hpp`,
acl-internal) drains a bounded queue on one thread into registered sinks, a ring (`acl_audit_events()`) and a JSON-lines
file (`acl_audit_sink`); counters are derived from the events whatever the level, gauges are readers the owners
register; `acl_metrics()` answers both, `GET /metrics` on the quack listener when `acl_metrics_endpoint` is on. Levels
`acl_audit_level` = off/denied/decisions/all, per-session override `acl_session_audit_level`. Hooks live in the
ObjectCache (`AuditHooks`, `GetOrCreate` by type string — no RTTI, no acl symbol: a loadable extension is RTLD_LOCAL) so
`acl_otel` ([hugr-lab/acl-otel](https://github.com/hugr-lab/acl-otel), the contract in
`specs/069-audit/extension-requirements.md`; it pins the SAME duckdb as this repo - a pin bump here is a bump there the
same day) registers sinks and a `SessionPolicy` without linking acl. The registry is stamped with
`AuditHooks::CONTRACT_VERSION` (its first member) and reached through `AuditHooks::Reach` on both sides: a registry from
another header revision is refused - the base audits on a private one and says so in `acl.audit.contract`, the extension
does not attach. **Bump the version on any change to what `acl_audit.hpp` lays out.** Trace: `TRACE '<id>' [PARENT
'<tp>']` prefix markers, composed by every door from `acl_correlation_id` / `acl_traceparent` (session-scoped, on spec
068's allowlist; a session's value also lands on its record, since quack composes on a server connection) or Flight's
`x-correlation-id` / `traceparent` headers; each marker once. Never a claim value, a handle or statement text on an
event: a `parse` reason is a fixed sentence, a `principal` reason has its quoted values blanked, a source's ingest error
keeps only its class (`AuditReasonText`, `AuditIngest`); reasons ≤512 bytes, traces ≤128. `acl_audit_denials_per_second`
(100) bounds the recorded refusals per source (counted regardless). Metric attributes from bounded sets only. The
pipeline's worker never holds the instance (settings and the file are the emitting thread's); `PolicyStoreHandle`'s
destructor in the object cache is the shutdown seam. The gauges' readers run under the registry's lock (ext-common spec
009, v0.7.1): `Remove()` waits for a running snapshot, so a reader must not call back into the gauges nor take a lock
held around `Register`/`Remove`.

**Spec 074 — the execution profile**: what the audit decided is one event; what then *happened* is another - kind
`profile`, one per decided statement executed (success or failure), emitted from a `ClientContextState::QueryEnd` on
every connection of the instance (`acl_profile.cpp`; the state registered at load for the connections already open and
by `OnConnectionOpened` after). It carries `decision_seq` (the statement event's `seq`), `exec_us`, `cpu_us` (thread
time summed), rows, bytes, the memory peaks, `sources[]` (the rollup per attached database the rewrite resolved -
`Table` from the profile matched against the tail of a physical name, never a parse of scanner strings - and per scanner
kind, with the pushdown's *shape*: filters and projections counted, `dynamic_filters` seen) and `plan[]` (the tree,
preorder, ≤256 nodes / depth 32, `truncated` past that; the rollup is over the whole tree). Never the statement's text,
a literal, a path or a claim value - the texts of `Filters`/`Projections`/`Filename(s)` are counted or ignored. Levels
`acl_profile_level` = off (default) | sampled (the caller's `traceparent` sampled flag) | all, GLOBAL; the level in
force for a statement (`ProfileLevelFor`) is, first answer wins: the operator's override on the session
(`acl_session_profile(id, level)` / `PROFILE SESSION CURRENT | '<id>' ON | SAMPLED | OFF`, the `operate` bundle since
spec 118, `''`/OFF clears; `acl_sessions()` shows `profile_level` + `profile_source`), the registered
`SessionPolicy::ProfileFor` rule, the connection's own `SET SESSION acl_profile_level` (an operator's connection), the
GLOBAL. The note that links execution to decision is the override's (one per decided statement, with the hash of the
statement's text), taken onto the connection by the batch's first `QueryBegin` and by each statement **whose text
matches** - a PREPARE keeps it for the executions of the prepared text (Flight carries it in the reservation), a
statement nobody decided has no profile, and an unprefixed parse ends what was kept. The profiler is switched per
connection by whoever runs the statement (`ProfileConnectionFor`: the Flight door before each execution, quack's driver
before it submits, `QueryBegin` on the gateway path) and never over a client's own setting. Contract
`AuditHooks::CONTRACT_VERSION` = 2. A failed statement's profile keeps its tree in autocommit too (duckdb v2.0.1); a
result closed before anything ended it (a superseded or cancelled stream) is ABORTED - rolled back in autocommit - and
its profile is the same, `detail = 'aborted'`.

**Spec 078 — the acl_connection contract** (duckdb-ext-common spec 005, `contracts/acl_connection.hpp`, magic `ACLC` v6
since spec 229 / ext-common v0.22.0 - `OnSessionRenewed`; v5 spec 223 - `Principal::actor`, `AclSessionView::statement`; v4 spec 207 - `user_context`;
consumer tresor's delegation): `AclConnection` (a ClientContextState, key
`acl_connection`) names the session a statement runs under - published at QueryBegin from the override's note
(`proto.session`, set only by `ACL SESSION`; the note carries opened/expires from `SessionRefOf`) and withdrawn at
QueryEnd whatever ended it, so a gateway's shared connection never shows one principal's session to the next;
`AclSessionHooks` (ObjectCache) holds `SessionObserver`s that `SessionNotifier` (`acl_session_hooks.{hpp,cpp}`, a store
member) calls: `OnSessionOpen` after verification, before the handle is returned, outside the store lock, the verified
token by reference for the call only; `OnSessionClose` exactly once per open, after it (a close racing its open waits),
queued in `SessionClosed` - every removal's seam - and flushed after the lock by `DeliverSessionNotices` declared before
each closing method's lock_guard; reasons client / idle / expired / killed / door_stopped / shutdown (the store's
destructor). An observer that throws is counted, never fails an open; gauges `acl.sessions.observers` (-1 = another
contract version), `.observer_failures`, `.observer_slow` (>100 ms). Never the handle, never a stored token. **Spec
081**: acl marks the registry at load (`MarkPublisher("duckdb-acl <build> (ACLC <n>)")`), so a consumer that must act for
sessions refuses on a node where nobody publishes them.

**Spec 229 — a session's renewed token reaches who acts for it** (ext-common spec 025, ACLC 6): the Flight door's
`SessionFor`, returning a connection's own live session, calls `PolicyStore::SessionRenewed(handle, token, exp)`
(`JudgeToken` answers the `exp`): the observers hear `OnSessionRenewed` for a JWT not lapsed, of the session's own
principal (`PrincipalIdentity`), later than the last one told (`Session::renewed_until`, which judges nothing - the
session's `expires_at` stays the opening token's). Delivered before the call runs anything: a call with the same token
waits for the one announcing it (`SessionNotifier::BeginRenewal` under the store's lock gives the turn, `Renewed`,
`AwaitRenewals`); a close waits for the renewals. No renewal on the quack door (its protocol has none), for a ticket or
`acl_session_open`; a pool's records (spec 223) are made anew instead. Test `test_acl_session_renewed.cpp` with
`test/e2e/flight/renewed_client.py` as the client.

**Spec 204 - one trace from a statement to the secrets service** (ext-common spec 021: ACLC 3, ACLA 4): a decided
statement the caller sent no `traceparent` gets one acl makes (`MintTraceWhenMissing` where the decision takes its
trace - the prefix path first takes the connection's `acl_correlation_id` / `acl_traceparent`;
`MintTraceparent(PolicyStore::trace_ids)`, the instance's `RandomEngine`, lowercase ids, flags 00), marked
`AuditEvent::trace_minted`; `QueryBegin` publishes `AclStatementTrace` for every statement with a note, session or not
(`PublishStatementTrace`, `published_trace`), QueryEnd withdraws it with the session; acl's own work for a statement
carries it onto its connection (`StatementTraceScope`: `WriteNativeUser` / `DropNativeUser`, the caller's trace by
`CallerTrace`), so tresor sends it to tresor-server for the node's own writes too. A caller's malformed traceparent is
published as none (`WellFormedTraceparent`). `acl_audit_events()` / `platform.audit_events` carry `trace_minted`. tresor
(its spec 054) reads `CurrentTrace` for every caller; acl-otel keeps a minted trace as not the caller's. A prepared
statement keeps its decision's trace. Tests `acl_audit.test`, `test_acl_secrets.cpp`.

**Spec 107 — lineage for OpenLineage**: the node emits a `lineage` event kind (ext-common spec 014, `acl_audit` v3:
`AuditLineage`, delivered only to sinks with `WantsLineage()` and to its own ring `acl_lineage_events()`, never the
audit file). Static: virtual DDL and table functions (`NoteDefinitionLineage` / `NoteFunctionLineage` after the write
queue a task on the `LineageWorker` - the definition read back, bound, walked; a write never waits on it nor fails by
it), grants (per-role tags `acl.role.<r>` = caps / `visible` / `masked` per field path / `.rls`), ATTACH/DETACH
(`NAMESPACE`). Runtime: writes (and a read under a declared parent) - the override copies the statement before the
rewrite onto the profile note, QueryEnd hands each execution to `LineageWorker`, which mirrors what the principal reads
into a scratch DuckDB (empty tables of the exposed shapes under canonical names) and binds the statement there under the
names as written - names stay virtual (the scratch has the node's functions, spec 261). Physical
statements (`ACL NATIVE`, operator SQL) from a pre-optimize hook; a PREPARE is no run (a prepared physical write is
rebound per execution). The walker (`acl_lineage_walker.{hpp,cpp}`) maps bindings to source fields with OpenLineage's
transformations and spec 102 paths. Context: `LINEAGE PARENT/ROOT/JOB` prefix marker,
`acl_lineage_parent/_root_parent/_job` (068 allowlist, session record), Flight and quack `x-openlineage-*` headers - a
parent / root must be `<ns>/<job>/<UUID>` (spec 109, `LineageRunRefCheck`): refused at the marker / SET, Flight
`InvalidArgument`, quack blanked + one `door` event `lineage_parent_invalid`. Settings `acl_lineage_*` (GLOBAL);
`acl_lineage_flush()`, `acl_lineage_resend([vcat])`. Transport is acl-otel's.

**Spec 112 — lineage after the client spikes**: names are OpenLineage's for a SQL endpoint - virtual
`<acl_lineage_namespace>` :: `<vcat>.<schema|main>.<object>` (and `<vcat>.main.<object>` resolves, a fallback in
`PolicyStore::ResolveTable`); the namespace is the cluster's (`ACL CLUSTER SET` on a cluster node, `SET GLOBAL` in a
standalone node's bootstrap), with no default: none = no lineage (`acl_lineage_status()`). A source's identity
(`<scheme>://<host:port>[/db]`, never userinfo) names its physical datasets: the ext-common `acl_lineage_sources`
registry first (hugr node), then `acl_lineage_source(alias, identity)` / `ATTACH … LINEAGE '<x>'` (parser-override
sugar, `acl_attach_lineage.hpp`, read on duckdb's tokens since spec 150 3g-2c; the ATTACH keeps the marker in its text
so its NAMESPACE event is named) / `ACL CLUSTER ATTACH … LINEAGE`, kept per attachment (`weak_ptr<AttachedDatabase>`: a
DETACH ends it). Runs: one per Flight DoPut batch (`LineageBatchBegin/End`, by text hash), held in a client's explicit
transaction (`AclProfileState` TransactionCommit/Rollback → `RUN_ABORT`, `LineageOutcome`), a door's
`Connection::Prepare` is no run (`LineagePrepareScope`), a write is never Submitted for its schema, Flight ingest
carries `LINEAGE` markers (the note survives its BEGIN), a declared read of only metadata or of no rows is no run,
fields carry types (`LineageFieldOf`). acl-otel spec 020 renders `ABORT`.

**Spec 261 — lineage binds against the node's own functions**: `CopyFunctionsForLineage` (acl_lineage_functions.cpp)
registers in the scratch what the node's system catalog has and it lacks - scalar / aggregate / window functions,
macros, types, collations, extensions' settings at their defaults; never by loading by name (a loadable acl's own duckdb
has no `core_functions`, `json`, `icu`). duckdb's own come as they are, any other extension's as a stand-in (signature
only: none of its code runs there), the never set and table functions not at all (a table function's bind opens the
source). A statement that does not bind is `approximate` with the tables the role read as inputs. Test
`test_acl_lineage_loadable.cpp` LOADs the built artifact into a duckdb without acl: what depends on the loadable's own
duckdb is only seen there. **Spec 262**: a DIRECT edge (and a WINDOW one) carries `functions` {name, extension} - what
made the value, innermost first, each once (`LineageContribution::AddFunction`, `LineageWalkOptions::db`); never on a
mask, a filter or another key (it may be the policy's), never the engine's `__` names. ACLA 6 (ext-common spec 026).

**Spec 129 — a catalog's definition lineage on demand** (the node side of acl-clients spec 005, OpenMetadata takes no
`DatasetEvent`): `acl_lineage_definitions([catalog])` (acl_lineage.cpp) - one row per definition edge of every virtual
table and view (`PolicyStore::RelationDefinitionWalk`, the walk the `DATASET` event makes, shared with
`EmitDefinitionLineageNow`), spec 112's names, computed at the call. The operator's as written; under a principal the
rewriter substitutes it (`BuildLineageDefinitionsSubquery`, before the gate, like acl_references): the operator's form
over the catalogs where the principal holds the explicit `lineage` capability (`PrincipalCatalogsWithCap`; never in the
default, on any catalog grant), filtered by its own tables / columns listings. Needs a lineage namespace, not
`acl_lineage_level`.

**Spec 221 — nothing acl answers while its instance is torn down stops the process**: between the instance's last
`shared_ptr` and its object cache's reset the store and the audit registry live on while the instance does not -
acl-otel's metrics thread snapshots the gauges there. `CatalogBackend::SettingInt64` / `SettingBool` / `SettingString`
lock the instance themselves and answer the fallback when it is gone; the store's gauge readers (`with_store`,
`acl.sessions.live`, `acl.jwks.age`) catch what their reading throws (-1 / no series); `SweepCaches` returns on a gone
instance. A reader must never throw - it runs on whoever snapshots. Test `test_acl_instance_gone.cpp` (an object-cache
entry's destructor snapshots in that window).

**Spec 222 — a client traces its own statements**: the explicit `trace` capability (MAIN grant; `PrincipalMainCap`,
`CAPABILITIES`) lets a principal trace its own session - `SET | RESET SESSION [ '<id>' ] TRACE [FOR <n> MINUTE[S]]`
(`AclSessionTrace` / `AclResetSessionTrace`, `AclTraceTarget`, routing `'SET' 'SESSION' 'TRACE'` /
`'RESET' 'SESSION' (… 'TRACE')`) compiled to `acl_session_trace(id, minutes)` (acl_trace.cpp; -1 default 15, 0 off,
capped by `acl_trace_max_minutes`; refuses a session whose principal lacks `trace`, whoever calls; `''` = the calling
session); the own-session form is `Kind::TRACE` in the override (judged by the capability, a batch of its own), another
session's `platform.session_trace` (OPERATE). `Session::trace_until_us` (SessionRef, `acl_sessions().trace_until_us`,
`platform.sessions.trace_until`; not in spec 135's state). A traced statement's record (`TraceRecord`, `TraceRegistry`
on the store - pool-held, `acl_trace_keep_minutes` / `_max_records` per session / `_max_bytes`): an execution's in
`AclProfileState::RecordTrace` after the scrub (the note carries `client_text`, `trace_until_us`, `rewrite_us`,
`params`, `physical_virtual` from `NotePhysical(…, canonical)`; Flight refreshes the deadline), a refusal's in
`StatementAudit::RecordRefusal`; with `explain` the plan / objects profile by `TraceWalk` (a scan named by its virtual
object, else `policy`); of a credential statement only its head and the object's
name are kept, `CREATE SECRET s (redacted)` (`CredentialStatements` on `SqlTokens`, spec 281: behind `ACL`, `EXPLAIN`,
`PREPARE … AS` too); the read of `platform.main.traces` none. Read by `platform.traces` (`PlatformTracesSql`, the rewriter's
`BuildPlatformView`): observe (never on quack) every record redacted, a principal holding `trace` its own by
`TraceIdentity` (`<iss>|<sub>`; none = its session), through `acl_traces('<key>')` (`NoteScope`); `acl_traces()` is the
operator's unredacted read. A traced session's statements are profiled whatever the level (`ProfileConnectionFor(…,
traced)`; `QueryBegin` now switches every non-Flight, non-quack door - a gateway's `ACL SESSION` statements were never
profiled). Audit: `session` `trace_on` / `trace_off` (DECISIONS), `acl.trace.switched{door,to}`, gauges
`acl.trace.held_bytes|records|dropped`. Tests `acl_trace.test` (refusals, readers, limits, operator form),
`test_acl_trace.cpp` (executions, prepared, explain's plan, observe), `test_acl_errors_and_records.cpp` (the texts).

**Spec 267 — the lineage walk is bounded by its work**: `Afford` counts the entries read from bindings and merged, at most
`max(max_edges, 4096) * READS_PER_EDGE`; past it `truncated` is set and nothing more is read; one binding keeps at most
`max_edges` entries. Tests `acl_lineage_limits.test`, `test_acl_lineage_walker.cpp`.

**Spec 274 — what an error says, and what a record keeps**: `ScrubPrincipalError` takes the location by its last mark
and only when its line is the client's (`TakeLocation`), and says a source's failure (IO, HTTP, a commit, a CSV reader)
in words that name nothing (`SourceErrorText`; a permission error's "connect again" is kept, clients act on it); a bind
outside a query is judged in `OnlyDescribed`. A recorded text is made UTF-8 (`ValidUtf8`), acl's words are those an
error begins with (`OwnRefusal`), a refused sign-in nobody verified counts for its door (`AdmitDenial`), a connection
holds at most a lineage queue's worth of runs. Test: `test_acl_errors_and_records.cpp`.
