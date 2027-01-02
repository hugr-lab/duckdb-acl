---
paths:
  - "src/acl_policy.cpp"
  - "src/include/acl_policy.hpp"
  - "src/acl_session_hooks.cpp"
  - "src/acl_session_scripts.cpp"
  - "src/acl_session_state.cpp"
  - "src/acl_node_load.cpp"
  - "src/acl_wait_term.cpp"
  - "src/acl_binding.cpp"
  - "src/acl_user_call.cpp"
  - "src/include/acl_user_call.hpp"
  - "src/include/acl_session_*.hpp"
  - "src/include/acl_node_load.hpp"
  - "src/include/acl_node_label.hpp"
  - "src/include/acl_placement.hpp"
  - "src/include/acl_wait_term.hpp"
  - "test/sql/**/acl_session*.test"
  - "test/sql/**/acl_drain.test"
  - "test/sql/**/acl_client_settings.test"
  - "test/sql/**/acl_resource_groups.test"
  - "test/sql/**/acl_wait_term.test"
  - "test/sql/**/acl_node_label.test"
  - "test/sql/**/node_operate.test"
  - "test/cpp/test_acl_session*.cpp"
  - "test/cpp/test_acl_placement.cpp"
  - "test/cpp/test_acl_node_label.cpp"
  - "test/cpp/test_acl_wait_term.cpp"
  - "src/flight/acl_flight_door.cpp"
---

# Sessions and the node: the session contract, lifetimes, groups, scripts, moves, drain

A client that connects for itself: the session contract (open / sql / close), when sessions end, client-local settings,
the session's catalog, resource groups and placement, session scripts, a session moving between nodes, the node's label,
drain and the node started from one file.

A gateway prefixes every statement. A client that connects for itself cannot, so a **session** turns a token into a
principal once and a **door** attaches it to every statement after that.

**Spec 040 — the session contract**: `acl_session_open(token)` mints an opaque random handle (or NULL if the token does
not verify; a policy source that throws is a NULL *for a door* - one `session refused` event with `source_error` and no
text out - while `acl_session_open()` itself still raises, since the gateway is the trusted side and has to know),
`acl_session_sql(handle, sql)` returns that SQL with `ACL SESSION '<handle>'` in front (NULL if the session is unknown,
closed or past its `exp` — judged on every use), `acl_session_close(handle)` ends it. `ACL SESSION '<handle>'` is a
fourth prefix kind alongside ROLE/TOKEN/ADMIN, carrying the same markers. All three functions are denied to a principal:
a client can neither mint a session, compose a prefix, nor close somebody else's. State is in memory per
`DatabaseInstance` - no shared backend: a Flight session moves between nodes by its state (spec 135), a quack client
connects again.

**Spec 044 — sessions end when nobody ends them**: a door mints one per connection and quack calls nothing on
disconnect, so two rules bound the map. A session dies at its token's `exp` *or* after `acl_session_idle_timeout`
seconds unused (default 900; `0` disables) — `exp` bounds a credential and says nothing about whether anyone is still
there. **Spec 059** relaxes the first rule by default: `acl_session_token_binding='connect'` (default) judges `exp` only
at establishment — an open session works until idle/close/kill; `'every_use'` restores per-use judgment.
`acl_session_sweep()` drops every dead record and returns how many; `SessionOpen` runs the same pass by itself, at most
once a minute or whenever the map is at `acl_max_sessions` (default 1000; `0` unlimited). At the cap a new session is
**refused**, never an old one evicted — making room by ending somebody's session is the worse failure.
`acl_session_count()` reports the live total; both new functions are the door's, not a principal's.

**Spec 269 — one principal's share**: `PastOwnShare(cap, held, own)` (`acl_share.hpp`) - in the last quarter of a cap,
who holds a quarter of it is refused (`at_capacity`); caps under 4 have no share. In `SessionOpenBody` over
`acl_max_sessions` and, for the quack door, `QuackSeats()` (max_connections / client_depth; the sessions of that door
counted, a pool's acting records not, the session being replaced not - and who replaces its own is not asked, spec
280), in `PutReservation` over the Flight door's reservations. A principal is its issuer and subject; without a subject
its `PrincipalIdentity`.

**Spec 066 — node drain**: `acl_drain()` stops seating new clients at the one seam they all cross (`SessionOpen` refuses
all but each cookie-less Flight call of a principal who holds the node's own rights - `per_call` + `MayOperateNode` (a
NODE view or an OPERATE function), the token verified for such a call alone, no session cookie handed out while
draining, the calling call's own session left out of `acl_drain()` and the node's listings; the doors say why — Flight
answers UNAVAILABLE "draining", quack's discovery answers 503 `draining`) while established sessions keep working;
repeating `acl_drain()` is the watch loop (it sweeps, then answers what remains - the auto-sweep rode `SessionOpen`,
which drain turns off), stragglers go to `acl_session_kill`, then the doors stop and the process exits. `acl_resume()` /
`acl_drain_status()` complete the surface; all three are denied to a principal. The node never waits or times out by
itself — the deadline belongs to the orchestrator.

**Spec 068 — client-local settings**: `SET` stays refused under a principal except the two render-only settings
(`TimeZone`, `Calendar` — one allowlist, `ClientSettingAllowed`), a constant value, a session scope, and only on a
session of the client's own (`Principal::session_connection`, set by `ACL SESSION` alone): a per-statement prefix runs
on a connection the gateway shares, where a setting would leak to the next principal. The Flight door's
`SetSessionOptions`/`GetSessionOptions` apply the same list on the session's connection. The build carries `icu` for the
tests. `operator_memory_limit` is never on the list (the owner, 2026-12-13): the budget is a session script's or the
operator's - `SET` / `RESET` / `PRAGMA` of it refused under a principal (`acl_client_settings.test`,
`test_acl_session.cpp`).

**Spec 085 - resource groups**: `CREATE RESOURCE GROUP g (window_start|window_max|batch_bytes|
max_result_rows|queue_priority|max_sessions …)` / `GRANT RESOURCE GROUP g TO ROLE r` (unrestricted manage; schema v15
`resource_groups` + `role_resource_groups`), resolved ONCE at `SessionOpenBody` into the session's `ResourceLimits`
(most generous per limit, 0 = unlimited wins; `max_sessions` charged to the group allowing most, checked beside
`acl_max_sessions`). quack: `AclQuackStatementStarting` puts them on the door connection (`AclQuackSessionLimits`
state + the session-scoped batch setting), the window and the stream slot read them; `StreamBudget` orders by priority then
arrival, +1 level per 5 s waited. Flight: `MaxResultRowsFor(handle)`. Load report `sessions.by_group`, `acl_sessions()`
groups.

**Spec 096 — a node's resource group** (the node's group and its settings are hugr-node's since spec 127; placement and
the limits stay acl's, judged against the group `NodeTraits` names): a 085 resource group is also a set of NODES. A node
belongs to the group its deployment names (`SET GLOBAL acl_node_group`, GLOBAL-only, never the policy's); it serves only
principals that hold the group (bound, or - bound to none - members of the DEFAULT group, `CREATE RESOURCE GROUP g …
DEFAULT` / `ALTER RESOURCE GROUP g SET|DROP DEFAULT`, at most one, schema v18 `is_default`) with THAT group's limits
only, and refuses others in `SessionOpenBody` (every door) with `wrong_resource_group` naming the groups that serve them
(Flight `UNAVAILABLE`, quack connect error; `SessionOpen(…, &placement, &placement_groups)`); a group the policy lacks
fails closed. For a front (hugr-platform spec 002): the refusal also carries `x-acl-resource-groups` (percent-encoded
names, commas - `ResourceGroupsHeader`; a Flight trailer, quack's CONNECT header through the error's extra info
`acl_resource_groups`), and the load report says `group_default`. Decision is header-only `acl_placement.hpp` (`Place`).
No group = serves everyone (a single node needs nothing). The gateway prefix path is not placed; admins are placed like
anyone. Cluster items `IN GROUP g` apply live only on g's nodes (`NotThisNodesScope`; a group item overrides the
cluster's of that kind+name, so the cluster's is not applied there either); a group source named like a cluster's is a
re-point (drain), and DETACH/CASCADE follow the scope (an edge is its dependent's scope's; a group item depends on the
cluster's source only while the group has none of that name). `acl_cluster_effective()` (kind order),
`acl_cluster_applied(version)`; the load report adds `group`, `group_known`, `config.{target,applied}` (catalog reads
cached 2 s, keyed on `CatalogBackend::local_writes`).

**Spec 114 — the session's catalog**: `USE <vcat>[.<schema>]` / `USE SCHEMA <s>` (the override compiles it to `SET
acl_use_schema`) on a session of the client's own (`ACL SESSION`) set its default catalog / schema (read on duckdb's
tokens since spec 150 3g-2b) - kept on the session record by the follow-up `acl_session_use(<ops id>, …)`, applied by
`AclRewriter::Key` qualifying short names (the resolver and its caches untouched; a held catalog in front wins,
ambiguous with a schema of the session's catalog = refused); `current_database()` / `current_schema()` and a bare `SHOW
TABLES` answer them - the database as a constant, without a USE the MAIN catalog of `PrincipalMain` (spec 283; NULL with
none or several), never a listing: a TDS client's reset asks for it twice. A USE applies to the rest of its batch; each
statement's lineage job carries the USE it was read under (`AuditTrail::Statement::use_*`, qualified by the worker and `USE`d in its scratch); an ingest reads it too. On
Flight a client command (SET/USE/CREATE/DROP/ALTER) runs at GetFlightInfo (`ClientStatementIsCommand`) whatever the
rewrite made of it.

**Spec 134 — the node's label in its sessions' names**: behind a front that keeps no table of sessions, `acl_node_label`
(GLOBAL only, default '' = today's behaviour; a DNS label, `[a-z0-9-]` ≤ 63 - header-only `acl_node_label.hpp`) makes
both doors send the cookie `acl_node=<label>; HttpOnly; Path=/; SameSite=Strict` to a request that does not carry it
(Flight: the cookie middleware beside the unchanged `acl_flight_session_id`; quack: our own HTTP server on every
`/quack` response) and the quack connection ids the embedded server mints start with `<label>.` (one `sync.py` hunk in
`GenerateConnectionId` → `AclQuackConnectionIdPrefix`; the random part is the connection's secret, unchanged). The load
report adds `"label"`. A routing hint, never an authority: an incoming value is only compared with the node's own.
hugr-node sets it from the pod at bootstrap. A Flight ticket and a prepared handle (`PutReservation`) are `<label>.<32
hex>` too, for a client that keeps no cookie; the six calls that redeem one open their per-call session on a draining
node too (`UnderSession(…, redeems)`).

**Spec 135 — a session moves between nodes**: the Flight door sets `acl_session_state` (base64url JSON, codec
`acl_session_state.{hpp,cpp}`, ≤ 1 KiB written - past it the principal + pins + `context` - ≤ 4 KiB read, keys once, no
NUL): a principal tag (`p`, sha-256 of `PrincipalIdentity`, required), the session's USE (spec 114), the client's own
spec 068 SETs (LOCAL and not what a fresh session of the node reads - `PORTABLE_SETTINGS` is THE list,
`ClientSettingAllowed` reads it) and `pinned` (`!IsAutoCommit()`, a temp table, view-as) - from `UnderSession`'s end
(and after a throw) by `ServerCallContext::AddHeader` (a middleware's headers go out BEFORE the handler runs); nothing
is sent when the session vanished mid-call, ran nothing here, or `exec` is busy (`try_lock`). A cookie this node does
not know (`SessionFor`, not a swap): a token that does not verify = `authentication failed`, one that cannot be judged = `the node
cannot decide now` (spec 227); another principal's tag =
nothing carried, its pins refuse once (a transaction aborted); an undeclared view-as pin = never seated (no node
record - the pin in the jar refuses); otherwise the new session's `exec` is taken BEFORE `SessionBind` and held through
`TakeOverState` (after `DeclaredViewAs`; an unfinished takeover ends the session - `AbandonTakeover`), which restores
the portable part through the client's own paths (`SET schema` / `SET acl_use_schema`, each `SET`, under the session's
prefix), begins + `ValidChecker::Invalidate`s a lost transaction (an unreadable state counts as one - fail closed) and
refuses the call once naming everything not carried. While `SessionConn::moved_txn`, `MovedTxnGuardLocked` (every
client-SQL path) passes ROLLBACK, answers COMMIT "nothing of it was committed", refuses the rest; EndTransaction ends it
whatever id. Events `session` `moved` (only when carried, names never values) / `move_refused`
(`session_pinned|unrestorable|unreadable`), counters `acl.sessions.moved{door}` / `.move_refused{door,reason_code}`.
quack (CONNECT authenticates): an unknown id / a lapsed lease answer `… - connect again` (two `sync.py` hunks). Tests:
`test/cpp/test_acl_session_state.cpp`, `test/e2e/flight/run.sh` (kill + a real cookie jar + `reforge`),
`test_acl_quack_embed.cpp`.

**Spec 181 — a session's scripts**: SQL the administrator writes runs when a client session opens, on that session's own
connection, before its first statement - unprefixed, as the node, full rights, never read by us. In the policy at three
levels - `ALTER RESOURCE GROUP g [FOR ROLE r] SET | DROP SESSION SCRIPT '<sql>' [ON ERROR FAIL SESSION | CONTINUE]`,
`ALTER ROLE r SET | DROP SESSION SCRIPT …` (`acl_set_session_script` / `acl_drop_session_script`; schema v29, min_reader
28: `session_script`, `session_on_error` on `resource_groups`, `roles`, `role_resource_groups`) - the `policy` bundle's
ALONE (no point grant on `set_session_script` / `drop_session_script` / `session_scripts`, `PolicyBundleOnly`, like
view-as: a script is the node's power). Run in layers, every one defined (`RunSessionScripts`,
src/acl_session_scripts.cpp): the group's (the node's group, else the charged one, else the principal's only one), each
role's (name order), each grant's (role, that group); the variables `acl_session_roles` / `_groups` / `_group` /
`_subject` set first; resolved per role set + group and cached per policy version (`CatalogBackend::SessionScripts`).
After each script an open transaction is committed (an invalidated one rolled back, counted as that script's failure):
no script transaction reaches the client. Doors: Flight in `SessionFor` before the bind and before a takeover's restore
(a client's carried SETs win; a script's temp tables - by oid - and committed work never pin a move); quack by a
`sync.py` CONNECT patch - the connection made, scripted, then published. A gateway's `acl_session_open` runs none (a
scalar inside the gateway's query). Audit: `session` events `script_ran` / `script_failed` / refused `session_script` -
level, owner, error class, never the text. `platform.session_scripts(role[, group])` lists the run order. Tests
`acl_session_scripts.test`, `test_acl_session_scripts.cpp`, Flight e2e `run.sh`.

**Spec 183 — a session script tried before it is written**: `platform.try_session_script(group_name, role, sql[,
on_error[, session_role[, session_group]]])` (`acl_try_session_script`, POLICY, `PolicyBundleOnly`) runs what a session
of `session_role` on a node of `session_group` would run - the variables, every layer, the edited script in place of the
stored one (or added in its layer) - as the node, on a connection made for the trial and dropped after (statement by
statement, duckdb's own loop: a parse error at its place, any other at the failing statement's start; no setting
changed - a platform node locks its configuration; the caller's interrupt passed on); one row per script (`ok`, class, message,
line, column) and a `session` row (served / refused by). Nothing stored, no session opened; what a script does beyond
its connection it does. The owner check is the writer's (`RequireScriptOwner`). Test `acl_session_script_try.test`.

**Spec 199 - a node from one file**: `PRAGMA acl_wait_term` (acl_wait_term.cpp, a query pragma: it runs where duckdb
expands statements, on the connection's own thread) blocks until SIGTERM (answers `sigterm`) or the statement's
interrupt (Ctrl-C), then the rest of the node's file runs; the SIGTERM handler is installed for the wait only (Windows:
the console's Ctrl-C / Ctrl-Break, `console`); one wait per process. The wait's transaction touches only the default
database: a node starts in memory and attaches what it serves. Tests `test_acl_wait_term.cpp`, `acl_wait_term.test`.

**Spec 207 — a call in the user's context** (part 1; ext-common spec 022, ACLC 4): `AclSessionView::user_context` is
true only for a statement on acl's call connection, so a secrets service acting for sessions (tresor spec 056: AND
`ACT_FOR_SESSIONS`) resolves the user's secrets there and the node's on a door's connection. `acl_user_call('<one
SELECT>', values…)` (table) / `acl_user_call_scalar('SELECT <one expression>', values…)` (per chunk, LATERAL) in an
administrator's definition (`RETURNS` declared; never in a principal's text - the `acl_*` never set): the text read by
duckdb's parser, its `$n` the values as literals duckdb prints (`CallStatement` / `ScalarStatement`), sent as TEXT to
`UserCallScope` - a connection bound to the reader's session (`BindUserCall`: an `AclBinding` with `user_call`, the
handle found by the ops id, `PolicyStore::SessionHandleForCall`; view-as refused) and so decided as the reader's own
statement; every open there asks the server (spec 228: below);
a scope (RAII: interrupted, off the registry, destroyed whatever ended the call - bind and execution each their own, no
prepared statement keeps one); `PolicyStore::user_calls` (`UserCallRegistry`, gauge `acl.user_calls.open`) -
`SessionClosed` interrupts a session's calls. Refused: no session (a gateway's prefix), a value that is a file with its
own metadata (`CarriesFileMetadata`: a STRUCT with
`filename` and `file_size` / `etag` / `last_modified` / `validate_external_file_cache`, in LIST / MAP / VARIANT too),
and a call from a call's connection ("calls do not nest" - one level). The table form streams through one pump with
batch indexes (order kept), pushes projection and column-constant comparisons, carries the caller's interrupt until
the first rows; errors keep their type, a LIMIT closes without one. Test `test_acl_user_call.cpp` (a fake service, an
httplib server serving one token). A Flight client without a cookie: its per-call session lives as long as the stream
of its result (the call's scope is made as the rows are pulled; `KeepTransient` / `HoldTransient` in the door; e2e
`c.who_calls()`).

**Spec 270 — what a call in the user's context holds to**: a function granted AS USER admitted on a call's connection
(`GateFunction`) sets `AclBinding::remote_files_only`, and `UserCallFileSystem::Judge` - every open, glob, listing and
existence check - refuses a path of the node (the extension directory excepted); `RequireRemotePath` judges the first
argument before (fail closed; field names are `Identifier`s). `LoadCredentialExtensions` loads httpfs / azure (once) before
`HoldNodeSettingsOff`, `CredentialsHeld` refuses a path whose extension came later. Types are compared once per stream
(`RequireBoundTypes`) and per scalar answer. `UserCallRegistry::Add` is before the connection: `acl_max_user_calls`
(GLOBAL, 256), `PastOwnShare`, refused, never waited for. `StatementBegin` refuses a user context script's statement with
no session published. `SessionActing` refuses a token without a subject. Tests `test_acl_user_call.cpp`.

**Spec 228 — a file in the user's context is asked of the server**: a call's connection has its own
`ClientData::client_file_system` (`UserCallFileSystem`: an open drops the listing's `file_size` / `etag` /
`last_modified`, with which httpfs and azure send no request and the shared file cache answers with another reader's
bytes), and `HoldNodeSettingsOff` holds `enable_http_metadata_cache` and `parquet_metadata_cache` off,
`validate_external_file_cache` at `VALIDATE_ALL`, the credential fallbacks (`s3_*`, `azure_storage_connection_string`,
`azure_credential_chain`, `azure_account_name`) empty. `enable_external_file_cache` stays on and shared: never turn it
off for the node (DuckLake, Iceberg). Test: the bucket `lake` in `test_acl_user_call.cpp`.

**Spec 212 — a call's connection: the session's state and a user context script**: `UserCallScope` (acl_user_call.cpp)
opens the call's connection, then `CarrySessionState(caller, call)` (the caller's `operator_memory_limit`, the
`PORTABLE_SETTINGS` set LOCAL on it - the lineage ids too: the call's statement is the run that names what the call
reads - every `user_variables` entry; nothing else: no grammar, no USE, no other local setting), `HoldNodeSettingsOff`,
`BindUserCall`, `CallScriptsOf` + `RunCallScripts` under an `InterruptCarrier` (acl_session_scripts.cpp; never throw;
the session checked before each script; the session's
`SessionScriptsFor(roles, group, call=true)` - `call_script` / `call_on_error` on `roles`, `resource_groups`,
`role_resource_groups`, schema v33, cached per role set + group + kind - the `acl_session_*` variables, each script
under `DoorInternalScope`, `SettleTransaction`), and `HoldNodeSettingsOff` again. A FAIL CALL failure throws
`acl_user_call: the call's script failed (<class>)`; the scope takes itself off the registry first. A call script's
statements are undecided, so `AclProfileState::PublishCallScriptSession` publishes the binding's session with
`user_context`, and the carried trace, for an internal statement on a call's connection. Writers: `acl_set_session_script(…, on_error, kind)`
/ `acl_drop_session_script(group, role[, kind])`, kind `session` | `call`; grammar `SET | DROP USER CONTEXT SCRIPT
[ON ERROR FAIL CALL | CONTINUE]` (`AclSetCallScript`, `AclDropCallScript`); a role re-define and a group re-create
keep both kinds. Audit: `session` events `call_script_ran` / `call_script_failed` / `call_refused`, reason code
`call_script` (`SessionScript::call`, or `AuditSessionScript(…, call)`); counters `acl.user_calls.scripts_ran` /
`script_failed` / `refused`, never a session's. Views: `call_script`, `call_on_error` on `platform.roles` /
`resource_groups` / `role_resource_groups` (`ScriptColumnsSql`). Tests: `acl_session_scripts.test` (spec 212
section), `test_acl_user_call.cpp` (the two spec 212 scenarios).

**Spec 223 — a service's pool runs a statement as its user** (duckdb-ext-common spec 023: `Principal::actor`,
`AclSessionView::statement`; tresor spec 061): `ALTER ROLE <pool> SET ACT FOR ROLES (…)` / `DROP ACT FOR`
(`acl_set_act_for(role, '<json array>')` / `acl_drop_act_for`, `CatalogSetActFor`; schema v34, min_reader 34:
`role_act_for(role, target)`; the policy bundle's alone - `PolicyBundleOnly`; a target that `RolePrivileged` refused;
`platform.roles.act_for`, `acl_role_act_for()`; `ActForTargets(roles)`, cached `acl_act_for` per role set). A Flight
call on the pool's durable session declares `x-acl-act-as: <token>` (`ActAsOfCall`; read before `SessionFor`, judged
before `DeclaredViewAs`): `PolicyStore::SessionActing(pool, token, pool_client)` verifies the token as a bearer
(`VerifySessionToken`, shared with `SessionOpenBody`), cuts the roles to the pool's set (role claims after the cut),
and finds or opens the pool's **record** of that user - a `Session` with `acting_for` (no connection, no placement, the
pool's limits with `charged` cleared, no scripts; the observers told with the user's token), keyed in the pool's
`acting` by `<issuer>\x1f<subject>`, reused while `ActingIdentity` holds and its `exp` is ahead - past it, on the clock skew, only for a call whose own
token ends no later - (`ExpJudged`: a record's
`exp` is judged on every use), at `acl_max_acting_records` (256) the pool's own oldest idle record ends; records hold
no seat (`acting_records`), stay out of `Tally`, end with their pool in `SessionClosed` (the cascade) and touch it in
use (`TouchPoolLocked`). The door maps a record to its pool's connection (`acting_pools`, `ConnFor` / `ConnIfAny`,
`SweepActingLocked` ends only the stream a record owns - `ResultStream::owner`) and runs the body with the record's
handle; `BoundCall::acting` / `acting_key` (set by `Composed`, ingest and the catalog RPCs - `ActingInto`) make
`Bound()` decide as the record (`AclPrefix::acting`: `session_connection` false - SET / USE refused), trace and lineage
from the call's headers only (`TraceOfCall` / `LineageOfCall` `headers_only`); refused there: transaction statements,
`SET SESSION TRACE` / `VIEW AS`, a pool's open transaction, temps (`TempAllowed` false under an actor - the rewriter's
temp fallback answers yes), `getvariable` / `current_setting` anywhere in the rewritten statement
(`RefuseConnectionReads` on duckdb's tokens; acl's own `current_setting('acl_metadata_max_rows')` passes); reason
`ACT_AS` (`act_as`). The decided-text gate keys by `acting_key`; `OwnerOf` adds the pool's ops id +
`act_as`; the session RPCs refuse the header (`RefuseActingSessionRpc`); a per-call session, view-as / native with it,
two users - refused; quack refuses a request carrying it (`AclQuackActAsRefused`). A user call under a record carries
only the budget (`CarrySessionState(…, acting)`) and the caller's `statement` (`BindUserCall(…, statement)`,
`ProfileNote::statement_id` from `AuditPipeline::NextStatementId`). `acl_sessions()` / `platform.sessions`
`actor_session`; `acl_audit_events()` / `platform.audit_events` `actor_subject`, `actor_session`; gauge
`acl.sessions.acting`. Tests `acl_act_for.test`, e2e `test/e2e/flight/run.sh` (`act_as_client.py`: two users on one
pool connection, the pool's temps / variables / transaction unreachable, prepared and tickets per user, the cut, every
refusal, the records' cap, a token's expiry, the pool's end).

**Spec 251 — which doors a role may use**: `ALTER ROLE r SET DOORS (flight | quack | tds, …)` / `SET DOORS ()` / `DROP
DOORS` (`acl_set_doors(role, '<json array>')` / `acl_drop_doors`, `CatalogSetDoors`; schema v38, min_reader 38:
`role_doors(role, door)`, the door `''` is "none"; `PolicyBundleOnly`; `CanonicalDoors` refuses another name;
`platform.roles.doors` NULL = unstated, `[]` = none; `acl_role_doors()`). Judged in `SessionOpenBody` for every door but
`session` (the gateway's `acl_session_open`), after the drain and before the resource group: `DoorsFor(roles)` = the
roles' union, plus the setting `acl_default_doors` (global, `flight`; `DoorsOfSetting`) when a role the policy knows
states nothing or it knows none; `DoorsOf` cached `acl_doors` per role set. Reason code `door`: Flight PERMISSION_DENIED,
quack and TDS a failed sign-in. A test that serves quack sets `acl_default_doors`. Policy files: `doors` (`[]` = none);
policy sets: the kind `doors`. Tests `acl_doors.test`, e2e `flight/auth.sh`, `tds/run.sh`.

**Spec 227 — who a caller is, and what a refusal says**: `PrincipalIdentity(principal)` (`acl_policy.hpp`) is the ONE
answer to "is this the same caller": issuer, subject, sorted roles and claims, each after its length - a session behind
a cookie (find, `CloseSession`), a reservation's owner (`OwnerOf`: then `act_as` + the pool's ops id, the view-as mode
LAST - `Owns` splits it off), a moved state's tag, a pool's record. A call the Flight door seats no session for answers
by its cause (`SessionRefused(code)`): `principal` / `policy_error` = UNAUTHENTICATED `authentication failed`;
`at_capacity` = UNAVAILABLE `node at capacity` (a front reroutes on it); `source_error` / `unavailable` = UNAVAILABLE
`the node cannot decide now` (the password handshake too); drain and wrong group first, as before; a session gone
mid-call = `SessionGone()`. The code: `SessionOpen(…, refusal)`, or `PolicyStore::JudgeToken` for a token on a known
cookie; `TokenRefusalCode` reads the note, else takes any text but `token rejected` for the node's own failure (the
load report's rule too). The token is verified before the cap is looked at. quack keeps one flat refusal.
`SessionActing` puts the actor on the user before its first refusal, so every `act_as` refusal names the pool (a token
that does not verify: the pool alone). A temp table under an actor - `CREATE TEMP`, a temporary ingest - is
`ACT_AS_NO_TEMP`; acl-clients types that text as the session's, not the user's. Tests
`test/cpp/test_acl_principal_identity.cpp`, `test/e2e/flight/run.sh` (two issuers, the cap, the codes), `auth.sh`.
