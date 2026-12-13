# Spec 212: a call in the user's context - the session's state, and a script of its own

- **Status**: implemented (accepted 2026-12-12 - its three open questions decided the same day; built 2026-12-13)
- **Date**: 2026-12-12
- **Author**: the owner's questions on `operator_memory_limit` (2026-12-12), Claude

## Summary

A call in the user's context (spec 207) runs on a connection of acl's, opened for the call. That connection starts
blank: whatever the session's own connection holds is missing from it. This covers what the session's scripts set
(spec 181: `operator_memory_limit`, variables), the client's `TimeZone` and `Calendar`, and the statement's trace and
lineage ids. The design has two parts:

- **A.** The call's connection carries a fixed list of the session connection's state.
- **B.** An administrator can write a script that runs on the call's connection itself, a "user context script", at
  the same three levels as a session script.

## Problem

`UserCallScope` (src/acl_user_call.cpp) opens a new `Connection` for each scope:

- **The table form** opens one scope at bind, to read the shape, and one at execution.
- **The scalar form** opens one at bind and one per worker thread at execution.

Before anything runs there, it switches the node-wide settings off (`HoldNodeSettingsOff`: the HTTP metadata cache, the
node's `s3_*` credentials). It then binds the connection to the reader's session, marked as the user's context
(`BindUserCall`). Nothing else reaches the connection, so:

- **No memory limit.** A session script that sets `operator_memory_limit` bounds the client's statement, but not the
  call it streams from. The call's sorts and hash tables run against the node's whole `memory_limit`. Per-role memory
  through session scripts was the owner's plan. Today it stops at the call.
- **The client's settings and the script's variables are absent.** The client's `TimeZone` and `Calendar` are not
  there, so the same timestamp parses and prints differently inside the call. Neither are the variables a session
  script set. An administrator's definition cannot read them.
- **The call is unlinked in the audit.** The call's statement is audited, with neither the client's correlation id nor
  its lineage ids. In the audit and in lineage it is a statement of its own, unrelated to the one that made it.

Running the session scripts again on the call's connection is not the answer (see Alternatives).

## Design

### A. The call's connection carries the session's state

The connection that made the call is `UserCallScope`'s `caller`. It is the session's connection, running the client's
statement, so the session scripts have run there and the client's `SET`s are on it. The call is a part of that
statement. When the scope opens its connection, it copies over from `caller` a fixed list - never the whole
`ClientConfig`, which holds acl's grammars (`acl` / `acl_bound`) and the replacement scans:

| carried | from | why |
| --- | --- | --- |
| `operator_memory_limit` | `ClientConfig::operator_memory_limit` | the session's memory budget bounds its call too |
| the `PORTABLE_SETTINGS` set on `caller`: `TimeZone`, `Calendar`, `acl_metadata_max_rows`, `acl_correlation_id`, `acl_traceparent`, `acl_lineage_parent`, `acl_lineage_root_parent`, `acl_lineage_job` | its local settings | what the client set and what links the call to its statement - the list a moved session already carries (spec 135), one list |
| every variable (`SET VARIABLE`) - decided by the owner | `ClientConfig::user_variables` | what the session scripts set (`acl_session_*` among them); a principal sets none (`SET` refused) |

Not carried:

- **The session's `USE`** (`acl_use_catalog` / `acl_use_schema`, spec 114). A definition reads the same whatever the
  reader `USE`d, as a principal's view does (spec 169).
- **Any other local setting.** A session script runs as the node, so it may have put a credential on the session's
  connection (an `azure_*`, a token setting). The call's connection exists so that only the user's credentials are
  used there.

Order:

1. Open the connection.
2. Carry the list.
3. `HoldNodeSettingsOff`.
4. `BindUserCall`.
5. The call's scripts (B).
6. `HoldNodeSettingsOff` again.

The hold is applied last: nothing carried and nothing a script sets turns the node-wide cache or the node's
credentials back on.

**The budget** (decided by the owner, 2026-12-12). The call streams into the client's pipeline, so the call's
operators and the client's run at once, and each connection has its own `operator_memory_limit`. A session's peak is
the session's budget plus the call's:

- by default the call carries the session's own value, so the peak is about twice the session's budget;
- a user context script (B) sets the call's own, usually smaller, value - what a call does is mostly reading remote
  files - and the peak is then the sum of the two.

It is bounded either way, and the node's `memory_limit` stays the hard ceiling.

### B. A user context script

A second kind of session script, in the same three places and written the same way:

```sql
ALTER ROLE r SET | DROP USER CONTEXT SCRIPT '<sql>' [ON ERROR FAIL CALL | CONTINUE]
ALTER RESOURCE GROUP g [FOR ROLE r] SET | DROP USER CONTEXT SCRIPT '<sql>' [ON ERROR FAIL CALL | CONTINUE]
```

- **Storage** (schema v33 - v31 and v32 went to specs 213 and 214): `call_script` and `call_on_error` beside `session_script` / `session_on_error`, on
  `roles`, `resource_groups` and `role_resource_groups`. `call_on_error` is `fail` (NULL) or `continue`. `min_reader`
  stays 30, as spec 181's columns left it. A node that does not know the columns runs its calls without them: a
  missing setup, not a widened read.
- **Writing.** `acl_set_session_script` / `acl_drop_session_script` take a kind (`session` | `call`). Only the
  `policy` bundle may write either kind (`PolicyBundleOnly`, as spec 181): a script is the node's power. The listings
  `platform.roles` / `resource_groups` / `role_resource_groups` add `call_script` and `call_on_error`.
- **Resolution.** The same layers in the same order: the group's, each role's by name, each grant's.
  `CatalogBackend::SessionScripts(roles, group, kind)` is cached per role set + group + kind, per policy version.
- **Running.** In `UserCallScope`, after `BindUserCall`, on every scope: at bind and at execution in the table form,
  at bind and on each worker in the scalar form.
  - The variables `acl_session_roles` / `_groups` / `_group` / `_subject` are set first.
  - Each script then runs as the node (`DoorInternalScope`: not decided, not gated), as written.
  - After each script, an open transaction is committed, as spec 181 does.
- **The user's context** (decided by the owner). A script is there to prepare what the call does as the user, so its
  statements see the session as the user's. A secrets service acting for sessions resolves the user's secrets for them. Today a session
  view is published only for a decided statement (`AclProfileState::QueryBegin`, a note with a session). The design
  adds one case: an internal statement on a call's connection publishes the binding's session, with `user_context` set.
- **Errors.**
  - `FAIL CALL` (the default): the call fails, and so does the client's statement. The principal is told
    `acl_user_call: the call's script failed (<class>)`; the text goes to the audit (spec 211's rule).
  - `CONTINUE`: the failure is audited and the call runs.
  - Audit: session events `call_script_ran` / `call_script_failed` / `call_refused`, carrying the session, as spec
    181's.

**Cost - the variant is heavy, and sometimes worth it** (the owner). The scripts run on every scope: at least twice
for a table call, and once plus once per worker for a scalar call. The documented form is `SET` / `SET VARIABLE`.
`ATTACH`, a persistent secret and other instance-wide statements act on the whole node and repeat on every call, so
they fail on "already exists" or act for everyone. The docs say so, as they should already for session scripts.

**What it is for:**

- a budget of its own for a role's file reads, smaller or larger than its session's (`SET operator_memory_limit` here
  wins over the carried value, because B runs after A);
- variables only the call's definitions read;
- preparing access as the user: a temporary secret from the user's token, a setting the user's reads need.

## Enforcement & security

- **A carries no credential.** It carries no setting outside the list. The node's credentials and the node-wide
  metadata cache are held off after everything else (step 6).
- **B is the node's power in the user's context.** The `policy` bundle can already run anything as the node through a
  session script. A user context script also acts with the user's credentials, inside that user's calls. This is
  stated in security.md as the administrator's power (it is the purpose), and not hooked around (stay inside the
  owner's model).
- **A principal can change neither.** `SET` stays refused under a principal, so a principal can neither write a script
  nor change what is carried.
- **The gateway's prefix is unaffected.** A call there is already refused ("needs a session").

## As built

- **A**: `CarrySessionState` in acl_user_call.cpp; the order is the design's.
- **B**: `RunCallScripts` in acl_session_scripts.cpp; the publication of the user's session for a script's statements
  is `AclProfileState::PublishCallScriptSession`. The writers take the kind last (`acl_set_session_script(group, role,
  sql, on_error, 'call')`, `acl_drop_session_script(group, role, 'call')`, `kind :=` on the platform functions).
- **Audit**: reason code `call_script` (a session script's stays `session_script`).
- **The review's findings (PR #387)**:
  - the lineage context stays carried, as designed. The first review read it as a duplicate run; a test shows the
    opposite: the client's statement reads a table function, which a lineage run does not name, so the call's statement
    is the one run that names what the call reads (a read through a call is as many runs as the same read made
    directly);
  - a call's script events are counted as a call's (`acl.user_calls.scripts_ran` / `script_failed` / `refused`), and
    a FAIL CALL failure is the detail `call_refused`, never `refused` - the session stays open;
  - a script that could not be read or prepared has reason code `call_script` too (`AuditSessionScript(…, call)`);
  - the script's statements publish the client statement's trace (the carried `acl_correlation_id` /
    `acl_traceparent`, else the session's) with the session view;
  - the scripts are read on every scope through the policy cache, as the call's own statement is resolved: a call
    whose scripts cannot be read is refused (fail closed - a script may be what bounds it), documented.
- **The second review pass**:
  - the client's interrupt reaches a running script (`InterruptCarrier` around `RunCallScripts`, made only when there
    are scripts - `CallScriptsOf` reads them first);
  - the session is checked before each script: one that ended under them stops the call, so no script runs with no
    session published (the node's secrets);
  - `CallScriptsOf` / `RunCallScripts` never throw, so the scope always leaves the registry;
  - the trace ids are bounded where they are read (`TraceFromContext` → `BoundTrace`): a principal sets them on its
    own session;
  - a call in the user's context is no part of a principal's column definition (spec 207's routing; with spec 214's
    `refresh_source`, in the same PR).
- **Not built**: a `kind` on `platform.session_scripts` and `try_session_script` - they list and try session scripts
  only. A follow-up if the console needs the resolved call scripts.

## Testing

- **A** (`test_acl_user_call.cpp`, the fake secrets storage and file server it already has):
  - a role's session script sets `operator_memory_limit` and a variable, and the call's text reads both
    (`current_setting`, `getvariable`);
  - the client's `TimeZone` is seen in the call;
  - a credential setting the script set on the session's connection is not on the call's;
  - the session's `USE` is not carried;
  - the call's statement carries the client's correlation id in the audit.
- **B**:
  - a call script's `SET operator_memory_limit` wins over the carried one;
  - it runs at bind and at execution;
  - `FAIL CALL` fails the statement with the class only, and `CONTINUE` audits and runs;
  - the script reads the user's secret through the fake storage, which answers only in the user's context;
  - a script that turns the metadata cache on finds it off in the call;
  - the writers are the `policy` bundle's alone;
  - the views show the scripts, and a catalog admin sees no script text.

## Alternatives considered

- **Run the session scripts again on the call's connection.**
  - They were written for the session's connection, in the node's context; in the user's context a secret resolves
    as the user's.
  - Their side effects repeat on every call.
  - `ON ERROR FAIL SESSION` has no meaning for a call.
- **Copy the whole `ClientConfig`.** It would carry acl's grammars, the replacement scans, and any credential a script
  put locally.
- **A first-class `operator_memory` limit on the resource group,** applied by acl on every connection of a session.
  This is cleaner for memory alone, with a defined union across roles ("most generous", spec 085), and it would reach
  the gateway's prefix too. It is a follow-up if the session-script route proves too loose: several roles' scripts
  resolve "last by name".
- **One connection for the call's whole life** (bind and execution sharing a scope). This would halve B's cost for
  table calls, but it changes spec 207's lifetimes (an interrupted bind, a prepared statement that keeps none). It is
  a follow-up.

## Decisions (the owner, 2026-12-12)

1. ~~The session's peak~~ - decided (2026-12-12): accepted. The peak is the session's budget plus the call's; a user
   context script sets the call's own, smaller budget.
2. ~~Which variables~~ - decided (2026-12-12): all of them. Only the administrator's scripts and acl set variables; a
   principal sets none.
3. ~~A call script and the user's secrets~~ - decided (2026-12-12): yes, it is the point. The script's statements
   publish the session as the user's context, and tresor, acting for sessions, answers with the secrets that user may
   use (spec 207 part 1: ext-common ACLC 4, tresor spec 056) - nothing new on tresor's side.
