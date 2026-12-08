# Spec 200: the principal on the connection; a prefix in the text is one statement

- **Status**: implemented - stages 1, 2, 3, 4a and 4b (2026-12-08; the owner, 2026-12-07: "let's try to make it before
  the release")
- **Date**: 2026-12-07
- **Author**: hugr-lab (the owner, 2026-12-07: "look at how the connection was opened: through our doors - ACL ROLE,
  ACL TOKEN, ACL SESSION … in a statement are refused; through duckdb's general mechanism - one statement per prefix,
  as EXPLAIN"; "ACL ADMIN and ACL NATIVE as DESCRIBE / EXPLAIN - not multi-statement"; "the door must not cut the
  text"; "so ACL can be a PEG statement like EXPLAIN")

## Summary

Today the principal is always in the text: a door composes `ACL SESSION '<h>' <client text>`, a gateway
`ACL ROLE "r" <text>`, and one prefix at the start covers every statement of the text. This spec splits the two ways
a statement reaches the node:

- **A connection bound to a principal** - a door's, or a gateway's that bound it: everything on it is the principal's,
  rewritten, batches included. No principal is ever read from its text.
- **An ordinary connection** - the CLI, a script, an embedding, a gateway that shares a connection: a prefix covers
  exactly one statement, as `EXPLAIN` does, and the prefix becomes a statement of duckdb's PEG grammar.

## Today (what changes)

- One prefix at the start covers the whole text; a second prefix in it is refused (`one ACL prefix per batch`); every
  statement of the text is decided at parse, before the first runs - so a batch cannot read what it creates
  (`CREATE VIEW w …; SELECT * FROM w` is refused whole).
- `ACL` after a statement without one is a syntax error (`parser_override` is offered the whole text once; a text that
  does not start with `ACL` is parsed by duckdb statement by statement).
- A door's client text is glued after the door's prefix; the protection against a client's own `ACL ROLE "admin" …`
  inside it is the one-prefix rule.

## Design

### 1. A bound connection

- **Which.**
  - A door's connections - a Flight session's (spec 050), a quack client's (made at CONNECT) - are bound to the
    door's session by C++ when the door makes them; SQL cannot set or clear that.
  - A trusted gateway, or an application that embeds duckdb with acl (any language that embeds duckdb: the API is
    SQL, never C++), binds a connection of its own to a role: `SELECT acl_bind_role('r'[, claims := {…}])` on a native
    connection. No session: who is connected, for how long, and when it ends is the gateway's business (the owner,
    2026-12-07). Its own users can also be the node's (spec 192, secrets).
  - No unbind in SQL: on a bound connection every statement is the principal's and `acl_*` is in the never set, so
    the binding can be neither changed nor cleared. A new user is a new connection (cheap in duckdb).
- **A role-bound connection is no session** (as a gateway's `ACL ROLE` is none today): not in `platform.sessions`, not
  killable, not counted by a drain (spec 066 - documented: `acl_drain()` says 0 while an embedding still runs
  statements), not placed in a resource group nor under its limits (spec 096: the gateway's path is not placed), no
  session a secrets service acts for (spec 078), no session id in the audit. The role's grants are read at every
  statement, as for `ACL ROLE`.
- **Everything is rewritten.** Every statement on it, batches included, is decided under the bound principal. The
  door no longer composes text: the client's text reaches the parser as written.
- **Refused in its text:** every principal kind - `ACL ROLE | TOKEN | SESSION | ADMIN`. (`ACL INGEST` is no text form
  any more, below.)
- **Kept:** the client's own markers at a statement's start - `ACL NATIVE <statement>` (passthrough) and
  `ACL <management statement>` - each covering one statement (bare management statements need no marker, spec 117).
- **The door's context moves to the connection:** `TRACE` / `PARENT`, `LINEAGE …` (from headers and settings), and
  the ingest the Flight door composes become state the door sets on the connection around its own statement. The
  text form `ACL INGEST` is gone everywhere.
- **The door's own statements** on that connection run in an explicit internal scope, not as the principal: the
  session's scripts (spec 181, as the node), a takeover's restore (spec 135), quack's server-side drain (spec 042).

### 2. An ordinary connection

- **`ACL [CLAIMS (k = v, …)] ROLE "r"`:** the trusted gateway's form may carry claims; they replace the role's default
  claims of the same name, and RLS reads them by `acl_claim`. The gateway already chooses the role, so this is no new
  degree of trust. `acl_bind_role(…, claims := …)` takes the same. The claims stand BEFORE the role (found building
  stage 4b): what follows the head is the client's text behind a gateway's `ACL ROLE "r" `, so `ROLE "r" CLAIMS (…)`
  would let a client write the claims RLS reads.
- **One prefix, one statement:** `AclPrefixedStatement <- 'ACL' AclPrincipal AclMarker* AclMode? Statement`, a choice
  of `TopLevelStatement` (not of `Statement`: never inside `PREPARE … AS`, `CREATE TABLE … AS`, `EXPLAIN`). `ACL ADMIN`
  and `ACL NATIVE` likewise cover one statement.
- **The prefixed statement is the last of its text.** Statements before it are the sender's own (only someone with
  native access sends a text that does not start with a prefix). A statement after it refuses it, checked on duckdb's
  tokens before anything of it runs: otherwise a client's second statement behind a gateway would run with the node's
  rights, or under an `ACL ROLE "admin"` it wrote itself.
- **Decided when duckdb reaches it**, after the statements before it ran: `ATTACH …; SELECT acl_use_db(…);
  ACL ADMIN …` in one text works.
- The rule is active on every connection: duckdb's `active_grammar_extensions` is per connection, so acl adds its rule
  to each connection it opens and to those open at load. Enforcement off (`allow_parser_override_extension =
  DEFAULT`) refuses it.

## The guards' carrier (settled by experiment, 2026-12-07)

Specs 157 / 159 / 164 bind every policy read (RLS, masks, a view's body, a template, a role's read of a write's target)
ALONE right before the statement is optimized, so a name its source lost refuses instead of binding to an outer
scope of the principal's query (an earlier FROM relation, a correlated query, the write's target). The keys ride today
at the end of the statement's text (`/* acl:guard:<key>,… */`), read at `QueryBegin`. That cannot stay: after a
grammar transform duckdb sets `statement->query` to the client's own slice of the text (`parser.cpp`,
`parse_iterator.cpp`), so the keys would be lost - only the override's statements escape that today.

**The carrier is a marker in the statement itself:** `acl_guard('<keys>')`, a conjunct of the policy read's own WHERE
(the write's WHERE for a DELETE / UPDATE target, a MERGE's source or WHEN condition). Constants only, so it names
nothing and correlates with nothing. The pre-optimize hook (today's `WriteGuardPreOptimize`) finds it in the bound
plan, binds the reads its keys name, and replaces it with `TRUE`; the optimizer never sees it. If the hook did not
run, executing it refuses. The function is CONSISTENT and FALLIBLE (a fallible function is not folded before the
hook); never VOLATILE.

Checked with a standalone program against libduckdb at our pin (`design/spec200-guard-marker/guard_marker.cpp`,
local): a probe function and a pre-optimize hook that records the keys it finds and replaces the marker.

- **Found in every shape:** SELECT, two reads in one statement, a correlated subquery, an implicit LATERAL, EXISTS, a
  CTE, INSERT … SELECT, UPDATE, DELETE, MERGE (in USING, in ON, in a WHEN condition), CREATE TABLE AS, COPY,
  EXPLAIN.
- **Every execution:** a prepared statement - `EXECUTE p(…)` and the C++ `PreparedStatement::Execute` - reaches the
  hook with its marker each time (duckdb rebinds it).
- **The plan is unchanged** (EXPLAIN with and without the marker): the filters reach the Seq Scan and the Parquet
  reader, a CTE read once is inlined and one read twice materialized the same way, a correlated subquery
  decorrelates the same way.
- **Fails closed:** with the hook off, the statement refuses at execution with the marker's own error.
- What did NOT work, and why the stability matters:
  - VOLATILE: a correlated subquery holding it is decorrelated differently (a `delim_dedup` CTE) - the planner runs
    before the hook;
  - CONSISTENT without FALLIBLE: a MERGE folded the constant call while binding, before the hook - the marker ran and
    refused.
- To do in the build: the markers must never reach a stored text (a principal's view body is the rewritten query's
  `ToString()` - strip or do not add them there); the keys' registry (`write_guards`) and its refusal of a key gone
  stay as they are.

## Settled with the owner (2026-12-07)

- **No override.** Every statement is decided by the grammar when duckdb reaches it: `acl` on an ordinary connection
  (the prefix a top-level statement), `acl_bound` - a second grammar extension the door switches on for its
  connection - wrapping `TopLevelStatement` so every statement is rewritten under the connection's principal (a
  principal kind is no rule there: a syntax error, so a refusal; `ACL NATIVE` / `ACL <management>` are its rules).
  duckdb parses a text's next statement after the one before it ran (`Connection::Query`, the quack door's driver), so
  `CREATE TABLE t …; INSERT INTO t …` in one quack batch works: the INSERT is rewritten after the CREATE and its record.
- **A DDL's record is C++ at the end of the statement**, not a second statement: the rewritten DDL alone is returned,
  the record rides on the decision's note. In autocommit it is written in the `TransactionCommit` hook - after the
  commit, so the new object is visible to the store's connection, and a failure is the statement's error ("an error
  occurred while committing"). In a client's transaction it is written at the statement's `QueryEnd`, where the second
  statement runs today (spec 154's undo and the check at COMMIT as they are); a failure there invalidates the
  transaction, so the client's COMMIT refuses with the reason and nothing is committed. A view's record is already the
  only statement. quack's `sync.py` hunk that skips record statements goes.
- **The guards' carrier** - the marker above.

## Stages

Each stage is a PR of its own, mergeable alone; the release can be cut after any of them.

1. **A bound connection** (implemented). The override stays the one entry, and reads the connection first:
   - `AclBinding` (acl_binding.hpp, a ClientContextState) - a door's session (`BindSession`: Flight in `ConnFor`, quack
     in `AclQuackSessionOpened`) or a role (`acl_bind_role(role[, claims])`, claims a constant STRUCT or MAP: a
     string, a number or a boolean each, named once; an unknown role refused where it is bound). `BoundCall` is the
     door's context for the statement it runs (a header's trace and lineage; the Flight load's `ingest`), set around
     its parse by `BoundCallScope`; `DoorInternalScope` runs the door's own statements as the node (spec 181's scripts).
   - The doors compose nothing: Flight prepares / runs the client's text on the session's connection
     (`Composed` -> `ClientCall`, `PrepareCall`, `RunDdlText`; the catalog RPCs, a takeover's restore), quack's
     authorization answers the client's text as written; both judge the session first (`PolicyStore::SessionUse`,
     what `SessionSql` judged).
   - On a bound connection the override hands the text to duckdb's parser with our statements among its own
     (`AclGrammarCache::ParseStatements`: the prefix rule, `AclNativeStatement <- 'ACL' 'NATIVE' Statement`, the
     management rules as choices of `Statement`, bare or after `ACL` - `MakeMgmtStatementsGrammar`, each read and
     finished at its transform, `FinishMgmtStatement`) and decides each statement by its type (the owner, 2026-12-07:
     "trust duckdb with the grammar, check the parsed statement's type in the rewriter"): a principal prefix refused,
     `ACL NATIVE` one statement (passthrough), management compiled and authorized together, `platform.<op>` calls,
     GRANT / REVOKE SECRET in a batch of their own, queries rewritten in runs (a USE applies to the rest of its run);
     a batch mixing management and queries is refused as before. A management statement no rule reads is refused in
     its form's words (the routing rules find it).
   - The override decides only what the client sent: a parse while a query runs on the connection is duckdb's own (a
     type string, a column list, a pragma's expansion - `QueryActive`) and is left to duckdb, as a text that is no ACL
     statement always was; the decision's own parses run under `AclParseGuard`. Found by the Flight e2e: an ENUM read
     as VARCHAR was listed as ENUM - `acl_exposed_type` parses the type string on the caller's connection. A client's
     text is never parsed while a query runs on its connection: `Query`, `Prepare` and `PendingQuery` end the previous
     one first (`InitialCleanup`), and both doors go through them. The one path that does not is an embedding's own
     `Connection::ExtractStatements` with a result still open - its text is then read as duckdb's; an embedding sends
     a client's text through `Query` / `Prepare`. Stage 4 has the same question to answer (a grammar rule sees duckdb's
     own parses too). One parse of duckdb's comes before its query begins - a query pragma's expansion
     (`StatementPreprocessor`): a passthrough principal's `ACL NATIVE PRAGMA <query pragma>` on a bound connection has
     its expansion read as the principal's statement (it fails closed; a principal's own PRAGMA is rewritten to a
     SELECT before, so has none) - the operator runs such a pragma on a connection of its own.
   - The door's own statements on the session's connection - the protocol's transactions, the load's, a session
     option's SET, `current_setting` for GetSessionOptions - run as the node (`DoorQuery`, a `DoorInternalScope`);
     found by the ADBC e2e.
   - `ACL INGEST` is no text form anywhere (refused on an ordinary connection, a prefix on a bound one).
   - Left for stage 4: `USE SCHEMA` / `USE a.b.c` still become `SET` by the routing rules before the parse
     (`UseSchemaAsSet`); a client's own `TRACE` / `LINEAGE` markers are no statement of the bound grammar (the doors
     carry them from headers and settings); `ACL CLAIMS (…) ROLE "r"` on an ordinary connection.
2. **The guards' carrier** (implemented): the marker below, `system.main.acl_guard('<keys>')`, in place of the comment at
   a text's end. `AttachGuardMarker` (acl_profile.cpp) puts it where the statement's node filters what it reads - a
   SELECT's WHERE (a set operation's first branch, a CTE's or a recursive CTE's body), an UPDATE's or a DELETE's
   condition, a MERGE's ON, an INSERT's / a CTAS's / a COPY's query, EXPLAIN's statement, each part of a MultiStatement;
   a statement with guards and no such place refuses. A view's SQL is stored, so a view carries no marker: its record
   (`PRAGMA acl_register_view(…, guards := '<keys>')`) and `RunRecord` binds the reads before it writes
   (`BindGuardReads`, shared with the hook). The hook (`WriteGuardPreOptimize`) takes every marker off the bound plan, TRUE
   in its place - one whose keys name no decided read, or not a constant (NULL included: SPECIAL null handling keeps the
   call), refuses; one the hook did not take refuses when it runs. CONSISTENT + FALLIBLE, as the experiment settled; the
   one acl_* scalar that is not VOLATILE (`acl_scalar_stability.test`). A principal cannot write it (`acl_*`). Test
   `acl_guard_marker.test`; the guards' own tests (specs 157 / 159 / 164 / 169) unchanged.
3. **A DDL's record in C++** at the statement's end, in place of the `PRAGMA acl_register_*` statement after it
   (implemented). The rewrite keeps the records on the statement's trail entry; the decision's note carries them to
   the execution (QueryBegin takes it by the statement's text, as it takes the profile). Where they run, read off
   duckdb at the pin:
   - in a client's transaction - at the last statement's `StatementEnd` (inside `EndQueryInternal`, before any commit),
     through `RunRecord` in that transaction, as the record statement ran there (spec 154's undo and the commit-time
     probe unchanged); a failure invalidates the transaction (`ValidChecker`), so its next statement and its COMMIT
     refuse with the reason;
   - in autocommit - in the `TransactionCommit` hook, after the commit (the new object visible to the store's
     connection), on a connection of its own (the caller's has no transaction there any more); a failure is the
     statement's error, the DDL committed, as with the record statement today. duckdb has no hook before an
     autocommit's commit: `StatementEnd` may not throw (CleanupInternal), and an invalidated transaction still commits
     there (`MetaTransaction::Commit` checks the database, not the transaction);
   - a principal's view and a VIRTUAL ONLY registration stay their record alone (the record is the statement), so
     quack's sync.py hunk that skips a record statement stays for them (`CREATE VIEW …; SELECT …` answers the SELECT);
     EXPLAIN of a statement with a record stays refused.
   - What changes for a client: the DDL answers as duckdb answers it (a CTAS its row count, where the record's
     `Success` answered before - over Flight `executeUpdate` the same); a DDL with a record prepares (it was two
     statements). Tests: `acl_ddl_records.test` / `test_acl_ddl_records.cpp` (a prepared CREATE TABLE writes its record
     when it runs, a CREATE inside a client's transaction writes it there), spec 154's `acl_record_rollback.test`
     unchanged, the Flight e2e's CTAS over Flight.
4. **The grammar, no override**, in two parts:
   - **4a - a bound connection on its grammar** (implemented). `acl_bound` (`AclBoundGrammar`, registered at load) is
     switched on by the binding (`BindSession` / `BindRole` put it in the connection's `active_grammar_extensions`,
     the completion grammar out): `TopLevelStatement <- AclBoundStatement? (';'+ / EndOfInput)`, `AclBoundStatement`
     the prefix (refused by its type), `ACL NATIVE <statement>`, the management statements bare or after `ACL`,
     `USE SCHEMA <path>` / `USE <c>.<s>.<…>` (`AclUseSchemaStatement` / `AclUseLongStatement`, the SET the override
     made of them), then duckdb's `Statement`. Its transform (`FinalizeBoundStatement`) builds an implicit PIVOT's
     steps before the decision (duckdb adds them after a transform - they would read the source as written), carries
     the named parameters, and hands the statement to `DecideBoundStatement` with the text duckdb will give it
     (`StatementSlice`: from the end of the token before it to past its terminators, the last to the text's end) -
     the decision (`Bound`, one statement) and its note are found by that text, and the binding keeps it
     (`NoteDecided`). Back as read: a statement on no binding, the door's own (`Internal`), duckdb's own parse while
     a query runs, the decision's own parses (`AclParseGuard`). The override declines on a bound connection.
     A refusal is never a ParserException there (duckdb would offer the text to another extension's parser).
     **The gate:** `AclProfileState::StatementBegin` - on a bound connection what runs is this statement's decision
     (its note) or a text decided on it before (a prepared statement's execution); anything else is refused before it
     is planned: a text another extension's parser took after ours refused it, a statement parsed before the binding,
     one parsed while a result was open (so stage 1's `ExtractStatements` limit is closed - it fails closed now).
     What changes for a client of a door / a bound gateway: a batch's statements are decided one by one, each when
     duckdb reaches it - `CREATE TABLE t …; INSERT INTO t …` works, and a management statement beside a query runs
     as management (spec 117's mix refusal is the prefix's alone); `ACL NATIVE ACL NATIVE …` is duckdb's syntax error
     (a marker of ours stands before one statement of duckdb's); a management statement no rule reads is duckdb's
     syntax error there. Tests: `acl_bind_role.test` (the batch, the mix), the door e2e and the Flight e2e.
   - **4b - an ordinary connection on its grammar, the override gone** (implemented). No `parser_override` is
     registered and `allow_parser_override_extension` is left as it is; `acl` (`AclOrdinaryGrammar`) is put on every
     connection as it opens (`ActivateAclGrammar` from the profile callback) and again after a statement that cleared
     it (QueryEnd - a `RESET active_grammar_extensions` clears every extension); both grammars are compiled when the
     load of the extension that loads acl ends (`AclGrammarLoadCallback::OnExtensionLoaded` -
     `AclGrammarCache::FinishLoad`), so one that does not compile fails the load, and the connections open then are
     switched to `acl` there; none is before. Found re-pinning hugr-node: compiled inside `LoadAclCore`, the grammar
     froze the module registry before hugr-node registered CLUSTER after it, and its load failed
     (`test_acl_module_after_core.cpp`). Found by the DBeaver plugin's tests after the merge (2026-12-08): on a bound
     connection a management statement's body (`CREATE VIRTUAL TABLE FUNCTION … AS SELECT …`, `SET MACRO`) is judged
     by a parse on the connection's options while its statement is read - before the decision's own guard - and that
     parse was decided as the role's read of the physical table it names ("no access to object"). The judge's parse is
     acl's own now (`AclParseGuard` in `JudgeBody`; the guard restores what it found, so guards nest);
     `acl_bind_role.test`.
     `TopLevelStatement <- AclTopStatement? (';'+ / EndOfInput)`, `AclTopStatement <- AclPrefixedTop /
     AclAttachLineage / Statement`:
     - `AclPrefixedTop <- 'ACL' AclPrincipal AclMarker* AclPrefixBody` (`AclPrincipal` adds `CLAIMS (k = v, …) ROLE
       '<r>'` - the claims read as a role's, `ClaimItemsOf`; before the role, since what follows the head is the
       client's text). `AclPrefixBody <- AclPrefixRead / AclPrefixUnread`:
       `AclPrefixInner AclStatementEnd` (native, marked / bare management, USE's forms, `ATTACH … LINEAGE`, duckdb's
       `Statement`; `AclStatementEnd` a zero-width terminal at `;` or the end), else `AclTailToken*` - so a text whose
       head reads always matches, and no parse error hands it, prefix and all, to another extension's parser.
     - **A prefix covers one statement, the last of its text** (`DecidePrefixedStatement`): another statement after it
       refuses the text whole before any of it runs (it would run as whoever runs the text). The head's rules
       (`HeadOf`: a quoted value written plainly, markers once, INGEST no text form) are judged there and audited.
       What no rule read is read by duckdb's parser as its own text (`ReadUnreadRest`, `ParseOneStatement` - without
       our grammar): a management statement refused in its form's words, `ACL NATIVE`'s statement (another
       extension's included, spec 067), anything else its own syntax error, drawn against it. An unmarked statement
       the management rules read but the routing rules call duckdb's is duckdb's (`RouteManagement`: `DROP FUNCTION
       category CASCADE` drops a macro) - on a bound connection too. The decision is `Decide`, the one a binding's
       statements take (the anonymous `ACL ADMIN` native unless management; the secrets service looked up only once
       the capability is judged, the anonymous gateway's call reaching it as before).
     - What duckdb writes on a statement after the parse: its text is the slice with the head. A CREATE carries its
       text into the catalog (`info->sql`, `duckdb_tables().sql`), so a decided CREATE goes in a one-part
       MultiStatement whose part keeps the text without the head - a token is written nowhere. `current_query()` under
       a prefix answers the client's text (`AuditTrail::client_text`). An error is drawn under the statement's text,
       its prefix included (like EXPLAIN's); on the lines a token or a session handle stands on the location is cut
       (`SecretHeadLines` / `CutLocationOnLines` in QueryEnd).
     - `AclAttachLineage <- AttachStatement 'LINEAGE' StringLiteral` (also inside `ACL NATIVE`): the identity judged
       where read, the ATTACH then `acl_lineage_source(alias, identity)` as one MultiStatement (the ATTACH keeps the
       marker in its text, where the hook reads it). An operator's batch is duckdb's: a statement is parsed when
       duckdb reaches it, so the ATTACH before a statement that does not parse has run.
     - Any other statement (`DecideTopStatement`): the profile's boundary note (spec 074), and the stock-quack drain
       fence - a quack server's own drain of a client's stream while a door is open, recovered or refused (spec 042).
     - Gone with the override: spec 017's switch (`allow_parser_override_extension` set to STRICT at load,
       `RequireEnforcementEnabled`, the doors' STRICT check, `ParserOverrideMode`), `ReadAclPrefix`, `Prefixed`, the
       text paths of the drain and of ATTACH … LINEAGE.
     **Known limit:** a text duckdb's tokenizer refuses (an unclosed literal, comment or quoted name, `""`) - as one
     that is not UTF-8 (spec 150) - is refused before any statement is read and drawn under the whole text, a prefix's
     token or session handle included. The doors write no prefix into a text; `acl_session_sql` refuses such a text
     before it composes (`RequireTokenizes`, drawn against the caller's text); a gateway composing `ACL TOKEN` itself
     checks the client's text first (security.md's checklist).
     Tests: the ~240 `ACL … a; b; c` blocks are one statement each (a refusal-batch kept whole where the batch was the
     point - it is refused now for holding two); `acl_bind_role.test` (`CLAIMS … ROLE`, and claims after the role refused), `acl_prefix_grammar.test`
     (one statement, the last of its text; `current_query()`; the drawn errors), `acl_session.test` (a token's line
     cut), `acl_override_setting.test` (rewritten: the setting is no switch, the grammar comes back after a RESET),
     `acl_lineage.test`, the C++ tests (`ExecEach` in `acl_test_util.hpp`).

## Open questions (to settle in this spec)

None left in the design; the build settles the rest.

- **One role** (the owner, 2026-12-07): `ACL ROLE "r"` and `acl_bind_role('r', …)` name one role, as today. A user of
  several roles comes with a token (`ACL TOKEN`, the union of its roles) or as a role made for that union.

## Consequences

- A gateway that shares a connection sends one statement per call; one that binds a connection per user
  (`acl_bind_role`) keeps its batches.
- Tests: about 240 lines in 39 files wrote `ACL ADMIN a; b; c` - one statement per prefix since stage 4b.
- The doors (both), hugr-node (its doors are acl's), the docs. Clients over the doors (acl-clients' JDBC driver, the
  DBeaver plugin, the console) send what they send today.

## Enforcement & security

- A bound connection takes no principal from its text: the class of a forged prefix is gone, not guarded.
- An ordinary connection: a prefix covers one statement, the last of its text; nothing after it runs.

## Testing

To write with the design settled: per form, the positive case and the negatives above (a principal kind on a bound
connection, a statement after a prefixed one, a prefix inside `PREPARE` / `CREATE TABLE AS` / `EXPLAIN`, a string or
comment holding `ACL ROLE`, enforcement off), the door's internal scope (a session script still runs as the node), and
a gateway's binding (`acl_bind_role` refused on a bound connection and under any prefix; no unbind), claims on
`ACL ROLE` replacing the role's defaults.

## Alternatives considered

- **The door splits the client's text** and prefixes each statement: the split becomes the security boundary (a `;` in
  a string, a comment, `$$…$$` read differently from duckdb's parser = a statement with the node's rights). Refused by
  the owner: the door does not cut the text.
- **`ACL BATCH … BEGIN; …; ACL BATCH END`:** the end marker is in the same text as the client's, so the client can
  write it; only the end of the text is a boundary a client cannot forge.
- **One prefix covering the rest of the text, wherever it starts:** the override decides the whole text at once, before
  the statements in front of the prefix run - `ATTACH …; acl_use_db(…); ACL ADMIN …` would still fail.
