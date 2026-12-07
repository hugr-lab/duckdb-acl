# Spec 200: the principal on the connection; a prefix in the text is one statement

- **Status**: draft (after the first release)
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

- **`ACL ROLE "r" [CLAIMS (k = v, …)]`:** the trusted gateway's form may carry claims; they replace the role's default
  claims of the same name, and RLS reads them by `acl_claim`. The gateway already chooses the role, so this is no new
  degree of trust. `acl_bind_role(…, claims := …)` takes the same.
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

## Open questions (to settle in this spec)

None left in the design; the build settles the rest.

- **One role** (the owner, 2026-12-07): `ACL ROLE "r"` and `acl_bind_role('r', …)` name one role, as today. A user of
  several roles comes with a token (`ACL TOKEN`, the union of its roles) or as a role made for that union.

## Consequences

- A gateway that shares a connection sends one statement per call; one that binds a connection per user
  (`acl_bind_role`) keeps its batches.
- Tests: about 240 lines in 39 files write `ACL ADMIN a; b; c` - one statement per prefix after this.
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
