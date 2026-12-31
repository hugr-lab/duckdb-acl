---
paths:
  - "src/acl_parser_override.cpp"
  - "src/acl_grammar.cpp"
  - "src/acl_mgmt_grammar.cpp"
  - "src/acl_list_items.cpp"
  - "src/acl_sql_text.cpp"
  - "src/acl_binding.cpp"
  - "src/include/acl_parser_override.hpp"
  - "src/include/acl_grammar*.hpp"
  - "src/include/acl_mgmt_rules.hpp"
  - "src/include/acl_list_items.hpp"
  - "src/include/acl_sql_text.hpp"
  - "src/include/acl_binding.hpp"
  - "src/include/acl_attach_lineage.hpp"
  - "test/sql/**/acl_prefix_*.test"
  - "test/sql/**/acl_mgmt_grammar.test"
  - "test/sql/**/acl_*_readers.test"
  - "test/sql/**/acl_bind_role.test"
  - "test/sql/**/acl_override_setting.test"
  - "test/sql/**/acl_grant_literal_clauses.test"
  - "test/sql/**/acl_pivot.test"
  - "test/cpp/test_acl_foreign_parser.cpp"
  - "test/cpp/test_acl_mgmt_rules.cpp"
  - "test/cpp/test_acl_list_items.cpp"
  - "test/cpp/test_acl_client_mgmt.cpp"
  - "test/cpp/test_acl_ingest_prefix.cpp"
  - "test/cpp/test_acl_module_after_core.cpp"
  - "test/sql/**/acl_statement_gate.test"
  - "src/acl_profile.cpp"
---

# The ACL grammar: the prefix, the bound connection, management statements, text readers

How a statement's text becomes acl's decision: the `acl` / `acl_bound` grammars on duckdb's PEG parser, the prefix (one
statement, the last of its text), a door's bound connection, the management rules and routing, and the readers that take
every policy text and client text with duckdb's parser and tokenizer - never a scanner of our own.

**Spec 067 — the PEG world**: duckdb's PEG parser is the parser at our pin; `parser_override` is intact and load-bearing
upstream. Foreign syntax under the prefix is a three-way contract, pinned by `test/cpp/test_acl_foreign_parser.cpp`:
bare — a co-loaded extension's token peeler works (loading acl costs nobody anything); in the virtual context — its
opaque `ExtensionStatement` is default-denied (unenumerable ⇒ unconfinable); under `ACL NATIVE` — works, gated on the
passthrough scope, never the syntax. **Spec 132**: duckdb's grammar extensions (#24919, `GrammarExtension::Register`,
opted into per connection by the LOCAL `active_grammar_extensions`) are the fourth row - the inner parse copies the
caller's `ParserOptions`, so a grammar extension's ordinary AST is walked under the prefix (confined, not refused) and
one yielding an `ExtensionStatement` is denied; the grammar is the connection owner's (`SET active_grammar_extensions` /
`current_dialect` refused under every prefix). The prefix/management grammar as PEG rules is spec 150's.

**Spec 150 — our grammar on the PEG parser**: no statement text is parsed by hand. The prefix's HEAD is a rule
(`acl_grammar.{hpp,cpp}`): `AclPrefixedStatement <- 'ACL' AclPrincipal AclMarker* AclMode? AclTail?`
(`ROLE|TOKEN|SESSION|INGEST` + `AclQuotedValue`, or `ADMIN`; `TRACE|PARENT` and `LINEAGE PARENT|ROOT|JOB` markers; `ACL
[NATIVE]`; `AclTail <- Statement`), its transform an `ExtensionStatement` whose plan function refuses
(`IsPrefixStatement`). Each value is one plain literal (`WrittenPlainly`: the token is the value in its quotes - no
string joined across a line break, no `E'…'`, no bare name; never empty); markers once, a LINEAGE parent a run ref,
INGEST no mode marker, ADMIN native unless marked. `AclGrammarCache` (`PolicyStore::grammar`, per instance) compiles the
connection's grammar extensions with ours behind them; since spec 200 every connection parses with acl's grammar (`acl`
/ `acl_bound`). The management statements are acl_mgmt_grammar.cpp's rules (`Statement <- AclMgmtStatement`, compiled
once): each family's rule yields the acl_* call (`MgmtParsed` -> `MakeAdminCall`, `MakeAdminTableCall` for CHECK's
`table_call`); a statement no rule reads is refused in its form's own words (`RefuseUnreadStatement`; the forms by spec
193's `FormOf`). Which statements are acl's is spec 193's routing (`RouteStatements`, which the Flight door's
`ClientTextIsMgmt` reads too); `ReadStatementHeads` reads a text's first tokens where only those matter (the profile
note, `ATTACH … LINEAGE`); a token run passes through by duckdb's `PassthroughTokenMatcher` as a terminal override. The
families: KILL SESSION, SET SESSION … AUDIT LEVEL, PROFILE SESSION, DRAIN / RESUME NODE, MIGRATE POLICY CATALOG; CREATE
/ ALTER / DROP ROLE, GRANT / REVOKE ADMIN, [DROP] MAP, SET / RESET SESSION VIEW AS; the virtual catalog's objects
(CREATE / ALTER / COMMENT ON / ANALYZE / DROP VIRTUAL …, DROP RELATION | [VIRTUAL] REFERENCE, CHECK, REPAIR, the ADD
forms); GRANT / REVOKE CATALOG | SCHEMA | TABLE | VIEW | OBJECT and ALTER GRANT (`WITH (…)` a list of names quoted as
JSON; `ParseCaps(json, strict)` where caps are written; a platform view's grant a point grant, `PlatformGrantCall`);
CREATE / ALTER / DROP ISSUER | CLIENT (the spec JSON built in the transform); function categories and grants, platform's
point grants, sources, resource groups; GRANT / REVOKE SECRET (`MgmtParsed::secrets`); `USE [SCHEMA]` and `ATTACH …
LINEAGE` on duckdb's tokens (the identity judged at parse, the sugar off under a dialect). The values are read on
duckdb's tokens: `AclTokenMatcher` (a word - the run of tokens the tokenizer split at a leading digit -, a quoted name,
a dotted name judged whole, a list item), `AclName`, `AclNameValue`, `AclPathToken` (a path judged whole into its
canonical key), `AclPathName`, `AclList` (a list as written, each comment a space), `AclBody` (one plain quoted token
its value, else its tokens' text as written). A module's statements are rules too (`RegisterMgmtRules` / `MgmtCall`,
`acl_mgmt_rules.hpp` - public, hugr-node includes it for its CLUSTER forms; forms with their usage, rules named
`Acl<Keyword>…`, a registration that would touch acl's statements refused at load). A name is read exactly as duckdb
reads an identifier (`DuckdbIdentifier`: quoted, or bare without a leading digit and no keyword duckdb's identifier mask
refuses; a function's one part by its function mask; nothing of ours on top; a refusal names the keyword - `NameHint`),
a value stays the scanner's word, `ToGrammar` quotes as `KeywordHelper::RequiresQuotes`, every revoke of nothing is
refused (`ThrowNothingToRevoke`), `PlainColumnName` is duckdb's parser. Policy texts are read by rules where written
(stored rows stay text): a group's limits (`AclLimits`, `LimitsJson`), a client's lists (`AclItems`, `AclRequireList`,
`AclAttributeList`, `AclClaimMapList`), a role's claims (`AclClaimItems`; one reader of their text - `ReadClaims`, spec
195), a grant's column list (`AclGrantColumnItems`: a path of duckdb identifiers, a mask duckdb's `Expression`), an
object's own column list (`AclDeclaredItems`, read by `SplitDeclaredColumns`; what it may hold is spec 158's). Tests
`acl_prefix_grammar.test`, `acl_prefix_completion.test`, `acl_mgmt_grammar.test`, `test_acl_client_mgmt.cpp`,
`test_acl_mgmt_rules.cpp`.

**Spec 180 — a grant's MASK and VERSIONS as one literal**: `AclMaskClause <- 'MASK' AclList` and `AclVersionsSpec` also
`AclQuotedValue` - `MASK '<items>'` / `VERSIONS '<clause>'`, as `RLS '<predicate>'`, read by the same writers
(`ReadMasks`, `NormalizeVersions`) with duckdb's parser, so a client composing a grant (the console's editor) passes the
person's text as a value - its own scanner of SQL text gone. Test `acl_grant_literal_clauses.test`.

**Spec 193 - which statements are acl's, on rules**: the batch's routing is the `acl_route` grammar (`Statement <-
AclRoute <- AclMarker* AclMode? AclRouteKind? AclTailToken*`, acl_mgmt_grammar.cpp; spec 150 3g-1's word table
`IsMgmtHead` as rules, a module's keyword `AclRouteModule`) read by `AclGrammarCache::RouteStatements` -> a
`StatementRoute` per statement (`Mgmt()`, `Secrets()`, `Prefix()`, `Use()`), its first tokens only and never failing;
the prefix's marker rules are shared (`AddPrefixMarkerRules`), so the Flight door's `ClientTextIsMgmt` reads a client's
markers on them (`PolicyStore::grammar`). A statement no rule reads is refused by the form the `acl_forms` rules read
(`FormOf`, `AclForm*` most specific first; `FormUsage` keys the usage text by the rule's name). USE's path is
`AclRouteUseSchema` / `AclRouteUseLong` (`AclUsePathMatcher`); the rewriter reads its value with duckdb's
`QualifiedName::ParseComponents`. duckdb's PEG reads `!X` as `X` - an exclusion is a terminal matcher
(`AclRouteTokenMatcher`), and a slice of tokens is parsed with a terminator after it. `ATTACH … LINEAGE` stays on
duckdb's tokens (its marker ends the statement: no rule without `!`).

**Spec 194 - the policy texts a writer takes, read by duckdb's parser** (`acl_list_items.{hpp,cpp}`): a declared result
as a CREATE TABLE's columns (`ReadDeclaredResult`: name, type as duckdb prints it, NOT NULL - an explicit NULL is the
default; nothing else), a scalar's RETURNS as one type (`ReadDeclaredType`), a parameter list as a macro's
(`ReadDeclaredParameters`; a stored one at use `StoredParameters`, which never throws), a PRIMARY KEY as plain names
(`ReadNameList`, written back quoted by `NameListText`), SET TYPES as an UPDATE's SET list (`ReadWordSettings`), a
reference's pairs and arguments (`ReadColumnPairs`, `ReadNamedArguments`), category members a rule (`AclFunctionSpec`
each, the call a LIST). Our own SQL: `GetTableNames`' answers read back by the parser (`PrintedTableParts`), a narrowed
read's items carry their names (`TablePolicy::projection` is `ProjectionItem`s, `ProjectionSql()`), a drain's stream id
is the AST's (`DrainedStreamId`: the one INSERT's direct source, shared with `SourceIsOwnDrain`). Test
`acl_policy_text_readers.test`.

**Spec 195 - what a writer and a client write, on duckdb's parser and tokens**: a role's claims are a SET list
(`ReadClaims`: a name an identifier, quoted when it is no word - the list rule writes each quoted; a value a string, a
number / true / false as written, or a name; `eu-west`, NULL, a call refused); VERSIONS picks its form by duckdb's first
token; `SqlTokens` (acl_list_items) is duckdb's tokenizer for every token reader - `WrittenNameEnd` (a backtick name and
a comment between parts now written whole), `ClientWrote`, the MASK split (`ReadMasks` - kept: no duckdb construct reads
`<column> AS <expression>`); `platform.functions.params` by `acl_platform_params` (`StoredParameters`), a catalog
grant's stored COLUMNS shown whole. Test `acl_written_text_readers.test`.

**Spec 196 - our own generated SQL, carried as data**: a guard read is a `GuardRead` (kind `READ` / `NAMES_ONLY` /
`DISTINCT`, object, sql; the key hashes all three); a principal's view keeps the grants' wrapping in two halves
(`TablePolicy::invoker_before` / `invoker_after`, `GrantOverParts`) and the reader's read goes between them;
`LegacyPrincipalView` reads the root's CTE names on duckdb's parse; a quack drain's note carries the hash of the text it
was decided in (`NoteDrain` in the override, the completion hook compares hashes); a session script's statements are
located on duckdb's tokens (`;` is a `TERMINATOR`); the schema and migration statements are parts (`AclSchemaPart` /
`AclSchemaStatement`, written by gen_schema.py, `RenderSchemaStatement`); the policy's stored lists are JSON only
(`ReadStoredList`; the v17 step writes JSON) and a secret's `ALGS` / `AUDIENCES` its own reader (`SecretFieldList`); a
mask expression carries its offset (`ReadMasks`' `written`); the listing's relation scope is built with its qualifier.
Test `acl_generated_sql_readers.test`.

**Spec 202 - a list is its writer's to read**: what the grammar hands a writer (`ParensInto` / `ListInto` /
`ClaimsInto`, a span's text, `MgmtParsed::TextArg`) is the list as written - a parenthesised one with each comment a
space (`ListText`) - and the writer reads it with duckdb's parser (`ReadClaims`, `ReadColumnTest`, `ReadNameList`,
`ReadColumnPairs`, `ReadNamedArguments`, `ReadWordSettings`, `ReadDeclared*`): a `$$…$$` string, an `E'…'` one and a
backtick name are one item, a comment in a quoted list is the reader's refusal (`ParseOne`). Nothing judges a list
against a reader of acl's own (`JudgeListText`, `ScannerUnreadable`, `TextKind` and the span's `judge` / `sql` are
gone); the lists acl's rules read item by item (a parenthesised claims list, limits, an issuer's or a client's lists)
keep their plain-literal rule. `SplitTopLevel` reads only two csv strings of the old function forms (`acl_grant_table`'s
caps, `acl_function_category_add`'s members as one string). Test `acl_list_literals.test`.

**Spec 200 - the principal on the connection**: a door binds the connection it makes for a client to its session
(`acl_binding.{hpp,cpp}`: `AclBinding` state, `BindSession` - Flight `ConnFor`, quack `AclQuackSessionOpened`), a
gateway / an embedding a connection of its own to a role (`acl_bind_role(role[, claims])`, claims a STRUCT / MAP;
refused under a prefix - `StatementDecided` - and nothing unbinds). The doors compose nothing: the client's text runs as
written (Flight `ClientCall` / `PrepareCall`, quack's authorize answers the text), the session judged by
`PolicyStore::SessionUse`, the call's trace / lineage / load (`BoundCall`, `ingest`) set around the parse
(`BoundCallScope`), the door's own statements unbound (`DoorInternalScope` - spec 181's scripts). On a bound connection
the override hands the text to duckdb's parser with our statements among its own (`AclGrammarCache::ParseStatements`:
the prefix, `ACL NATIVE <statement>`, the management rules as `Statement` choices - `MakeMgmtStatementsGrammar`,
finished at their transform by `FinishMgmtStatement`) and decides each by its type (`Bound` in acl_parser_override.cpp);
a parse while a query runs is duckdb's own (`QueryActive`) and left alone. `ACL INGEST` is no text form. Stage 2: the
guards ride in the statement - `system.main.acl_guard('<keys>')`, a conjunct where its node filters what it reads
(`AttachGuardMarker`; CONSISTENT + FALLIBLE + SPECIAL null handling - a marker that ran refuses), taken off the bound
plan by `WriteGuardPreOptimize`; a view's record carries them as `guards :=` and `RunRecord` binds them first. Stage 3:
a DDL's record rides on its decision's note (`RecordCall`) and is written at the statement's end -
`AclProfileState::StatementEnd` in a client's transaction (a failure invalidates it), `TransactionCommit` on a
connection of its own after an autocommit (a failure is the statement's error); a view / VIRTUAL ONLY is still its
record alone. Stage 4a: a bound connection parses with `acl_bound` (`AclBoundGrammar`; switched on by the binding):
`TopLevelStatement <- AclBoundStatement? …`, its transform (`FinalizeBoundStatement`: PIVOT steps first,
`StatementSlice`) calls `DecideBoundStatement` - one statement decided when duckdb reaches it, its note found by its
slice; the gate `AclProfileState::StatementBegin` refuses what acl did not decide there, and a text
read while a result is open is undecided again (`NoteUndecided`, spec 271; a profile note is no proof but one a door
gives back, `note_given`; `test_acl_bound_reads.cpp`). Stage 4b: an ordinary
connection's `acl` (`AclOrdinaryGrammar`, `ActivateAclGrammar`; both grammars compiled when the load of the extension
loading acl ends - `OnExtensionLoaded`, after a module's rules), the override gone: `AclTopStatement <- AclPrefixedTop /
AclAttachLineage / Statement`; a prefix covers ONE statement, the last of its text (`DecidePrefixedStatement` -
`HeadOf`, `ReadUnreadRest` / `ParseOneStatement` for what no rule read, `RouteManagement` by the routing rules, `Decide`
shared with the binding's `Bound`); `ACL CLAIMS (…) ROLE "r"` (claims before the role: what follows the head is the
client's); a decided CREATE in a one-part MultiStatement (its `info->sql` without the head), `current_query()` the
client's text (`AuditTrail::client_text`), a token's / handle's lines cut from a drawn error (`CutLocationOnLines`),
`acl_session_sql` refuses a text the tokenizer refuses (`RequireTokenizes`); `ATTACH … LINEAGE` a rule (a MultiStatement
with `acl_lineage_source`); the drain fence and the profile boundary in `DecideTopStatement`. Tests
`acl_bind_role.test`, `acl_prefix_grammar.test`, `acl_override_setting.test`, `test_acl_ingest_prefix.cpp`, the door
e2e.

**acl's own parses** (spec 200): a parse acl makes while it decides a statement or reads a text of its own runs under
`AclParseGuard` (`InAclParse()`, acl_grammar_util.hpp; guards nest): it is acl's, never a statement of the client's to
decide - a nested `ACL …` prefix stays unparseable, and a management statement's body judged on a bound connection
(`JudgeBody`) is not decided as the principal's. Without the guard, a parse with the client's `ParserOptions` on a bound
connection is decided as the principal's statement. A parse while a query runs (`QueryActive`) is duckdb's own and left
alone.

**Spec 218 — a source's cache reset scripts and its refresh, as statements**: `ALTER SOURCE <database> SET CACHE RESET
TABLE | SCHEMA | SOURCE '<sql>'` / `… DROP CACHE RESET [level]` (`AclAlterSource`, `AclSourceChange`,
`AclSetCacheReset`, `AclDropCacheReset`, `AclCacheResetLevel`; `FinalizeAlterSource` → `acl_set_source_cache_reset` /
`acl_drop_source_cache_reset`, one level a statement) and `REFRESH SOURCE <database>[.<schema>[.<table>]]`
(`AclRefreshSource`, `FinalizeRefreshSource` → `acl_refresh_source`, the `AclPath`'s parts by `NamePath`, at most
three). Routing: `'SOURCE'` in `AclRouteAlter`, `'REFRESH' 'SOURCE'` in `AclRouteWords`, `refresh` a reserved module
keyword; forms `AclFormAlterSource` / `AclFormRefreshSource` with `FormUsage` texts. Rights are the functions' (POLICY;
INFRASTRUCTURE). Test `acl_source_cache_reset.test` (spec 218's section).

**Spec 267 — a prefix inside a running statement**: `DecidePrefixedStatement` refuses a prefixed text that is parsed while
a principal's statement runs (`QueryActive` and `StatementDecidedVirtual`: `json_serialize_sql('ACL …')`); the operator's
`query('ACL …')` is a statement decided as any other.
