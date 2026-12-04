# Spec 193: which statements are acl's, on rules

- **Status**: implemented
- **Date**: 2026-12-03
- **Author**: the owner (2026-12-03: every grammar on the PEG parser, reusing duckdb's rules and ours, never a hand
  reading of tokens) and the agent

## Summary

A batch's routing used to be a table of words in C++ (`IsMgmtHead`, spec 150 3g-1): which statements are the management
grammar's, which are the secrets service's, a second `ACL` prefix, a `USE`. The forms a statement no rule reads is
refused in were a second table (`RefuseUnreadStatement`'s `HeadWords`). Both are now rules of duckdb's PEG parser:

- **The routing rules** (`AclRoute`): the override, the management batch and the Flight door use them.
- **The forms' rules** (`AclForm`): a refusal uses them.

What C++ keeps is data: the usage text of each form, keyed by its rule's name.

## Design

### The routing rules

`acl_route` is a grammar extension of its own, compiled once per `AclGrammarCache`:

```
Statement <- AclRoute
AclRoute <- AclMarker* AclMode? AclRouteKind? AclTailToken*
AclRouteKind <- AclRouteSecretsGrant / AclRouteSecretsRevoke / AclRouteMgmt / AclRouteUseSchema / AclRouteUseLong /
                AclRouteUse / AclRouteOther
```

- **The kinds.**
  - `AclRouteMgmt` holds spec 150 3g-1's table as rules: the words duckdb has no statement for (`ADD`, `GRANT`, `MAP`,
    `DENY FUNCTION | VIEW`, `DRAIN NODE`, …).
  - duckdb's own verbs count only with the noun that is ours alone: a VIRTUAL target, `ROLE`, `ISSUER`, `CLIENT`,
    `RESOURCE`, `USER`, or a `FUNCTION CATEGORY` and its name.
  - A linked module's keyword is `AclRouteModule`.
  - `AclRouteOther` reads any token, so the rules never refuse a statement. A failed PEG parse is costly in duckdb (it
    renders the tokens), and every prefixed query is routed.
- **The markers are the prefix's rules** (`AddPrefixMarkerRules`: `AclMarker`, `AclMode`, one definition). So the Flight
  door's `ClientTextIsMgmt` reads a client's `TRACE` / `PARENT` / `LINEAGE` markers and its `ACL [NATIVE]` on the rules,
  where it read them word by word.
- **What is read.** Each statement as duckdb's tokenizer ends it (`RouteMgmtStatements`), its first tokens only: 8, 32
  for a client's text with its markers, 256 for a USE's path. A terminator closes the slice, which the parser needs.
- **What a route says** (`StatementRoute`):
  - the kind;
  - whether markers or a mode marker came first;
  - where the statement starts, and its rest past the markers;
  - for a USE, its path;
  - whether tokens were left unread.
- **Who reads routes.** `StartsWithMgmt`, `BatchHasMgmtStatement`, `BatchIsAllMgmt`, `RefuseRepeatedPrefix`,
  `IsSecretsStart`, `ClientTextIsMgmt` / `ClientTextIsDdl` and the override's one-USE check. `IsMgmtHead` is gone.
- **The Flight door** reaches the instance's grammars through `PolicyStore::grammar`, set where the parser is
  registered.

### Two things duckdb's PEG parser does not do

- **`!` is no predicate.** `peg_parser.cpp` reads `!X` as `X` ("FIXME: NOT ignored when parsing"). So "a category's
  name, but never CASCADE / RESTRICT" (`DROP FUNCTION category CASCADE` drops duckdb's macro) is a terminal matcher,
  `AclRouteTokenMatcher`. A terminal's result carries no rule name, so the word after a verb is read by its place
  (`NounOf`).
- **A slice of tokens needs its terminator.** Without one, the parse stops after the first token.

### The forms

`acl_forms` is the same extension with `Statement <- AclFormStatement` and `AclFormStatement <- AclForm AclTailToken*`.
It is compiled only when a statement is refused.

- **The choice.** `AclForm` lists about 80 forms, the most specific first, because a PEG choice takes the first that
  reads: `AclFormCreateVirtualFunction` before `AclFormCreateVirtualTable` before `AclFormCreateVirtual`.
- **A verb's `Other`** (`CREATE` / `ALTER` / `DROP` with any other word) says "X Y is no management statement", naming
  that word.
- **Anything else** is `AclFormUnknown`.
- **What C++ keeps.** `FormUsage` maps a form's rule name to its usage text, which is the same text as before. A
  module's form keeps its registered usage (`MgmtRulesKeyword`). `HeadWords`, `RefuseObjectForm`, `RefuseObjectChange`
  and `RefuseGrantForm` are gone.

### USE

`AclRouteUseSchema <- 'USE' 'SCHEMA' AclUsePathAny` and `AclRouteUseLong <- 'USE' AclUsePathLong` (three parts or
more). Any other USE is duckdb's.

- **The path matcher** (`AclUsePathMatcher`) keeps spec 114's reading of a part:
  - a word;
  - a digit-led word written together;
  - a double-quoted name;
  - a number holding a dot split at it;
  - never a backtick name.

  It reads to the statement's end. `UseSchemaAsSet` builds the SET from the route.
- **The value's reader in the rewriter** is duckdb's `QualifiedName::ParseComponents`, as spec 150's inventory said.
  duckdb's reader drops a last dot, so `a.` is still read as an empty part, which USE refuses. A text duckdb refuses is
  refused the same way.

### What stays on duckdb's tokens

- **`ATTACH … LINEAGE '<x>'`** (spec 112, `SplitAttachLineage`). The marker is the statement's last two tokens. A rule
  would read "anything but the marker, then the marker", which needs the `!` duckdb's PEG parser lacks. It stays as spec
  150 3g-2c made it: the first token and the last two, on duckdb's tokenizer.
- **The prefilters**: the first-word `ACL` check, `CallsFunctionNamed`, `MayCarryAttachLineage` (spec 150: keep).

### CI

CodeQL's traced build lost its runner at the 49th minute twice after spec 192's merge. GitHub says a runner starved
for memory. The job now builds with `CMAKE_BUILD_PARALLEL_LEVEL: 3`.

## Enforcement & security

- **No statement changes its world.** The rules are spec 150 3g-1's table written as rules, and the suites hold every
  case it was pinned by: `acl_mgmt_grammar.test`, `test_acl_client_mgmt.cpp`, `test_acl_mgmt_rules.cpp`.
- **Fails closed.** A statement the routing rules cannot parse is `OTHER`, which is duckdb's parser's to refuse or run,
  as the head table answered for a word it did not know. A management statement still needs its own rule to compile.
- **Cost.** One tokenization of the batch (as before), and per statement a parse of 8 tokens that never fails.

## Testing

- **Unchanged behaviour.**
  - `test/sql/*` (146 files) pin the routing and every refusal's words: `acl_mgmt_grammar.test`, `acl_admin_sql.test`,
    `platform_markerless.test`, `acl_function_syntax.test`, `acl_session_scripts.test`, `acl_quoted_names.test`, ….
  - `test_acl_client_mgmt.cpp` pins the client's markers, the DDL check and the USE path.
  - `test_acl_mgmt_rules.cpp` pins a module keyword's route.
- **New.** `test_acl_client_mgmt.cpp` checks the form the forms' rules read for each head: a VIRTUAL kind, the
  function form, a secret, a comment between the words, another verb's `Other` and its word, an unknown one.

## Alternatives considered

- **Routing by trying the management grammar on each statement.** A statement that fails would be either duckdb's or a
  management form written wrongly, and only head rules tell which. Every query would also pay a failed parse.
- **One grammar for routing and forms.** The forms are ~80 alternatives that only a refusal needs. Routing compiles
  small; the forms compile when first needed.

## Follow-ups

**What is still read by hand.** The inventory of 2026-12-03 (spec 150's table, rechecked, plus what it lacked):

- **Policy texts** (spec 150's REPLACE list; done in spec 194):
  - `KeyStatements` (PRIMARY KEY);
  - the SET TYPES reader;
  - `ParseDeclaration` / `DeclaredTypes` / `StripDeclarationNullability` (duckdb's `ParseColumnList`);
  - `SplitParams`;
  - `SplitPair` and a REFERENCE's `param => col`;
  - category members (`SplitTopLevel`, `ParseFunctionSpec`'s kind word);
  - the `GetTableNames` cut at ` as `;
  - `SplitProjectionItem`;
  - `ExtractStreamIdFor`.
- **Found now:**
  - `ParseClaims`;
  - the VERSIONS dispatch by its first word;
  - the hand splitting in `SplitListItems` / `ReadMasks`, though on duckdb's tokens;
  - `StoresBare`;
  - `WrittenNameEnd`;
  - `ClientWrote`;
  - the profile's filter / projection counts (quote-blind, metrics only).
- **Our own generated SQL searched as text** (better carried as data; done in spec 196):
  - the guard keys and header;
  - the invoker view's splice;
  - `LegacyPrincipalView`;
  - the quack stream id in a completed statement;
  - a session script's statement offsets;
  - the schema templates' placeholders.
- **A listing's limit.** A declared column read by a name holding `""` is not recognised as a read by name (no broken
  mark, no tags). This is a limit, not a wrong reading.
- **Upstream.** duckdb's PEG `!`. This is for the owner to raise; we post nothing upstream.
