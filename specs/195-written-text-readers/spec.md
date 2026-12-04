# Spec 195: what a writer and a client write, read on duckdb's parser and tokens

- **Status**: implemented
- **Date**: 2026-12-04
- **Author**: the owner (2026-11-06 and 2026-12-03: duckdb's grammar, tokenizer and parser wherever they apply, never a
  hand reading) and the agent

## Summary

Spec 193's inventory found a second group of readers that still read written text by hand. These are the readers of
what a writer or a client writes:

- a role's claims;
- the VERSIONS dispatch;
- a stored list's split;
- a name's quoting;
- where a written name ends;
- whether a client wrote a name.

Each is now read with duckdb's parser or tokenizer, or removed where nothing used it. Two readers are kept, with the
reason here (see "What is kept"). Spec 194 did the policy-text group. Our own generated SQL searched as text is the
next spec's.

## Problem

- **A role's claims** (`ParseClaims`) were a csv cut at commas outside quotes and at an item's first `=`. Because
  of that cut:
  - a claim's name could not be quoted: `"Tenant"='x'` was refused;
  - a name could not hold `=`, `,`, a space at its ends or a quote;
  - an unquoted value was any text without a quote, so `region=eu-west` and `a=x y` were stored as written, while the
    statement form refused both (spec 150 4d).

  The statement form wrote the csv, and the function forms (`acl_define_role`, `acl_alter_role`, `acl_define_token`,
  the quoted `CLAIMS '…'`) passed it through.
- **VERSIONS** chose its form by the first characters of the text (`StartsWithWord`) before duckdb read it.
- **A grant's column-list helpers.** Spec 158 left them without a caller: `ParseColumnList`, `NormalizedColumnList`,
  `ItemName`, `StoresBare` and `acl_field_paths.hpp`. That header holds a hand reader of field paths (`ParseFieldPath`
  / `ItemHead`, spec 102). The one place still using it, the repair's `MatchKey`, read names that duckdb's parser had
  already read.
- **`acl_platform_list`** split a stored parameter list and a catalog grant's stored columns with `SplitListItems`.
  That is a split on tokens, with a fallback to the pre-4e text split.
- **`WrittenNameEnd`** scanned characters to find where a table name ends, so that `QualifyWrittenNames` and
  `QualifyBodies` (specs 160, 169) can write it whole.
- **`ClientWrote`** (spec 155) took duckdb's simplified tokens by their start offsets. It then cut each token's text
  at its dots by hand and took the quotes off itself.

## Design

### The claims: a SET list

`ReadClaims` (`acl_list_items.cpp`) reads the text as `UPDATE __acl_list SET <text>`, as spec 194's SET TYPES is read.
A comment or an open literal is refused first, as in every list reader.

- **A name** is duckdb's identifier, quoted when it is no plain word: `"custom:tenant" = 'x'`, `"Tenant" = 'x'`.
  Two names that differ only by case are refused, because claims compare in any case.
- **A value** is one of:
  - a string literal (its text);
  - a number or `true` / `false` as written (the literal's text, a sign included);
  - a name, or names joined by `.` (`eu`, `acme.corp`), as written.

  Anything else is refused, naming the claim: `NULL`, `DEFAULT`, an expression (`eu-west` reads as a subtraction),
  a call. The refusal says to quote the value.
- **The statement form's rule** (`ClaimsInto`) is unchanged. It now writes each name quoted (`KeywordHelper::
  WriteQuoted`) into the text its call reads. Its refusals of a name holding `=`, `,`, a quote, a parenthesis or a
  space at its ends go: a quoted name carries any of them.
- **Stored claims** are rows (`role_claims`: role, claim, value), not text, so nothing stored is read differently.
  The clients (the DBeaver plugin, the console) write the statement form.

### VERSIONS: the first token

`NormalizeVersions` and `ReadVersions` take the text's first token from duckdb's tokenizer (`SqlTokens`). The form
follows from that token: `ANY` / `CURRENT` alone, `AT` read as a table's AT clause, `BETWEEN` read as a BETWEEN's
bounds. A comment is refused, as in a list.

### The column-list helpers: gone

The following go:

- `ParseColumnList`, `ParseWrittenColumnList`, `RequireColumnsReadBack`, `NormalizedColumnList` and `ItemName`
  (`acl_policy_catalog.hpp`);
- `StoresBare`, `SplitListItems` and its pre-4e fallback `SplitListItemsAsStored` (`acl_list_items`);
- `acl_field_paths.hpp` with its test.

Each grant's names are already read by duckdb's parser (`ReadColumnTest`, `ReadMasks`), so the repair's `MatchKey`
is the name itself. A name always quoted is `KeywordHelper::WriteQuoted`.

### The platform's lists

- **`platform.functions.params`** is read by the parameter reader (`acl_platform_params`, through spec 194's
  `StoredParameters`). Each item is `name` or `name TYPE`, the type as duckdb prints it. A stored row that does not
  read is listed as one item, its text, so that a listing never fails or hides a row.
- **`platform.grants.columns`** (a catalog grant's stored list) is shown whole, as one item. Since spec 158 no writer
  stores one, and a read under it refuses. Nothing reads its items.
- **`acl_platform_list`** shows a client's stored lists (audiences, flows, …) by the reader the policy reads them
  with (`ParseStoredList`), so the listing says what the read takes.

### Where a written name ends: tokens

`WrittenNameEnd` walks duckdb's tokens of the text: the identifier tokens of the name's parts (bare, double-quoted or
in backticks), each joined by a `.` operator token. A token of another kind gives no end, and the name is left to
the caller to refuse, as before (a string: `FROM 'tenants'`). duckdb's tokens hold no comment, so a comment between
the parts goes with the name it stands in when the name is written whole. A backtick name and `main/*c*/.tenants`,
which the character scan refused, are now written whole like any other name. `QualifyWrittenNames` and
`QualifyParsed` tokenize their text once.

### Whether the client wrote a name: tokens

`ClientWrote` reads the identifier and keyword tokens of the client's text (`SqlTokens`):

- a quoted token without its quotes (doubled quotes undone);
- a bare one in duckdb's ASCII fold.

A dotted name is several tokens, so nothing is cut by hand.

### `SqlTokens`

`SqlTokens(text, open, comment)` (`acl_list_items.hpp`) is duckdb's tokenizer as its parser runs it, without the end
marker. It is spec 150 4e's `ListTokens`, now shared.

### What is kept

- **`ReadMasks`' split.** A grant's `MASK (<column> AS <expression>, …)` has no duckdb construct to read it as (the
  nearest, `* REPLACE (<expression> AS <column>)`, is the other way round). Its items are split at the top-level
  commas of duckdb's tokens, brackets tracked. Each half is then read by duckdb's parser: the column as one name, the
  mask as one SELECT item. A wrong split cannot be read as other items; it is refused.
- **The profile's filter and projection counts** (spec 074). They count the conjuncts and lines of duckdb's own
  profiler text, which is no SQL. They are metrics only and decide nothing.
- **The function form's category members and the legacy grant functions' caps csv** (`SplitTopLevel`). The members
  are spec 194's keep (`ParseFunctionSpec`, `QualifiedName::ParseComponents`). The caps are words judged against
  the fixed set of capabilities.

## Enforcement & security

- **Nothing reads more than before.** A claims text that does not read as a SET list is refused where it is written.
  The values that were stored as written but were no single value (`eu-west`, `x y`) are now refused.
- **The claims RLS reads are unchanged.** A claim is still a name and its text, and the rows are as before.
- **The dead helpers' removal** changes no reading. The repair compares the names the grant readers give.
- **`WrittenNameEnd`** replaces a name only where duckdb's tokens are that name, and the parser read it as the table
  there. It now writes whole two forms it refused before: a backtick name and a comment between the parts. Both
  read the same table, and are now stored as its whole name. A name in a form it cannot replace (a string, a
  SUMMARIZE's table) is still the caller's to refuse.

## Testing

- **`test/sql/acl_written_text_readers.test` (new).**
  - Claims: a quoted name (`"custom:tenant"`, `"Tenant"`), a name holding `=` and a space, a number, `true`, a dotted
    name, `acme`.
  - Refused claims: `eu-west`, `NULL`, `DEFAULT`, a call, an empty item, a comment, a name twice in any case.
  - VERSIONS: `ANY` / `CURRENT` / AT / BETWEEN read; a comment refused.
  - `platform.functions.params` lists typed, untyped and quoted parameters, and a `DECIMAL(10, 2)` as one item.
  - A catalog grant's stored COLUMNS is listed whole.
- **Updated.**
  - `acl_role_claims_values.test` and `acl_mgmt_grammar.test`: the claims refusals' words, and a quoted name read as
    the claim.
  - `test_acl_list_items.cpp`: `SqlTokens` and `ReadMasks`' split, in place of `SplitListItems`.
- **`acl_policy_tables_qualified.test`.** A backtick name and a comment between a name's parts are written whole.
- **Unchanged.** The whole suite with `ACL_FLIGHT_TESTS`, the C++ tests, the Flight e2e (spec 160 / 169's
  qualification, spec 155's errors).

## Alternatives considered

- **The claims as rules of the management grammar only.** The function forms take the same text, so they would still
  need a reader. duckdb's SET list reads both from one place, as spec 194 chose.
- **Keeping the claims csv for the function forms.** That would mean two readings of one claims text.
- **Rewriting `StoresBare` on duckdb's quoting rule.** Nothing calls it.

## Follow-ups

Both done in spec 196.

- **`ParseStoredList`** (spec 095), found by this spec and missing from spec 193's inventory. It reads a client's
  stored lists and an `oidc_issuer` / `oidc_client` secret's fields (`ALGS`, `AUDIENCES`) as a JSON array, else as a
  csv cut at its commas. Our writers store JSON. A secret's field is the service's string, which a person may write
  either way.
- **Our own generated SQL searched as text**, spec 193's third group:
  - the guard keys and header;
  - the invoker view's splice;
  - `LegacyPrincipalView`;
  - the quack stream id in a completed statement;
  - a session script's statement offsets;
  - the schema templates' placeholders.
