# Spec 194: the policy texts a writer takes, read by duckdb's parser

- **Status**: implemented
- **Date**: 2026-12-03
- **Author**: the owner (2026-11-06 and 2026-12-03: duckdb's grammar, tokenizer and parser wherever they apply, never a
  hand reading) and the agent

## Summary

A writer of the virtual catalog takes several small SQL texts as strings: a function's parameters and its declared
result, a primary key, `SET TYPES`, a reference's column pairs and its argument substitutions. The management grammar
passes each of them through as written, in the statement form and in the function form alike. Each writer then cut
the text at its commas by hand.

They are now read by duckdb's parser, each as the SQL construct it is written as. This is spec 150's list of readers
to replace ("Hand-written readers left outside stage 4"), the policy-text group of spec 193's follow-ups. Three readers
of our own generated SQL go with them: the `GetTableNames` answer, a narrowed read's items and a drain's stream id.

## Problem

- **A declared type with a comma was cut in two.** `RETURNS TABLE (id INTEGER, amount DECIMAL(10, 2))` was stored as
  three columns: `amount` of type `DECIMAL(10` and a nameless column of type `2)`. `acl_function_columns` and
  `duckdb_functions()` listed them, and `STRUCT(a INT, b VARCHAR)` broke the same way.
- **A parameter list was misread.**
  - `ParseDeclaration` read `z` (an untyped parameter) as a nameless parameter of type `z`.
  - It read `n INTEGER := 5` as the type `INTEGER := 5`.
  - A `DECIMAL(10, 2)` parameter shifted every later parameter's type, so a probe typed `acl_arg(2)` as `2)`.
- **A quoted name was cut.**
  - `PRIMARY KEY ("a,b")` split inside the quotes.
  - A reference's argument `k => "a,b"` kept the quotes as part of the column's name, so the column was not found.
  - A key carried through an ALTER was rebuilt as `a, b` from the stored names, so a stored name with a comma came
    back as two columns.
- **`SET TYPES`** split at commas and at the first `=`: `"aliases" = keep` was refused.
- **A category's members** in `ALTER FUNCTION CATEGORY … ADD (…)` were passed as text and split by `SplitTopLevel`.
- **Our own SQL read back as text.**
  - `RequireNotPolicyStore` cut `GetTableNames`' answer at its first ` as `.
  - The lineage tags cut a narrowed read's item at its last ` as `, so a column named `a as b` was tagged as `b"`.
  - A drain's stream id was found by scanning the text for the drain function's name.

## Design

### The readers

All in `acl_list_items.{hpp,cpp}`, beside spec 150 4e's list readers. Each parses one mock statement with duckdb's
parser. A text holding a comment or ending inside a literal or a quoted name is refused first, as every list reader
refuses it.

| Text | Read as | Reader |
|---|---|---|
| a declared result (`RETURNS TABLE (…)`, a view's declared shape) | `CREATE TABLE __acl_list (<text>)`: names, types, `NOT NULL` | `ReadDeclaredResult` |
| a scalar's `RETURNS` | one column's type | `ReadDeclaredType` |
| a parameter list | `CREATE MACRO __acl_list(<text>) AS TABLE SELECT 1`: names, types (a default is the macro's, read nowhere) | `ReadDeclaredParameters`, `StoredParameters` |
| `PRIMARY KEY (…)` | a SELECT list of plain names, none twice | `ReadNameList`; `NameListText` writes it back, each name quoted |
| `SET TYPES (…)` | an UPDATE's SET list: `key = word \| DEFAULT`, each key once | `ReadWordSettings` |
| a reference's `ON (…)` pairs | a SELECT list of `a = b`, two plain names each | `ReadColumnPairs` |
| a reference's argument substitution | a call's named arguments (`p => c` or `p := c`), each value a plain name | `ReadNamedArguments` |
| `ALTER FUNCTION CATEGORY c ADD \| DROP (…)` | a rule: each member `AclFunctionSpec`, as `GRANT FUNCTION` reads one | `AclCategoryMemberList`; the call gets a LIST of specs |

- **What a declared result may state.** Names, types and `NOT NULL`. A default, a generated column, a compression, a
  comment or another constraint is refused where written.
- **An explicit `NULL`.** It is duckdb's default and leaves no trace in its AST, so it reads as unstated. The refusal
  "declared nullable and named in the primary key" can no longer fire, as in duckdb, where such a column is keyed.
  The rule that a computed or masked key column must say `NOT NULL` stands.
- **A type** is printed as duckdb prints the parsed type (`DECIMAL(10, 2)`, `STRUCT(a INTEGER, b VARCHAR)`).
- **Where each text is read.**
  - The writers read their text where it is written, and refuse what does not read. Stored text stays as written
    (the owner's rule of 2026-11-06).
  - A stored parameter list is read the same way at use (listings, probes, a reference's check), through
    `StoredParameters`. A row that does not read lists no parameters, so a listing never fails on one.
  - A listing reads them once per cached function list (`VisibleFunction::parameters`, spec 147's `callable_cache`),
    not once per query. A parse costs some 15-30 µs, so a catalog of 10,000 functions pays it once per role set and
    policy version.
- **Category members.** In the statement form they are a rule now, so a malformed member (`lower.`, `system..lower`)
  makes the statement unread and is refused in its form's words. The function form (`acl_function_category_add(c,
  'a, b')`) keeps its csv and `ParseFunctionSpec`'s reading with `QualifiedName::ParseComponents` (spec 150: keep).
- **A name in a list is duckdb's identifier.** A column named like a value (`user`, `current_date`) is quoted, as
  duckdb's own reading needs.

### Our own SQL

- **`GetTableNames`.** Its answer is a table reference as duckdb prints it (`ref.ToString()`: quotes, alias, an AT
  clause), so it is read back by duckdb's parser (`PrintedTableParts`), not cut at ` as `. Spec 138's entry check
  beside it is unchanged.
- **A narrowed read's items carry their names.** `TablePolicy::projection` is a list of `ProjectionItem` (the column's
  name, the item's SQL, and `bare` when the item is the column itself), and `ProjectionSql()` joins them for the read.
  Lineage tags a field by the item's name and calls it masked when the item is not bare and the source has the
  column. `SplitProjectionItem` is gone.
- **A drain's stream id comes from the AST.** `DrainedStreamId` (acl_rewriter) is the constant of the drain call
  (`acl_quack_scan_data` / `scan_data_from_quack_client`) when that call is the whole source of ONE INSERT: a bare
  `SELECT *` over it, no WHERE, no CTE. It is spec 042's shape and the one the rewriter's `SourceIsOwnDrain` already
  judged, now one function for both.
  - **Who uses it.** The unprefixed fence parses the statement first and recovers the principal from that id. The
    session prefix takes the candidate id from its parsed statements. `ExtractStreamIdFor` is gone.
  - **What changes.** A drain in any other shape gets no id, so it is refused. Spec 173 admits a drain only as an
    INSERT's direct source; that rule stands. A mention of the function in a comment or a literal no longer hides the
    real call.

## Enforcement & security

- **Nothing reads more than before.**
  - The readers refuse what they do not read, where it is written.
  - A misreading used to store a wrong declaration. Now it is a refusal naming what was written.
- **The drain.** The exemption is still constant-for-constant, keyed by the id. The id is now taken only from the one
  shape a drain has, so the fence refuses more, never less. The stream registry is the session's own (spec 042), so an
  id names only the session's own streams.
- **The policy store check.**
  - It reads every name the binder answers, by duckdb's parser.
  - A name it cannot read back is left to the text check and spec 138's entry check, as before. Duckdb prints a base
    table reference, so this does not happen.

## Testing

- **`test/sql/acl_policy_text_readers.test` (new).**
  - A declared result with `DECIMAL(10, 2)`, a quoted name and a `STRUCT`, listed as three columns with its NOT NULL
    mark.
  - Parameters typed, quoted, untyped and with a default.
  - A probe typing `acl_arg(2)` by the second parameter.
  - A scalar's `DECIMAL(12, 2)`.
  - A key `("a,b", id)`, carried through an ALTER, and a key on `"user"`.
  - `SET TYPES ("aliases" = keep, …)` and `enums = DEFAULT`.
  - Reference pairs and a quoted argument column.
  - A lineage tag for a column named `a as b`, and `cust AS cust` tagged visible as the column itself.
  - The refusals of each reader.
  - Each regression case fails on main's readers.
- **`test/sql/acl_mgmt_grammar.test`.** A member written `lower.` or `system..lower` is refused in the statement's
  form.
- **`test/sql/integration/acl_quack_ingest_denied.test`.** A drain is an INSERT's source: a bare SELECT of a stream
  is refused as "not one this door opened". The connection checks run on the INSERT form, and a comment naming the
  function does not hide the real call.
- **Unchanged.** The whole suite, with `ACL_FLIGHT_TESTS`, the C++ tests and the Flight e2e.

## Alternatives considered

- **Rules of the management grammar for each list.** The function forms take the same texts as strings, so a rule
  would read only the statement form, and the function would still need a reader. duckdb's parser reads both from one
  place.
- **Storing the declaration normalized** (as duckdb prints it). Stored policy text stays as written (the owner's rule);
  the reader is the one at write and at use.
- **Keeping an explicit `NULL` mark by reading tokens.** It would be a hand reading on top of duckdb's parse, for a
  mark duckdb itself does not keep.

## Follow-ups

What spec 193's inventory still lists:

- **Found by spec 193** (done in spec 195; `ReadMasks`' split and the profile's counts kept, with its reasons):
  - `ParseClaims`;
  - the VERSIONS dispatch by its first word;
  - the splitting in `SplitListItems` / `ReadMasks`;
  - `StoresBare`;
  - `WrittenNameEnd`;
  - `ClientWrote`;
  - the profile's counts.
- **Our generated SQL searched as text:**
  - the guard keys;
  - the invoker view's splice;
  - `LegacyPrincipalView`;
  - a session script's offsets;
  - the schema templates' placeholders.
