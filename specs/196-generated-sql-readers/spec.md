# Spec 196: our own generated SQL, carried as data

- **Status**: implemented
- **Date**: 2026-12-04
- **Author**: the owner (2026-11-06 and 2026-12-03: duckdb's grammar, tokenizer and parser wherever they apply, never a
  hand reading) and the agent

## Summary

Spec 193's inventory listed a third group of readers: SQL that we generate ourselves and later search as text. Each
place in that group now carries what it needs as data, or reads it with duckdb's parser or tokens:

- the guard reads;
- the invoker view's composition;
- `LegacyPrincipalView`;
- a quack drain's completion;
- a session script's statement offsets;
- the schema templates' placeholders.

Spec 195 left `ParseStoredList` to this spec, and this spec found two more readers of the same kind: a mask
expression's place in its list, and a listing's scope written over again. One reader is kept, with the reason given:
the guard keys at the end of a statement's text.

## Problem

- **The guard reads' header lines.** A read that a statement binds alone first (specs 157 / 159) was stored as text.
  Its kind was a first line of that text:
  - `-- acl:names` for a call's probe (spec 164);
  - `-- acl:distinct <object>` for a star list's names (spec 158 stage 2).

  The optimizer hook and the rewriter both cut that line off with `StartsWith` and `find('\n')`.
- **The invoker view's composition** (spec 169). The grants wrap a principal's view shape (`out.query`) in their
  SELECTs. At read time the rewriter found the shape `(<shape>)` in that wrapping by `find`. When a mask's text held the
  shape too, the read was refused as "could not be composed".
- **`LegacyPrincipalView`** (spec 169). It called a view legacy when its text held `__acl_read_` or `__acl_probe_`
  anywhere. An operator's view that held either word in a string literal was refused, as if it had been stored before
  v26.
- **A quack drain's completion** (spec 069). The completion hook called a statement the drain when its text held the
  noted stream id (`sql.find(stream)`).
- **A session script's offsets** (spec 183). A trial located each statement by finding its text in the script after
  the previous statement. duckdb gives each statement its slice of the script, from where the previous one ended.
  A script that opened with a separator-only `;` whose comment held the next statement's text had the search match
  inside the comment. The failure was then reported on the comment's line.
- **The schema templates' placeholders** (spec 034). The extension's schema and migration statements carry
  placeholders: `<schema>`, `<table>` and `ACL_KEY_TEXT`. `ResolveSchemaNames` scanned each statement for `<name>`
  character by character, and a `Replace` substituted the key type.
- **`ParseStoredList`** (spec 095). It read a stored list as a JSON array, else as a csv cut at commas. It read two
  kinds of text:
  - **a client's lists in the policy.** Our writers store JSON. The v17 migration step stored csv: v16's audiences and
    the flows `password,authcode,device`.
  - **an `oidc_issuer` / `oidc_client` secret's `ALGS` / `AUDIENCES`.** This is the service's string, written by a
    person.
- **Found now: a mask expression's place** (spec 160). A grant's MASK list does not read as a select list as a whole.
  So `QualifiedBodyTables` qualified each mask expression where it stands, and found its place by `text.find`. An
  expression whose text also appeared earlier, in a quoted column name, was qualified there instead.
- **Found now: a listing's scope** (spec 119). The declared-list mark's query took the relations' scope (`"vcat" IN
  (…)`) and rewrote it to `r."vcat"` by `Replace`. This also rewrote a literal holding `"vcat"`, so a catalog named that
  way was left out of the mark.

## Design

### The guard reads: a kind of their own

`GuardRead` (`acl_profile.hpp`) holds three fields:

- `kind`: `READ`, `NAMES_ONLY` or `DISTINCT`;
- `object`: the one `DISTINCT` names;
- `sql`.

The rewriter's guards, the registry (`WriteGuardRegistry`) and the optimizer hook carry the struct. A key
(`WriteGuardKey`) is the hash of the kind, the object and the text, so the same read of two kinds is two entries.
`WRITE_GUARD_NAMES_ONLY` and `WRITE_GUARD_DISTINCT` go.

### The invoker view: the wrapping in two halves

The places that wrap a view's query in its grants' SELECTs (`ApplyGrantPolicy`: the casts, the grant's filter,
`GrantOver`) build the wrapping as the text before and the text after the inner query (`GrantOverParts`). For a
principal's view, `TablePolicy` keeps the two halves (`invoker_before` / `invoker_after`). The rewriter composes
`before + read + after`. There is no search, so a mask holding the shape's text is read like any other mask.
`invoker_shape` goes.

### `LegacyPrincipalView`: the root's CTEs

A body is legacy when duckdb's parse of it has a root CTE named `__acl_read_<n>` or `__acl_probe_<n>`. Those are the
names specs 162 and 165 wrote. A text without the word `__acl_` is not parsed, a prefilter before the real read. A text
that does not parse is no legacy body; its read refuses at bind.

### A drain's completion: the text's hash

`NoteSessionDrain` keeps the hash of the text that the drain was decided in (`StatementTextHash`) beside the stream.
The override notes it once the rewriter has exempted the call (the trail's `drain`). The completion hook compares the
completed text's hash. That text is the one the override read: `Query(sql)` parses exactly `sql`. A statement is
therefore the drain only when it is the text decided as one.

### A script's offsets: duckdb's tokens

`RunScript` takes the script's tokens once (`SqlTokens`). duckdb tokenizes the whole script once, before any statement
runs. A statement's slice starts where the previous one ended, past a separator-only run: `;` tokens (duckdb's
`TERMINATOR`) and the comments between them. A comment after the run's last `;` is the statement's own. The trial
advances past the run, and the slice must then be the statement's text. If it is not, for example a statement a parser
override composed, the place is where the cursor stands. Nothing searches.

duckdb gives a statement its terminators and what follows them up to the next statement, so the run is found where a
script starts with a separator.

### The schema templates: parts

`gen_schema.py` writes each statement of the schema and of every migration step as parts, `AclSchemaPart { kind, text
}`:

- literal SQL;
- the schema;
- a table (`text` its name);
- the key-column type.

The generator is the one reader of the source's placeholders. It reads our own file at build time, and `make
schema-check` proves its output. At run time, `RenderSchemaStatement` joins the parts for the catalog being
initialised. `ResolveSchemaNames` and the `ACL_KEY_TEXT` replace go.

### Stored lists: JSON in the policy, a secret's field its own

- **The policy's lists** (a client's audiences, AZP, roles, subject, flows; `acl_platform_list`) are read by
  `ReadStoredList`: a JSON array of strings, or nothing. Any other text is refused, which fails closed.
- **The v17 step** writes JSON. This changes what a v16 catalog migrates to. The step is ours, and nothing has been
  released.
- **A secret's `ALGS` / `AUDIENCES`** are read by `SecretFieldList`: a JSON array, or values separated by commas. This
  is the service's string as a person writes it (`ALGS 'RS256, ES256'`). It is no SQL and no policy text.

### A mask expression's place: its offset

`ReadMasks(text, written)` gives each expression with its offset in the text: the item's offset from the split, plus
the expression's first token. `QualifiedBodyTables` qualifies each expression there. A declared column list reads as a
select list as a whole, or is refused where written, so it passes no item expressions.

### A listing's scope: built with its qualifier

The relations' scope is built by a function of the qualifier (`''` or `r.`) and called once for each query. Nothing is
rewritten after it is built.

### Kept: the guard keys at the end of a statement's text

(Superseded by spec 200 stage 2: the keys ride in a marker in the statement, `acl_guard('<keys>')`, which every
execution's plan carries - a grammar path would lose a text's tail, duckdb setting the statement's text to the
client's slice.)

The keys of a statement's guards stay a comment line at the end of its text, `\n/* acl:guard:<key>,… */`, and
`QueryBegin` reads them there (`WriteGuardKeys`). The reasons:

- The text is the one carrier that duckdb hands to every execution: a prepared statement's re-execution, a Flight
  reservation, any connection that runs it. A note on the connection can be lost, by the next parse or a refused
  batch (spec 155), and a write that loses its guards runs unguarded.
- duckdb's tokens hold no comment, so no token reader applies.

The reader takes only the exact form that our writer appends, at the very end of the text: 32 hex digits per key. A
client's text ending in that form can name only reads that we stored. Binding them can refuse the statement and do
nothing else.

## Enforcement & security

- **Nothing reads more than before.**
  - A guard is bound as before. Its kind is now a field, not a line a text could imitate.
  - A view's composition puts the reader's read where the grants put the shape, and nowhere else.
  - A drain's completion is audited only for the exact text decided as the drain.
- **Refused now:** a policy's stored list in csv (fail closed: the client's tokens are refused until it is written
  again).
- **No longer refused:**
  - an operator's view that names `__acl_read_` in a literal;
  - a principal's view under a mask holding its shape's text. The mask is applied as written, over the reader's read.

## Testing

Each case below fails on the code before this spec.

- **`test/sql/acl_generated_sql_readers.test` (new).**
  - An operator's view with `'__acl_read_1'` in a literal is read. A root CTE of that name is still refused.
  - A grant's mask is qualified where it stands. The mask's own text is also the masked column's quoted name.
  - A script that opens with a separator-only `;` whose comment holds the failing statement's text has the failure
    located on the statement's own line.
  - A listing scoped to a catalog named `"vcat"` marks its broken declared list with the right columns.
  - A client's stored audiences in csv refuse an identity write, and are listed whole.
- **`acl_principal_view_invoker.test`.** The mask holding the shape's text is now read, with the mask applied.
- **`acl_schema_window.test`.** The v17 step's client lists are JSON arrays: audiences separated by commas, and a role
  claim holding a quote.
- **C++.**
  - `test_acl_identity_routing.cpp`: `ReadStoredList` refuses a csv; `SecretFieldList` reads both forms.
  - `test_acl_schema_steps.cpp`: reads the steps' parts.
- **Unchanged.** The whole suite with `ACL_FLIGHT_TESTS`, the C++ tests, the Flight e2e, `make schema-check`.

## Alternatives considered

- **Carrying the guard keys on the connection's note.** The note can be lost before an execution (spec 155). The text
  cannot.
- **Unqualified schema statements run after `USE <db>.<schema>`.** That would leave no table placeholder, but every
  scanner's catalog would then depend on the default schema reaching its DDL.
- **A secret's lists as typed `VARCHAR[]` parameters.** That depends on every secrets service keeping LIST values.

## Follow-ups

None from this spec's inventory.
