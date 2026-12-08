# Spec 202: a list in a management statement is its writer's to read - the judgments made for acl's splitters go

- **Status**: implemented
- **Date**: 2026-12-08
- **Author**: the owner (2026-12-08: "the new specs should have replaced them - let's check") and the agent

## Summary

Spec 150 kept two checks that refused a list a hand-written splitter of acl's would have read otherwise than
duckdb. Specs 158, 194 and 195 then gave every such list a writer that reads it with duckdb's parser. The checks
stayed, guarding readers that no longer read those texts. They are removed. A list is now what duckdb reads it to
be: a `$$…$$` string is one value, a backtick name is one name. A comment is still refused, by the reader itself.
Every list reader refuses one (`ParseOne`, `ReadColumnTest`), so a stored list reads back as written.

## Problem

Spec 150 stage 3 moved the management statements to rules but left their lists to the scanner-based readers
(`AdminScanner`, `SplitTopLevel`), which knew `'…'`, `"…"` and whitespace only. Two checks closed the gap:

- **`ScannerUnreadable` / `JudgeListText`**: a list written as one quoted string (the legacy form) was refused when
  it held a comment, a `$$…$$` string, an `E'…'` string with a backslash, a backtick name or a `;`. The splitter
  would have read such a list otherwise than written (`WITH (select, /*, manage, */ insert)` granted `manage`
  before 3d).
- **`ListText`'s literal refusal**: a parenthesised list not marked `sql` refused a `$$…$$` string, an `E'…'` string
  with a backslash and a backtick name ("not read as one item here yet").

What reads those lists now (checked 2026-12-08):

| List | Reader | Since |
| --- | --- | --- |
| a role's claims, quoted or not | `ReadClaims`: duckdb's `UPDATE … SET <list>` | spec 195 |
| a grant's column test | `ReadColumnTest`: duckdb's SELECT list (a comment refused by the reader itself) | spec 158 |
| PRIMARY KEY | `ReadNameList`: a CREATE TABLE's key | spec 194 |
| a reference's pairs / arguments | `ReadColumnPairs` / `ReadNamedArguments`: equalities / a call's named arguments | spec 194 |
| SET TYPES | `ReadWordSettings`: a SET list | spec 194 |
| parameters, a declared result | `ReadDeclaredParameters` / `ReadDeclaredResult`: a macro's parameters, a CREATE TABLE's columns | spec 194 |

`SplitTopLevel` no longer reads a list the grammar hands over. It reads only two csv strings of the old function
forms (`acl_grant_table`'s caps, `acl_function_category_add`'s members passed as one string).

So the checks refused input the readers read correctly (`$$…$$`, `E'…'`, a backtick name). A comment in a quoted
list the reader refuses too. A `;` differs: the reader refuses a second statement (`'a = 1; DROP …'`), but a `;` that
only ends the list (`'a = 1;'`) ends duckdb's one statement and is accepted - the old check refused it. They also kept a distinction nothing used:
`MgmtParsed::TextKind` (`GRANT_COLUMNS` / `TEXT`), which both reach the writer as the same text since spec 158.

## Design

- `MgmtParseData::Span` loses `judge`, `sql` and `kind`; `ParensInto` / `ListInto` lose their kind and `sql`
  arguments (20 call sites).
- `ListText` keeps one job: the list's text between its parentheses, each comment a space. It no longer refuses a
  literal.
- `ScannerUnreadable`, `JudgeListText` (and its declaration in acl_grammar_util.hpp) and the batch's judgment of a
  quoted list are removed.
- `MgmtParsed::TextArg` loses `kind`, and `MgmtParsed::TextKind` is removed. `CompileMgmtStatement` passes each text
  as written.
- The quoted claims form keeps its parse-time read (`ReadClaims(entry.value)`), so a malformed list refuses the
  batch whole, as before.

## Enforcement & security

- Every list is read by exactly one reader, duckdb's parser, at the writer. What the grammar hands over is no longer
  judged by a second reader that could disagree with the first, which was the class of bug spec 150 was written
  against.
- The readers keep their own refusals. `ParseOne` refuses a text holding a comment or ending inside a literal, and
  more than one statement. `ReadClaims` also refuses a WHERE and a value that is no plain value; `ReadColumnTest`
  refuses a comment; `ReadNameList` and the others refuse what is not their shape. `'region = ''eu'' /*, admin =
  ''yes'' */'` is refused with "holds a comment", as it was, so a claim hidden in a comment is never stored.
- A parenthesised list's comments still become spaces before the writer reads it (`(a = 1 -- note⏎)` left an open
  comment in an RLS predicate).

## Testing

`test/sql/acl_list_literals.test`:

- a quoted claims list with a `$$…$$` value, an `E'…'` value with a backslash and a backtick name: stored as duckdb
  reads them;
- a comment and a second statement in a quoted claims list: refused by the reader, nothing stored, nothing run; a `;`
  that only ends the list: accepted;
- a function's parameters with a backtick name and a `$$…$$` default: stored as written, listed by the same reader,
  matched by a reference's argument;
- a backtick name in a PRIMARY KEY and in a reference's pairs: one name.

The existing reader tests (`acl_written_text_readers.test`, `acl_policy_text_readers.test`, `acl_mgmt_grammar.test`)
are unchanged.

Unchanged, and said so in website/docs/management-sql.md: the lists acl's own rules read item by item (a
parenthesised claims list, a resource group's limits, an issuer's or a client's lists) take a value as one plain
literal - a `$$…$$` string is refused there by the rule, not by a judge.

## Alternatives considered

- **Keep the checks as defence in depth**: they judge with a model of a reader that no longer exists, so they refuse
  correct input and protect nothing. A second reader of one text is what spec 150 removes.
- **Replace `SplitTopLevel` in the old function forms too**: out of scope. Their csv arguments are documented
  function forms; the statement forms read by rules.

## Follow-ups

- An alias form (`CREATE VIRTUAL TABLE FUNCTION … PRIMARY KEY (…) ALIAS OF …`) keeps no key, parameters or result, and
  what is written for them is neither read nor stored - so a malformed list there is accepted. That was so before this
  spec. Read it with its reader and discard it, or refuse the clause on an alias.

- The two `SplitTopLevel` csv readers of the old function forms, if those forms stay after the release.
