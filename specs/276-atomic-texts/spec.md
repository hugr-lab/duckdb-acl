# Spec 276: duckdb-tsql 0.1.2, and a text that runs whole or not at all

- **Status**: implemented
- **Date**: 2026-12-31
- **Author**: hugr-lab
- **Builds on**: 250 (the TDS door), 257 (its packets)

## Summary

The TDS door is duckdb-tsql 0.1.2. A client of SQL Server may send several statements in one text that begins with
`ATOMIC`: all of them are kept or none. A schema is the one the client writes.

## Problem

- The door takes one statement a text, and a transaction does not outlive a call through a linked server. A job that has
  to delete and insert cannot do both or neither.
- tsql 0.1.2 has `ATOMIC` for this: it reads the word, puts a `BEGIN` before the statements and a `COMMIT` after them, and
  rolls back at an error. acl sees what the text was read into, a group of statements, and refuses a group.
- `dbo` was another name for `main`, so one table had two names.

## Design

- **What is taken.** A group whose `BEGIN` tsql marks as its own (`TsqlTransactionStatement::of_text`,
  `BeginsAtomicText`). A client's `BEGIN TRAN; ...; COMMIT` in one text stays refused, as every other batch, on this door
  and on the others.
- **How it is decided.** `TakeAtomicText` takes the statements out and `Bound` decides them as it decides several: each by
  itself, with an audit event, a lineage job and a profile of its own. All of it before the first one runs, so a refusal
  leaves nothing to roll back. They go back between tsql's `BEGIN` and `COMMIT`.
- **Texts.** A decision is found by the hash of a statement's text, so each statement gets its own (`ToString`, as it was
  before the rewrite). `BEGIN` and `COMMIT` run under the whole text.
- **What may stand in it.** SELECT, INSERT, UPDATE, DELETE, MERGE and T-SQL's options (`SET NOCOUNT ON`). A statement is
  decided before an earlier one has run, so what changes names is refused: `USE`, `CREATE`, `DROP`. So are management
  statements. At most 1000 statements: a connection remembers 4096 decided texts, and the first ones must still be known
  when they run.
- **Memory.** Each statement waits in the line for memory, as one inside a transaction does. One that is refused there
  ends the text.
- **Functions.** `tsql_charindex` and `tsql_stuff` are new in tsql, and in the category `tsql`.
- **`DboSchema`** is gone: `dbo` is a schema like any other.

## Enforcement & security

`ATOMIC` gives no right. The word is tsql's to read; acl goes by the mark on the statement, which no text can write. A
statement acl did not decide does not run (spec 200), within such a text either.

A policy that changes while a text runs is seen by the next text, as with a prepared statement.

## Testing

- `test/e2e/tds/tds_client.py`: kept and rolled back, `QUACK`, parameters, options, a refusal at either end, a
  capability, another tenant's row, an error as it runs, management, what is not taken, inside an open transaction; a
  batch without the word.
- `test/e2e/tds/linked_server.py` (a real SQL Server, by hand): the same by `EXEC ... AT`; names and listings with `main`.
- `test/e2e/tds/memory_client.py`: a statement of such a text waits for memory.
- `test/e2e/tds/crowd_client.py`: silent connections make room for a sign-in; `tsql_max_token_waits`.
- `test/e2e/tds/run.sh`: every function of tsql is in the category or among the never callable.

## Alternatives considered

- **Take every batch.** T-SQL goes on after an error in the middle, so a refusal would leave half of the work done.
- **Decide each statement when its turn comes.** Then one could name what an earlier one made, but a refusal would come
  after others ran, and the rewrite would need a hook in tsql that it does not have.

## Follow-ups

- Temporary tables within such a text.
