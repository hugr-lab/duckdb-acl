# Spec 281: a trace keeps no word that may be a credential

- **Status**: implemented
- **Date**: 2026-12-31
- **Author**: hugr-lab

## Summary

A traced statement that carries a credential is recorded as its beginning and the name of its object, and `(redacted)`.

## Problem

Spec 222 keeps such a statement with its string and number literals as `?`. duckdb takes an option's value as a bare word
or a name in quotes too, those were kept; and the statement was not known behind `EXPLAIN` or `PREPARE … AS`, nor a
function's name in backticks.

## Design

`CredentialStatements` (`acl_trace.cpp`) reads the text's tokens, statement by statement. What is kept of one that carries
a credential, whatever stands behind it:

| statement | record |
| --- | --- |
| `CREATE` / `ALTER SECRET s …` | `CREATE SECRET s (redacted)` |
| `CREATE` / `ALTER USER u …` | `CREATE USER u (redacted)` |
| `ATTACH '…' AS x …` | `ATTACH (redacted) AS x` |
| `SET` of a setting named like a credential | `SET s3_secret_access_key (redacted)` |
| a call of `create_user`, `reset_user_password` | `CALL platform.create_user (redacted)` |
| a call of an `acl_*` function: refused, but it may bring a token | `SELECT acl_session_open (redacted)` |

No value is told from a name, so there is no form of one to miss. The operator finds the object by its name.

A statement may begin behind `ACL [NATIVE | ADMIN]`, `EXPLAIN [ANALYZE] [(…)]` and `PREPARE … AS`. Other statements are
recorded as before.

## Enforcement & security

The text is changed before it is kept, so no reader sees more, the operator's `acl_traces()` included. A statement duckdb
refuses is recorded the same way: it is read by tokens, not by the parser.

## Testing

`test_acl_errors_and_records.cpp`: the forms above and what is kept of each; statements that carry none are kept whole.
`acl_trace.test`: the records a session leaves.

## Alternatives considered

- **Hide the options' values and keep their names and the TYPE**: every way to write a value has to be known.
- **Read the parsed statement**: a refused text may have none.
