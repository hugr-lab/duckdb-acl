# Spec 272: what a node holds of the policy, how long, and what a connection shares

- **Status**: implemented
- **Date**: 2026-12-30
- **Author**: vgsml

## Summary

A node decides from the rights it holds in memory. This spec bounds how long it does so while the policy catalog does
not answer, what a client's text may leave in that memory, and what a statement run for a user sees of the connection it
shares.

## Problem

- When the store did not answer a check, the statement that asked was refused, and all others of the same interval ran on
  the rights held, without a bound. That held for a store whose schema the build may not read as well, where the
  documentation says that every statement is refused.
- A decision about a name was kept under the name as the client wrote it, whatever its length.
- The catalogs a role set reads were kept without asking whether the policy had been replaced while they were read.
- A statement a pool runs for a user is refused `getvariable` and `current_setting`, but not the functions that list the
  same things.
- What may run on a bound connection was known by an unkeyed hash of its text, which a client can compute.
- A statement naming a principal on a native connection was decided without asking again whether the session still holds
  `passthrough`; only the door's own check at the call stood before it.
- `reservoir_quantile` takes the size of its sample from the call, beside `memory_limit`.

## Design

**A silent store.** `acl_policy_max_staleness` (GLOBAL, 60 seconds; `0` = none): a node serves on the rights it holds
for that long after the store's last answer, the statement that finds it silent included. Past it every statement of a
principal is refused with the store's error, and the store is asked once per `acl_version_check_interval`, not by each
statement. Refused at once, until a check succeeds: a schema outside the build's window, and any statement after this
node's own write that is not adopted yet (`CatalogBackend::must_answer`). With `acl_policy_notices` a node asks only
when told, so the bound counts from there. A listing asks the store anew without making the answer needed.

**What is not kept.** A decision whose key is over 16 KB (`FunctionDecisionCache::MAX_KEY_BYTES`), and an answer about a
name over 1 KB (`MAX_KEPT_NAME`): they are decided each time. A role set's catalogs are kept only in the epoch they were
read in.

**A user's statement on a pool's connection** is refused `duckdb_variables`, `duckdb_settings`,
`duckdb_prepared_statements` and `which_secret` too (`RefuseConnectionReads`).

**Decided texts** are known by a SHA-256 keyed with a random secret of the process (`StatementTextHash`). Lineage's job
name keeps its stable hash.

**`ACL ROLE …` on a native connection** asks for `passthrough` each time it is decided (`DecideBoundStatement`).

**`reservoir_quantile`** is in the never set and left the seed. `quantile_cont` and `approx_quantile` stay.

**A gateway's shared connection.** Unchanged: with a prefix for each statement, temporary tables and the transaction are
the connection's, and so is who shares it. The documentation says so now, and what to do.

## Enforcement & security

Each point refuses more or keeps less, but one: a statement that finds the store silent is now served within the bound,
as those beside it were before.

## Testing

- `test/cpp/test_acl_policy_silence.cpp`: the bound and its end, no bound, an own write, a schema outside the window;
  long names; a role's catalogs read while the policy is replaced.
- `test/cpp/test_acl_statement_mode.cpp`: a principal named on a native connection without `passthrough`.
- `test/sql/acl_function_gate_arguments.test`: the never set.
- `test/e2e/flight/run.sh`: a user's statement on a pool's connection; a write in a transaction left open is gone with
  the session that is closed.

## Alternatives considered

- **Refusing at the first check without an answer.** A short outage of the store would stop every reader.
- **Refusing temporary tables and transactions under a prefix.** Whoever embeds DuckDB and gives each user a connection
  uses them; a door's session has a connection of its own.

## Follow-ups

- None.
