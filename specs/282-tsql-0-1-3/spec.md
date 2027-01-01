# Spec 282: duckdb-tsql 0.1.3

- **Status**: implemented
- **Date**: 2027-01-01
- **Author**: hugr-lab
- **Builds on**: 250 (the TDS door), 276 (0.1.2)

## Summary

The TDS door is duckdb-tsql 0.1.3, a release with security fixes. The contract stays 8 and acl's own code does not change.

## Design

- **Places before the sign-in.** A client that began to sign in and keeps the door waiting gives its place to the next one
  after `tsql_login_grace` seconds (2; 0 is never), when all places are taken. So did a silent one before. The time the
  door spends on a sign-in itself, such as acl's check of a token, does not count.
- **Places for getting a token** are shared between addresses. Behind a front every client has the front's address, so
  for one front nothing changes.
- **Depth.** Queries inside of one another count towards `max_expression_depth`, as joins did. The door checks before it
  runs a statement that its grammar is still the connection's. `BindSession` keeps the other grammars of a connection
  and puts `acl_bound` beside them, so a bound connection passes.
- **Arguments of a call** (`0x4142`, `-7`, `@@SPID`) are the built-in functions, named in full. acl refuses a call
  that is written as text, as before; a driver's own call brings values, not expressions.

## Testing

- `test/e2e/tds/crowd_client.py`: a sign-in beside clients that began theirs and stopped.
- `test/e2e/tds/tds_client.py`: queries inside of one another are refused and the connection goes on; a call
  written as text is refused.
- The rest of `make test-tds` runs over bound connections, and so over the check of the grammar.
- The shares of addresses: duckdb-tsql's `test_door.cpp`.
