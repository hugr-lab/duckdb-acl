# Spec 274: what an error says, and what a record keeps

- **Status**: implemented
- **Date**: 2026-12-30
- **Author**: vgsml

## Summary

An error a principal reads names nothing of the source behind the name, whatever its type. A record of the audit, of a
trace or of lineage can always be read, says acl's words only where acl said them, and what is kept is bounded.

## Problem

Spec 155 rewrites a principal's error for constraints, the catalog and columns. Other types passed as duckdb wrote them:
a file's path, a key's column. The location duckdb draws under an error was found by its first mark, which a client's
text may hold as well. A statement that is only described begins no query, so its error was not judged.

A record took the caller's bytes: one that is no UTF-8 made the whole listing fail. A refused sign-in was limited by the
name the client gave. acl's words were looked for anywhere in an error, a client's value included. Lineage held the
runs of an open transaction without a bound.

## Design

**Errors** (`ScrubPrincipalError`).
- `SourceErrorText`: IO, HTTP, network, connection and permission errors become "a source of this statement failed
  (IO)", of an HTTP answer only the status (`HTTP 401`); a commit that fails says a conflict, a constraint's kind, or a failed source; a CSV reader's text goes. A path
  the client wrote itself is said back. What is wrong with a value stays. A permission error that asks to "connect again" -
  a secrets service whose grant for the session has ended - becomes "a source of this statement no longer accepts this
  session - connect again": clients open a new session at these words.
- `TakeLocation`: the location is the last mark, ends the text, and its line is one of the client's statement. A
  constraint's error carries it only then.
- `OnlyDescribed`: a bind outside a query, on a principal's connection, is judged like the rest.
- A statement on a principal's connection whose decision is forgotten is still a principal's.

**Records.**
- `ValidUtf8`: the texts of an audit event, a trace and a lineage job are made UTF-8 when they are recorded.
- A refused sign-in without a verified principal falls to the bucket of its door. The buckets are never cleared whole.
- `OwnRefusal`: acl's words begin the error, after the names of its types.
- In a refusal about a token, all from the first quote to the last goes.
- A trace sees a credential under a quoted name, and behind `ACL NATIVE`.
- A connection holds at most as many runs as the lineage worker's queue (1000, 64 MiB), in the pool; the rest is dropped
  and counted in `acl.lineage.dropped`.

## Enforcement & security

No right changes. The operator and `ACL NATIVE` read duckdb's own words, which is where to look when a principal reports
"a source of this statement failed".

## Testing

`test/cpp/test_acl_errors_and_records.cpp`: a scenario for each point, and what has to stay as it was (a value's own
error, the operator's text, duckdb's location).

## Alternatives considered

- **Rewriting every type.** An error about the client's own value is what they need to fix it.

## Follow-ups

- None.
