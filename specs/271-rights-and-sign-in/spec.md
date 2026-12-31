# Spec 271: a revoke is not undone by a read, and a token names its user

- **Status**: implemented
- **Date**: 2026-12-30
- **Author**: vgsml

## Summary

Three rules that held but for a moment or a form of input: a change of the function grants is what the next statement
sees, a statement acl did not decide never runs on a bound connection, and a token that names no user is refused.

## Problem

- The node keeps the function categories and grants as one model. A statement that began to read it before a change kept
  what it read after the change was adopted, so a function taken away stayed callable until the next change.
- duckdb reads types and column lists inside a running statement, so a text read on a bound connection while a result is
  open is not decided. It was refused at execution only where the connection had never decided the same text, and where
  no decision of that text waited for its statement - one of another connection on the same thread included.
- A token whose subject claim is missing, or is a list, was taken with an empty subject. Two such users with the same
  roles and claims were one principal to the audit, to a secrets service and to the Flight door.

## Design

**The model.** `CatalogBackend` counts how often the model was dropped (`function_model_drops`). `FunctionModel` keeps
what it read only when nothing was dropped since it began; else it answers its own statement and keeps nothing.

**A bound connection** runs a text it decided itself (`AclBinding::Decided`, asked by
`AclProfileState::StatementBegin`), and a text read while a result is open takes back what was decided of it, for
whichever user and view-as mode (`NoteUndecided`). The execution profile's note no longer lets a statement run: it is
found by the text alone, whoever decided it and whatever was read since. The one exception is a note a Flight door gives
back for a statement it prepared on the connection (`note_given`), in the mode the session is in (spec 273), until
another note or a reading of the text while a result is open (`DistrustGivenNote`): the connection remembers 4096 texts,
and a door's prepared statement may be older. The same text read again with no result open is decided again. A client's
own prepared statement of that very text is refused at its next execution until it is prepared again.

**A token.** `VerifyJwtPrincipal` refuses a token with an empty subject and names the claims it looked for. The client's
`SUBJECT` says where the user is.

**A prepared statement of the Flight door** keeps its rights by design (spec 238). The documentation now says that ending
the session reaches only a client that sends the session cookie back; for others `acl_flight_prepared_lifetime` is the
bound.

## Enforcement & security

Each change only refuses more. Nothing is added per row. A statement on a bound connection costs one hash of its text
more.

## Testing

- `test/cpp/test_acl_single_flight.cpp`: a change adopted while the grants are being read.
- `test/cpp/test_acl_bound_reads.cpp`: a text read while a result is open - the running statement's own, one decided and
  never run, one another connection decided, two at once; the connection goes on, and so does a door's prepared statement
  whose text it no longer remembers.
- `test/sql/acl_identity.test`: a missing subject, a list for a subject, a second path that is there.

The refusals fail without their fix.

## Alternatives considered

- **Refusing a text at its read while a result is open.** duckdb's own parses come the same way.
- **Preparing again on every policy change.** Spec 238 decided that a prepared statement runs as it was decided.

## Follow-ups

- None.
