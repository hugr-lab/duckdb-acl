# Spec 253: a refusal for memory keeps the client's transaction

- **Status**: implemented
- **Date**: 2026-12-27
- **Author**: hugr lab

## Summary

A statement that waits for memory (specs 247, 248) and is refused has not run. At the Flight and the quack door the
refusal ended the client's open transaction all the same. Now the transaction goes on, and the client may try again.

## Problem

duckdb ends a transaction at any error by its default policy (`STANDARD_POLICY`), whatever the exception's type. The
door refuses in the hook of the result's collector, that is inside the statement, so the refusal was such an error: the
next statement got `Current transaction is aborted`. duckdb answers the COMMIT of such a transaction with success and
rolls it back, so a client that tried again and committed lost what it had written before.

## Design

`MemoryRefusalScope` (`acl_stream_place.hpp`) stands around the statement at both doors. `Refuse(reason)`, called in the
hook, puts the connection's policy on `SYNTACTIC_ERRORS_DO_NOT_INVALIDATE` and throws `RESOURCE_IN_USE`, a type that
policy lets a transaction outlive. The scope puts the policy back when the statement's error is out. Nothing else
changes the policy: every other error ends the transaction as before. At the Flight door a wait that ends because the
call was cancelled goes the same way; at the quack door that is an interrupt, as before.

duckdb still ends the transaction when a statement that expands into several (a dynamic PIVOT) is refused after one of
its parts wrote: part of it has run.

The text the client gets is the same; at the quack door its prefix is `Resource In Use Error` instead of
`Invalid Input Error`.

## Enforcement & security

No right depends on it. A refused statement has passed acl's decision and has not started.

## Testing

Both fail without the change:

- `test/e2e/flight/stream.sh`: in a transaction, a read is refused, the next statement runs, COMMIT.
- `test_acl_stream_pool.cpp`: the same through the quack door, and that an error of the
  statement's own still ends the transaction after a refusal.

## Alternatives considered

- **Only another type of exception**: duckdb's default policy does not look at the type.
- **`SYNTACTIC_ERRORS_DO_NOT_INVALIDATE` for the doors' connections**: a client's error would no longer end its
  transaction, which is another behaviour than duckdb's for every client.
- **Waiting before the statement is submitted**: what it asks is known only once it is planned.
