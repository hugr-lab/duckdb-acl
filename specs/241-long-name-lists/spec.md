# Spec 241: a listing of thousands of names, and a listing nobody waits for

- **Status**: implemented
- **Date**: 2026-12-24
- **Author**: hugr-lab

## Summary

The Flight door's `GetTables` with schemas - what a JDBC tool sends to draw its tree - did not end on a catalog of
18,000 objects: a statement of acl's own named every object by a pair in one `OR`. The names are said by two lists now,
and the call of a client that left is interrupted.

## Problem

Found on the load stand (18,000 relations, 104,000 declared columns, v0.6.16):

- `GetTables` with `include_schema` never answered within the client's timeout, whatever catalog it was filtered to, and
  a core of the node stayed busy for many minutes after the client had gone. Run again on a copy of that policy, the
  process **ended by a stack overflow**.
- The door asks the tags of the objects it lists (`PolicyStore::ObjectTags`, spec 143), naming each of them. Such a
  scope is resolved by the names index and the objects' chunks (spec 224 C), and `ObjectChunks` read the missing ones
  by `(r.vcat = .. AND r.vname = ..) OR ...` - 18,000 pairs in one chain. The optimizer walks an expression by
  recursion, and hashes the subtree at every level (`DistributivityRule`): quadratic time, and a stack as deep as the
  chain. A principal's own query with thousands of names in an `IN` list reached the same statement.
- Nothing looked at the call: the abandoned listing ran to its end, and held the session's connection.

## Design

- **`ObjectChunks`**: up to `NAMED_MAX` (64) keys are read by pairs, as before; more by `vcat IN (..) AND vname IN (..)`.
  The two lists admit more pairs than the asked; those rows were already dropped (`loading`), so nothing else is kept
  or answered. (`FunctionChunks` already reads its many in one query without names.)
- **`ObjectTags`**: more than 256 different names do not narrow the listing any more; its catalogs and schemas do. The
  rows of other objects are not looked up by the caller.
- **A catalog statement is watched** (`WatchedCatalogQuery`): the door's watcher (spec 226's `PullWatch`) interrupts it
  when the call was cancelled or its deadline passed, and the call's next statement is not begun. The answer is
  `CANCELLED`. It covers every catalog RPC that runs a statement on the session's connection.

## Enforcement & security

Which objects a principal sees is decided where it was: the lists are what is read, not what is shown. A row of a pair
nobody asked for is dropped before a chunk is made of it. A client could make a node spin, or end it, with one listing;
it no longer can by this path.

## Testing

- `test/cpp/test_acl_listing_keys.cpp`: a scope of 20,000 names over two catalogs and two schemas is read in under 20 s
  (at once; the old condition was ended by a 60 s alarm), every key and no other.
- `test/cpp/test_acl_physical_tags.cpp`: the tags are the same for a short and a long list of objects.
- `test/e2e/flight/stream.sh`: `GetTables` with schemas of 20,000 objects of 25 columns answers (5.3 s); given up after
  0.3 s, the session's next statement runs within a second (70 ms; 4.9 s without the interrupt).

## Alternatives considered

- **Batches of pairs**: 18,000 / 256 statements to the policy database for one listing.
- **`(vcat, vname) IN (VALUES ..)`**: no filter a scanner sends; the policy tables would be read whole all the same.

## Follow-ups

- `ObjectTags` runs on a connection of the store's own and is not interrupted; it is one listing, and short now.
- What the 5 s are spent on: spec 240 (the listing's answer kept).
