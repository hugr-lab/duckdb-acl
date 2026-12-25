# Spec 242: a read does not pay for a listing to describe its columns

- **Status**: implemented
- **Date**: 2026-12-24
- **Author**: hugr-lab

## Summary

The Flight door puts the comments and tags of the read objects into the Arrow schema of a result (spec 143). For each
object it asks two listings narrowed to that object, and their planning is most of what a first read costs. The
description is now read by the object's key, and kept for every role at once.

## Problem

Measured locally (4,000 objects, the policy in a local file, `SELECT * .. LIMIT 1` over ADBC), v0.6.16's code + spec 241:

| first reads | with the description | without |
| --- | --- | --- |
| one client, p50 | 48 ms | 6 ms |
| 8 clients, p50 | 68 ms | 11 ms |
| 8 clients, a second | 116 | 691 |

A repeated read is the same either way (3 ms): the description is kept. It is kept by the role set *with each role's
generation*, so one grant changed on a role describes every object again for everybody who holds it.

On the load stand (18,000 objects, 3 cores a node) the slow reads spend 3-4 s of `GetFlightInfo` after the decision was
made (0-220 ms), on a node at its CPU limit; a read of `sales` has a p95 of 0.41 s with a policy at rest and of 4.5 s
under changes. The description fits both; how much of the stand's seconds it is has not been measured.

## Design

`PolicyStore::DescribeObject` has two parts:

- **What the object is said to be** is no role's. `DescribeRelation` reads the policy's rows of that one name (its row,
  its declared list, the stored snapshot of its columns, its virtual column comments), `DescribePhysical` the source's
  comments and tags by the physical readers with one key. Small queries by a key, no listing SQL. Kept per object by its
  name's generation, one load at a time (`KeptOnce`), and built again past `acl_policy_cache_ttl` (a source's own
  comment changes without the policy).
- **What the principal sees of it** is asked at each call from the listing's own rows, which the store keeps
  (`ListingObjectRows`, `ListingAliasRows`): no row, no description; and only the columns that a reading grant's list
  admits (`AdmittedColumns`).

The platform catalog's views are still described by the listing (`DescribeListed`): they are no rows of the policy.

A draft of this put the source's comments off the catalog entry the bind resolved. The physical readers with one key
were enough, and they already spell the names, the types of failure and the hidden databases one way.

## Security

A first version returned every column of the object, on the thought that a result only has columns the role reads. That
is wrong: `SELECT 'x' AS ssn, ssn FROM customers` names its second column by a lateral alias, the origin says `ssn` of
`customers`, and the role would have been told the comment and tags of a column hidden from it. Found in review before
the PR; hence `AdmittedColumns`, a check in `test_acl_physical_tags.cpp` and one through the door in `run.sh`.

## Testing

- `test/cpp/test_acl_physical_tags.cpp`: `DescribeObject` equals `DescribeListed` (names, comments, tags, the set of
  columns) for two roles over an alias, a declared list, a view, an RLS relation, stars, a renamed and commented column,
  a nested quoted name, a live alias, another case; hidden columns; two roles united; a grant under a live alias; an
  alias under an alias; a stranger; a role's grant keeps the description, the object's change does not.
- `test/e2e/flight/run.sh`: the origins of spec 143, and the lateral alias above.
- `test/cpp/test_acl_pool_cache.cpp`: descriptions while the pool drops every entry. The first version walked the kept
  listing rows without holding them (`for (auto &row : *catalog->ListingObjectRows(...))`: the pointer is a temporary),
  so a policy change that dropped them left it reading freed memory: under load with a changing policy the serving
  nodes of hugr-node v0.6.17 died with SIGSEGV in `DescribeObject` (2026-12-25).

The table above after the change (same catalog, same machine):

| first reads | before | after |
| --- | --- | --- |
| one client, p50 | 48 ms | 8 ms |
| 8 clients, p50 | 68 ms | 13 ms |
| 8 clients, a second | 116 | 575 |

Not measured: the stand's share. The next load run says it.
