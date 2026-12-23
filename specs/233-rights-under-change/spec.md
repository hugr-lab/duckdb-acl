# Spec 233: a principal's rights cost the same while the policy changes

- **Status**: implemented
- **Date**: 2026-12-23
- **Author**: Claude, from the load run on hugr-node v0.6.13; the owner's priority - a grant may be adequately slow, the
  check of rights may not
- **Amends**: spec 203 (a role set answered from chunks), spec 213 / 220 (what a policy version changed), spec 094 (the
  freshness check)

## Summary

What a node reads from the policy store past the version it adopted is used and kept when the change log proves that
nothing written since touched it. A freshness check reads the store in one transaction. An object's rows are read by its
name.

## Problem

In the load run the nodes the policy was written through took 157 and 202 ms on average to decide a statement; the others
0.2 to 14 ms. One of them read 262,000 role chunks for 34,000 statements.

A node looks for a new policy version at most once a second. Between two checks another write puts the store ahead of the
version the node adopted. When a statement needed something not cached - an object nobody had read yet - the read came from
a later version, so the node:

1. did not keep it;
2. read the statement's chunks again in one snapshot, every role of the principal among them, and kept none of those.

The next statement on the same object did the same. With a few writes a second this was nearly every such statement,
whatever the writes were about.

Two smaller costs on the same path:

- A check that found a new version read the store in four transactions, about 24 round trips.
- An object's columns and type facts were joined to it by correlation. No scanner sends that as a filter, so
  `relation_columns` and `relation_types` were read whole for every object.

## Design

**`ReadSnapshotFor(scope, …)`** reads a chunk's rows as `ReadSnapshot` does. When the store is ahead of the scope's
version it also reads, in the same snapshot, the log's rows of the versions between them (`ReadChanges`). The answer,
`MovedSince`, says per chunk whether one of those versions touched it, by the rules `EnsureFresh` moves the generations
in the chunks' keys by:

| Chunk | Touched by |
| --- | --- |
| a role's grants | `role` / `function_grants` naming the role |
| an object | `object` of its catalog and leaf, `catalog` of its catalog, `source` of its leaf |
| the names | any `object`, `catalog`, `function` |
| a function | any `function`, `function_grants` of every role |

An untouched chunk stands at the scope's version as it was read: it is used and kept. A touched one is neither, as
before, and the statement reads one snapshot. So does everything when the log proves nothing: a version without rows, a
kind the node does not know, a source's schema or whole source, more than 1000 versions.

**`EnsureFresh`** reads the version, the schema's stamp, the log's rows and the prune watermark in one `InSnapshot`, in
that order.

**An object's rows**: `relation_columns`, `relation_types` and `relations` are each given the asked names as
`IN (…)`, up to 64 objects at once.

## Enforcement & security

- A chunk is kept under the key taken before the read, as before (spec 220). A change adopted meanwhile moves the
  generation, so the kept chunk is never found.
- No answer combines two versions: every chunk used is equal to the scope's version of it.
- A revoke reaches a node when it did: at its next check, or at the platform's notice. A principal whose rows were cached
  was already answered by the adopted version until then; one whose object was not cached is now answered the same way.
- A store whose transaction is no snapshot (READ COMMITTED) is caught as before, by the version read again at the end.

## Measured

20,000 objects, 2,000 roles, 20,000 object grants, a principal of 40 roles, PostgreSQL with 1 ms of added delay, another
process granting to other roles two or three times a second:

| ms | policy still | changing, before | changing, now |
| --- | --- | --- | --- |
| an object's first read, mean | 28 | 67 | 29 |
| read again, mean | 5-6 | 68 | 6 |
| read again, p95 | 7-9 | 220 | 11 |

The principal's roles were read again over a hundred times before, never now.

## Testing

`test/sql/acl_rights_under_change.test`: another node's writes, made by raw SQL, with no check due. A grant of another
role and a change of another object cost one load of the object read and none of the roles (fails without the change:
the roles are read again). A changed object is answered as it stands and not kept. A role whose grant went is refused. A
version the log says nothing of keeps nothing.

## Not covered

- Listings built from the store's rows (`acl_listing_objects`, the schema orders) still read again past the adopted
  version.
- `relation_write_values` matches names by fold, so it is still read whole. It holds rows only for objects with
  `ON INSERT` / `ON UPDATE` values.
- The cost of a grant itself (89 round trips) and loading a big catalog: spec 234.

## Alternatives

- **Checking the version more often.** Each check would move the cost to the statement that makes it, and a write
  between a check and a read would still refuse the read.
- **Keeping the snapshot's chunks under the later version.** They would be found only once the node adopts that very
  version, which under steady writes it rarely does.
