# Spec 198: a node writes its policy catalog one transaction at a time

- **Status**: implemented
- **Date**: 2026-12-07
- **Author**: hugr-lab (the backlog's item of 2026-10-25, found by spec 150 3f's review; taken for the release)

## Summary

Every write to the policy catalog is one transaction on a connection of its own that bumps the version row in
`meta`. A statement that calls an `acl_*` writer on several threads ran several such transactions at once, and
they conflicted on that row: `acl catalog: version bump failed: … Conflict on update!` after some calls had
committed. The node's writes now take a lock for the whole transaction, so they commit one after another.

## Problem

```sql
SELECT acl_create_function_category('c' || i) FROM t WHERE i % 100000 = 0;   -- t: 2M rows, many row groups
```

The scan runs on several threads, and each thread's rows call the writer. Each call begins a transaction, writes,
and updates `meta.policy_version`. Two calls in flight conflict, and the statement fails part way: one or two
categories were committed, the rest refused. The backlog's form - `acl_function_category_add(category, list(…))
… GROUP BY category` over many groups - fails the same way. `SET threads = 1` was the workaround. The docs' own
bulk form (one aggregate row) was never affected.

## Design

- `CatalogBackend::write_lock`, a `std::recursive_mutex`, is held from before `BEGIN` to after `COMMIT` (or the
  rollback) by each of the three writers: `Write`, `WriteWithReads` (every management call, the records of spec
  151 and their undo of spec 154), and `acl_migrate_catalog`'s steps.
- It is taken before the backend's `lock`, which a writer takes only after its commit.
- It is recursive. A write whose callback writes again on its own thread is not a supported shape: the inner
  write commits its own version bump, and the outer one then conflicts. That stays an error, as before; the
  lock does not turn it into a thread waiting on itself.
- Reads take no part in it.

Scope: one node. Two nodes writing one shared catalog are two processes, and their transactions still conflict
on the version row. There the refusal is right: one of two concurrent policy changes fails and is written again.

## Enforcement & security

Nothing a principal can reach changes; the writers are the operator's and the management grammar's. A
statement's writes still commit one by one, each its own transaction: a later call that fails leaves the earlier
ones committed, as any statement of several `acl_*` calls always did.

## Testing

`test/sql/acl_parallel_writes.test`, with `SET threads = 8` over a 2M-row table (17 row groups):

- 20 calls of `acl_create_function_category` on several threads all return true, and 20 categories exist;
- 20 calls of `acl_function_category_add`, three members each, give 60 members;
- the version moved at least 40.

Without the lock the first query fails with `Conflict on update!` (three runs of three). The whole `test/sql`,
the C++ tests and the Flight `admin.sh` e2e pass with it.

## Alternatives considered

- **Refuse a write that is not on the statement's first thread.** That makes the statement fail instead of
  conflict; the writes are independent and can simply wait their turn.
- **Retry on a conflict.** That works for one node only by luck of timing, and it hides a real conflict between
  two nodes.
