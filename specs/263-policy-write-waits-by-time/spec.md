# Spec 263: a policy write that met another node's commit is tried again by time

- **Status**: implemented
- **Date**: 2026-12-29
- **Author**: the 8-hour load run on EKS (2026-12-28), Claude
- **Builds on**: spec 219 (a policy write takes the version row first and tries a conflict there again)

## Problem

Spec 219 tries a write's version row again up to 8 times, 10 to 400 ms apart: about 1.4 s of pauses in all. In the
night stage of the 8-hour run, with dbt recording its tables from other nodes all the time, two policy writes lost all
eight and were refused. Nothing was wrong with them or with the store: a ninth try would have done.

A count of tries is the wrong bound. How many are lost depends on how many others write; what the caller can wait for
is time.

## Design

- **`acl_policy_write_wait`** (BIGINT, GLOBAL, milliseconds, 30000): a write whose version row met a conflict is tried
  again until that long after its **first** conflict. 0: refused at the first one. The pauses stay (`WritePause`, 10 to
  400 ms, jittered).
- **From the first conflict, not from the write's start**: the first try may wait on the row for as long as another
  node's transaction holds it, and is then refused. Counted from the start, a write that waited out a long one would
  have no try left.
- Everything else is spec 219's: only a conflict is tried again, nothing of the write ran before it, the refusal is
  counted, audited and worded as it was, each retry counts `acl.policy.write_retries{version}`.

## Enforcement & security

Nothing a write admits changes. The node's own policy writes are one at a time (`write_lock`, spec 198), so the others
wait with the one that is tried again: up to the setting, where they waited up to 1.4 s before. Reads take no part. A
cancelled statement is seen after the write, as before.

## Testing

`acl_policy_write_conflicts.test`: ten conflicts, more than the eight tries there were, and the write lands as one
version; with a wait of 100 ms and no end of conflicts it is refused, counted and audited as before; with 0 the first
conflict refuses.

Against PostgreSQL, twelve other writers each holding the version row 50 ms with no gap between them, far more than the
run had: with 1.4 s, as before, none of 4 writes landed; with 30 s, 3 of 4. A row that is never free still refuses a
write in the end.

## Alternatives considered

- **More tries**: the same bound, moved.
- **No bound**: a statement that hangs for as long as others write, with the node's other writes behind it.
- **A lock of the store's own** (`LOCK TABLE`, an advisory lock), so that a waiting writer is served in turn instead of
  refused: a statement of each database's dialect. The store's reads and writes are the same SQL in every one.
