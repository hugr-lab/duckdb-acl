# Spec 230: parked quack producers wait, and an aborted stream ends them

- **Status**: implemented
- **Date**: 2026-12-22
- **Author**: the owner's load run on Azure (hugr-platform spec 034)

## Summary

A quack stream's producer with no room in the node's memory waits until room is made. Until now each such producer woke
the others when it tried again, so a node whose clients read slowly - or were gone - kept every core busy doing nothing.

## Problem

Seen on AKS (hugr-node v0.6.10, 4 threads, 8 GiB) with one client reading a 6M-row table and leaving mid-stream:

- the abandoned streams held 4.6 GB, and the node used about 4 cores for as long as it was watched (over two minutes)
  with no client left; `acl.streams.parked` grew by tens of millions;
- the cause: `AclQuackPoolAdmit` (spec 187) takes a batch's build account out before it judges the batch
  (`growth->Track(0)`), and giving bytes back wakes every waiter. The batch then parks and puts its bytes back. No room was
  made, yet every other parked producer tries again, and wakes the first.

It also hid a second gap: an abort (`AbortDetachedStatement`: a cancel, a client that left) wakes the producers waiting for
the stream buffer's room, not those waiting for the pool's. They noticed only because something always woke them.

## Design

- **Stepping aside wakes nobody**: `StreamPool::StepAside` takes the build's bytes off the total for the decision;
  `AclQuackPoolGrowth::StepAside` returns them to duckdb's pool. A parked batch puts them back (`Track`). When the admitted
  batch takes less than its build held, the waiters are woken - that is room.
- **An abort closes the stream for the pool**: `StreamPool::Close` marks it and wakes the waiters under the one lock parking
  takes, so no producer parks behind a close it did not see. `Decide` answers `CLOSED` for its batches: nothing is
  accounted, and the stream's buffer drops them. Called by `AbortDetachedStatement` after `SetError` (a `sync.py` patch).

Not changed: what a stream may hold, the budget, the head rule, the fetch window.

## Testing

`test/cpp/test_acl_stream_pool.cpp`:

- a parked producer's retry wakes nobody; `Close` wakes it, and nothing parks on a closed stream;
- the door: four streams nobody reads park, stay parked (the counter does not move) and give every byte back once aborted.
  Without the fix the counter reaches 55,000 in the first seconds, with it about 1,600.

## Alternatives considered

- **Wake one waiter instead of all**: fewer retries, the same endless exchange.
- **A pause before a retry**: hides the cost and delays a producer that has room.

## Follow-ups

- **A client that died keeps its streams' memory up to an hour.** `acl_quack_running_silence_max` (spec 217) counts a
  statement as running until its stream is read to the end, so a stream that only waits for its client counts too. The
  owner chose the hour for statements that work; whether a stream that waits for its client should have a shorter bound is
  the owner's to decide.
