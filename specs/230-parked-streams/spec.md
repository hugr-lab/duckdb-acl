# Spec 230: parked quack producers wait, and a gone client's result is released

- **Status**: implemented
- **Date**: 2026-12-22
- **Author**: the owner's load run on Azure (hugr-platform spec 034)

## Summary

A quack stream's producer with no room in the node's memory waits until room is made. Until now each such producer woke
the others when it tried again, so a node whose clients read slowly - or were gone - kept every core busy doing nothing.
And what a gone client had not read stayed in memory up to an hour: it is released after five minutes of silence now.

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

- **A silent client's unread result is released** (the owner, 2026-12-22: five minutes; the fetches end, not the
  connection). When batches of a stream wait for a client - in the buffer, or sent and never acknowledged - and nothing
  came from it for `acl_quack_unread_silence_max` seconds (GLOBAL, 300, `0` = off), the stream is aborted as a cancel
  aborts it (`AclQuackReleaseUnread`, `AclQuackAbortStream`). The session and the connection stay as before the release,
  up to spec 217's bound. A FETCH that comes later is answered with the reason. `acl.streams.released` counts them.
  - *Never sooner than the client's own timeout*: a client that asked for 30 minutes sends a heartbeat every ten.
  - *Silence means gone*: quack's client sends a heartbeat every third of its timeout (about 20 s by default) from a
    thread of its own. Measured: they arrive while a statement has not answered yet and while the client pauses in the
    middle of a read. So a slow reader keeps its result.
  - *A timer of the door*: silence is otherwise judged only at a message or at another client's CONNECT. The door looks
    every 5 s (a quarter of the bound when that is less).
  - *Left alone*: a statement still computing with nothing unread (spec 217's hour), and a result kept for a reconnect
    (`acl_quack_result_ttl`, looked at only when a message arrives).
  - *One at a time*: a release waits for its statement's end, so a source that does not answer an interrupt holds the
    next ones up.

Not changed: what a stream may hold, the budget, the head rule, the fetch window.

## Testing

`test/cpp/test_acl_stream_pool.cpp`:

- a parked producer's retry wakes nobody; `Close` wakes it, and nothing parks on a closed stream;
- the door: four streams nobody reads park, stay parked (the counter does not move) and give every byte back once aborted.
  Without the fix the counter reaches 55,000 in the first seconds, with it about 1,600.
- the door: a client that pauses longer than the bound keeps its result, its heartbeats arriving. Once they stop, the
  bytes are released after its own timeout with nobody else at the door, the release is counted, the client reads the
  reason, and its connection answers the next statement.

## Alternatives considered

- **Wake one waiter instead of all**: fewer retries, the same endless exchange.
- **A pause before a retry**: hides the cost and delays a producer that has room.
- **A shorter `acl_quack_running_silence_max`**: closes the connection, and a statement still computing with it.
