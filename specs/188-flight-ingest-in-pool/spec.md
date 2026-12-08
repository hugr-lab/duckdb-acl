# Spec 188: a Flight ingest's batches - bounded, and inside duckdb's buffer pool

- **Status**: implemented
- **Date**: 2026-12-02
- **Author**: the agent, for design/083's second step (local; the owner's answer 3 of 2026-12-02: the bound is
  64 MiB by default)

## Summary

A Flight bulk load (spec 049) receives its batches through gRPC, and Arrow lifts gRPC's bound on a received
message, so one batch from a client could be as large as gRPC allows (about 2 GB), all of it held by the node.
Now the door bounds a received message again (`acl_flight_max_message_bytes`, 64 MiB), and each batch the scan
holds is counted in duckdb's buffer pool, as spec 187 counts a quack stream's batches.

## Problem

- Arrow's Flight server calls `SetMaxReceiveMessageSize(-1)` on its gRPC builder
  (`flight/transport/grpc/grpc_server.cc`). We set nothing after it.
- A batch is held whole while the load reads it: in gRPC's receive buffer, then as Arrow buffers in the batch the
  scan converts. duckdb's arrow scan keeps each thread's last batch until that thread takes the next one, and its
  zero-copy columns point into it.
- None of it is the buffer pool's, so `memory_limit` did not see it (design/083's inventory: "up to GiB").

## Design

**The bound.** `acl_flight_max_message_bytes` (GLOBAL, default 64 MiB, `0` = no bound, at most 2^31 - 1 - gRPC's
`int`). It is read when a door is served, and `builder_hook` sets it on the gRPC builder. Arrow runs the hook after
its own `-1`, so ours stands. The hook wraps the one spec 140's watched certificate sets, and the fallback without
it keeps the bound. A larger message is refused by gRPC itself (`RESOURCE_EXHAUSTED`, `Received message larger than
max`): the call ends, the load rolls back, nothing lands.

**The pool.** After `IngestGetNext` exports a batch, `IngestPool` counts its bytes (`arrow::util::TotalBufferSize`,
the row-number column of a load by key included):

- **Reserve.** `BufferManager::ReserveMemory` (tag `EXTENSION`): the pool evicts what it can for it.
- **No room.** The bytes are counted anyway (`UpdateUsedMemory`, counted as `forced`). The batch has already
  arrived, so refusing it would free nothing.
- **Giving back.** The exported `ArrowArray`'s release is wrapped (`IngestPooledArray` keeps the original; the
  consumer reads the same buffers and children). When duckdb releases the array, the bytes go back, wherever
  that happens: the next batch on that scan thread, or the statement's end, its failure and rollback included.
- **The helpers.** `PoolReserve`, `PoolForce` and `PoolFree` live in `acl_pool_bytes.hpp`, and the quack door
  (spec 187) uses them too.

**Nothing waits.** design/083 proposed that a batch the pool refuses wait like spec 080's line, then fail. That
does not fit a load:

- **Too late to wait.** A batch's size is known only once it has arrived, and by then its memory is taken.
- **Nothing of its own to free.** duckdb's arrow scan reads under one lock. A thread waiting for room would hold
  it, and every other scan thread of the load keeps its last batch until it gets the lock. So the wait would free
  nothing of the load's own, and a lone load on a small pool would fail at the timeout.
- **What bounds it instead.** A load holds at most one batch per scan thread, plus the one being read. Each is at
  most `acl_flight_max_message_bytes`.

**Reporting.** Two gauges: `acl.ingest.held_bytes` (what the loads' batches hold now) and `acl.ingest.forced`
(batches counted when the pool had no room). The bytes also show in `duckdb_memory()`'s `EXTENSION` row. The
counts live on the store (`PolicyStore::ingest_pool`, shared with each batch, which may be released after it).

## Enforcement & security

Not an enforcement feature. The bound is a refusal of what a client sends before the door parses it, and it
fails the load whole (spec 049's one batch, one outcome). The accounting never refuses and never throws: a pool
that cannot reserve is a count, not an error.

## Testing

`test/e2e/flight/stream.sh` (the door serves with the bound at 4 MiB):

- **Under the bound.** One batch of 100,000 rows (about 3.2 MB) loads whole.
- **Past the bound.** One of 200,000 rows is refused (`larger than max`) and stores nothing. Served with the bound
  at `0`, the same batch loads, so the check fails without the fix.
- **Held while stalled.** While a load's client is silent (spec 174), its batch is counted:
  `acl.ingest.held_bytes` > 0, and `duckdb_memory()`'s `EXTENSION` row is at least that.
- **Given back.** After every load (finished, refused, killed, idle), the gauge and the `EXTENSION` row are 0.

`test/sql/acl_node_load_memory.test`: the setting's default and its range.

## Alternatives considered

- **Wait for room, then fail** (design/083 §4.1). See Design: nothing of the load's own frees while it waits.
- **Admit a load by a promise, as spec 187 admits a stream.** A batch's size is the client's, unknown until it
  arrives. A promise priced at the bound × threads would serialize loads on any node below a few GiB.
- **`TempBufferPoolReservation`.** It does the same accounting but cannot evict for the batch. `ReserveMemory`
  makes room first.

## Follow-ups

design/083 §6: acl's caches as `ObjectCache` entries, byte bounds for registries and event queues, and their
visibility. Then tresor, acl-otel and hugr-node.
