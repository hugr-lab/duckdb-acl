# Spec 187: a quack stream's batches inside duckdb's buffer pool

- **Status**: implemented
- **Date**: 2026-12-02
- **Author**: the agent, for the owner's request that the family's caches and buffers reserve their memory in
  duckdb's pool (design/083, local; this is its first step). The owner's answers of 2026-12-02: a refused stream
  waits; `acl_node_stream_budget` stays as the streams' share of the pool; a reconnect cache refused room keeps
  nothing.
- **Supersedes in part**: spec 080's static reservation (its line and timeout stay).

## Summary

`memory_limit` bounds only duckdb's buffer pool. A quack stream's batches (sealed into memory streams by the
producer, held in the stream's buffer, then in the served map until the client acknowledges them) were heap the
pool never saw, so a node full of clients went past its limit. Spec 080 kept a separate count beside the pool, a
worst case of 768 MiB per stream, and even its default let a node take 1.5x its limit. Now every batch takes its
bytes from the pool before it is published and gives them back when its memory is freed. The pool evicts its own
caches to make room, and a batch it has no room for parks its producer until the client takes something.

## Problem

Measured on 2026-12-02 (`test/bench/door_concurrent.py`, 8 clients, slow and full reads mixed, 50M/20M rows,
build/release):

| `memory_limit` | `acl_node_stream_budget` | server peak RSS over its base |
|---|---|---|
| 1GB | 0 (half the limit) | +540 MiB |
| 256MB | 0 (128 MiB) | **+382 MiB** |
| 256MB | 8 GiB | **+1014 MiB** |

The data is a generated view, so the pool itself is almost empty: what is on top is the door's batches. A pod sized
to `memory_limit` is killed by the OOM killer before duckdb evicts or spills anything.

## Design

**Each batch's bytes are the pool's** (`acl_stream_pool.hpp`, header-only `StreamPool` on the store; the glue in
`acl_quack_door.cpp`; three `sync.py` hunks in the generated fetch collector, three in the server).

- **While it is built.** A batch's builder accounts its writer's allocation as it grows (`AclQuackPoolGrowth`,
  `BufferPool::UpdateUsedMemory`, tag `EXTENSION`). There is no refusal there: a builder cannot wait, and the pool's
  next allocation evicts for it. The sealed batch keeps that account until it is admitted.
- **Admission.** The fetch emitter calls `AclQuackPoolAdmit` before it pushes a sealed batch into the stream's
  buffer. The build's account steps aside for the decision, so the batch is judged once by its own bytes (its
  memory stream's capacity).
- **Reserve.** The pool is asked with `BufferManager::ReserveMemory` (tag `EXTENSION`, its own row in
  `duckdb_memory()`). It evicts blocks and object-cache entries to make room, and refuses when it cannot. A refusal
  is caught, never thrown into the producer.
- **The streams' share.** `acl_node_stream_budget` (spec 080's setting, the owner's answer 2) is the share of the
  pool the streams may hold together. 0 means half the memory limit, and a larger value is held to three quarters:
  the last quarter is the queries' own. A batch that would take the streams past it is refused as the pool's
  refusal is.
- **Parking.** A refused batch returns "no capacity" to the rebalancer, and its build's account comes back. The
  producing task is BLOCKED, holding no thread, exactly as with a full stream buffer. Its interrupt goes to the
  pool's waiter list, which any pop from any stream's buffer and any freed batch wake. The head check, the
  registration, the pop and the free take the pool's one lock, so no wake is lost.
- **The head always gets in.** A batch with no earlier batch of its stream still in the buffer is the one the
  client waits for next. It is admitted whatever the room: accounted with `UpdateUsedMemory`, counted as `forced`.
  - This is the stream buffer's own rule (`HeadOfStream`). A parked batch always has an earlier batch of its own
    stream pending, whose pop wakes it, so no stream deadlocks on memory.
  - A first try also waited for the client to acknowledge what was sent. It deadlocked: an acknowledgement rides on
    the client's next FETCH, and every FETCH the client has in flight was waiting for that very batch.
- **The window under pressure.** What a client holds unacknowledged is bounded by spec 077's fetch window, which by
  default grows without a cap. A stream whose last batch found no room is `short_of_room`; the FETCH handler (a
  `sync.py` hunk) then squeezes its window to one batch (`AclFetchWindowPlan::Squeeze`). The growth starts over once
  that is acknowledged and batches find room again.
- **Giving the bytes back.** An admitted batch's memory stream is moved (the same buffer, no copy) into an
  `AclPooledPayload`, a `MemoryStream` whose destructor frees the reservation. The bytes go back when the memory
  goes, wherever that is: the stream buffer of a closed stream, the served map after an acknowledgement, a
  reconnect cache, or a response after it was sent.
- **Pops.** The two places the server pops a batch (FETCH and PREPARE's inline drain) call `AclQuackPoolPopped`,
  and so does a push the buffer dropped. The pool keeps per stream (a `ClientContextState` of the door connection,
  found by the stream's identity as spec 077's windows are) the indices admitted and not yet popped.

**The line before a stream starts** (spec 080's `StreamBudget`, kept with its priorities, aging and timeout):

- It admits the head of the line when nothing else produces, or when `room(producing)` says one more stream fits.
- **The promise.** `AclQuackStreamRoom` promises each producing stream what it holds at least: a batch being built
  on each worker, and one sealed for the client (`AclQuackStreamAdmitBytes` = (threads + 1) × the batch, the
  session's group's `batch_bytes` or `acl_quack_target_batch_bytes`).
- **The check.** One more stream fits when (producing + 1) promises fit in the budget and the pool gives one now.
  The probe reserves and frees at once, so the pool has evicted for it.
- **Why a promise.** A first try admitted by the bytes held at that moment. Then every statement started at once
  and each grew past what the pool had.
- `room` is polled while waiting (100 ms), because the bytes free elsewhere.
- `acl_quack_stream_reserve_bytes` is gone. The refusal reads `acl: node at capacity - no room for another stream
  for 25 s (streams hold … of their …, the pool … of …, N producing statements); try again or another node`.

**The reconnect cache** (`acl_quack_enable_reconnects`, off by default) keeps every payload of its stream. Once a
batch of that stream found no room (`StreamPool::Stream::pressed`), the cache lets its payloads go, as it does past
`acl_quack_cache_max_rows` (a hunk in `SyncResultCache`). A reconnect then finds no cached result. That is the
owner's answer 4: not kept, rather than the node's memory.

**Reporting.**

- `acl_node_load()`'s `streams` becomes:
  - `budget_bytes`;
  - `admit_bytes`: the promise;
  - `held_bytes`: what the streams hold in the pool, built and sealed;
  - `producing`, `queued` and `refused`;
  - `parked`: batches that waited for room;
  - `forced`: batches admitted over the room as their stream's head.
- `admit.new_stream` is true when nobody waits and one more promise fits.
- `platform.node_streams` has the same columns.
- The gauges are `acl.streams.held_bytes`, `.producing`, `.queued`, `.refused`, `.parked` and `.forced`.
  `acl.streams.reserved_bytes` is gone.
- The bench samples the pool beside the resident set (`door_concurrent.py --pool`).

**What stays outside the pool** is bounded by the node's shape, not its clients:

- the staged chunk of each builder;
- the zero-row batches of spec 077's window;
- quack's per-connection state.

## Measured

`door_concurrent.py --pool`, 8 clients unless said otherwise, slow and full reads mixed, 50M/20M rows, macOS, build/release:

| `memory_limit`, budget | before: peak RSS over base | after: peak RSS over base | after: pool peak (streams) | wall, before → after |
|---|---|---|---|---|
| 256MB, default | +382 MiB | **+223 MiB** | 215 MiB (208) | 11.2 → 13.5 s |
| 1GB, default | +540 MiB | **+429 MiB** | 551 MiB (544) | 7.6 → 5.9 s |
| 256MB, 8 GiB (held to ¾) | +1014 MiB | **+262 MiB** | 231 MiB (224) | 4.6 → 14.0 s |
| 1GB, 16 clients | - | **+499 MiB** | 583 MiB (576) | 14.2 s |

Every client answered right in every run. The resident set now follows the pool: at 1GB the pool's peak is above the
resident peak, because a reservation counts a batch's whole allocation.

The steps that did not hold, measured the same way (the design's own record):

- **Batches only, admission by one batch.** 256MB: +706 MiB; a client was refused with OOM and others hung.
  - Every statement started at once.
  - Each stream kept forcing heads up to the client's whole read-ahead: the window had no cap.
- **Squeezed window, builders not counted.** 256MB: +512 MiB, with the pool at 232. The rest was the batches being
  built, per worker per statement.
- **Builders counted, admission by bytes held.** 256MB: OOM again. Promises fixed it.

## Enforcement & security

Not an enforcement feature: the pool delays a stream the decision already allowed. Every failure of the account
fails open for the stream, never closed: an exception in the glue admits the batch. A refusal is the node's
(`at_capacity`), as spec 080's was. Nothing a client sends sizes an allocation here. A batch is the server's
encoding of its own result, priced by the setting or the session's group.

## Testing

**`test/cpp/test_acl_stream_pool.cpp`**, the decision on its own:

- a batch with room is reserved and counted once, and a retry is `AGAIN`;
- with no room, a batch behind a pending one parks;
- the head is forced and marks its stream pressed, and after the pops the parked batch is the head;
- the budget bounds the streams together, and another stream's head still gets in;
- a parked producer's retry after a pop is admitted.

**`test/cpp/test_acl_quack_fetch_window.cpp`:** a squeezed window keeps one batch with rows above the ack, then
grows again. A stream without a window is left alone.

**The door:** 4 clients each read 2M rows through `acl_node_stream_budget` = 1 MiB with 256 KiB batches.

- Every client gets the whole result (count and sum).
- `parked` > 0 or `forced` > 0: the budget had no room at some point. (It said `parked` > 0 until 2026-12-07. On a
  4-core CI runner the streams are admitted one at a time - each promises 1.25 MiB against the 1 MiB budget - and
  the clients keep up, so a run could park nothing and force a few heads: `parked` 0, `forced` 3 and 5 on main's
  and #339's runs. Which of the two happens is timing; parking itself is judged by the scenarios above.)
- `held_bytes` is 0 afterwards, and `duckdb_memory()`'s `EXTENSION` row is 0: every byte went back.

**`test/cpp/test_acl_stream_budget.cpp`:** the line, rewritten for `room()`. A room that frees without a release
is seen. The door scenario's refusal text is checked.

**The bench** (design/083 §5): `door_concurrent.py --pool`, the table above.

## Alternatives considered

- **`MemoryStream(BufferAllocator::Get(db))`.** Exact accounting in one line, but the pool's refusal is an
  exception thrown inside the encoding task: the query fails in the middle of its stream instead of waiting.
- **Releasing at the pop.** Simpler, but the served map and the response hold the batch after it. The bytes now
  follow the memory itself.
- **A timer that wakes parked producers.** Not needed: a parked batch's own stream has an earlier batch pending,
  whose pop wakes it. A cancelled query's blocked tasks are destroyed by the executor (`Executor::CancelTasks`).
- **Waiting for acknowledgements before a head gets in.** It deadlocks (see Design).
- **Dropping `acl_node_stream_budget`.** The owner kept it as the streams' share, so that the streams do not evict
  every cache of the node.

## Follow-ups

design/083 §6:

- Flight: `acl_flight_max_message_bytes` and an ingest batch's reservation.
- acl's caches as `ObjectCache` entries, byte bounds for registries and event queues.
- tresor, acl-otel and hugr-node in turn.
- hugr-node's cluster allowlist still names `acl_quack_stream_reserve_bytes`; it goes at its next re-pin.
- In the first steps, a server query that ran out of memory left other clients hanging until their timeout instead of
  answering the error. The final design does not reach it in these runs. It is a separate probe.
