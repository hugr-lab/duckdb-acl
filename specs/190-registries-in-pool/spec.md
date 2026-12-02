# Spec 190: what the registries and the events keep, inside duckdb's pool

- **Status**: implemented
- **Date**: 2026-12-02
- **Author**: the agent, for design/083's third step (local), second half (spec 189 the first)

## Summary

What the store's registries (`principal_texts`, `write_guards`) and the audit's and lineage's queues and rings keep is
counted in duckdb's buffer pool (tag `EXTENSION`), so `memory_limit` sees it. The pool never evicts these: they are
bounded in bytes by their own rule, next to their counts. An event the pool has no room for is dropped and counted,
so the audit never takes the memory a query needs.

## Problem

- **Not counted.** These structures hold memory that `memory_limit` did not see (design/083's inventory):
  - `principal_texts`: 65,536 entries, no byte bound, 30-130 MiB;
  - `write_guards`: ≤ 64 MiB;
  - the audit's queue and ring: 10,000 events each;
  - the lineage ring: 1,000 events;
  - the lineage worker's queue: 1,000 runs.

  A profile event with its plan weighs tens of KiB, so the audit alone could hold 300 MiB. A lineage run holds its
  statement's AST: a megabyte `INSERT … VALUES` × 1,000.
- **Count bounds are wrong.** A count is not a bound on memory when one item can be a thousand times another.
- **Not evictable.** Unlike spec 189's caches, the pool must not drop these:
  - a forgotten guard refuses its statement;
  - a forgotten text leaves an error unscrubbed;
  - a forgotten event is a hole in the record.

## Design

**One helper**, `PoolHeld` (`acl_pool_bytes.hpp`): bytes counted in the pool under `EXTENSION` for as long as their
owner keeps them.

- `Add` counts without a refusal: the bytes are here already.
- `Reserve` goes through the instance's buffer manager: the pool evicts its caches for the bytes, and answers false
  when it cannot make room.
- `Release` gives bytes back from any thread.
- The destructor gives back whatever is still held.
- It holds the pool itself (`DBConfig::buffer_pool`, a `shared_ptr`), never the instance. The audit's worker must
  never hold a reference to the instance (spec 069's 2026-09-04 review), and the pool outlives the instance's last
  user.

**Registries** are counted with `Add` and bounded by their own LRU:

| registry | weight of an entry | bound |
|---|---|---|
| `principal_texts` | `PrincipalText::Bytes()`: the texts and the nodes | 65,536 entries and now **64 MiB** |
| `write_guards` | the read and the key | 65,536 entries and 64 MiB (unchanged) |

Both are attached to the pool when the store is made, before their first entry. The gauge
`acl.registries.held_bytes` reports their total.

**The audit** (`AuditPipeline`):

- **Weight.** `AuditEventBytes` covers the event's texts, the principal, the objects, the profile's sources and plan,
  and the lineage facts. It uses sizes only, never capacities, so the worker's recomputation and a ring's copy weigh
  what `Emit` weighed.
- **Reservation.** The weight is reserved in `Emit`, on the emitting thread, inside the instance.
  - With no room, the event is dropped and counted: `acl.audit.dropped{where=pool}`, and `acl.lineage.dropped` for a
    lineage event.
  - Off the instance (its teardown emits the last session closes), the weight is counted with `Add`.
- **Bounds in bytes**, beside the counts, as GLOBAL settings like the counts:

  | setting | default | past it |
  |---|---|---|
  | `acl_audit_queue_bytes` | 64 MiB | the new event is dropped (`where=queue`) |
  | `acl_audit_buffer_bytes` | 64 MiB | the ring's oldest events go (`where=ring`) |
  | `acl_lineage_buffer_bytes` | 16 MiB | the lineage ring's oldest events go |

  `0` means the count alone.
- **Release.** The worker gives the weight back when an event leaves:
  - an unrecorded event, or one no ring keeps;
  - a ring's oldest;
  - what `Stop` abandons.
- **Gauge.** `acl.audit.held_bytes` reports the total.

**The lineage worker's queue**:

- **Weight.** A run weighs its statement's text × 16 + 1 KiB, an AST's rough size (spec 189's template weight). A
  static task weighs 1 KiB.
- **Reservation.** The weight is reserved at `Push`. With no room, or past 1,000 items or 64 MiB (constants, as the
  count was), the item is dropped and counted (`acl.lineage.dropped`).
- **Release.** The weight is given back once the item is handled.

## Enforcement & security

- **Not an enforcement feature.** What a registry keeps and when it forgets are unchanged in kind:
  - a guard key no longer here still refuses (spec 157);
  - a text no longer here is still a known limit (below).

  The new byte bound on `principal_texts` forgets sooner only when its texts are large.
- **The audit can only lose events, never block a statement.** Every drop is counted, as a full queue's always was.
  A refusal's event is reserved before anything else of its statement, so a pool full of a principal's data drops the
  record, not the query.
- **No new lock order.** The pool's counter is atomic. A reservation may evict duckdb's blocks and object-cache
  entries; their destructors take no lock of ours.

## Testing

`test/cpp/test_acl_pool_registries.cpp`:

- **Through the store.** A principal's statement leaves its text counted (`acl.registries.held_bytes`), and the
  `EXTENSION` row is then exactly the registries' and the audit's bytes.

- **The principal texts.** 100 MiB are noted and at most 64 MiB kept. The least recently used text is forgotten and
  the newest kept. A text noted again is counted once. The `EXTENSION` row counts what is kept, and the registry gives
  it all back when it goes.
- **The write guards.** The same checks.
- **The ring.** Its events weigh in the pool and the `EXTENSION` row counts them. Past `acl_audit_buffer_bytes` the
  oldest go. An event no ring keeps is given back.
- **The queue.** Past `acl_audit_queue_bytes` an event is dropped, reaches no ring, and nothing of it stays counted.
- **No room.** With the pool taken by reservations (an in-memory database with no temp directory, so nothing can
  spill), every refusal's event is dropped `where=pool`, counted.

The checks that the `EXTENSION` tag is back to 0 once the streams and the loads end (spec 187's
`test_acl_stream_pool.cpp`, spec 188's `test/e2e/flight/stream.sh`) now subtract the registries' and the audit's
gauges: the tag counts them too.

`test/sql/acl_audit.test`: the ring bounded in bytes (`acl.audit.held_bytes` back to 0), and
`acl_lineage_buffer_bytes` is GLOBAL.

The test fails without the change: the settings, the gauge and `PoolHeld` do not exist, and nothing reaches the
`EXTENSION` row.

## Alternatives considered

- **`TempBufferPoolReservation` per structure** (design/083 §4.3 names it). It holds a reference to the pool, not a
  share of it, so a registry or a worker outliving the instance would touch freed memory. It also cannot be adjusted
  from the audit's worker without the instance. `PoolHeld` is the same accounting with the pool's lifetime.
- **One byte bound for the whole audit.** The two rings and the queue would compete: a lineage burst would empty the
  audit ring. Each structure gets a byte bound beside its own count.
- **Rendering an event's JSON for its weight.** That is a second rendering per event on the emitting thread. A
  structural sum is cheap and close enough.
- **Reservation for the registries.** A refused principal text or guard would fail the statement that needs it
  (spec 157), and these are small next to the data. They are counted without a refusal.

## Follow-ups

- **design/083 §4.3's coverage finding, a spec of its own.** A prepared statement executed after 65,536 other texts
  (or now 64 MiB of them) misses `principal_texts.Find`, and its error goes out without spec 155's scrub. It needs a
  negative test and a binding to the prepared statement's life, not a larger LRU.
- **Sessions, Flight reservations and quack bindings** (class C) are bounded by `acl_max_sessions` and are small. They
  are left by count.
- **tresor's View and actor queue, acl-otel's queues and series, hugr-node's fetcher and snapshot**: their own specs
  (design/083 §6, steps 4-6).
