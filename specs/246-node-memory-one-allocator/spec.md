# Spec 246: one allocator in the node, and a read's memory in the line

- **Status**: implemented; what a statement is promised is superseded by spec 247
- **Date**: 2026-12-26
- **Author**: the owner's request, the agent
- **Amends**: spec 070 (an unread stream), spec 080 (the line), spec 187 (what a stream is promised), spec 244 (its batches)

## Problem

On a node with `memory_limit` 2 GB, 8 quack clients that read a wide table fail most of their reads with `Out of Memory`.
Measured on Linux (a view over parquet, 8 clients reading it over and over for 16 s):

- What fails is the scans' own allocations: blocks of 2, 8 and 17 MiB.
- A read holds its scan's buffers while it waits for its client: 0.6-0.9 GB each with its batches. The line (spec 080)
  promised it about 40 MB - its batches only - and let all 8 start.
- A batch's buffer doubled for its last chunk: it started at a power of two and is cut just past one.
- A loadable extension has its own copy of duckdb's default allocator. On Linux that is a second jemalloc, whose freed
  pages duckdb neither counts nor returns.

## Design

**The line counts `operator_memory_limit`.** The limit of the session - an administrator sets it in the role's or the
resource group's session script - is what each of its statements is promised while it produces. `StreamBudget` adds up
the promises of the producing statements, and a statement starts when its own fits the pool beside them. Otherwise it
waits in the line as before: by priority, then arrival, up to `acl_stream_queue_timeout`. The refusal names the promises.

- A session without the limit promises nothing and is judged as before.
- A statement runs when nothing else produces, whatever its promise.
- A promise is never more than the pool.

**A Flight read waits in the same line** (`FlightStreamPlace`), so the promises of both doors are added up. The door
holds one chunk a stream, so a read counts by its promise alone: it is no producer for the quack batches' budget
(`reading`, not `producing`), and a session without a limit takes no place and never waits. The place is taken before
the statement is submitted and goes with the query. No room in `acl_stream_queue_timeout`: `UNAVAILABLE` and the `door`
event `stream_refused`, `at_capacity`.

A Flight stream lasts as long as its client's call, so a cursor somebody forgot would hold its promise for ever. While
the line's head waits for promised memory, the door's keeper ends the reads nobody has pulled for
`acl_flight_stream_idle` seconds, the longest first and no more than the line needs. The client is told why. With nobody
waiting none is ended.

**A number for an autoscaler**: `demand_bytes` in the load report's `streams`, `platform.node_streams` and a gauge: what
the producing statements were promised and the waiting ones ask, averaged over 30 s (exponentially). Over `memory_limit`
it is the share of the node its reads ask for: above 1, they wait. `queued` alone misses a line that comes and goes
between two heartbeats. The platform reads it in a change of its own.

**The stream buffer keeps within it too**: at most a quarter of the session's limit (`AclQuackStreamBufferBytes`), as it
is at most a quarter of the node's.

**A batch's buffer starts where doubling ends an eighth above the target** (`AclQuackBatchCapacity`).

**One allocator in the process** (`OneAllocator`, at load). duckdb hands out its own (`DBConfig::default_allocator`); the
extension's `Allocator::DefaultAllocatorReference()` is pointed at it, once per process. It is the process's allocator
and not an instance's, so nothing of one instance reaches another.

## Measured

`memory_limit` 2 GB (1,907 MiB), 8 clients, 16 s, reads that ended / failed for memory, one run a row unless said:

| | ended | failed |
| --- | --- | --- |
| no limit | 13 | 61 |
| the role's limit 768 MB | 26 | 0 |
| before the line counted it: 256 MB (3 runs) | 6-12 | 21-29 |
| the line counts it: 256 MB | 11 | 45 |
| the line counts it: 512 MB | 20 | 3 |

The limit alone does not bound a parquet scan: duckdb reads it in hash tables, sorts and CTEs. So it has to be stated as
what a heavy read takes. A limit too small for the table lets too many start.

The batch's buffer, 4 clients and then 8, without a limit: 34 reads ended against 18, one run each.

### The Flight door

Built for Linux with the door, the same node, two runs each: 8 clients that read 12 million rows once, then 4 that load
3 million rows each.

| | with the one allocator | without it |
| --- | --- | --- |
| most memory, 8 reads | 2,085 and 2,098 MiB | 1,988 and 2,217 MiB |
| outside the pool after the reads | 552 and 786 MiB | 787 and 987 MiB |
| most memory, 4 loads | 1,806 and 1,641 MiB | 1,806 and 1,906 MiB |
| most outside the pool, 4 loads | 584 and 786 MiB | 770 and 962 MiB |
| reads that failed for memory | 2 and 1 of 8 | 2 and 1 of 8 |

With its reads in the line, two runs each of the same 8 reads:

| | the role's limit 768 MB | no limit |
| --- | --- | --- |
| reads that failed for memory | 0 and 0 of 8 | 1 and 3 of 8 |
| most memory | 1,164 and 1,180 MiB | 2,090 and 2,022 MiB |
| the last read ended after | 10.4 and 9.9 s | 6.2 and 5.1 s |

Its own buffers stay where they are:

- **A read** holds one chunk a stream. All of glibc's memory in use at the peak of 8 reads was 28 MiB (release v0.6.18).
  The chunk is written by duckdb's `ArrowBuffer`, which calls `malloc` itself, and gRPC sends it without a copy.
- **A load**'s message is gRPC's memory. Its bytes are counted in the pool since spec 188 (44 MiB for 4 loads). In the
  database's allocator it would be one copy more of every message, or a patch of Arrow's gRPC transport.

## What stays

- Without a limit in the role's script a small node still starts more reads than it can hold.
- A small statement is promised as much as a heavy one of the same role, and waits as long.
- A client that opens a second read before it ends the first needs room for both, or the second is refused.
- The Flight door's writes and bulk loads take no place in the line.
- The same 8 scans that return one row each, with no limit, failed 4 of 24 times in one run: that part is duckdb's.

## Enforcement & security

- A principal cannot change `operator_memory_limit` (spec 068), so it cannot promise less than its administrator said.
- What a statement may read or write is decided as before.

## Tests

- `test/cpp/test_acl_stream_budget.cpp`: the promises are added up and given back; through the door, 3 GB beside 3 GB of 4
  waits and is told why, 1 GB beside 1 GB runs, and without a limit nothing is promised.
  The Flight read's place and the demand's average have a scenario each.
- `test/cpp/test_acl_quack_load.cpp`: where a batch's buffer starts and ends.
- `test/e2e/flight/stream.sh`: a read waits for another's promise and is refused with the reason; an unread one gives way
  and says so; with nobody waiting it stays; without a limit there is no line.
- The one allocator and the cap of the stream buffer have no test of their own: they were seen on the Linux stand.

## Alternatives

- **Leave a share of the pool to the scans** (1/8 and 1/4 tried, for batches and at admission): as many failures. What
  fills the pool is held by reads that already started.
- **A fixed number of reads at once** (2: none failed): the right number depends on the table and the node, and the
  administrator already states a memory limit.
- **Give back a forgotten read's promise and keep its stream**: its memory stays, so the statement let in instead fails
  for memory.
- **Settings of the allocators in the node's image** (`MALLOC_ARENA_MAX`, jemalloc's): the owner's decision is no
  environment variables; the memory goes through duckdb's allocator instead.
