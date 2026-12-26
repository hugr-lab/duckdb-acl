# Spec 246: one allocator in the node, and a read's memory in the line

- **Status**: draft
- **Date**: 2026-12-26
- **Author**: the owner's request, the agent
- **Amends**: spec 080 (the line), spec 187 (what a stream is promised), spec 244 (its batches)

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

Its own buffers stay where they are:

- **A read** holds one chunk a stream. All of glibc's memory in use at the peak of 8 reads was 28 MiB (release v0.6.18).
  The chunk is written by duckdb's `ArrowBuffer`, which calls `malloc` itself, and gRPC sends it without a copy.
- **A load**'s message is gRPC's memory. Its bytes are counted in the pool since spec 188 (44 MiB for 4 loads). In the
  database's allocator it would be one copy more of every message, or a patch of Arrow's gRPC transport.

## What stays

- Without a limit in the role's script a small node still starts more reads than it can hold.
- The Flight door does not wait in this line, so its reads fail on a small node for the same reason: 3 of 16 above.
- The same 8 scans that return one row each, with no limit, failed 4 of 24 times in one run: that part is duckdb's.

## Enforcement & security

- A principal cannot change `operator_memory_limit` (spec 068), so it cannot promise less than its administrator said.
- What a statement may read or write is decided as before.

## Tests

- `test/cpp/test_acl_stream_budget.cpp`: the promises are added up and given back; through the door, 3 GB beside 3 GB of 4
  waits and is told why, 1 GB beside 1 GB runs, and without a limit nothing is promised.
- `test/cpp/test_acl_quack_load.cpp`: where a batch's buffer starts and ends.
- The one allocator and the cap of the stream buffer have no test of their own: they were seen on the Linux stand.

## Alternatives

- **Leave a share of the pool to the scans** (1/8 and 1/4 tried, for batches and at admission): as many failures. What
  fills the pool is held by reads that already started.
- **A fixed number of reads at once** (2: none failed): the right number depends on the table and the node, and the
  administrator already states a memory limit.
- **Settings of the allocators in the node's image** (`MALLOC_ARENA_MAX`, jemalloc's): the owner's decision is no
  environment variables; the memory goes through duckdb's allocator instead.
