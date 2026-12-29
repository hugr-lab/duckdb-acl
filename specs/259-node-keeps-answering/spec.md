# Spec 259: a node short of memory refuses work and keeps answering

- **Status**: implemented
- **Date**: 2026-12-28
- **Builds on**: 236 (the container's memory in the load report), 247 and 254 (the line for memory), 253 (a refusal
  keeps the transaction)

## Problem

The owner: under a load nobody planned for, a node should let no more people in, and statements may fail for want of
memory. The node itself should always answer.

Today it may stop instead. duckdb's `memory_limit` holds the buffer pool, and a node holds more than the pool: the
extensions, connections, what operators allocate past it, pages the allocator has not given back. hugr-node leaves a
fixed room for that (its spec 075: 3.5 GiB of a pod of 10). In a load run on EKS that was not enough:

| | the node's memory | duckdb's pool | the rest |
| --- | --- | --- | --- |
| at rest before the rush | 4.1 GiB | 2.3 GiB | 1.9 GiB |
| 53 sessions, first minute | 7.3 GiB | 6.0 GiB | 1.3 GiB |
| a minute later | 8.9 GiB | 4.6 GiB | 4.2 GiB |

Half a minute after the last row it was at its limit of 10 GiB. The kernel dropped the program's own code from memory
and read it back without end, and the node served nobody for 34 minutes. Nothing failed for want of memory: duckdb saw a
pool with room in it.

What acl has does not prevent it. The load report calls such a node `critical` at 85 % of the container, but that is a
report: a front reads it with the next heartbeat, the doors do not look at it, and neither does the line for memory.

## Design

The node judges by the memory its container really holds (cgroup's `anon`), not by the pool. A thread of its own reads
it ten times a second. Below, the limit is the container's, and the reserve is `acl_node_memory_reserve` (15 %) of it.

1. **The pool gives way.** What is held beside the pool is the container's memory less the pool's. When the pool's limit
   and that together pass the limit less the reserve, `memory_limit` goes down by the difference, at least 256 MiB at a
   time and never under a quarter of what was set. duckdb then does what it does with a small pool: it drops its cache
   of files, spills, and a statement that still finds no room fails with `Out of Memory`. The limit goes back up when
   there has been room for 10 s.
2. **Nobody new.** Past the limit less the reserve the doors themselves refuse a new session, `at_capacity`, at that
   moment and not with the next heartbeat. Who holds the node's own rights gets in, and so does a connection that signs
   in again. A front seats it on another node. The line for memory counts with the lowered limit, so new statements of
   the sessions already there wait, and are refused after `acl_stream_queue_timeout` as today.
3. **Statements end.** Past the limit less half the reserve, running statements are interrupted one at a time, half a
   second apart, until the memory is below. The one that asked the line for most goes first, of equal ones the youngest.
   Its client gets `Out of Memory Error: the node is short of memory`. The session and its temp tables stay; an open
   transaction is lost, as with any statement of duckdb's that runs out of memory. A write is ended last. Only a
   statement that stands in the line for memory can be ended: a write over Flight and a statement that asks for nothing
   do not. Over TDS the client reads the door's own text for a place taken back.
4. **Freed memory goes back.** Past the limit less the reserve, and as long as `memory_limit` is lowered, at most every
   5 s, the node has duckdb's allocator return the pages it keeps (the pool's limit set again to what it is). An idle
   allocator returns nothing by itself, and its pages count as beside the pool: the first version asked only past the
   limit less the reserve, and a node whose load had ended kept 837 MiB of freed pages and a limit of 861 of 1400 MiB
   (found by CI on 2026-12-29; 2 of 12 local runs did the same). With room and the limit as set nothing of this runs,
   so it costs nothing. `allocator_background_threads` stays off: it is an operator's choice, and the docs recommend it
   for a node with little memory to spare.

- **When it does not help.** Giving way may return nothing: DuckLake's schema cache counts in the pool but lies in
  glibc's heap. In a run of dbt on a node of 2 GiB that cache shrank from 846 to 618 MiB and the container's memory from
  1767 to 1690. So each step is judged by the container's memory 3 s later. If it fell by less than a quarter of what
  was given up, the limit goes no lower as long as the container is below the limit less the reserve. Past it the limit
  goes on down, and after two statements in a row that ended without the memory falling the next ones end one each 3 s:
  the same picture comes from something else that grows meanwhile, and with a guard that stopped there the kernel ended
  a process in three of five runs of the hard test. The load report says so (`memory.stuck`). What returns the memory in
  that state is a new start, once its sessions have ended or by the last resort (hugr-node spec 082, hugr-platform spec
  039). Sessions are not moved.
- **Without a container's limit** nothing of this runs: a laptop, macOS, Windows.
- **Settings**: the reserve is there already. `acl_node_admit_memory` = 0 turns this off together with the report's
  verdict. No other setting.
- **Seen from outside**: the load report's `memory` gains `limit_set` (the limit an operator set, while a lower one is
  in force) and `stuck`; the gauges `acl.memory.gave_way` and `acl.memory.statements_ended`; Flight's audit event is
  `stream_ended` / `at_capacity`, a refused session's `at_capacity` as before.
- An operator's `SET GLOBAL memory_limit` is the value the limit returns to.

## What the rest is

Measured on 2026-12-28 with the released node (v0.6.22, linux arm64) in a container of 10 GiB: the big catalog of the
load run in a local PostgreSQL (14,000 tables, 350,000 columns), its policy without the object grants, no Iceberg, SQL
Server or TDS. A preloaded library read glibc's and every jemalloc's own counters once a second and sampled live memory
by the place that asked for it. The node did not hang here: the most beside the pool was 2.5 GiB, not 4.2.

| beside the pool | how much | whose |
| --- | --- | --- |
| freed pages duckdb's jemalloc has not returned | 1.3 GiB under listings, 2.2 GiB after six large quack reads, for half a minute | duckdb: an idle thread returns nothing by itself |
| glibc, live | 0.6 GiB here; its arenas hold 1.0 to 1.4 GiB on the run's nodes | 376 of 581 MiB postgres_scanner's list of tables, 162 of them the server's raw answer; about 65 MiB acl's |
| glibc, freed | 0.1 to 0.7 GiB | the same |
| the extensions' own jemalloc (ducklake, postgres_scanner, httpfs) | under 60 MiB | each carries a copy; acl's is off (spec 246) |

- **No leak seen.** After the readers stop, live memory goes back to one copy of the list of tables, and to 11 MiB once
  that is cleared. On the run's two quiet nodes the rest stayed at 1.2 to 1.5 GiB for 80 minutes.
- **Listings and quack's batches are in the pool**: 94 % of jemalloc's live memory under ten whole listings came through
  the buffer manager; six reads of 30 million rows left 72 MiB in glibc.
- **`allocator_background_threads = true`** (duckdb's own setting, off by default) returned the freed pages in 3 s
  instead of 27, and took the rest under listings from about 1.6 to 1.1 GiB. No cost in speed was seen: a sort and an
  aggregation of 30 million rows, eight times each in turns, differ by -0.6 % and 0.0 %.
- **postgres_scanner** keeps the whole database's list for every attachment, outside `memory_limit`. When it is cleared
  while others read, old copies live as long as their transactions: eight readers and two clears a second took plain
  duckdb to 2.3 to 2.5 GiB, with 0 in the pool. acl clears it when a principal's DDL changes a table (spec 214), so dbt
  over a large PostgreSQL does this. The load run's users nodes had no such clear, so this is not what stopped the node.
- **DuckLake** adds a copy of its schema per snapshot (glibc 25 to 215 MiB in a minute of `CREATE OR REPLACE TABLE`)
  and, with inlining on, one empty table in PostgreSQL per `CREATE TABLE`.

Not explained: the remaining 1.7 GiB of the run's 4.2. The two numbers there were read seconds apart, and the pool moves
by a gigabyte in one, so part of it may be the reading. What only the run had (Iceberg, SQL Server, TDS, object grants)
is not measured.

## Security

No right changes. A client learns that the node is short of memory, not whose statement took it.

## Tests

- `test/cpp/test_acl_memory_guard.cpp`: the arithmetic of the steps, the way back, which statement ends first.
- `test/e2e/memory/idle.sh`: a table and memory beside the pool lower the limit, both go, nothing runs any more: the
  limit comes back. It does not without step 4's second case.
- `test/e2e/memory/run.sh`: a container of 2 GiB with a pool of 1400 MiB, more sorts and slow readers than fit, over
  Flight and quack, and memory taken beside the pool. With 900 MiB of it the pool gives way and that is enough; with
  1250 MiB new sessions are refused and statements may end. A `SELECT 1` of an open session answers within 2 s all
  along, the kernel ends nothing, `memory_limit` comes back. Without the guard the kernel ends the node in the same
  test. An answer past 1 s is told about: the gaps of the client and the container, memory, cpu, waits, the load report
  (2026-12-29: one of 2.06 s in CI, 0.58 s the longest of 36 loads before it, and no way to tell whose it was).

## Open

- Not run yet: DuckLake over PostgreSQL with eight writers of `CREATE OR REPLACE TABLE`, where the pool gives way and
  the memory does not fall; the load run's morning rush; a statement ended over TDS with a live client.
- A process that takes memory faster than the looks and the steps follow still meets the kernel: with a pool of 1900 of
  2048 MiB it did. The docs recommend two thirds.
- The order in which statements end goes by what they asked for. duckdb does not say what one statement holds.
- `memory_limit` cannot go below what statements have pinned. Then step 3 comes at once.

## Alternatives

- **A larger fixed room.** It was 2, then 3.5 GiB, and a rush filled both; every node pays for it all the time.
- **Only a restart** (hugr-node spec 082, hugr-platform spec 039). It ends a node that hangs, with everybody's sessions.
  It stays as the last resort for what this spec does not foresee.
- **`memory.high`** slows every thread of the node, those that answer too.
