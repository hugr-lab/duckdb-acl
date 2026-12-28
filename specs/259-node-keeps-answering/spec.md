# Spec 259: a node short of memory refuses work and keeps answering

- **Status**: accepted (2026-12-28), not implemented
- **Date**: 2026-12-28
- **Builds on**: 236 (the container's memory in the load report), 247 and 254 (the line for memory), 253 (a refusal keeps
  the transaction)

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

Half a minute after the last row it was at its limit of 10 GiB. The kernel dropped the program's own code from memory and
read it back without end, and the node served nobody for 34 minutes. Nothing failed for want of memory: duckdb saw a pool
with room in it.

What acl has does not prevent it. The load report calls such a node `critical` at 85 % of the container, but that is a
report: a front reads it with the next heartbeat, the doors do not look at it, and neither does the line for memory.

## Design

The node judges by the memory its container really holds (cgroup's `anon`), not by the pool. A thread of its own reads
it four times a second. Below, the limit is the container's, and the reserve is `acl_node_memory_reserve` (15 %) of it.

1. **The pool gives way.** What is held beside the pool is the container's memory less the pool's. When the pool's limit and
   that together pass the limit less the reserve, `memory_limit` goes down by the difference, at least 256 MiB at a time
   and never under a quarter of what was set. duckdb then does what it does with a small pool: it drops its cache of
   files, spills, and a statement that still finds no room fails with `Out of Memory`. The limit goes back up when there
   has been room for 10 s.
2. **Nobody new.** Past the limit less the reserve the doors themselves refuse a new session, `at_capacity`, at that moment
   and not with the next heartbeat. A front seats it on another node. The line for memory counts with the lowered limit, so
   new statements of the sessions already there wait, and are refused after `acl_stream_queue_timeout` as today.
3. **Statements end.** Past the limit less half the reserve, running statements are interrupted one at a time, half a
   second apart, until the memory is below. The one that asked the line for most goes first, of equal ones the youngest.
   Its client gets `Out of Memory: the node is short of memory`. The session, its temp tables and an open transaction stay
   (spec 253). A write is ended last.

- **When it does not help.** Giving way may return nothing: DuckLake's schema cache counts in the pool but lies in glibc's heap.
  In a run of dbt on a node of 2 GiB that cache shrank from 846 to 618 MiB and the container's memory from 1767 to 1690.
  So each step is judged by the container's memory 3 s later. If it fell by less than a quarter of what was given up, the
  limit goes no lower. If two statements in a row ended without the memory falling, no more are ended: they are not what
  holds it. The node then only admits nobody new and says so in the load report (`memory.stuck`), and the sessions there
  go on. What returns the memory in that state is a new start, once its sessions have ended or by the last resort (hugr-node
  spec 082, hugr-platform spec 039). Sessions are not moved.
- **Without a container's limit** nothing of this runs: a laptop, macOS, Windows.
- **Settings**: the reserve is there already. `acl_node_admit_memory` = 0 turns this off together with the report's
  verdict. No other setting.
- **Seen from outside**: the load report's `memory` gains the limit that was set and the one in force; counters say how often
  the pool gave way and how many statements were ended; an audit event `stream_refused` / `at_capacity` for each of those.
- An operator's `SET GLOBAL memory_limit` is the value the limit returns to.

## What the rest is

Measured on 2026-12-28 with the released node (v0.6.22, linux arm64) in a container of 10 GiB: the big catalog of the load
run in a local PostgreSQL (14,000 tables, 350,000 columns), its policy without the object grants, no Iceberg, SQL Server
or TDS. A preloaded library read glibc's and every jemalloc's own counters once a second and sampled live memory by the place
that asked for it. The node did not hang here: the most beside the pool was 2.5 GiB, not 4.2.

| beside the pool | how much | whose |
| --- | --- | --- |
| freed pages duckdb's jemalloc has not returned | 1.3 GiB under listings, 2.2 GiB after six large quack reads, for half a minute | duckdb: an idle thread returns nothing by itself |
| glibc, live | 0.6 GiB here; its arenas hold 1.0 to 1.4 GiB on the run's nodes | 376 of 581 MiB postgres_scanner's list of tables, 162 of them the server's raw answer; about 65 MiB acl's |
| glibc, freed | 0.1 to 0.7 GiB | the same |
| the extensions' own jemalloc (ducklake, postgres_scanner, httpfs) | under 60 MiB | each carries a copy; acl's is off (spec 246) |

- **No leak seen.** After the readers stop, live memory goes back to one copy of the list of tables, and to 11 MiB once that is
  cleared. On the run's two quiet nodes the rest stayed at 1.2 to 1.5 GiB for 80 minutes.
- **Listings and quack's batches are in the pool**: 94 % of jemalloc's live memory under ten whole listings came through the
  buffer manager; six reads of 30 million rows left 72 MiB in glibc.
- **`allocator_background_threads = true`** (duckdb's own setting, off by default) returned the freed pages in 3 s instead
  of 27, and took the rest under listings from about 1.6 to 1.1 GiB. Its cost in speed is not measured.
- **postgres_scanner** keeps the whole database's list for every attachment, outside `memory_limit`. When it is cleared while
  others read, old copies live as long as their transactions: eight readers and two clears a second took plain duckdb to
  2.3 to 2.5 GiB, with 0 in the pool. acl clears it when a principal's DDL changes a table (spec 214), so dbt over a large
  PostgreSQL does this. The load run's users nodes had no such clear, so this is not what stopped the node.
- **DuckLake** adds a copy of its schema per snapshot (glibc 25 to 215 MiB in a minute of `CREATE OR REPLACE TABLE`) and, with
  inlining on, one empty table in PostgreSQL per `CREATE TABLE`.

Not explained: the remaining 1.7 GiB of the run's 4.2. The two numbers there were read seconds apart, and the pool moves by a
gigabyte in one, so part of it may be the reading. What only the run had (Iceberg, SQL Server, TDS, object grants) is not measured.

So step 0, before the three above: the node turns `allocator_background_threads` on, once its price is measured.

## Security

No right changes. A client learns that the node is short of memory, not whose statement took it.

## Tests

- `test/cpp`: the arithmetic of the three steps against a written cgroup folder: lowering, the floor, the way back, which
  statement ends first.
- An e2e in a container of 2 GiB: more readers and sorts than fit. Statements fail with `Out of Memory`, a `SELECT 1` on an
  open session answers within 2 s all along, the container is never at its limit, and all is served again afterwards.
- The same container with DuckLake over PostgreSQL, `data_inlining_row_limit` = 0: eight writers of `CREATE OR REPLACE TABLE`
  beside a reader, until the pool gives way without the memory falling. The limit stops going down, nobody's statement is ended
  for nothing, a `SELECT 1` answers.
- The load run's morning rush on one node.

## Open

- The order in which statements end goes by what they asked for. duckdb does not say what one statement holds.
- `memory_limit` cannot go below what statements have pinned. Then step 3 comes at once.

## Alternatives

- **A larger fixed room.** It was 2, then 3.5 GiB, and a rush filled both; every node pays for it all the time.
- **Only a restart** (hugr-node spec 082, hugr-platform spec 039). It ends a node that hangs, with everybody's sessions. It
  stays as the last resort for what this spec does not foresee.
- **`memory.high`** slows every thread of the node, those that answer too.
