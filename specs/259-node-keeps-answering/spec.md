# Spec 259: a node short of memory refuses work and keeps answering

- **Status**: draft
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

- **Without a container's limit** nothing of this runs: a laptop, macOS, Windows.
- **Settings**: the reserve is there already. `acl_node_admit_memory` = 0 turns this off together with the report's
  verdict. No other setting.
- **Seen from outside**: the load report's `memory` gains the limit that was set and the one in force; counters say how often
  the pool gave way and how many statements were ended; an audit event `stream_refused` / `at_capacity` for each of those.
- An operator's `SET GLOBAL memory_limit` is the value the limit returns to.

## First: what the rest is

4.2 GiB beside the pool is a fact, what it is made of is not known. Before the code, the rush is repeated locally in a
container with a limit, and the memory is attributed: freed pages the allocator keeps, the listings of a large catalog,
the policy's load, the results on their way to clients. What turns out to be a door's or a listing's own memory is moved
into the pool, as specs 187 and 244 did. If most of it is freed pages, step 1 also has to make the allocator return them:
duckdb does so when its limit is set.

## Security

No right changes. A client learns that the node is short of memory, not whose statement took it.

## Tests

- `test/cpp`: the arithmetic of the three steps against a written cgroup folder: lowering, the floor, the way back, which
  statement ends first.
- An e2e in a container of 2 GiB: more readers and sorts than fit. Statements fail with `Out of Memory`, a `SELECT 1` on an
  open session answers within 2 s all along, the container is never at its limit, and all is served again afterwards.
- The load run's morning rush on one node.

## Open

- The order in which statements end goes by what they asked for. duckdb does not say what one statement holds.
- `memory_limit` cannot go below what statements have pinned. Then step 3 comes at once.

## Alternatives

- **A larger fixed room.** It was 2, then 3.5 GiB, and a rush filled both; every node pays for it all the time.
- **Only a restart** (hugr-node spec 082, hugr-platform spec 039). It ends a node that hangs, with everybody's sessions. It
  stays as the last resort for what this spec does not foresee.
- **`memory.high`** slows every thread of the node, those that answer too.
