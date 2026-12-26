# Spec 247: computations go first, reads wait among themselves

- **Status**: draft
- **Date**: 2026-12-26
- **Author**: the owner's request, the agent
- **Amends**: spec 246 (what a statement is promised), spec 080 (who waits in the line)

## Problem

Computing is a node's main work: sorts, joins, aggregations. Spec 246 makes every statement of a session with
`operator_memory_limit` wait until the limits of all fit `memory_limit`, and that holds computations back. 4 reads and 4
sorts at once over the Flight door, 4 threads, 18 s, one run a row:

| pool | the role's limit | reads | sorts | failed |
| --- | --- | --- | --- | --- |
| 4 GB | none | 12 | 49 | 0 |
| 4 GB | 400 MB | 12 | 49 | 0 |
| 4 GB | 1.2 GB | 14 | 20 | 0 |
| 2 GB | none | 12 | 43 | 0 |
| 2 GB | 400 MB | 15 | 41 | 0 |

- **Computations adapt.** duckdb divides the free memory among them and spills the rest.
- **Reads do not.** The buffers of a scan that waits for its client are never spilled. 8 of them fail on a small pool.
- The limit bounds a computation; as an estimate of a read it is another number. What one Flight read held in the pool:
  181 MiB with 2 threads, 329 with 4, 594 with 8 (a wide parquet table).

## Design

**The plan tells what a statement asks**, at both doors, before it runs:

| what | who asks it | bounded by |
| --- | --- | --- |
| its batches | a quack statement | `acl_node_stream_budget`, as now (spec 187) |
| its computation: the session's `operator_memory_limit` | a plan with a sort, a join or an aggregation, if the limit is set | together with the reads, `memory_limit` |
| its read's buffers: `acl_read_buffers_per_thread` x threads | a plan whose rows come from a table's scan as the client takes them | the reads' limit below, and `memory_limit` |

- A sort, an aggregation, a window or a top-N at the plan's top ends the scans below it before the first row goes out:
  no read. The probe side of a hash join streams: a join over a big table is a read, and may ask both.
- **Without `operator_memory_limit` a computation never waits**: duckdb divides the memory and spills. With it, only the
  limits that do not fit `memory_limit` together wait. A read no longer asks the limit, which is what held the sorts
  back.
- `SELECT 1` or a listing asks nothing.

**The reads' limit moves with the free memory.** A read starts when both hold:

    reads + ask <= reads + 25% of free          (what it asks is at most a quarter of what is free)
    reads + ask <= 25% of memory_limit

`reads` is what the running reads asked; `free` is `memory_limit` less the larger of the memory at work and what was
promised, so reads that have just started and hold little yet are counted. The caches duckdb evicts by itself (files,
table blocks, objects) are free, or a warm node would admit nothing. A read always runs when no other does.

With 4 threads, 100 MB a thread, Flight reads at once (computed, not measured):

| `memory_limit` | nothing else runs | computations hold half | computations hold three quarters |
| --- | --- | --- | --- |
| 2 GB | 1 | 1 | 1 |
| 4 GB | 2 | 2 | 1 |
| 8 GB | 5 | 5 | 2 |

A quarter, not a half (the owner): the pool is the computations' first. Five reads at once came close to the full speed
of 8 in the runs of spec 246 (65 against 74 a minute, 4 GB, 4 threads); a node that mostly serves reads raises it.

**Settings**, none of them a client's to change:

| setting | default | scope |
| --- | --- | --- |
| `acl_read_buffers_per_thread` | 100 MB; 0 = reads ask nothing | global, and a session's by its role's or group's script |
| `acl_read_free_percent` | 25 | global |
| `acl_read_max_percent` | 25 | global |

**A forgotten read** gives way at both doors as spec 246 has it for Flight, and is left out of the demand an autoscaler
reads: only reads that are taken, and those that wait, count.

The Flight door sees the plan in the hook that picks a result's collector: it runs on the submitting thread, before any
worker starts.

## Open

- The defaults are to be measured: narrow and wide tables, a heavy join that spills, both doors.
- The TDS door (duckdb-tsql) needs to ask the line without blocking.

## Enforcement & security

What a statement may read is decided as before; the line decides only when it starts. A principal cannot lower what its
reads ask: the setting is not on the list of a client's own (spec 068), as `operator_memory_limit` is not.

## Tests

- The kind of a statement: a scan, a filter, a join's probe side, a sort, an aggregate, a top-N, a union, no table.
- The limit: it shrinks as computations take memory, does not count evictable caches, never passes its share.
- A client's `SET` of the settings is refused.
- At both doors: a computation runs while the reads fill their share; a read waits; a forgotten one gives way.

## Documentation

`serving.md`: how the pool is divided, the numbers above, how to size a node by its readers, and when a role needs
`operator_memory_limit`.

## Alternatives

- **The role's limit as the promise** (spec 246): it holds the computations back, as measured.
- **A fixed share for reads** (a third): too little on an idle node, too much on a busy one.
- **One bound for everything** (85% of the pool): the reads could take what the computations need.
- **Tell the kinds by the SQL text**: a view hides what it does; the plan does not.
