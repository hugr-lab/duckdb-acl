# Spec 247: computations go first, reads wait among themselves

- **Status**: implemented
- **Date**: 2026-12-26
- **Author**: the owner's request, the agent
- **Amended by**: spec 248 (a read that has warmed up counts for what it holds)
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
| its read's buffers: `acl_read_buffers_per_thread` x the threads its scan can keep busy (one a row group, at most the node's) | a plan whose rows come from a table's scan as the client takes them | the reads' limit below, and `memory_limit` |

- A sort, an aggregation, a window or a top-N at the plan's top ends the scans below it before the first row goes out:
  no read. The probe side of a hash join streams: a join over a big table is a read, and may ask both.
- **Without `operator_memory_limit` a computation never waits**: duckdb divides the memory and spills. With it, only the
  limits that do not fit `memory_limit` together wait. A read no longer asks the limit, which is what held the sorts
  back.
- `SELECT 1`, a listing or a table of less than one row group asks nothing.
- Each kind has its own order, so a read that waits holds no computation back. The reads have one for each
  `acl_read_max_percent`: a group with a small share holds back none with a larger. The first of its kind always runs.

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

A half is too much (the owner), so the default is a quarter: the pool is the computations' first. Five reads at once
came close to the full speed of 8 in the runs of spec 246 (65 against 74 a minute, 4 GB, 4 threads); a node that
mostly serves reads raises it.

**Settings**, none of them a client's to change:

| setting | default | scope |
| --- | --- | --- |
| `acl_read_buffers_per_thread` | 100 MB; 0 = reads ask nothing | global, and a session's by its role's or group's script |
| `acl_read_free_percent` | 25 | the same |
| `acl_read_max_percent` | 25 | the same |

The owner: every one of them is set in a resource group's script as well, and the code holds nothing but the defaults
(`acl_memory_ask.hpp`). A statement carries its session's percentages into the line.

**A forgotten read** gives way at both doors as spec 246 has it for Flight, and is left out of the demand an autoscaler
reads: only reads that are taken, and those that wait, count.

**The autoscaler's number is a percentage** (`demand_percent`, in place of spec 246's `demand_bytes`): each statement
counts by what it takes of the room its kind has, a read of its session's share, a computation of `memory_limit`. Above
100 statements wait; one counts 100 at most, since alone it runs whatever it asks. Bytes said nothing once the reads'
room is a share that differs between groups.

The Flight door sees the plan in the hook that picks a result's collector: it runs on the submitting thread, before any
worker starts. The quack door has it in the driver's collector hook. Both waits of a quack statement - for its batches,
then for its memory - end at one deadline.

## What stays

- The wait is after planning, so a statement that waits already holds its transaction, and a refusal ends an open
  transaction, as any error does.
- The Flight door's writes and bulk loads take no place in the line.
- A statement that expands into several (a dynamic `PIVOT`) asks nothing at the Flight door.
- hugr-node locks the configuration and lets a session script set `operator_memory_limit` only: it has to allow the
  three settings too, in a change of its own.

## Measured

Linux, 4 threads, a wide parquet table (12 million rows a read), one run a row, 16-18 s. "Before" is spec 246 without a
role's limit; "after" the defaults of this spec, unless a share is named.

| | pool | before | after |
| --- | --- | --- | --- |
| 8 quack readers: ended / failed for memory | 2 GB | 8 / 42 | 31 / 0; a share of 50%: 31 / 3 |
| the same | 4 GB | 17 / 18 | 35 / 0 |
| 8 Flight readers: reads a minute / failed | 2 GB | 65 / 10 | 27 / 0; a share of 50%: 64 / 0 |
| the same | 4 GB | 74 / 0 | 64 / 0; a share of 50%: 71 / 0 |
| the same | 8 GB | 87 / 0 | 83 / 0 |
| 4 Flight readers and 4 sorts: reads, sorts | 2 GB | 12, 43 | 7, 54 |
| the same | 4 GB | 12, 49 | 8, 52 |
| 4 Flight readers and 3 joins of two such tables: reads, joins | 2 GB | 12, 33 | 7, 51 |

The computations gain what the reads give up. On a 2 GB pool the default runs one read at a time: a node of that size
that mostly serves Flight reads wants a larger share. Whether the joins spilled was not looked at.

## Open

- Narrow tables were not measured; `acl_read_buffers_per_thread` is what a wide one took, rounded up.
- The autoscaler of hugr-platform reads `demand_percent` in a change of its own.
- The TDS door (duckdb-tsql) needs to ask the line without blocking.

## Enforcement & security

What a statement may read is decided as before; the line decides only when it starts. A principal cannot lower what its
reads ask: the setting is not on the list of a client's own (spec 068), as `operator_memory_limit` is not.

## Tests

- `test/cpp/test_acl_memory_line.cpp`: the limit (its share, what is free, what was promised, each session's own
  percentages), the two kinds and their orders, the demand; what plans made from SQL ask; the settings.
- `test/cpp/test_acl_stream_budget.cpp`, through the quack door with a resource group's script: a computation waits for
  another's limit and a small statement does not; a read waits for the group's share, a computation runs beside it, a
  forgotten one gives way and says why.
- `test/e2e/flight/stream.sh`: the same at the Flight door.
- `test/sql/acl_client_settings.test`: a client's `SET` and `RESET` of the settings are refused.

## Documentation

`serving.md`: how the pool is divided, the numbers above, how to size a node by its readers, and when a role needs
`operator_memory_limit`.

## Alternatives

- **The role's limit as the promise** (spec 246): it holds the computations back, as measured.
- **A fixed share for reads** (a third): too little on an idle node, too much on a busy one.
- **One bound for everything** (85% of the pool): the reads could take what the computations need.
- **Tell the kinds by the SQL text**: a view hides what it does; the plan does not.
