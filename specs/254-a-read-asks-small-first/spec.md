# Spec 254: a read asks little first, and the line spoils nothing

- **Status**: draft (part 1 implemented; parts 2-4 await the owner)
- **Date**: 2026-12-27
- **Author**: the owner's request, the agent
- **Amends**: spec 247 (what a read asks), spec 248 (how it is counted), spec 080 (the streams' line)

## Problem

Measured on hugr-node v0.6.20: 8 cores, a pool of 7 GB in a container of 10, clients on another machine, 12 clients over the
Flight door for 40 s with a table of 60 million rows, and a query of one key each 200 ms beside them. One run each.

| the 12 clients | | the defaults, `operator_memory_limit` 512 MB | 4 MB a thread, no limit | no line |
| --- | --- | --- | --- | --- |
| read the table | small query p95 | 10.6 s | 0.39 s | 0.39 s |
| leave after 1 million rows | small query p95 | 2.8 s | 0.36 s | 0.36 s |
| 6 read, 6 sort it | small query p50 / answers | 20 s / 1 | 1.1 s / 36 | 1.1 s / 36 |
| | rows read | 53 M | 127 M | 127 M |
| | refused | 6 | 0 | 0 |

- **A read asks 100 MB for every thread of the node**, 763 MB here, a query of one key as well: its plan is a scan of a big
  table. A quarter of the free memory is soon less than that, so it waits behind sorts and other reads.
- **Asking little is not enough by itself**: on a pool of 2 GB 8 quack readers of a wide table failed with `Out of Memory` when
  nothing held them back (spec 248).
- **A cancel spoiled the connection.** With 64 clients of heavy statements over quack, 16 were refused and 283 more answered
  `Interrupted!`: the clients cancel a refused statement when it is over, the flag stays on the server's connection, and a statement
  that has to wait leaves the line at once. Only a query's start clears the flag, and that comes after the wait.
- **An answer is refused because computations fill the pool**: those 16 were told `no room for another stream` while the
  streams held nothing.
- **Without `operator_memory_limit` all computations start at once.** With 64 heavy clients on a pool of 6 GB no server finished well
  without it; ours with 768 MB did (234 s, no error), as the line reads it.

## Design

**1. A cancel ends with its statement** (implemented). A quack statement clears the flag before it waits, and sees a cancel of its
own by its stream, which a cancel fails before it interrupts. The Flight door waits inside the query, after duckdb cleared the flag.

**2. A read takes the threads there is memory for.** What a read holds goes with the threads that scan for it. So it asks
`acl_read_buffers_per_thread` for ONE thread, starts when that fits, and takes as many more threads at its start as the reads' limit
allows. The result's collector tells duckdb the number (`GlobalSinkState::MaxThreads`). An idle node gives all of them, as today; a busy one
starts more reads with fewer threads each. Nothing that runs is ever stopped. The number is fixed at the start: a long read begun
on a busy node keeps its few threads. To measure: how much that costs, and whether a second is needed as the least.

**3. `auto` for the operators' limit, off by default.** A setting of ours (name to decide): empty = off, a size, or `auto` - a part of
the pool by the node's threads. It sets the session's `operator_memory_limit`, which stays duckdb's own; one set outright wins. For the
script of a group whose roles run few heavy statements. The part: from measurements on other pools and cores (an eighth
of 6 GB was good with 8).

**4. The streams' line does not refuse for the computations' memory.** To design: a statement waits for the streams' budget only, and
its first batch for the pool when it is ready.

## Enforcement & security

The line decides only when a statement starts and with how many threads. None of the settings is a client's.

## Tests

- `test/cpp/test_acl_stream_budget.cpp`: a statement cancelled in the line and one refused leave the connection able to wait again.
- To come: the ask of one thread and the threads given; 8 readers of a wide table on 2 GB without a failure; the table above again,
  with and without the operators' limit.

## Alternatives

- **A smaller default**: right for the loads above, `Out of Memory` for wide tables on a small pool.
- **Ask more while running and pause when refused**: a paused read keeps what it holds, and two of them can wait for each other.
