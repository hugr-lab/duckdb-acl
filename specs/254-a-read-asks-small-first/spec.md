# Spec 254: a read asks little first, and the line spoils nothing

- **Status**: draft (implemented; `auto` to be measured on other nodes)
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

**2. A read takes the threads there is memory for** (implemented). What a read holds goes with the threads that scan for it. So
it asks `acl_read_buffers_per_thread` for ONE thread and starts when that fits the free memory and the reads' limit
(`acl_read_max_percent`). Then it is given its threads, once:

- all its scan can keep busy, when no other read and no computation is in the line;
- beside a computation, as many as the reads' limit and the free memory hold;
- beside other reads, as many as `acl_read_free_percent` of what is left holds, so that the next ones start too;
- one at least.

`LimitReadThreads` puts an operator on the plan's root that passes the rows on and tells duckdb the number (`GlobalOperatorState::
MaxThreads`): the same at all three doors, whatever collects the result. A TDS request beside a running one of its session (MARS)
does not wait (spec 250), and gets its threads by the same rule. It binds the pipeline that feeds the client, not a
join's build side. The rest of spec 248 stays: a read counts for its threads' ask while it warms up, then for what is held.

`acl_read_free_percent` changes its meaning: it was the part of the free memory a read had to fit to start.

The number is fixed at the start: duckdb gives a running pipeline no more threads. A long read begun on a busy node keeps
its few, also when the node is idle later.

Measured on Linux, 4 cores, the wide parquet table of spec 247, spec 248's build and this one side by side, 24 s, one run each;
"small" is a query of one key each 200 ms beside the load:

| load, over Flight | pool | | spec 248 | this |
| --- | --- | --- | --- | --- |
| 8 readers | 4 GB | reads done / rows | 20 / 246 M | 32 / 416 M |
| | | small: answers, p95 | 4, 9.1 s | 57, 0.21 s |
| 8 readers | 2 GB | reads done / rows | 12 / 149 M | 27 / 363 M |
| | | small: answers, p95 | 3, 15.4 s | 7, 3.7 s |
| 4 readers, 4 sorts, a limit of 512 MB | 4 GB | reads / sorts done | 7 / 71 | 10 / 59 |
| | | small: answers, p95 | 4, 7.7 s | 54, 0.38 s |
| 8 readers over quack, 16 s | 2 GB | reads done | 29 | 30 |

Nothing failed in any of them. The sorts give up a sixth to the reads. On 2 GB a small query still waits: 5 threads are
all the reads have there.

**3. `auto` for the operators' limit, off by default** (implemented). `acl_operator_memory_limit`: empty = off, a size, or `auto` =
the pool divided by the node's threads. A door's session gets it as its `operator_memory_limit` when it opens, after its
scripts; one a script set outright stays. The setting is the node's (`SET GLOBAL`) or a role's or a group's (its script).
The part comes from one measurement so far: 768 MB of 6 GB with 8 threads, where 64 users with heavy statements finished in 234 s
over our Flight door; without the limit no server finished them well. On other nodes it is still to be measured.

**4. The streams' line does not look at the pool** (implemented). It asked the pool for the new stream's promise, so a statement was
refused when computations held the pool and the streams nothing. Now it holds back for the streams' budget only. The rest is
covered: what the statement's own reading and computing needs is the memory line's; a batch with no room in the pool waits, and the
one its client takes next is counted without asking. So a full pool is passed by a batch a stream at most, for streams that
fit their budget.

## Enforcement & security

The line decides only when a statement starts and with how many threads. None of the settings is a client's.

## Tests

- `test/cpp/test_acl_stream_budget.cpp`: a statement cancelled in the line and one refused leave the connection able to wait again.
- `test/cpp/test_acl_memory_line.cpp`: a read alone gets all its threads, others fewer and one at least, within the reads'
  share; beside computations; a plan run with 1, 2 and 4 threads gives the same rows in the same order, a second time too.
- `test/cpp/test_acl_session_scripts.cpp`, `test/e2e/flight/stream.sh`, `test/e2e/tds/memory.sh`: the operators' limit - off, the node's, a group's over it, one set
  outright; `test/sql/acl_client_settings.test`: not a client's to set.
- `test/cpp/test_acl_stream_budget.cpp`: a statement is served beside an open stream while the pool is full (refused before).
- `test/e2e/tds/memory.sh`: a MARS request beside a read of four threads runs with one.
- To come: the first table again on a node of that size, with and without the operators' limit.

## Alternatives

- **A smaller default**: right for the loads above, `Out of Memory` for wide tables on a small pool.
- **Fewer threads for a read by the number of readers alone**: it says nothing of the memory.
- **Ask more while running and pause when refused**: a paused read keeps what it holds, and two of them can wait for each other.
