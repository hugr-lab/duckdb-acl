# Spec 248: a read counts for what it holds

- **Status**: implemented
- **Date**: 2026-12-26
- **Author**: the owner's request, the agent
- **Amends**: spec 247 (how the running reads are counted)

## Problem

A read asks `acl_read_buffers_per_thread` (100 MB) for each busy thread, and spec 247 counts that until the read ends.
The number came from a wide table; for others it is far too much. On a node of hugr-node v0.6.19 with a pool of 4.6 GiB
and 4 threads each read of TPC-H's `lineitem` asked 381 MiB, three of them had 160 to 270 MiB at work together, and a
fourth was refused with `node at capacity` after 25 s. Two minutes of a mixed load with 4 big readers, two runs each,
alternating:

| | reads ask nothing | spec 247's defaults |
| --- | --- | --- |
| big readers that reached the end | 4 of 4, both runs | 3 of 4, both runs |
| reads that a client cancels, failed | 0 of 385 | 52 of 197 |

The demand an autoscaler reads was wrong with it: 200% with 3% of the pool at work.

## Design

What a read asks matters while it starts: it holds little yet, and the next one must know what is coming. Afterwards the
pool itself says what is held.

- For `acl_read_warmup` seconds after its start a read counts for all it asked, as before.
- Then the reads that have warmed up count together for what is at work in the pool, at most for what they asked.

"At work" is the pool's used memory less the caches duckdb evicts by itself, as in spec 247. Who holds it is not told
apart: with big computations at work the reads count for all they asked, so the computations keep their place. The two
limits stay, with this count:

    ask <= acl_read_free_percent of free        (free = memory_limit - at work - what the starting reads asked)
    reads + ask <= acl_read_max_percent of memory_limit

A computation's `operator_memory_limit` counts as long as it runs: it may still grow to it.

**The demand** (`demand_percent`) follows: a read that has warmed up counts for the part of its ask it holds. The
average is settled whenever the load report or a gauge is read, since a warm-up ends without any call.

**The setting.** `acl_read_warmup`, 5 seconds by default, `0` = only what is at work counts. The node's by `SET GLOBAL`,
a role's or a resource group's by its session script, never a client's - as the other three. A read that is not warm by
then lets the next one in too early; a longer warm-up starts reads more slowly.

## Measured

Linux, 4 threads, 8 clients at once, one run a row, two rows of a pair side by side on one busy machine (so only rows of
a pair compare).

| | pool | spec 247: ended / failed | this spec: ended / failed |
| --- | --- | --- | --- |
| Flight reads of two narrow columns, 30 s each | 4 GB | 2 / 6 | 8 / 0, 0.37 GB of the pool in use at most |
| the same reads, taken at full speed | 2 GB | 32 / 0 | 34 / 0 |
| Flight reads of a wide parquet table | 2 GB | 16 / 0 | 16 / 0 |
| the same | 4 GB | 12 / 0 | 12 / 0 |
| 4 Flight reads of it and 4 sorts | 4 GB | 8 and 51 / 0 | 8 and 51 / 0 |

The warm-up is what keeps wide tables safe, on a pool of 2 GB: 8 quack readers of the wide table ended 26 reads with
5 seconds, and none failed; without a warm-up 5 ended and 13 failed with `Out of Memory`, and one of the 10 Flight reads
did.

Not measured: a source that takes longer than the warm-up to fill a read's buffers.

## Enforcement & security

As in spec 247: the line decides only when a statement starts, and a principal cannot change the setting.

## Tests

- `test/cpp/test_acl_memory_line.cpp`: the case above; a read counts for what is at work and never for more than it
  asked; reads that hold all they asked leave no more room than before; a computation's limit stays; the demand of a
  warm read; the setting, the node's and a session's.
- `test/sql/acl_client_settings.test`: a client's `SET` and `RESET` are refused.

## Alternatives

- **A smaller default ask**: it fails wide tables with `Out of Memory`, which spec 247 is for.
- **What each read holds**: duckdb counts the pool's memory by kind, not by statement.
- **Estimate a read's buffers from the table's column sizes**: not known for most sources.
