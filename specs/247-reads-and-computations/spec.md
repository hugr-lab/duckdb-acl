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

**Two kinds, told apart by the plan, at both doors.** A statement is a *read* when its rows come from a scan as the client
takes them: from the plan's root down to a table's scan there is no operator that takes its whole input first. A sort, an
aggregation, a window or a top-N there makes it a *computation*: its scans are over before the first row goes out. The
probe side of a hash join streams, so a join over a big table is a read of it.

**A computation never waits in the line.** A statement without a table's scan (`SELECT 1`, a listing) does not either.

**A read is promised what a scan holds**: a number of bytes a thread, times the node's threads. To start with, 100 MB a
thread at the Flight door and 200 MB at the quack door, whose batches come on top. A setting changes it, since it grows
with the width of the tables.

**All clients' reads together stay within a share of the pool**, a setting; a third to start with. Computations have the
rest, and all of it when nothing is read. A read alone always runs.

**`operator_memory_limit` leaves the line.** It goes back to what it was: the bound of one session's computation, set by
an administrator where one heavy query should spill earlier. No default is needed.

**A forgotten read** gives way at both doors as spec 246 has it for Flight, and is left out of the demand an autoscaler
reads: only reads that are taken, and those that wait, count.

On a node with an 8 GB pool and 4 threads that is 3 quack or 6 Flight reads at once; the next ones wait.

## Open

- Where the Flight door sees the plan before it submits. The quack door has it in its fetch collector.
- The third, and the bytes a thread for quack: to be measured, with narrow and wide tables and a heavy join that spills.
- The TDS door (duckdb-tsql) needs to ask the line without blocking.

## Enforcement & security

What a statement may read is decided as before; the line decides only when it starts.

## Tests

- The kind of a statement: a scan, a filter, a join's probe side, a sort, an aggregate, a top-N, a union, no table.
- At both doors: a computation runs while the reads fill their share; a read waits; a forgotten one gives way.

## Documentation

`serving.md`: how the pool is divided, the numbers above, how to size a node by its readers, and when a role needs
`operator_memory_limit`.

## Alternatives

- **The role's limit as the promise** (spec 246): it holds the computations back, as measured.
- **One bound for everything** (85% of the pool): the reads could take what the computations need.
- **Tell the kinds by the SQL text**: a view hides what it does; the plan does not.
