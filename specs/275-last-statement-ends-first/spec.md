# Spec 275: a node short of memory ends the statement that started last

- **Status**: implemented
- **Date**: 2026-12-31
- **Author**: hugr-lab

## Summary

When freeing the pool is not enough, a node short of memory ends statements one by one (spec 259). It now takes the one
that started last, then the one before it, and it counts every statement of a principal.

## Problem

Spec 259 ended the statement that had asked the line for memory for most. The ask is an estimate of what a plan takes
from the pool. What a statement holds beside the pool - long values made inside an expression, a library of an
extension - is in no ask, and nobody can say whose it is: duckdb counts no memory per connection beside the pool
(duckdb/duckdb#31101). A statement that had asked nothing was not among those the guard could end at all, and neither was
a write over Flight.

## Design

- **Order.** The last to start, then the one before it; writes when nothing else is left. The node had room until it
  started, more often than not, and it loses the least work. Nothing is guessed about who holds the memory. If an older
  statement is the one that grows, its turn comes.
- **Not in its first moment.** A statement that started after the guard's previous look (ten a second) is not ended yet.
  Most of those are over by the next look, and ending them would free nothing.
- **Who counts.** Every statement of a principal, on a door's connection and on a gateway's. The connection's own state
  knows when one starts and ends (`AclProfileState::QueryBegin` / `QueryEnd`), so the guard's list is filled there, and
  its `QueryEnd` puts the text into the error: `Out of Memory Error: the node is short of memory ...`. A door whose
  collector hook is set counts the statement from there instead, once it has left the line for memory: one that waits
  holds nothing, and the door has its own way to end a stream.
- **Who does not.** The operator's own statements on a connection nobody bound, and what acl and the node run for
  themselves. Over TDS, commands without a request of their own (SET, COMMIT) neither.
- **A write is what is not known to be a read**: a gateway's prepared statement executed after other work on its
  connection has no decision at hand, and goes with the writes, last.
- **The line for memory** is as it was: a statement that asks nothing does not wait, and is not judged as a result
  nobody takes (`MemoryPlace::InLine`).

## Enforcement & security

No right changes. A statement that is ended had started, so it was decided; its client hears that the node is short of
memory and nothing about anyone else's statement.

## Testing

- `test/cpp/test_acl_memory_guard.cpp`: the order, a write last, a new statement not before the second look, each once.
- `test/cpp/test_acl_running_statements.cpp`: a statement that asked for nothing is ended on a bound connection and
  behind a prefix, its client reads why, also in the middle of a result it reads, the connection goes on, an ordinary interrupt keeps its own text, and the
  operator's statement is left alone.
- `test/e2e/memory/run.sh`: a container of 2 GiB under both doors (Linux).

## Alternatives considered

- **The one that grows.** duckdb has no counter per connection beside the pool, and attributing the growth to whose
  tasks run at that moment is a guess.
- **The first to start.** Often a long report or a load: it loses the most work, for memory another one took.
- **The one that asked for most** (spec 259): right when the pool is the trouble, and says nothing when it is not.
