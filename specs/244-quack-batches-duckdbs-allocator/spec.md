# Spec 244: a quack stream's batches in the database's allocator

- **Status**: implemented
- **Date**: 2026-12-26
- **Author**: the agent, for the owner's question why a node takes more memory than `memory_limit` with quack clients
- **Amends**: spec 187 (whose bytes the pool counts), spec 077 (the fetch window)

## Problem

Measured on Linux with hugr-node v0.6.18, `memory_limit` 2 GB, 8 quack clients reading a large Parquet table:

- the node's own memory reached 2,395 MiB, over the limit;
- after every client had left it still held 2,184 MiB, while `duckdb_memory()` said 14 MiB.

Two causes and a third defect found on the way.

**The batches were counted in the pool but not allocated there.** Spec 187 asks `ReserveMemory` for a batch's bytes.
That call only adds to a counter. The memory came from quack's writer, which takes `Allocator::DefaultAllocator()`. A
loadable extension carries its own copy of duckdb's code, so on Linux that is a second jemalloc inside the extension.

**Nobody returned the freed pages.** When a batch was freed, the pool's count went down and duckdb used the room again.
The pages stayed with the extension's jemalloc: 75 MB allocated, 1,352 MB resident. duckdb guards itself against this:
its `BlockAllocator` counts what is freed through it, and returns the freed pages to the system once they and the used
memory would pass the limit. It cannot see what is freed elsewhere, and it flushes only its own jemalloc.

Spec 187 was measured on macOS, where duckdb has no jemalloc, so none of this showed.

**A read hung when its statement failed half way.** A FETCH above the window (spec 077) waits for the batches below it.
When the statement failed, the batch they waited for never came, and that wait did not look at the stream's error. The
client waits for all its FETCHes before it reports, so it hung until its own timeout. 32 handler threads were seen in
that wait with nothing running on the node.

## Design

**The memory of a batch** (`acl_quack_batch.hpp` / `.cpp`):

- `AclQuackPayloadWriter` is quack's `QuackChunkPayloadWriter` over an `AclQuackBatchStream`, a `MemoryStream` whose
  allocator calls the instance's `BlockAllocator`. The generated fetch collector and the driver's own answers use it
  (`sync.py`).
- **It allocates and never asks.** Whether a batch fits, who waits and who is let in as a stream's head stay spec 187's.
  duckdb's ready-made `BufferAllocator` was not taken: it throws when there is no room, and the query would fail where
  the producer now waits.
- The stream holds the instance until its memory is freed. The pool's count goes down after that, not before
  (`AclQuackBatchKeeper`, a base class ahead of `MemoryStream`).
- `sync.py` fails when quack changes the writer that is repeated here.

**The wait.** An index that would be answered by an empty batch first looks at the stream's error, and answers it.

## Measured

The same Linux build of acl with and without this spec, `memory_limit` 2 GB (1,907 MiB), 4 then 8 clients reading
12 million rows each. One run of each, side by side:

| | before | after |
| --- | --- | --- |
| most memory, 4 clients | 2,311 MiB | 1,911 MiB |
| most memory, 8 clients | 2,815 MiB | 2,258 MiB |
| held once all had left | 1,968 MiB | 1,186 MiB |
| clients still waiting at 25 s, of 12 | 3 | 0 |

What is held after the clients leave is within the limit: duckdb returns it when it needs the room.

## What stays

- **The peak is still over the limit**, by 350 MiB at 8 clients: 170 to 290 MiB of it were glibc's
  arenas, of which at most 69 MiB were in use at once. The door ran about 320 threads then, and packing a vector takes
  a 64 KiB buffer from `malloc` for a moment.
- **A client's bulk load** is decoded into the extension's own allocator, uncounted, as before: spec 245.
- **Reads fail with `Out of Memory` when the pool is small for them**, before and after. With 2 GB, four reads held about
  1.2 GB of Parquet blocks they were using and the streams 0.7 GB. The streams' share is half the pool by default, and a
  batch being built is never refused. That is a question of the shares, for a spec of its own.

## Enforcement & security

None: what a client may read is decided before its stream starts.

## Tests

`test/cpp/test_acl_quack_embed.cpp`, each failing without its fix:

- after a read of 192 MB the instance's `BlockAllocator` has counted the freed batches;
- a read whose statement fails half way ends with that error at once (without the fix it did not end within the test's
  limit).

## Alternatives

- **`DUCKDB_JE_MALLOC_CONF=background_thread:true,dirty_decay_ms:100` in the node's image.** It returns the freed pages of
  both allocators within a fraction of a second and needs no code. It is the image's to set (hugr-node), and helps
  whatever else frees outside the pool.
- **`SET allocator_background_threads`.** It reaches duckdb's own jemalloc only: 1.1 to 1.6 GB were still held.
- **`MALLOC_ARENA_MAX`.** No difference: the memory is not glibc's.
