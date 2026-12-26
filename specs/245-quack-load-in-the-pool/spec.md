# Spec 245: a quack client's bulk load in the pool

- **Status**: implemented
- **Date**: 2026-12-26
- **Author**: the owner's request (make the load over quack count too), the agent
- **Amends**: spec 042 (the load over quack), spec 187 (the streams' budget), spec 244 (what it left)

## Problem

A client that loads rows over quack sends them in batches (`SEND_DATA`). quack decodes a batch when it arrives, and the
rows wait for the `INSERT` as vectors. That memory is the extension's own and glibc's, and the pool does not count it.
Measured on Linux with `memory_limit` 2 GB (1,907 MiB): 4 clients took the node to 2.5-2.7 GB and 8 clients to 4.2 GB,
with 2 to 3 GB of it outside the pool. The Flight door's ingest is counted since spec 188.

## Design

**A batch waits as it came.** The HTTP layer writes a request's body into the database's allocator (`AclQuackBody`, over
spec 244's `AclQuackBatchStream`). For `SEND_DATA` the rows are not decoded there: `AclQuackReadSendData` reads the
message's fields and leaves the encoded chunks in the body. quack's stream buffer is typed for chunks, so it carries one
chunk of one row - the encoded bytes and how many chunks they are - and that chunk holds the body.

**The scan decodes one chunk at a time** (`AclQuackLoadReader`), so a scan thread holds one decoded chunk of rows, and the
batch's memory goes once its last chunk was read.

**A batch without room waits.** Before a batch enters the stream buffer it takes its bytes from the pool under spec 187's
rules (`AclQuackLoadAdmit`): loads and reads share `acl_node_stream_budget`. The batch the `INSERT` reads next always gets
in, so a load cannot stop itself. The others keep their request open, and the client sends no further. The wait looks
every 5 ms, because nothing wakes it when the load fails.

`sync.py` patches the two places in quack's code and fails when quack changes the message or how a chunk is read.

## Measured

The same Linux build with and without the change, `memory_limit` 2 GB (1,907 MiB), 3 million rows a client:

| | before | after |
| --- | --- | --- |
| most memory, 4 clients (2 runs each) | 2,535 and 2,540 MiB | 1,507 and 1,864 MiB |
| most memory, 8 clients (1 run each) | 4,240 MiB | 2,750 MiB |
| most outside the pool, 4 clients | 1,957 and 1,983 MiB | 443 and 443 MiB |
| time of a load, 4 clients | 3 and 5 s | 4 and 4 s |
| time of a load, 8 clients | 4-5 s | 7-9 s |

8 loads together take longer now: they wait for room. A first version counted the batches and did not wait: all 8 loads
failed with `Out of Memory`.

## What stays

- **What is outside the pool after a load is mostly freed memory**, not rows: duckdb's allocator held 649 MiB with 13 in
  use after a run of the first version, glibc 123 with 22 in use. duckdb returns its own when it needs the room. With
  `DUCKDB_JE_MALLOC_CONF=background_thread:true,dirty_decay_ms:100` and `MALLOC_ARENA_MAX=2` the most outside the pool
  was 261 MiB instead of 435, and 142 instead of 497 after the load. That is the node image's to set.
- **8 loads still pass the limit**, by 0.8 GB in the pool's count and beside it. A body whose request waits is in memory
  and not counted yet; the rest was not taken apart.

## Enforcement & security

- What a load may write is decided in its statement, before any row, as before.
- **The types of a batch are checked now.** The scan hands a chunk on by reference, and the types in it are the client's
  own word. A batch whose layout is not the one the statement was prepared with is refused. quack does not check it.
- A batch that does not decode fails the load's statement, no longer the one request.

## Tests

- `test/cpp/test_acl_quack_embed.cpp`: during a load the pool counts what waits and has it back after; every row lands,
  strings, lists and NULLs included. With a budget of one byte the batches wait and the load still goes through.
- `test/cpp/test_acl_quack_load.cpp`: other types (nested too) and a batch shorter than it announces are refused.
- `test/sql/integration/acl_quack_ingest*.test`: the load under the policy, unchanged.

## Alternatives

- **Decode on arrival into memory of the pool.** duckdb's `DataChunk::Deserialize` takes the default allocator and `new`;
  it cannot be given another.
- **Count without waiting**, as the Flight ingest does (spec 188). There one batch per load waits; here a buffer of up to
  256 MiB per load does, and 8 of them left the inserts no room.
