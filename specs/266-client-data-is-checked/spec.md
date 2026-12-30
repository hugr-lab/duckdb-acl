# Spec 266: client data is checked before it is used

- **Status**: implemented
- **Date**: 2026-12-30
- **Builds on**: 042 / 245 (a quack load), 049 / 173 / 188 (a Flight ingest), 047 (bound parameters), 077 (fetch window)

## Problem

duckdb reads the inside of a vector as its own writers left it: an ENUM's index, a dictionary's selection, a string's
UTF-8, a VARIANT's offsets are followed, not looked at. A door hands it vectors a client wrote, so the door is where
they have to be checked, and where what they take is counted.

The same goes for numbers in the protocol: a FETCH's index and ack, PREPARE's `inline_rows`.

## Design

**One rule**: what a client sent is read within its own bytes, is of the types the statement was prepared with, and
every value is a value of its type - before duckdb sees it. What it refuses is an error of the statement, never an
internal error.

**The quack load** (`acl_quack_load.cpp`). `AclQuackWireReader` (`acl_quack_wire.hpp`) is a duckdb `Deserializer` over
the received bytes: every read is bounded; a vector names its encoding once; nesting is at most 256; a dictionary is
no larger than its vector, a list no longer than the session's `operator_memory_limit` in rows; a nested type without
its parameters is refused. duckdb's own `Vector::Deserialize` runs on top of it, so there is no second decoder.
`AclQuackLoadReader::Next(context, types)` reads the envelope itself (rows, types, as many columns as types), into one
chunk of the statement's types that is used again for each, allocated by the session's `BufferAllocator`; then
`CheckVector` asks each vector: BOOLEAN, ENUM, DECIMAL, the TIMEs, text, BIT, BIGNUM, GEOMETRY, UNION tags, and a VARIANT
whole (indexes, one parent per value, at most 1000 levels). Types whose every bit pattern is a value are not looked at.
A chunk of no rows does not end the load.

**Flight** (`CheckClientBatch`, `acl_flight_catalog.cpp`), for a load and for parameters. Arrow's IPC reader checks a
message, not the arrays in it: each column is asked by `ValidateFull`, and what that does not know is asked here - the
bytes of duckdb's opaque types (`bit`, `bignum`, `time_tz`; the names are read from the field's metadata too, Arrow is
built without that type) and the times, which duckdb holds to `24:00:00` and Arrow does not. The refusal names the column
and no value: it goes to the audit.

**Text** is asked of a column at once, not of each string: the bytes are UTF-8 as one run and no string begins within a
character. By simdutf, which the build has for the TDS door; without that door by duckdb's own check. What a NULL covers
may be anything, so a run that is not UTF-8 is read again string by string.

**Memory**.

- Bound parameters are counted in the pool while they are received and for as long as the prepared statement keeps them
  (`BoundRows`), and refused past the session's `operator_memory_limit`. A value is counted before it is made: a
  dictionary's megabyte is one on the wire and one per row as values. The statement's handle is looked up before the
  parameters are read.
- A load by key numbers its rows. The client says how many a batch has, and rows of NULLs cost it nothing, so a batch is
  handed on in parts of 122,880 rows, their numbers in duckdb's memory.

**The protocol's numbers**: an ack counts no further than what was answered, an index does not wrap around
(`AclQuackDenseIndex`), `inline_rows` lowers `acl_quack_prepare_inline_rows` and never raises it. PREPARE's answer reads
a stream's types only once they are settled: they were copied while a worker could still write them.

## Cost

A load is a hot path. One thread, the reading of a sealed load's body (Apple M1, best of 40):

| 200,000 rows | before | after |
| --- | --- | --- |
| 8 BIGINT | 0.53 ms | 0.38 ms |
| lineitem-like | 1.65 ms | 1.80 ms |
| ASCII text | 0.85 ms | 1.03 ms |
| Cyrillic text | 0.88 ms | 2.84 ms |
| lists and structs | 5.60 ms | 2.91 ms |
| VARIANT | 7.69 ms | 10.21 ms |

A Flight load of 1,000,000 rows from the same machine (best of 8, two runs each):

| | before | after |
| --- | --- | --- |
| 8 BIGINT, 64 MB | 40 / 41 ms | 37 / 40 ms |
| lineitem-like, 66 MB | 57 / 59 ms | 59 / 55 ms |
| Cyrillic text, 105 MB | 58 / 61 ms | 58 / 59 ms |
| lists and structs, 41 MB | 41 / 41 ms | 40 / 40 ms |

With Arrow's check of each string the Cyrillic load took a fifth longer.

## Enforcement & security

- Fails closed: an encoding, a type or a value nobody wrote a rule for is refused.
- The limits are the session's: its memory limit and what was sent, no number of ours but the depths.

## Testing

- `test/cpp/test_acl_quack_load.cpp`: every type and encoding duckdb writes is read back as sent (dictionaries and
  shredded VARIANTs from a table's storage); one refusal per rule; changed bytes of twelve batches are read as other
  values or refused, and what is read is printed, copied and cast (`ACL_FUZZ_ROUNDS`).
- `test/cpp/test_acl_quack_fetch_window.cpp`: the ack and the index.
- `test/e2e/flight/checked.sh`: the same for Flight, loaded and bound; a bad second batch leaves nothing; a merge across
  batches of 700,000 rows; parameters against a 400 MB limit; the door serves on.

## Alternatives considered

- **A decoder of our own**: two readers of one format drift apart; duckdb's stays the only one.
- **Reading a batch ahead** to check it beside the load: a refused load would tell a slow client only at its next batch.
- **Casting everything to text and back**: a copy of every value.

## Follow-ups

- Spec 269: the memory of a message before its data is read.
- The check of a shredded VARIANT's lists notes a row per element, beside the pool, while it reads one vector.
- A MAP with a key twice, or a NULL key, is stored as sent.

## Addendum: what a request asks for it does not acknowledge

quack ends a streamed load with one FETCH for index 1 that carries ack 1. Once the ack was bounded by what was answered,
the server's second look at a batch not produced yet took that as an acknowledgement, and about one load in a hundred
failed with "names a batch the client already acknowledged". The plan counts an ack only below the index asked for
(`test_acl_quack_fetch_window.cpp`).
