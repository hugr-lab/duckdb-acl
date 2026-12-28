# Spec 256: a Flight read is made into Arrow by the query's own tasks

- **Status**: implemented
- **Date**: 2026-12-27
- **Author**: hugr-lab

## Summary

The workers that read the rows also turn them into Arrow, in batches of about 2 MB. Before, the one gRPC thread that writes a
stream converted it, one chunk of 2048 rows at a time.

## Problem

One client reading a wide result got 2.6 million rows a second over Flight and 9.4 over Quack from the same node. The profile: a
quarter of the server's CPU copied and converted chunks, on one thread a stream, and nearly as much went on waking threads for every
chunk.

## Design

duckdb's result stream has a format, and one of them is Arrow (`ArrowFormat`). `SubmitStream` submits a read with ours, made of it, so the
sink of the query's pipeline appends its rows to an Arrow batch; `AclResultReader` takes finished batches. What duckdb gives with that:
the rows' order, a bounded buffer that parks the workers when the client is slow, a close that waits for the tasks.

- **A batch is bounded by bytes** (`DoorArrowFormat`, duckdb's with its own end of a batch), as the appender counts them: a chunk's size
  is less than its rows' where a column is one value or a dictionary. `ArrowFormat` counts rows only, and a batch under construction is not in the
  buffer pool: 16,000 rows of 10 KB would be 160 MB for each worker. `acl_flight_batch_bytes` (2 MiB), session-scoped: a role's
  or a group's script may set it, a client may not.
- **A message stays under 3 MiB.** A batch ends with a whole chunk, so wide rows can exceed the bound; the reader sends such a
  batch in pieces (`NextPiece`). gRPC's own limit for a received message is 4 MiB, arrow-adbc's 16 MiB.
- `acl_max_result_rows` cuts the batch that crosses it, as before.
- A result that does not stream (a write's `RETURNING`, a retained one) is converted by the reader, as before.

A query that finds few rows sends them when a worker has a full batch or no more input: its first rows come later than
before when it runs long.

## Measured

A laptop (8 threads), 30 million rows of 8 columns, ADBC, no TLS; the server's CPU seconds a million rows:

| batch | rows a batch | one reader, M rows/s | CPU | four readers, M rows/s | CPU |
|---|---|---|---|---|---|
| before | 2048 | 15.4 | 0.10 | 44-49 | 0.13 |
| every chunk | 2048 | 15.0-15.5 | 0.11 | 39-46 | 0.13 |
| 1 MiB | 12,285 | 26 | 0.07 | 69-72 | 0.09 |
| **2 MiB** | 24,570 | 30 | 0.06 | 83-86 | 0.07 |
| 3 MB | 34,802 | 31 | 0.06 | 80-94 | 0.07 |

The size of the batch is what helps; conversion on the workers alone (the second row) changes nothing here. The first batch came
after 6-12 ms in every case. To come: the same on a node, with TLS.

## Arrow extensions

The workers convert with the same extension types as before (duckdb's registry, asked once a statement), so
`geoarrow.wkb`, `arrow.uuid`, `arrow.json`, `arrow.bool8` and `arrow.opaque` go out as they did: schemas and rows compared
with the build before, nested columns, `arrow_lossless_conversion`, views and large buffers included. Found while
checking: a `GEOMETRY` column with a coordinate system failed at the door (`ActiveTransaction called without active
transaction`), as duckdb looks the system up in the catalog to write the field's metadata and the door made the schema
outside a transaction. `SchemaFor` and `SchemasFor` make it inside one; `spatial` need not be loaded for a system duckdb
knows itself (`OGC:CRS84`).

**A read of no rows** (addendum, 2026-12-28). duckdb's result sink asks the format for a retained collection when a read
ends with no rows before the door opened its stream: no producer had to wait for the consumer's choice, so the result is
still undecided. The format refused that with an `InternalException`, which duckdb takes for a broken database: every
later statement of the instance failed until its restart. It gives `DefaultRetainedCollection` of its own now, which
stays empty there; the stream opens on the finished result and ends at once.

## Enforcement & security

Nothing is decided here: the statement is already rewritten when it is submitted.

## Testing

- `test/e2e/flight/stream.sh`: a read's batches hold more than one chunk, in order, and nothing is lost; rows of 10 KB go out in messages
  under 4 MiB; one value for all the rows ends a batch by what is written out; the node's `acl_flight_batch_bytes` is followed.
- ... and a column's Arrow extension (geoarrow with its coordinate system, uuid, json, bool8, opaque) is the same in
  GetTables, in the promised schema and in the stream; fails on the build before.
- `test/sql/acl_client_settings.test`: the setting is not a client's.
- ... and 3000 reads of no rows from 8 sessions answer their columns and no error, and the server reads on; the build
  before fails within some hundred of them.
- A digest of `test_all_types()` read over Flight is the same as before the change (58 columns).

## Alternatives considered

- Tasks and a queue of our own: duckdb's sink already does it, ordered and bounded.
- Several endpoints for one result: a client must read them in parallel; not needed for this gain.
