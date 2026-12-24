# Spec 236: a listing's memory is the pool's, and the node says what its container holds

- **Status**: implemented
- **Date**: 2026-12-24
- **Author**: Claude, from the load run on Azure (hugr-node v0.6.15, a catalog of 20,000 objects)
- **Amends**: spec 119 (the physical readers), spec 175 (memory in the load report)

## Summary

The readers of the sources' physical facts keep their rows in duckdb's buffer pool, and only the columns the listing
asks for. The load report also counts the container's memory, so a node about to be ended by the kernel admits nobody.

## Problem

A quack client loads the catalog's tables and views as it attaches. On a catalog of 14,000 tables and 4,000 views over
350,000 physical columns, one attach raised a node's memory from 0.5 GB to 3.7 GB for some ten seconds. In a trial load
four clients attached at once beside other listings, and a node of 10 GB stopped answering: its memory was full, and it
never recovered.

1. **The rows were outside the pool.** `acl_physical_columns` built every row of sixteen columns as `Value`s in vectors.
   The listing of tables needs a few of them. `memory_limit` did not count these bytes and nothing could spill them.
2. **The node did not know.** It reported 4.6 % of its memory used while its container held 10.2 GB of 10. The report
   reads duckdb's buffer manager only, so `acl_node_admit_memory` never came into play and the front kept seating
   clients there.

## Design

- **The readers** (`acl_physical_tables`, `_columns`, `_schemas`, `_unread`) take a projection and append their rows to a
  `ColumnDataCollection` of the buffer manager (`PhysicalState`, `acl_platform_sources.cpp`). One key's rows - a schema's,
  an object's - are held as `Value`s until the key is read whole: a source that fails midway still leaves none of them.
- **The container's memory** (`ReadContainerMemory`, `acl_node_load.cpp`): cgroup v2's `memory.max` and `anon` of
  `memory.stat`, else v1's `memory.limit_in_bytes` and `total_rss`. The page cache is left out - the kernel takes it back.
  The report gives `memory.container_used` / `container_limit` (`null` outside a container or with no limit), and
  `platform.node_load` the same as `memory_container_used` / `memory_container_limit`. The node is critical past
  the container's limit less a reserve too (`acl_node_memory_reserve`, 15 % of it), the cache duckdb drops by itself left
  out as for the pool. The reserve is there because the kernel ends the node at the limit with every session on it, and
  allocations outside the pool come in steps: 1.5 GB of a node of 10 GB. `memory.container_reserve` reports it in bytes.
  `acl_node_admit_memory = 0` turns this check off with the others.

Measured on a copy of that catalog (14,000 tables of 25 columns, 1,000 views; 580 MiB with the sources open):

| statement | before | after |
| --- | --- | --- |
| `duckdb_tables()` with `sql` | 1826 MiB | 966 MiB |
| what an attach loads (tables and views) | 2776 MiB | 1055 MiB |
| `information_schema.columns` | 1727 MiB | 882 MiB |
| four attaches' loads at once | 9194 MiB | 2266 MiB |

The times did not change.

## Enforcement & security

No decision changes: the same rows, the same keys, the same failures marked. The two numbers are the node's own and go
where the load report goes - the operator and `observe`.

## Testing

- `test/sql/acl_listing_memory.test`: the readers' columns in any order and none; the names of 100,000 columns under a
  limit of 12 MB are refused without a temp directory and answered with one. Before the change they were answered beside
  the limit.
- `test/cpp/test_acl_container_memory.cpp`: the cgroup files of both versions, no limit, no files.
- `acl_node_load_memory.test`, `platform_views.test`: the report's and the view's fields.

## Alternatives considered

- **A limit on quack clients.** There is one (16 a node, `acl_quack_server_max_connections / acl_quack_client_depth`).
  A client costs memory while it attaches, not while it is attached: a limit low enough for the attach would refuse
  clients the node holds easily.
- **A line for heavy listings** - N at a time, the rest wait. Four at once now take 1.7 GB, counted and spillable. A line
  needs a slot held across a stream its client may stop reading. Not built; the load run on this version decides.

## Follow-ups

- A listing under load: an attach that takes 10 s on an idle node took 112 s on one whose CPU was full.
