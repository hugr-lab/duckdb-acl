---
paths:
  - "src/include/acl_pool_bytes.hpp"
  - "src/include/acl_pool_cache.hpp"
  - "src/include/acl_stream_pool.hpp"
  - "src/include/acl_stream_budget.hpp"
  - "src/acl_node_load.cpp"
  - "test/cpp/test_acl_pool_*.cpp"
  - "test/cpp/test_acl_stream_pool.cpp"
  - "test/cpp/test_acl_instance_*.cpp"
  - "test/sql/**/acl_node_load_memory.test"
  - "src/quack_embed/acl_quack_door.cpp"
  - "src/quack_embed/acl_embed_fetch_collector.cpp"
  - "src/flight/acl_flight_door.cpp"
  - "src/acl_audit.cpp"
---

# Memory: acl's bytes in duckdb's buffer pool and object cache

What acl holds is the pool's: the quack batches, a Flight ingest's batches, acl's caches as `ObjectCache` entries, the
registries and the events; no cache is the process's; the load report's memory.

**Spec 175 — the node's memory in the load report**: `acl_node_load()` adds `memory` (`used`, `working` = used less the
BASE_TABLE / EXTERNAL_FILE_CACHE tags - the cache duckdb drops -, `limit`, `temp_used` / `temp_limit` = GetUsedSwap /
GetMaxSwap, `critical`: past `acl_node_admit_memory` (0.95) of either limit the admit flags are false, report only) and
`sessions.idle_since` (unix s, null while a session is live: `sessions_quiet_since` at every `SessionClosed` and the
records' `last_used`); `platform.node_load` carries them.

**Spec 187 - the streams in duckdb's pool**: a quack batch's bytes are the buffer pool's (tag `EXTENSION`) - accounted
while built (`AclQuackPoolGrowth`), reserved before it is published (`AclQuackPoolAdmit`, `StreamPool` in
`acl_stream_pool.hpp`: `ReserveMemory`, or forced for its stream's head), given back when its memory goes
(`AclPooledPayload`); no room parks the producing task and squeezes the stream's fetch window to one batch;
`acl_node_stream_budget` is the streams' share (½, held to ¾ of the limit); spec 080's line admits a statement when
(producing + 1) × its promise ((threads + 1) × batch) fits; `streams` reports `admit_bytes`, `held_bytes`, `parked`,
`forced`.

**Spec 188 - a Flight ingest's batches**: `acl_flight_max_message_bytes` (GLOBAL, 64 MiB, 0 = none; read at serve) is
set on the gRPC builder by `builder_hook` (Arrow lifts it to -1 before the hook) - a bigger message is gRPC's
`RESOURCE_EXHAUSTED`; each exported batch is counted in the pool (`IngestPool`: `ReserveMemory`, else forced - it has
arrived, nothing waits: the arrow scan's lock freezes the load's own batches) until duckdb releases its array (the
release wrapped, `IngestPooledArray`); gauges `acl.ingest.held_bytes` / `.forced`; helpers `acl_pool_bytes.hpp`.

**Spec 189 - acl's caches in duckdb's object cache**: the resolved object / function policies (`acl_objects`,
`acl_functions`), a role set's callable functions (`acl_callable`), descriptions (`acl_description`) and parsed
templates (`acl_select_template` / `acl_expr_template`) are `ObjectCache` entries (`acl_pool_cache.hpp`:
`PoolCacheEntry` / `PoolCacheGet` / `PoolCachePut`, weights `TablePolicy::EstimatedBytes`, `TextBytes`, `ValueBytes`) -
weighed into the pool (`OBJECT_CACHE`), evicted by it; a key starts with the backend's `cache_epoch` (a new
`NewCacheEpoch` at every version adopted - the old entries are never read again; `CacheKey` / `Kept` / `Keep`, which
keeps nothing computed across a change); the count bounds of those caches gone, the small ones keep theirs. The load
report's `memory` adds `extension` / `object_cache` (`platform.node_load` `memory_extension` / `memory_object_cache`).

**Spec 190 - what the registries and the events keep, in the pool**: `PoolHeld` (`acl_pool_bytes.hpp`: holds DBConfig's
`shared_ptr<BufferPool>`, never the instance; `Add` counts without a refusal, `Reserve` through the instance, `Release`
from any thread, the rest given back when it goes) counts under `EXTENSION`, never evicted: `principal_texts` (64 MiB,
`PrincipalText::Bytes`) and `write_guards` (counted, forced; gauge `acl.registries.held_bytes`); the audit's queue and
both rings (`AuditEventBytes`, sizes only so a ring's copy weighs the same; `acl_audit_queue_bytes` /
`acl_audit_buffer_bytes` 64 MiB, `acl_lineage_buffer_bytes` 16 MiB; reserved in `Emit` - no room = dropped `where=pool`;
gauge `acl.audit.held_bytes`); the lineage worker's queue (a run = its statement text x 16 + 1 KiB, 64 MiB, reserved at
`Push`).

**Spec 191 - no cache is the process's**: two duckdb instances in one process share no cache of acl's - a stored
expression's verdict (`StoredExpressionsOk(db, …)` / `StoredListOk(db, …)`, `acl_expression_verdict`), the doors'
discovery documents (`DiscoverEndpointsCached`, `acl_door_discovery`, 300 s / 30 s) and the quack provider secret's
refresh chain (`RefreshChain`, never weighed, so never evicted; the device flow's alone, `KeepsChain`: a password /
client secret is granted every time, so the IdP judges it) are entries of the instance's `ObjectCache`. What stays
process-wide is code and ports: the registrations of linked modules (platform views / functions, management rules,
never-callable prefixes, admin scopes), the doors' registry by URI, the epoch counter (ids only).
