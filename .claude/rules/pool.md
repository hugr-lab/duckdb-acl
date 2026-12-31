---
paths:
  - "src/include/acl_pool_bytes.hpp"
  - "src/include/acl_pool_cache.hpp"
  - "src/include/acl_policy_chunks.hpp"
  - "src/acl_policy_chunks.cpp"
  - "test/sql/acl_policy_chunks.test"
  - "test/sql/acl_policy_chunks_driver.test"
  - "src/include/acl_stream_pool.hpp"
  - "src/include/acl_stream_budget.hpp"
  - "src/acl_node_load.cpp"
  - "test/cpp/test_acl_pool_*.cpp"
  - "test/cpp/test_acl_stream_pool.cpp"
  - "test/cpp/test_acl_instance_*.cpp"
  - "test/sql/**/acl_node_load_memory.test"
  - "src/quack_embed/acl_quack_door.cpp"
  - "src/quack_embed/acl_quack_batch.cpp"
  - "src/quack_embed/include/acl_quack_batch.hpp"
  - "src/quack_embed/acl_embed_fetch_collector.cpp"
  - "src/flight/acl_flight_door.cpp"
  - "src/acl_audit.cpp"
---

# Memory: acl's bytes in duckdb's buffer pool and object cache

What acl holds is the pool's: the quack batches, a Flight ingest's batches, the parsed templates as `ObjectCache` entries, the rights held by
acl's own registry (spec 249), the registries and the events; no cache is the process's; the load report's memory.

**Spec 175 — the node's memory in the load report**: `acl_node_load()` adds `memory` (`used`, `working` = used less the
BASE_TABLE / EXTERNAL_FILE_CACHE tags - the cache duckdb drops -, `limit`, `temp_used` / `temp_limit` = GetUsedSwap /
GetMaxSwap, `critical`: past `acl_node_admit_memory` (0.95) of either limit the admit flags are false, report only) and
`sessions.idle_since` (unix s, null while a session is live: `sessions_quiet_since` at every `SessionClosed` and the
records' `last_used`); `platform.node_load` carries them.

**Spec 236 - a listing's memory and the container's**: `acl_physical_tables / _columns / _schemas / _unread` take a
projection and keep their rows in a `ColumnDataCollection` of the buffer manager (`PhysicalState`,
`acl_platform_sources.cpp`; one key's rows as `Value`s until it is read whole - a failing source leaves none). The load
report adds `memory.container_used` / `container_limit` (`ReadContainerMemory`: cgroup v2 `anon` / `memory.max`, else v1;
null with none), `container_reserve` = `acl_node_memory_reserve`, 0.15, of it: critical past the rest,
less duckdb's cache. Tests: `acl_listing_memory.test`,
`test/cpp/test_acl_container_memory.cpp`. **Spec 258**: beside it `cpu.wait_percent` (`ReadContainerCpuWait`: `some avg60`
of cgroup v2's `cpu.pressure`, null without), `platform.node_load.cpu_wait_percent`, gauge
`acl.container.cpu_wait_percent` - what the platform's scaler grows a group by; admits nothing by itself.

**Spec 259 - a node short of memory**: in a container with a limit a thread (`MemoryGuardThread`, `acl_memory_guard.cpp`;
`PolicyStore::memory_guard`, null elsewhere, stopped by `~PolicyStoreHandle`) looks ten times a second; the arithmetic is
`MemoryGuard` (`acl_memory_guard.hpp`, header-only). The pool's limit goes down to what fits beside the rest, >= 256 MiB a
step, >= a quarter of the operator's (`options.maximum_memory`, which `BufferManager::SetMemoryLimit` does not touch), back
after 10 s of room. Past limit - reserve: `node_memory.closed` (`SessionOpenBody` refuses `at_capacity`; not `replacing`,
not `MayOperateNode`). Past it, and as long as the limit is lowered, the same limit is set again each 5 s, which makes
duckdb's allocator return freed pages: an idle one returns none, and they would count as beside the pool. Past
limit - reserve / 2: `MemoryPlaces::EndOne` (spec 275) - the statement that started last, then the one before it, writes
last; one that started after the guard's previous look (`Look()`) not yet. Every principal's statement counts, whatever it
asked the line: from `AclProfileState::QueryBegin` to its `QueryEnd`, which gives its client the text; where a door's
collector hook is set, from `MemoryPlace::EndBy` instead (after the line, with the door's own way to end it - a place that
asked nothing has `InLine()` false and is no result to forget). `end` runs under the registry's lock, so it must neither
wait nor drop the place. Judged by the container:
< a quarter of what the pool gave back = the limit goes no lower before the line; past it (another may have grown) it does,
and after two statements ended for nothing the next end one each 3 s (`stuck`). `acl_node_admit_memory` = 0 is off.
Load report: `memory.limit_set`, `memory.stuck`; gauges `acl.memory.gave_way`, `.statements_ended`. Tests:
`test/cpp/test_acl_memory_guard.cpp`, `test_acl_running_statements.cpp`, `test/e2e/memory/run.sh` (a container of 2 GiB;
`ACL_MEMORY_CONTROL=1` without it),
`idle.sh` (the limit comes back on a node that does nothing).

**Spec 187 - the streams in duckdb's pool**: a quack batch's bytes are the buffer pool's (tag `EXTENSION`) - accounted
while built (`AclQuackPoolGrowth`), reserved before it is published (`AclQuackPoolAdmit`, `StreamPool` in
`acl_stream_pool.hpp`: `ReserveMemory`, or forced for its stream's head), given back when its memory goes
(`AclPooledBatch`); no room parks the producing task and squeezes the stream's fetch window to one batch;
`acl_node_stream_budget` is the streams' share (½, held to ¾ of the limit); spec 080's line admits a statement when
(producing + 1) × its promise ((threads + 1) × batch) fits; `streams` reports `admit_bytes`, `held_bytes`, `parked`,
`forced`.

**Specs 247, 248, 254 - the line for memory**: the plan tells what a statement asks (`MemoryAskOf`, `acl_memory_ask.cpp`): a
READ (a scan streaming to the client: from the root to it no operator that takes its whole input first; a join's probe
side streams) asks `acl_read_buffers_per_thread` a thread it can keep busy (a row group each, less than one = nothing);
a plan that sorts, joins or aggregates asks the session's `operator_memory_limit`, nothing without one. Both doors wait
in `PolicyStore::memory_line` (`MemoryLine`, header-only; `MemoryPlace`, `acl_stream_place.hpp`), asked in the result
collector's hook, after planning and before a worker starts; the TDS door too (spec 250), whose MARS requests `Join`: no
wait, the same threads. A read starts when ONE thread's ask fits what is free (the
limit less what is at work, `EvictableMemory` left out, and what the starting reads asked) and all reads <=
`acl_read_max_percent` of the limit; its threads are fixed then (`ThreadsLocked`: all when nothing else runs, else
`acl_read_free_percent` of what is left for reads, one at least) and `LimitReadThreads` puts `PhysicalThreadLimit` on the
plan's root, before the collector is made - a prepared statement's plan is run again, so the known one is reset; a running read counts for its threads' ask during `acl_read_warmup` (5 s), then the warm
ones together for what is at work, at most their asks (`CountLocked`; so `Now` takes the room); a computation: the
promises together fit the limit; the first of its kind always runs. Each kind has its own order, the reads one for each
`acl_read_max_percent`. **Spec 254**: `acl_operator_memory_limit` ('' = off, the default; `auto` = pool / threads; a size) sets
the session's `operator_memory_limit` as it opens, after its scripts (`ApplyOperatorLimit` in `RunSessionScripts`, every door; a
session of no script too: `NodeHasOperatorLimit`), unless one is set outright. The settings are session-scoped: the node's by SET GLOBAL, a role's or a group's by its
session script, never a client's; their defaults are constants in `acl_memory_ask.hpp`, nowhere else. `promised_bytes`,
`reading`, `demand_percent` (taken and asked, of the room the kind has: above 100 statements wait; averaged over 30 s -
the autoscaler's number; a forgotten result is none) in `streams`, `platform.node_streams`, gauges. `StreamBudget` is
the quack batches' line alone. A refusal leaves the client's open transaction alive (spec 253): duckdb
ends it at any error by default, so `MemoryRefusalScope::Refuse` changes the connection's invalidation policy for that
one error. Tests: `test_acl_memory_line.cpp`, `test_acl_stream_budget.cpp`, `test_acl_stream_pool.cpp`,
`test/e2e/flight/stream.sh`.

**Spec 246 - one allocator**: at load `OneAllocator` (`acl_extension.cpp`) points the extension's default allocator at
duckdb's own, once per process. The stream buffer is at most 1/4 of `operator_memory_limit`
(`AclQuackStreamBufferBytes`); a batch's buffer starts by `AclQuackBatchCapacity`. Test: `test_acl_quack_load.cpp`.

**Spec 244 - a quack batch's memory is the database's allocator's**: `ReserveMemory` only counts. A loadable extension's
`Allocator::DefaultAllocator()` is its own copy (on Linux a second jemalloc whose freed pages duckdb never returns), so
what a door keeps in bulk is allocated through the instance: `AclQuackPayloadWriter` writes into an
`AclQuackBatchStream` over `BlockAllocator::Get(db)` (`acl_quack_batch.{hpp,cpp}`) - no refusal there, spec 187 decides;
the stream holds the instance, its account goes after its memory. Test: `test_acl_quack_embed.cpp`.

**Spec 245 - a quack load's batches**: a request's body is written into the database's allocator (`AclQuackBody`), and a
`SEND_DATA`'s rows stay encoded in it until the scan reads them, one chunk at a time (`AclQuackReadSendData`,
`AclQuackLoadReader`; `acl_quack_load.hpp`). `AclQuackLoadAdmit` takes the batch's bytes from the pool by spec 187's
`StreamPool` and budget, shared with the reads; without room the request waits, the batch the INSERT reads next always gets
in. A batch of another layout than the statement's is refused. Tests: `test_acl_quack_load.cpp`, `test_acl_quack_embed.cpp`.

**Spec 188 - a Flight ingest's batches**: `acl_flight_max_message_bytes` (GLOBAL, 64 MiB, 0 = none; read at serve) is
set on the gRPC builder by `builder_hook` (Arrow lifts it to -1 before the hook) - a bigger message is gRPC's
`RESOURCE_EXHAUSTED`; each exported batch is counted in the pool (`IngestPool`: `ReserveMemory`, else forced - it has
arrived, nothing waits: the arrow scan's lock freezes the load's own batches) until duckdb releases its array (the
release wrapped, `IngestPooledArray`); gauges `acl.ingest.held_bytes` / `.forced`; helpers `acl_pool_bytes.hpp`.

**Spec 249 - the rights cache holds under load**: duckdb empties its whole object cache when blocks cannot be evicted, so
the rights' entries (`PoolCacheRegistry::Hold` / `Held` / `DropTagged` / `FitHeld`, `acl_pool_cache.hpp`) are acl's:
counted under `OBJECT_CACHE`, never the pool's to evict; `acl_policy_cache_limit` (GLOBAL, a size or `N%` of
`memory_limit`, default `POLICY_CACHE_LIMIT_DEFAULT` `256MB`; `SetPolicyCacheLimit`) bounds them, the least recently used
go; `0`, or an entry over the limit, is an `ObjectCache` entry as spec 189 has it (tests of a pool eviction set `0`).
Every entry carries `CacheTags` (`Keep(…, tags)`: role, catalog, object, schema, names, functions, group, source, epoch):
adopting a version is `DropCached(tags)` - it drops, and reads nothing; loading is on demand. The names index is one a
catalog (`names_generations`; a written relation marks `changed_names`, `PatchNames` reads that name when asked,
`acl_changed_name`; past 1024 the index goes). `acl_policy_settle` (500 ms, with notices) adopts a series together, at
most `acl_version_check_interval` after its first write; `Refresh` never adopts an older version. `WaitForMemory` tries a
policy read that met out-of-memory again, up to `acl_policy_memory_wait` (5000 ms). Counters `acl.policy.checks{cache}`,
`check_us`, `read_us`, `cache_evictions`, `memory_waits`, `acl.streams.queue_passed`, `queue_wait_us`. A new cache: give
it its tags, or no version drops it before its TTL. Tests `test_acl_pool_cache.cpp`, `test_acl_policy_version_writes.cpp`,
`acl_names_by_catalog.test`, `acl_rights_under_change.test`.

**Spec 189 - acl's caches in duckdb's object cache**: the resolved object / function policies (`acl_objects`,
`acl_functions`), a role set's callable functions (`acl_callable`), descriptions (`acl_description`) and parsed
templates (`acl_select_template` / `acl_expr_template`) are `ObjectCache` entries (`acl_pool_cache.hpp`:
`PoolCacheEntry` / `PoolCacheGet` / `PoolCachePut`, weights `TablePolicy::EstimatedBytes`, `TextBytes`, `ValueBytes`) -
weighed into the pool (`OBJECT_CACHE`), evicted by it (the rights: spec 249); a key starts with the backend's `cache_epoch` (a new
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

**Spec 203 - acl's memory in the pool; a role set answered from chunks** (phases 1-3 built; phase 4 - the SQL path
removed after a release under the comparison job - to come): every cache of acl's is an
`ObjectCache` entry with a weight - a role set's rights (`acl_rights`), known roles (`acl_known_role`), a role's default
claims (`acl_role_claims`), session scripts (`acl_session_scripts`); an entry carries its build and last-read times
(`PoolCacheEntryBase`); `acl_policy_cache_ttl` (GLOBAL, 300 s, 0 = none) bounds what reads the source or the node
(`acl_description`, `acl_callable` - `Kept(…, CacheTtlMs())`) and how long any entry may go unread: the
`PoolCacheRegistry` (never evicted, counted under `OBJECT_CACHE` - `PoolHeld` takes a tag) is swept from `EnsureFresh`
at most once a minute. A read's columns, masks and column tests are never cached. **The resolver reads chunks**
(`acl_policy_chunks.{hpp,cpp}`), built lazily per version by one query each - a role's grants (`acl_role_chunk`: its
role_catalogs / role_schemas / role_object_caps rows, the caps terms as `nullif(trim(caps), '')` computed by SQL), the
names (`acl_name_index`, folded), an object (`acl_object_chunk`, no role in it) and a function (`acl_function_chunk`);
`RelationRowsFromChunks` / `FunctionRowsFromChunks` put together the same 21 / 14 columns, values and order (prio, then
role by bytes) `RelationRowsFromSql` / `FunctionRowsFromSql` give, and the one assembly (`LookupRelation`,
`ResolveFunction`, `PolicyRows`) reads them; the schema alias reading too (`AliasRowsFromChunks` over the names chunk's
live aliases and the same role chunks, `LookupSchemaAlias` the assembly over either), and the role set's catalog-level
reads that decide how a name is read (`HeldCatalogs`, `MainCatalog`, `PrincipalMainCap` - from `RoleSetChunks`, their
SQL kept as `by_sql`, compared by `CompareText`; `PrincipalCatalogsWithCap` stays SQL until step 3); versions and write values come from the same chunks
(`PolicyRows::roles` / `::objects`). Each chunk is ONE snapshot with the policy version read before and after
(`ReadSnapshot` on `InSnapshot`), kept and used only at the version the node adopted (`Adopted`, once a resolution);
when a chunk the resolution needed was read past the adopted version, its chunks are read again in ONE snapshot
(`InSnapshot`: a thread_local routes every `Query` to one transaction). No answer combines two versions.
`acl_migrate_catalog` bumps `policy_version`. **Spec 205** (one rule; steps 1, 2 and 4 built - the listings in
listings.md): every decision is the chunk
composition - `ChunkScope` / `AdoptedScope` / `ChunkRows` (the adopted version's chunks, else one snapshot's, not
kept, three attempts, then refused; `Recheck`), and a driver's (spec 008) answers for one resolution shaped as chunks
(`DriverReadsFor`, `ChunkScope::driver`, `RoleChunk::driver`, aliases lazily by `DriverAliases`); the SQL builders are
the comparison's reference until spec 205 removes them. Step 4e - single flight: `CatalogBackend::SingleFlight` (a
member, a flight per key) - `KeptOnce` (names, `acl_listing_objects`, `acl_callable`) and `LoadOnce` (role / object /
function chunks: claims finished before waiting for others' keys, a key not kept loaded by the waiter); a snapshot read
waits for nothing; `acl.policy.cache_loads{kind}`; test `test_acl_single_flight.cpp`. `ACL_RESOLVER_COMPARE=1` (env, read when the backend is made) builds both and compares (`CompareRows`: stderr
`ACL_RESOLVER_COMPARE mismatch` + a failed statement; a resolution straddling a write is no difference); CI's linux job
runs `test/sql/*` and the integration scenarios with it. An operator's raw SQL into the policy tables must bump `policy_version` (else it is read piecemeal).
Tests `acl_policy_chunks.test`, `acl_policy_chunks_driver.test`, `test_acl_pool_cache.cpp`; bench `catalog_scale.py`'s
memory section.

**Spec 233 - rights while the policy changes**: a chunk read past the adopted version is used and kept when the change
log proves no version since touched it - `ReadSnapshotFor(scope, …)` reads `policy_changes` in the same snapshot and
answers `MovedSince` (`Role` / `Object` / `Names` / `Functions`: `EnsureFresh`'s rules for the generations; a new
`PolicyChange` kind is added to both); touched, or not `known` (a version without rows, a whole source, more than
`TARGETED_MAX`): not kept, one snapshot as above. `EnsureFresh` reads all it needs in one `InSnapshot`. An object's rows
are asked by name of each table (`IN`, up to 64 objects; a correlation is no filter a scanner sends). Listings read
again as before. Test `acl_rights_under_change.test`.

**Spec 272 — what a node holds of the policy, and how long**: a check the store did not answer leaves the rights held in
use for `acl_policy_max_staleness` s from its last answer (`last_answered`, `unanswered`, `ServesUnanswered` in
`CatalogBackend::Refresh`); past it, or where the answer is needed (`must_answer`: a schema outside the window, this
node's own write not adopted), every statement is refused with the store's error, asked once per check interval. Not
kept: a function decision with a key over `MAX_KEY_BYTES`, an answer about a name over `MAX_KEPT_NAME`, a role set's
catalogs (`held_catalogs`) read in another epoch. Test: `test_acl_policy_silence.cpp`.
