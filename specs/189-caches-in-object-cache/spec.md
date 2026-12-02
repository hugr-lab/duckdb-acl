# Spec 189: acl's caches inside duckdb's object cache

- **Status**: implemented
- **Date**: 2026-12-02
- **Author**: the agent, for design/083's third step (local), first half; the second - registries and event queues
  bounded in bytes - is its own spec

## Summary

What the store computes from the policy and keeps - an object's resolved policy, a function's, a role set's callable
functions, an object's description, a parsed template - is now an entry of duckdb's object cache. Each weighs its
estimated bytes into the buffer pool (tag `OBJECT_CACHE`), and the pool evicts the least recently used when it needs
room, so `memory_limit` bounds them. Our own bounds by count are gone.

## Problem

- These caches lived in the store's own maps, bounded by counts: 4096 resolved objects and 4096 functions (cleared
  whole past that), 16 role sets' callable functions, 4096 descriptions, 256 templates of each kind.
- None of it was the buffer pool's. On a big catalog (spec 147's 10,000 objects) the maps hold tens to hundreds of
  MiB that `memory_limit` did not see (design/083's inventory: 10-80 MiB for the policies, up to hundreds for the
  callable listings).
- A count is the wrong bound twice: a small node keeps as many entries as a big one, and a big node empties its maps
  while it has room.

## Design

**One helper** (`acl_pool_cache.hpp`):

- `PoolCacheEntry<T>` is an `ObjectCacheEntry` holding a `shared_ptr<const T>` and its weight.
- `PoolCachePut` keeps it with `ObjectCache::Put`. duckdb takes a `TempBufferPoolReservation` of the weight
  (`OBJECT_CACHE`) and puts the entry in its LRU.
- `PoolCacheGet` answers it, checking the entry's type before the cast. Each type holds one value type.
- `TextBytes` / `ValueBytes` are the rough sizes the weights are built of.

**Which caches move.**

| type | key | value |
|---|---|---|
| `acl_objects` | epoch, role set, written name, node type settings, capability | `(found, TablePolicy)` |
| `acl_functions` | epoch, role set, kind, name | `(found, TablePolicy)` |
| `acl_callable` | epoch, role set | the callable functions (a listing's) |
| `acl_description` | epoch, role set, catalog, schema, table | an object's description (spec 143), its 10-minute age kept |
| `acl_select_template` / `acl_expr_template` | the template's text | the parsed prototype, copied per use |

- **Weights.** `TablePolicy::EstimatedBytes()` adds the struct, its texts and its lists. A listing's and a
  description's weights add their strings and values. A template weighs its text 17 times plus 512 bytes: an AST's
  rough size.
- **The epoch.** `CatalogBackend::cache_epoch` is a new number (`NewCacheEpoch`, unique in the process) at every
  policy version the backend adopts. Every key of a policy-derived entry starts with it, so a version change leaves
  the old entries unreachable. Nothing clears them: they are the least recently used, and the pool evicts them
  first.
- **No stale entries.** An entry computed across a version change is answered, not kept (`Keep` compares the epoch,
  as spec 147's review asked).
- **Two backends, or one re-enabled** (`acl_use_db` again) never share a key.
- **Templates** need no epoch: a text parses the same whatever the version.

**What stays.** The small caches stay the store's own and keep their counts:

- the policy models (functions, identity);
- claims, admin rights, known roles, session scripts;
- JWKS and discovery, gate verdicts, system types.

Their size is the policy's, a constant share. Registries that carry meaning (`principal_texts`, `write_guards`) and
the event queues are design/083's next spec: the pool must not evict them.

**Reporting.** The load report's `memory` adds `extension` (the `EXTENSION` tag: what the doors hold for their
clients, specs 187 / 188) and `object_cache` (the `OBJECT_CACHE` tag). `platform.node_load` adds
`memory_extension` / `memory_object_cache`. `working` already left the object cache out (spec 175).

## Enforcement & security

- **Not an enforcement feature.** An entry answers only the key it was computed for, as the maps did: the role set
  (length-prefixed, spec 147), the capability, the node's settings, the epoch.
- **An evicted entry is computed again.** It is never answered from another key.
- **The type is checked before a value is read.** A foreign entry under one of our keys is ignored (and overwritten).
- **No new lock order.** Nothing of ours is taken while duckdb's object-cache lock is held. An eviction only drops our
  `shared_ptr`s.

## Testing

`test/cpp/test_acl_pool_cache.cpp`:

- **The pool's.** A principal's read leaves entries in the object cache, and `duckdb_memory()`'s `OBJECT_CACHE` row
  counts them. This fails without the change: our maps never reached it.
- **Evicted, computed again.** `ObjectCache::EvictToReduceMemory`, what the pool calls when it needs room, drops
  every entry. The same read answers the same rows and keeps its entries again.
- **Keys.** One role set's entry is never another's.
- **Version change.** It is answered by the new version at once: a changed RLS, then a revoke.

`acl_node_load_memory.test` (the `memory` keys), `platform_views.test` (the two columns).

Bench `test/bench/rewrite_cost.py`, before → after, per statement over a catalog:

| case | rename +cost | policy +cost |
|---|---|---|
| point | 27.1 → 20.4 µs | 221.3 → 224.5 µs |
| scan | 28.7 → 24.9 µs | 244.6 → 232.8 µs |
| 4refs | 17.5 → 29.5 µs | 535.9 → 537.7 µs |

Within the run-to-run noise: duckdb's object-cache lookup costs what our map lookup under the backend's lock did. The
bench is one thread. Under many, every lookup takes the object cache's one lock, as it took the backend's one lock
before: a hash lookup and an LRU move, no read of the policy under it.

## Alternatives considered

- **Our own LRU, counted through a `TempBufferPoolReservation`.** It counts without eviction. The pool could not
  evict it, so it would need its own trim at a threshold. design/083 keeps it only as the fallback if the object
  cache's lock showed on the query path. It does not on the bench.
- **Clearing a version's entries at the change.** That needs our own index of keys. The epoch makes them
  unreachable, and the pool's LRU drops them first.
- **Weights from a real measurement of each AST / policy.** It would cost a walk per entry. A rough weight is what
  `GetEstimatedCacheMemory` asks for.

## Follow-ups

- design/083 §4.3 / §4.4: `principal_texts`, `write_guards` and the audit / lineage queues and rings bounded in
  bytes and counted in the pool, not evicted.
- tresor's View, acl-otel's queues, hugr-node's fetcher and schema snapshot (their own specs).
- hugr-node's `platform_views_cluster.test` lists the platform columns. At its re-pin, check that it still counts
  `node_load`'s two new ones.
