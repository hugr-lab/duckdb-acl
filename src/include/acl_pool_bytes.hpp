//===----------------------------------------------------------------------===//
// acl_pool_bytes.hpp — bytes a door holds outside duckdb's blocks, counted in its buffer pool
//
// `memory_limit` bounds only the buffer pool. What a door holds for a client (a quack stream's batches,
// spec 187; a Flight ingest's received batches, spec 188) is counted there under the tag EXTENSION, its
// own row in `duckdb_memory()`, so the pool evicts its caches and queries spill for it instead of the
// process growing past the limit. So is what the store's registries and the audit's queue and rings keep
// (spec 190, `PoolHeld`): counted, bounded in bytes by their owner, never evicted by the pool.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/buffer/buffer_pool.hpp"
#include "duckdb/storage/buffer_manager.hpp"

#include <atomic>

namespace duckdb {
namespace acl {

//! The pool's reservation: duckdb evicts what it can for it; false when it cannot (never throws)
inline bool PoolReserve(DatabaseInstance &db, idx_t bytes) {
	try {
		BufferManager::GetBufferManager(db).ReserveMemory(bytes);
		return true;
	} catch (std::exception &) {
		return false;
	}
}

//! Counted without a refusal and without eviction: bytes that are already here
inline void PoolForce(DatabaseInstance &db, idx_t bytes) {
	BufferManager::GetBufferManager(db).GetBufferPool().UpdateUsedMemory(MemoryTag::EXTENSION,
	                                                                     NumericCast<int64_t>(bytes));
}

//! Bytes given back, whichever way they were counted
inline void PoolFree(DatabaseInstance &db, idx_t bytes) {
	BufferManager::GetBufferManager(db).FreeReservedMemory(bytes);
}

//! What a door's received data holds in the pool now, and how much of it the pool had no room for (spec 188)
struct PoolCount {
	std::atomic<int64_t> held {0};
	std::atomic<int64_t> forced {0};
};

//! What a registry or an event queue keeps, counted in the pool (EXTENSION) for as long as it keeps it - never
//! evicted by the pool: the owner bounds it and forgets by its own rule (spec 190). It holds the pool itself
//! (DBConfig's shared_ptr), never the instance: a worker thread gives bytes back without a reference to the instance,
//! and whatever is still held is given back when the owner goes, the pool outliving the instance.
class PoolHeld {
public:
	PoolHeld() = default;
	//! counted under `tag_p` (spec 203: the object cache's own bookkeeping counts as OBJECT_CACHE)
	explicit PoolHeld(MemoryTag tag_p) : tag(tag_p) {
	}
	PoolHeld(const PoolHeld &) = delete;
	PoolHeld &operator=(const PoolHeld &) = delete;
	~PoolHeld() {
		auto bytes = held.exchange(0);
		if (pool && bytes > 0) {
			pool->UpdateUsedMemory(tag, -bytes);
		}
	}
	//! Count in this instance's pool from now on (once, before the owner keeps anything)
	void Attach(DatabaseInstance &db) {
		pool = DBConfig::GetConfig(db).buffer_pool;
	}
	//! memory_limit now (0 before Attach)
	idx_t MaxMemory() const {
		return pool ? pool->GetMaxMemory() : 0;
	}
	//! Counted without a refusal: the bytes are here already
	void Add(idx_t bytes) {
		if (pool && bytes > 0) {
			pool->UpdateUsedMemory(tag, NumericCast<int64_t>(bytes));
			held += NumericCast<int64_t>(bytes);
		}
	}
	//! Reserved: the pool evicts its caches for them; false (nothing counted) when it has no room. On a thread inside
	//! the instance
	bool Reserve(DatabaseInstance &db, idx_t bytes) {
		if (!pool || bytes == 0) {
			return true;
		}
		if (!PoolReserve(db, bytes)) {
			return false;
		}
		held += NumericCast<int64_t>(bytes);
		return true;
	}
	//! Given back: what Add or Reserve counted, from any thread
	void Release(idx_t bytes) {
		if (pool && bytes > 0) {
			held -= NumericCast<int64_t>(bytes);
			pool->UpdateUsedMemory(tag, -NumericCast<int64_t>(bytes));
		}
	}
	int64_t Held() const {
		return held.load();
	}

private:
	MemoryTag tag = MemoryTag::EXTENSION;
	shared_ptr<BufferPool> pool;
	std::atomic<int64_t> held {0};
};

} // namespace acl
} // namespace duckdb
