//===----------------------------------------------------------------------===//
// acl_pool_bytes.hpp — bytes a door holds outside duckdb's blocks, counted in its buffer pool
//
// `memory_limit` bounds only the buffer pool. What a door holds for a client (a quack stream's batches,
// spec 187; a Flight ingest's received batches, spec 188) is counted there under the tag EXTENSION, its
// own row in `duckdb_memory()`, so the pool evicts its caches and queries spill for it instead of the
// process growing past the limit.
//===----------------------------------------------------------------------===//

#pragma once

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

} // namespace acl
} // namespace duckdb
