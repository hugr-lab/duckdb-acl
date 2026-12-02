//===----------------------------------------------------------------------===//
// acl_pool_cache.hpp — acl's caches as entries of duckdb's object cache (spec 189)
//
// What the store computes from the policy (an object's resolved policy, a function's, a role set's callable
// functions, an object's description, a parsed template) is a pure cache: a miss computes it again. Kept as
// entries of the instance's ObjectCache, each weighs its estimated bytes into the buffer pool (tag
// OBJECT_CACHE) and the pool evicts the least recently used when it needs room - `memory_limit` bounds them,
// not a count of ours.
//
// A key carries the epoch it was computed under (NewCacheEpoch: a new number at every policy version a backend
// adopts, unique in the process), so a version change leaves the old entries unreachable - the pool evicts
// them first. One `type` per value type: the type is checked before the cast.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/types/value.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <atomic>

namespace duckdb {
namespace acl {

template <class T>
class PoolCacheEntry : public ObjectCacheEntry {
public:
	PoolCacheEntry(string type_p, shared_ptr<const T> value_p, idx_t bytes_p)
	    : type(std::move(type_p)), value(std::move(value_p)), bytes(bytes_p) {
	}
	string GetObjectType() override {
		return type;
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx(bytes);
	}

	const string type;
	const shared_ptr<const T> value;
	const idx_t bytes;
};

//! The value kept under `type` and `key`, or nullptr (never kept, evicted, or a stale epoch's key)
template <class T>
shared_ptr<const T> PoolCacheGet(ObjectCache &cache, const string &type, const string &key) {
	auto entry = cache.GetObject(type + "\x1d" + key);
	if (!entry || entry->GetObjectType() != type) {
		return nullptr;
	}
	return shared_ptr_cast<ObjectCacheEntry, PoolCacheEntry<T>>(entry)->value;
}

//! Keep `value` under `type` and `key`, weighing `bytes` into the pool
template <class T>
void PoolCachePut(ObjectCache &cache, const string &type, const string &key, shared_ptr<const T> value, idx_t bytes) {
	cache.Put(type + "\x1d" + key, make_shared_ptr<PoolCacheEntry<T>>(type, std::move(value), bytes));
}

//! A fresh epoch: unique in the process, so two backends (or one re-enabled) never share a key
inline uint64_t NewCacheEpoch() {
	static std::atomic<uint64_t> next {1};
	return next.fetch_add(1);
}

//! What a string holds, roughly: its characters and the string itself
inline idx_t TextBytes(const string &text) {
	return sizeof(string) + text.capacity();
}

//! What a Value holds, roughly: the value and a text's characters
inline idx_t ValueBytes(const Value &value) {
	if (value.IsNull() || value.type().id() != LogicalTypeId::VARCHAR) {
		return sizeof(Value);
	}
	return sizeof(Value) + StringValue::Get(value).size();
}

} // namespace acl
} // namespace duckdb
