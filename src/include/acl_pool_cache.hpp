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
// adopts, unique in the process), so a version change leaves the old entries unreachable. One `type` per value type:
// the type is checked before the cast.
//
// Spec 249: acl holds its entries itself (PoolCacheRegistry::Hold), counted in the pool but not the pool's to evict: a
// pool short of blocks emptied the whole object cache, and every statement read its rights again. They have a limit of
// their own (`acl_policy_cache_limit`), over it the least recently read go; an entry names what it depends on, and a
// version adopted drops what it replaced - nothing is read until a statement asks.
//
// Spec 203: an entry knows when it was built and when it was last read. A reader of what the policy does not say
// (the source's comments, the node's functions) asks for an entry no older than the TTL; the registry of the keys
// acl put here lets a sweep delete what nobody read for the TTL.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_pool_bytes.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <list>
#include <mutex>
#include <unordered_map>
#include <unordered_set>

namespace duckdb {
namespace acl {

//! A steady clock's milliseconds - an entry's ages
inline int64_t SteadyMs() {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
	    .count();
}

//! What every entry of acl's has, whatever it keeps: its type, its weight, when it was built and last read
class PoolCacheEntryBase : public ObjectCacheEntry {
public:
	PoolCacheEntryBase(string type_p, idx_t bytes_p)
	    : type(std::move(type_p)), bytes(bytes_p), built_ms(SteadyMs()), used_ms(built_ms) {
	}
	string GetObjectType() override {
		return type;
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx(bytes);
	}
	void Touch() const {
		used_ms.store(SteadyMs(), std::memory_order_relaxed);
	}
	int64_t AgeMs(int64_t now) const {
		return now - built_ms;
	}
	int64_t IdleMs(int64_t now) const {
		return now - used_ms.load(std::memory_order_relaxed);
	}

	const string type;
	const idx_t bytes;
	const int64_t built_ms;

private:
	mutable std::atomic<int64_t> used_ms;
};

template <class T>
class PoolCacheEntry : public PoolCacheEntryBase {
public:
	PoolCacheEntry(string type_p, shared_ptr<const T> value_p, idx_t bytes_p)
	    : PoolCacheEntryBase(std::move(type_p), bytes_p), value(std::move(value_p)) {
	}

	const shared_ptr<const T> value;
};

//! Spec 203: the keys acl put into the instance's object cache, each with a weak reference to its entry - an entry
//! the pool evicted is forgotten at the next sweep, one nobody read for the TTL is deleted by it. Itself an entry of
//! the same object cache (spec 191: no cache is the process's), never evicted; what it keeps is counted in the pool
//! under OBJECT_CACHE.
class PoolCacheRegistry : public ObjectCacheEntry {
public:
	static string ObjectType() {
		return "acl_cache_registry";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx(); // not evictable: the sweep needs it
	}
	//! Count its bytes in this instance's pool from now on
	void Attach(DatabaseInstance &db) {
		std::lock_guard<std::mutex> guard(lock);
		if (!attached) {
			pool.Attach(db);
			attached = true;
		}
	}
	void Add(const string &key, const shared_ptr<PoolCacheEntryBase> &entry) {
		std::lock_guard<std::mutex> guard(lock);
		auto inserted = keys.emplace(key, weak_ptr<PoolCacheEntryBase>(entry));
		if (inserted.second) {
			pool.Add(KeyBytes(key));
		} else {
			inserted.first->second = weak_ptr<PoolCacheEntryBase>(entry);
		}
	}
	//! At most once per `every_ms`: forget the entries gone and delete those nobody read for `idle_ms()` (none when it
	//! answers 0 or less); answers how many it deleted
	idx_t Sweep(ObjectCache &cache, int64_t every_ms, const std::function<int64_t()> &idle_ms) {
		vector<string> idle;
		idx_t deleted = 0;
		// every resolution asks: answered without the lock until a sweep is due
		auto due = [&](int64_t now) {
			return !swept_once.load(std::memory_order_relaxed) ||
			       now - last_sweep_ms.load(std::memory_order_relaxed) >=
			           MinValue<int64_t>(every_ms, MaxValue<int64_t>(last_limit.load(std::memory_order_relaxed), 1));
		};
		if (!due(SteadyMs())) {
			return 0;
		}
		{
			std::lock_guard<std::mutex> guard(lock);
			auto now = SteadyMs();
			if (!due(now)) {
				return 0;
			}
			swept_once = true;
			last_sweep_ms = now;
			auto limit = idle_ms();
			last_limit = limit > 0 ? limit : every_ms; // a TTL shorter than `every_ms` sweeps once a TTL
			while (limit > 0 && !order.empty() && order.back()->second.entry->IdleMs(now) > limit) {
				DropHeld(order.back()); // the rest were read later
				deleted++;
			}
			for (auto it = keys.begin(); it != keys.end();) {
				auto entry = it->second.lock();
				if (entry && (limit <= 0 || entry->IdleMs(now) <= limit)) {
					++it;
					continue;
				}
				if (entry) {
					idle.push_back(it->first);
				}
				pool.Release(KeyBytes(it->first));
				it = keys.erase(it);
			}
		}
		for (auto &key : idle) {
			cache.Delete(key); // one put again since is deleted too - a miss, computed again
		}
		return idle.size() + deleted;
	}
	idx_t Count() {
		std::lock_guard<std::mutex> guard(lock);
		return keys.size() + held.size();
	}
	//! Spec 249: the most the held entries take (0: none is held, every entry is the pool's to evict); what is over a
	//! smaller one goes now, the least recently read first
	//! `percent` above 0: that part of memory_limit, whatever it is set to later
	void SetHeldLimit(idx_t bytes, double percent = 0) {
		std::lock_guard<std::mutex> guard(lock);
		limit_bytes = bytes;
		limit_percent = percent;
		FitHeld(0);
	}
	idx_t HeldBytes() {
		std::lock_guard<std::mutex> guard(lock);
		return held_bytes;
	}
	//! Spec 249: hold the entry here, where the pool cannot take it - duckdb evicts its whole object cache when the
	//! blocks in memory are all in use, and every statement then reads its rights again. What no longer fits goes, the
	//! least recently read first (`evicted`: how many). `tags`: what the entry depends on (DropTagged). False: larger
	//! than the limit, not held
	bool Hold(const string &key, shared_ptr<PoolCacheEntryBase> entry, vector<string> tags, idx_t &evicted) {
		auto weight = entry->bytes + KeyBytes(key);
		for (auto &tag : tags) {
			weight += TagBytes(tag);
		}
		std::lock_guard<std::mutex> guard(lock);
		auto found = held.find(key);
		if (found != held.end()) {
			DropHeld(&*found);
		}
		if (weight > HeldLimit()) {
			return false;
		}
		evicted = FitHeld(weight);
		pool.Add(weight); // counted, never refused: memory is short is when it is needed
		held_bytes += weight;
		auto &item = *held.emplace(key, HeldEntry()).first;
		item.second.entry = std::move(entry);
		item.second.tags = std::move(tags);
		item.second.weight = weight;
		order.push_front(&item);
		item.second.at = order.begin();
		for (auto &tag : item.second.tags) {
			tagged[tag].insert(&item);
		}
		return true;
	}
	shared_ptr<PoolCacheEntryBase> Held(const string &key) {
		std::lock_guard<std::mutex> guard(lock);
		auto found = held.find(key);
		if (found == held.end()) {
			return nullptr;
		}
		order.splice(order.begin(), order, found->second.at);
		return found->second.entry;
	}
	//! The entry under `key`, if it is held: gone (PoolCacheDrop)
	void Drop(const string &key) {
		std::lock_guard<std::mutex> guard(lock);
		auto found = held.find(key);
		if (found != held.end()) {
			DropHeld(&*found);
		}
	}
	//! Spec 249: what depends on one of `tags` is of a version replaced: gone at once, read again when it is asked for
	void DropTagged(const vector<string> &tags) {
		std::lock_guard<std::mutex> guard(lock);
		for (auto &tag : tags) {
			while (true) {
				auto found = tagged.find(tag); // the last entry of a tag takes the tag with it
				if (found == tagged.end()) {
					break;
				}
				DropHeld(*found->second.begin());
			}
		}
	}

private:
	static idx_t KeyBytes(const string &key) {
		return sizeof(string) + key.capacity() + 64; // the node and its weak reference, roughly
	}

	static idx_t TagBytes(const string &tag) {
		return sizeof(string) + tag.size() + 32; // its text and the index's pointer
	}

	struct HeldEntry;
	using HeldItem = std::pair<const string, HeldEntry>; // a map's node: its address stands while it is in the map
	struct HeldEntry {
		shared_ptr<PoolCacheEntryBase> entry;
		vector<string> tags;
		idx_t weight = 0;
		std::list<HeldItem *>::iterator at;
	};

	idx_t HeldLimit() const {
		return limit_percent > 0 ? LossyNumericCast<idx_t>(double(pool.MaxMemory()) * limit_percent / 100)
		                         : limit_bytes;
	}
	//! room for `more`: the least recently read go; how many
	idx_t FitHeld(idx_t more) {
		auto limit = HeldLimit();
		idx_t gone = 0;
		while (!order.empty() && held_bytes + more > limit) {
			DropHeld(order.back());
			gone++;
		}
		return gone;
	}

	void DropHeld(HeldItem *item) {
		for (auto &tag : item->second.tags) {
			auto found = tagged.find(tag);
			if (found != tagged.end()) {
				found->second.erase(item);
				if (found->second.empty()) {
					tagged.erase(found);
				}
			}
		}
		held_bytes -= item->second.weight;
		pool.Release(item->second.weight);
		order.erase(item->second.at);
		held.erase(held.find(item->first));
	}

	std::mutex lock;
	std::unordered_map<string, weak_ptr<PoolCacheEntryBase>> keys;
	//! spec 249: the held entries, the order they were read in (the latest first), and which depend on a tag
	std::unordered_map<string, HeldEntry> held;
	std::list<HeldItem *> order;
	std::unordered_map<string, std::unordered_set<HeldItem *>> tagged;
	idx_t held_bytes = 0;
	idx_t limit_bytes = 0; //! acl_policy_cache_limit, set as the extension loads and by SET GLOBAL
	double limit_percent = 0;
	std::atomic<int64_t> last_sweep_ms {0};
	std::atomic<int64_t> last_limit {0};
	std::atomic<bool> swept_once {false};
	bool attached = false;
	PoolHeld pool {MemoryTag::OBJECT_CACHE}; // the object cache's own bookkeeping
};

//! acl_policy_cache_limit's default: a principal's rights over a catalog of 18,000 objects take about 3 MB
constexpr const char *POLICY_CACHE_LIMIT_DEFAULT = "256MB";

//! Spec 249: a size ('256MB') or a percentage of memory_limit ('2%') for the instance's held entries; throws on
//! anything else
void SetPolicyCacheLimit(DatabaseInstance &db, const string &text);

//! The value kept under `type` and `key`, or nullptr (never kept, evicted, a stale epoch's key, or - with
//! `max_age_ms` 0 or more - built longer ago than that: spec 203's TTL)
template <class T>
shared_ptr<const T> PoolCacheGet(ObjectCache &cache, const string &type, const string &key, int64_t max_age_ms = -1) {
	auto full = type + "\x1d" + key;
	shared_ptr<ObjectCacheEntry> entry;
	if (auto registry = cache.Get<PoolCacheRegistry>(PoolCacheRegistry::ObjectType())) {
		entry = registry->Held(full);
	}
	if (!entry) {
		entry = cache.GetObject(full);
	}
	if (!entry || entry->GetObjectType() != type) {
		return nullptr;
	}
	auto kept = shared_ptr_cast<ObjectCacheEntry, PoolCacheEntry<T>>(entry);
	if (max_age_ms >= 0 && kept->AgeMs(SteadyMs()) > max_age_ms) {
		return nullptr; // built again by the caller, which puts the new one under the same key
	}
	kept->Touch();
	return kept->value;
}

//! Keep `value` under `type` and `key`, weighing `bytes` into the pool: held under acl's own limit (spec 249), else -
//! larger than it - an entry the pool may evict. `tags`: what it depends on. Answers how many entries left for it
template <class T>
idx_t PoolCachePut(ObjectCache &cache, const string &type, const string &key, shared_ptr<const T> value, idx_t bytes,
                   vector<string> tags = {}) {
	auto full = type + "\x1d" + key;
	auto entry = make_shared_ptr<PoolCacheEntry<T>>(type, std::move(value), bytes);
	if (auto registry = cache.Get<PoolCacheRegistry>(PoolCacheRegistry::ObjectType())) {
		idx_t evicted = 0;
		if (registry->Hold(full, entry, std::move(tags), evicted)) {
			return evicted;
		}
		registry->Add(full, entry);
	}
	cache.Put(std::move(full), std::move(entry));
	return 0;
}

//! Forget what is kept under `type` and `key`, wherever it is kept: ObjectCache::Delete alone leaves a held entry
inline void PoolCacheDrop(ObjectCache &cache, const string &type, const string &key) {
	auto full = type + "\x1d" + key;
	if (auto registry = cache.Get<PoolCacheRegistry>(PoolCacheRegistry::ObjectType())) {
		registry->Drop(full);
	}
	cache.Delete(full);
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

//! What a Value holds, roughly: the value, a text's characters, a list's or a struct's children
inline idx_t ValueBytes(const Value &value) {
	if (value.IsNull()) {
		return sizeof(Value);
	}
	switch (value.type().id()) {
	case LogicalTypeId::VARCHAR:
		return sizeof(Value) + StringValue::Get(value).size();
	case LogicalTypeId::LIST: {
		idx_t bytes = sizeof(Value);
		for (auto &child : ListValue::GetChildren(value)) {
			bytes += ValueBytes(child);
		}
		return bytes;
	}
	case LogicalTypeId::STRUCT: {
		idx_t bytes = sizeof(Value);
		for (auto &child : StructValue::GetChildren(value)) {
			bytes += ValueBytes(child);
		}
		return bytes;
	}
	default:
		return sizeof(Value);
	}
}

} // namespace acl
} // namespace duckdb
