//===----------------------------------------------------------------------===//
// acl_stream_place.cpp — a statement's place in the line (spec 247)
//===----------------------------------------------------------------------===//

#include "acl_stream_place.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/buffer_manager.hpp"

namespace duckdb {
namespace acl {

idx_t EvictableMemory(DatabaseInstance &db) {
	idx_t cache = 0;
	for (auto &tag : BufferManager::GetBufferManager(db).GetMemoryUsageInfo()) {
		// a persistent table's blocks, the file cache of remote reads, the object cache (parquet metadata, a lake's
		// snapshots): evicted whenever duckdb needs room
		if (tag.tag == MemoryTag::BASE_TABLE || tag.tag == MemoryTag::EXTERNAL_FILE_CACHE ||
		    tag.tag == MemoryTag::OBJECT_CACHE) {
			cache += tag.size;
		}
	}
	return cache;
}

MemoryRoom MemoryRoomNow(DatabaseInstance &db) {
	MemoryRoom room;
	room.limit = BufferManager::GetBufferManager(db).GetMaxMemory();
	auto used = BufferManager::GetBufferManager(db).GetUsedMemory();
	auto cache = EvictableMemory(db);
	room.working = used > cache ? used - cache : 0;
	return room;
}

std::chrono::steady_clock::time_point StreamQueueDeadline(DatabaseInstance &db) {
	Value value;
	auto seconds = STREAM_QUEUE_TIMEOUT_DEFAULT;
	if (DBConfig::GetConfig(db).TryGetCurrentSetting("acl_stream_queue_timeout", value) && !value.IsNull()) {
		seconds = value.GetValue<idx_t>();
	}
	return std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
}

MemoryPlace::Outcome MemoryPlace::Take(DatabaseInstance &db, const shared_ptr<PolicyStore> &store, MemoryAsk ask,
                                       int64_t priority, std::chrono::steady_clock::time_point deadline,
                                       const std::function<bool()> &interrupted, shared_ptr<MemoryPlace> &place,
                                       string &refusal) {
	place.reset();
	if (!ask.Any()) {
		place = make_shared_ptr<MemoryPlace>(store, ask);
		return Outcome::TAKEN;
	}
	bool was_interrupted = false;
	auto room = [&db]() {
		return MemoryRoomNow(db);
	};
	auto entered = std::chrono::steady_clock::now();
	auto admitted = store->memory_line.Acquire(ask, room, deadline, interrupted, was_interrupted, priority);
	store->CountQueue("memory", ask.compute > 0 ? "compute" : "read",
	                  admitted          ? "admitted"
	                  : was_interrupted ? "interrupted"
	                                    : "refused",
	                  std::chrono::steady_clock::now() - entered);
	if (!admitted) {
		if (was_interrupted) {
			return Outcome::INTERRUPTED;
		}
		auto now = MemoryRoomNow(db);
		auto line = store->memory_line.Now(now);
		auto size = [](idx_t bytes) {
			return StringUtil::BytesToHumanReadableString(bytes);
		};
		refusal = StringUtil::Format(
		    "acl: node at capacity - no room for another stream (this one asks %s to read and %s to compute; %llu "
		    "reads count for %s, computations for %s, %s of the pool's %s are at work); try again or another node",
		    size(ask.read), size(ask.compute), line.reading, size(line.read_bytes), size(line.compute_bytes),
		    size(now.working), size(now.limit));
		return Outcome::REFUSED;
	}
	place = make_shared_ptr<MemoryPlace>(store, ask);
	return Outcome::TAKEN;
}

shared_ptr<MemoryPlace> MemoryPlace::Join(DatabaseInstance &db, const shared_ptr<PolicyStore> &store, MemoryAsk ask,
                                          bool &fits) {
	fits = true;
	if (!ask.Any()) {
		return make_shared_ptr<MemoryPlace>(store, ask);
	}
	fits = store->memory_line.Join(ask, [&db]() { return MemoryRoomNow(db); });
	store->CountQueue("memory", ask.compute > 0 ? "compute" : "read", "joined", std::chrono::steady_clock::duration(0));
	return make_shared_ptr<MemoryPlace>(store, ask);
}

MemoryRefusalScope::MemoryRefusalScope(ClientContext &context_p)
    : context(context_p), policy(context.transaction.GetInvalidationPolicy()) {
}

MemoryRefusalScope::~MemoryRefusalScope() {
	if (refused) {
		context.transaction.SetInvalidationPolicy(policy);
	}
}

void MemoryRefusalScope::Refuse(const string &refusal) {
	refused = true;
	context.transaction.SetInvalidationPolicy(TransactionInvalidationPolicy::SYNTACTIC_ERRORS_DO_NOT_INVALIDATE);
	// a type that policy lets a transaction outlive
	throw Exception(ExceptionType::RESOURCE_IN_USE, refusal);
}

MemoryPlace::MemoryPlace(shared_ptr<PolicyStore> store_p, const MemoryAsk &ask_p)
    : store(std::move(store_p)), ask(ask_p) {
}

MemoryPlace::~MemoryPlace() {
	if (number > 0) {
		store->memory_places.Remove(number);
	}
	if (ask.Any()) {
		store->memory_line.Release(ask);
	}
}

void MemoryPlace::EndBy(std::function<shared_ptr<void>()> end) {
	MemoryPlaces::Statement statement;
	statement.writes = ask.writes;
	statement.end = [this, end]() {
		ended = true;
		return end();
	};
	number = store->memory_places.Add(std::move(statement));
}

void MemoryPlace::SetForgotten(bool now) {
	lock_guard<mutex> guard(lock);
	if (now != forgotten) {
		forgotten = now;
		store->memory_line.SetForgotten(ask, now);
	}
}

bool MemoryLineStuck(DatabaseInstance &db, PolicyStore &store) {
	return store.memory_line.Stuck([&db]() { return MemoryRoomNow(db); });
}

} // namespace acl
} // namespace duckdb
