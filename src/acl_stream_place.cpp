//===----------------------------------------------------------------------===//
// acl_stream_place.cpp — what a read is promised, and a Flight read's place in the line (spec 246)
//===----------------------------------------------------------------------===//

#include "acl_stream_place.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/buffer_manager.hpp"

namespace duckdb {
namespace acl {

idx_t StreamPromiseOf(ClientContext &context) {
	auto &limit = ClientConfig::GetConfig(context).operator_memory_limit;
	if (!limit.IsValid()) {
		return 0;
	}
	// never more than the pool: the promises of all are added up
	return MinValue(limit.GetIndex(), BufferManager::GetBufferManager(*context.db).GetMaxMemory());
}

bool StreamPromiseFits(DatabaseInstance &db, idx_t promise, idx_t promised) {
	return promise == 0 || promised + promise <= BufferManager::GetBufferManager(db).GetMaxMemory();
}

FlightStreamPlace::Outcome FlightStreamPlace::Take(DatabaseInstance &db, const shared_ptr<PolicyStore> &store,
                                                   idx_t promise, int64_t priority,
                                                   const std::function<bool()> &interrupted,
                                                   unique_ptr<FlightStreamPlace> &place, string &refusal) {
	place.reset();
	if (promise == 0) {
		return Outcome::TAKEN;
	}
	Value setting;
	idx_t seconds = 25;
	if (DBConfig::GetConfig(db).TryGetCurrentSetting("acl_stream_queue_timeout", setting) && !setting.IsNull()) {
		seconds = setting.GetValue<idx_t>();
	}
	bool was_interrupted = false;
	auto room = [&db, promise](idx_t, idx_t promised) {
		return StreamPromiseFits(db, promise, promised);
	};
	if (!store->stream_budget.Acquire(room, std::chrono::seconds(seconds), interrupted, was_interrupted, priority,
	                                  promise, false)) {
		if (was_interrupted) {
			return Outcome::INTERRUPTED;
		}
		refusal = StringUtil::Format(
		    "acl: node at capacity - no room for another stream for %llu s (the producing statements were promised %s "
		    "of the pool's %s by their operator_memory_limit, this one asks %s); try again or another node",
		    seconds, StringUtil::BytesToHumanReadableString(store->stream_budget.Now().promised),
		    StringUtil::BytesToHumanReadableString(BufferManager::GetBufferManager(db).GetMaxMemory()),
		    StringUtil::BytesToHumanReadableString(promise));
		return Outcome::REFUSED;
	}
	place = make_uniq<FlightStreamPlace>(store, promise);
	return Outcome::TAKEN;
}

FlightStreamPlace::FlightStreamPlace(shared_ptr<PolicyStore> store_p, idx_t promise_p)
    : store(std::move(store_p)), promise(promise_p) {
}

FlightStreamPlace::~FlightStreamPlace() {
	store->stream_budget.Release(promise, false);
}

bool StreamLineShortOfPromise(DatabaseInstance &db, PolicyStore &store) {
	auto line = store.stream_budget.Now();
	return line.head_promise > 0 && !StreamPromiseFits(db, line.head_promise, line.promised);
}

} // namespace acl
} // namespace duckdb
