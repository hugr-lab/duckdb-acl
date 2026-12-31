//===----------------------------------------------------------------------===//
// acl_memory_guard.cpp — the thread that keeps a node short of memory answering (spec 259)
//===----------------------------------------------------------------------===//

#include "acl_memory_guard.hpp"

#include "acl_node_load.hpp"
#include "acl_policy.hpp"
#include "acl_stream_place.hpp"

#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/buffer_manager.hpp"

#include <condition_variable>
#include <thread>

namespace duckdb {
namespace acl {

namespace {

double Share(DatabaseInstance &db, const char *name, double fallback) {
	Value value;
	return DBConfig::GetConfig(db).TryGetCurrentSetting(name, value) && !value.IsNull() ? value.GetValue<double>()
	                                                                                    : fallback;
}

} // namespace

//! Its thread holds it: a teardown that happens on that very thread lets the loop end by itself
class MemoryGuardThread : public enable_shared_from_this<MemoryGuardThread> {
public:
	MemoryGuardThread(const shared_ptr<PolicyStore> &store_p, DatabaseInstance &db_p, string cgroup_p)
	    : store(store_p), db(db_p.shared_from_this()), cgroup(std::move(cgroup_p)) {
	}

	void Start() {
		auto self = shared_from_this();
		thread = std::thread([self]() { self->Run(); });
	}

	void Stop() {
		{
			std::lock_guard<std::mutex> guard(lock);
			stopping = true;
		}
		wake.notify_all();
		if (thread.joinable()) {
			if (thread.get_id() == std::this_thread::get_id()) {
				thread.detach();
			} else {
				thread.join();
			}
		}
	}

private:
	//! The pool can take some hundreds of MB in a fifth of a second
	static constexpr std::chrono::milliseconds LOOK {100};

	void Run() {
		std::unique_lock<std::mutex> guard(lock);
		while (!wake.wait_for(guard, LOOK, [this]() { return stopping; })) {
			guard.unlock();
			try {
				Look();
			} catch (...) { // NOLINT: looked at again
			}
			guard.lock();
		}
	}

	void Look() {
		auto held = store.lock();
		auto instance = db.lock();
		if (!held || !instance) {
			return;
		}
		held->memory_places.Look();
		auto &state = held->node_memory;
		auto &buffers = BufferManager::GetBufferManager(*instance);
		NodeMemory now;
		now.pool_set = DBConfig::GetConfig(*instance).options.maximum_memory;
		now.pool_limit = buffers.GetMaxMemory();
		if (Share(*instance, "acl_node_admit_memory", 0.95) <= 0) {
			if (state.pool_set.exchange(0) > 0) {
				buffers.SetMemoryLimit(now.pool_set);
			}
			judge = MemoryGuard();
			state.closed = false;
			state.stuck = false;
			return;
		}
		auto container = ReadContainerMemory(cgroup);
		now.limit = container.limit;
		now.used = container.used;
		now.reserve = container.Reserve(Share(*instance, "acl_node_memory_reserve", 0.15));
		now.pool_used = buffers.GetUsedMemory();
		now.pool_cache = EvictableMemory(*instance);
		auto at = MemoryGuard::Clock::now();
		auto step = judge.Look(now, at);
		state.closed = step.closed;
		state.stuck = judge.Stuck();
		if (step.end_statement && held->memory_places.EndOne()) {
			judge.Ended(now.used, at);
			state.ended++;
		}
		if (step.pool_limit > 0) {
			auto down = step.pool_limit < now.pool_limit;
			auto limit = SetPool(buffers, step.pool_limit, now.pool_limit);
			if (down && limit < now.pool_limit) {
				judge.Lowered(now.used, now.pool_used, at);
				state.gave_way++;
			} else if (down) {
				judge.Pinned(at);
			}
			state.pool_set = limit < now.pool_set ? now.pool_set : 0;
		} else if (step.give_back) {
			// the same limit again: nothing is evicted, and duckdb's allocator returns what it keeps of freed memory
			SetPool(buffers, now.pool_limit, now.pool_limit);
		}
	}

	//! What is in force afterwards: a limit under what statements have pinned is refused, and then it is what they hold
	static idx_t SetPool(BufferManager &buffers, idx_t limit, idx_t before) {
		try {
			buffers.SetMemoryLimit(limit);
			return limit;
		} catch (std::exception &) { // NOLINT: pinned
		}
		auto pinned = buffers.GetUsedMemory() + MemoryGuard::PROGRESS;
		if (limit >= before || pinned >= before) {
			return before;
		}
		try {
			buffers.SetMemoryLimit(pinned);
			return pinned;
		} catch (std::exception &) { // NOLINT: more is pinned by now
			return before;
		}
	}

	weak_ptr<PolicyStore> store;
	weak_ptr<DatabaseInstance> db;
	const string cgroup;
	MemoryGuard judge;
	std::mutex lock;
	std::condition_variable wake;
	bool stopping = false;
	std::thread thread;
};

shared_ptr<MemoryGuardThread> StartMemoryGuard(const shared_ptr<PolicyStore> &store, DatabaseInstance &db,
                                               const string &cgroup) {
	if (ReadContainerMemory(cgroup).limit == 0) {
		return nullptr;
	}
	auto guard = make_shared_ptr<MemoryGuardThread>(store, db, cgroup);
	guard->Start();
	return guard;
}

void StopMemoryGuard(MemoryGuardThread &guard) {
	guard.Stop();
}

} // namespace acl
} // namespace duckdb
