//===----------------------------------------------------------------------===//
// acl_memory_guard.hpp — what a node short of memory does (spec 259)
//
// `memory_limit` bounds duckdb's pool; the kernel counts the whole container. The guard judges by the container: past
// the limit less the reserve the pool gives way and no new session is seated, past the limit less half the reserve
// statements end, one at a time. Each step is judged by what the container then holds. Memory that does not come back
// may be another's, and then taking more helps nobody - or another grew meanwhile, and stopping loses the node. So a
// step that did not help is the last while there is room, and past the line the next ones only come slower. Header-only
// arithmetic, tested on its own (test/cpp/test_acl_memory_guard.cpp); the thread that acts on it is
// acl_memory_guard.cpp.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/common.hpp"
#include "duckdb/common/helper.hpp"
#include "duckdb/common/limits.hpp"
#include "duckdb/common/map.hpp"
#include "duckdb/common/mutex.hpp"

#include <atomic>
#include <chrono>
#include <functional>

namespace duckdb {
class DatabaseInstance;

namespace acl {

struct PolicyStore;

//! The node's memory at one look
struct NodeMemory {
	//! the container's: its limit, what it holds, what is kept free of the limit
	idx_t limit = 0;
	idx_t used = 0;
	idx_t reserve = 0;
	//! the pool's: the limit an operator set, the one in force, what is used, and the caches among it
	idx_t pool_set = 0;
	idx_t pool_limit = 0;
	idx_t pool_used = 0;
	idx_t pool_cache = 0;
};

class MemoryGuard {
public:
	using Clock = std::chrono::steady_clock;

	struct Step {
		//! the pool's new limit; 0 = as it is
		idx_t pool_limit = 0;
		//! hand freed pages back to the system
		bool give_back = false;
		//! end one statement
		bool end_statement = false;
		//! seat nobody new
		bool closed = false;
	};

	Step Look(const NodeMemory &now, Clock::time_point at) {
		Step step;
		if (now.limit == 0) {
			return step;
		}
		auto line = now.limit - MinValue(now.reserve, now.limit);
		// the two numbers are read one after the other: a single look may see what never was
		auto beside_now = now.used > now.pool_used ? now.used - now.pool_used : 0;
		auto beside = MinValue(beside_now, last_beside);
		last_beside = beside_now;
		auto held = now.used > now.pool_cache ? now.used - now.pool_cache : 0;
		step.closed = held >= line;
		Judge(now, at);
		if (now.used < line) {
			ends = 0;
			ends_useless = false;
		}
		// an idle node's allocator returns nothing by itself: what the pool freed stays the container's, counts as
		// beside the pool, and keeps a lowered limit down
		if ((now.used >= line || now.pool_limit < now.pool_set) && at >= give_back_at) {
			step.give_back = true;
			give_back_at = at + GIVE_BACK_EVERY;
		}
		auto lowered = Pool(now, line, beside, at, step);
		if (now.used >= line + (now.limit - line) / 2) {
			step.end_statement = !lowered && MayEnd(now, at);
		}
		stuck = now.used >= line && (pool_useless || ends_useless);
		return step;
	}

	//! What came of a step
	void Lowered(idx_t used_before, idx_t pool_used_before, Clock::time_point at) {
		if (judging) {
			return; // the first of several is judged, by all they gave up
		}
		judged_used = used_before;
		judged_pool = pool_used_before;
		judge_at = at + JUDGE_AFTER;
		judging = true;
	}
	//! Nothing went down: what is in the pool is pinned by what runs
	void Pinned(Clock::time_point at) {
		pinned_until = at + JUDGE_AFTER;
	}
	void Ended(idx_t used, Clock::time_point at) {
		ends = used + PROGRESS <= ended_used || ends == 0 ? 1 : ends + 1;
		ended_used = used;
		ended_at = at;
	}

	//! Past the line, and neither the pool nor the statements that ended gave the memory back
	bool Stuck() const {
		return stuck;
	}

	static constexpr idx_t STEP = idx_t(256) << 20;
	//! What counts as memory that came back
	static constexpr idx_t PROGRESS = idx_t(64) << 20;
	static constexpr std::chrono::milliseconds JUDGE_AFTER {3000};
	static constexpr std::chrono::milliseconds ROOM_FOR {10000};
	static constexpr std::chrono::milliseconds END_EVERY {500};
	static constexpr std::chrono::milliseconds GIVE_BACK_EVERY {5000};

private:
	//! Whether what the pool gave up left the container
	void Judge(const NodeMemory &now, Clock::time_point at) {
		if (!judging || at < judge_at) {
			return;
		}
		judging = false;
		auto given = judged_pool > now.pool_used ? judged_pool - now.pool_used : 0;
		auto back = judged_used > now.used ? judged_used - now.used : 0;
		pool_useless = given >= PROGRESS && back < given / 4;
	}

	//! The limit under which the pool and what is beside it fit; true when it goes down
	bool Pool(const NodeMemory &now, idx_t line, idx_t beside, Clock::time_point at, Step &step) {
		auto floor = now.pool_set / 4;
		auto fits = MinValue(MaxValue(line > beside ? line - beside : 0, floor), now.pool_set);
		if (fits < now.pool_limit) {
			room_since = Clock::time_point::max();
			if ((pool_useless && now.used < line) || at < pinned_until) {
				return false;
			}
			step.pool_limit = MaxValue(MinValue(fits, now.pool_limit > STEP ? now.pool_limit - STEP : 0), floor);
			if (step.pool_limit >= now.pool_limit) {
				step.pool_limit = 0;
			}
			return step.pool_limit > 0;
		}
		if (now.pool_limit >= now.pool_set) {
			pool_useless = false;
			room_since = Clock::time_point::max();
			return false;
		}
		// back up, by what had room all along
		if (fits < now.pool_set && fits - now.pool_limit < STEP) {
			room_since = Clock::time_point::max();
			return false;
		}
		if (room_since == Clock::time_point::max()) {
			room_since = at;
			room = fits;
			return false;
		}
		room = MinValue(room, fits);
		if (at - room_since >= ROOM_FOR) {
			step.pool_limit = room;
			room_since = Clock::time_point::max();
			pool_useless = false;
		}
		return false;
	}

	//! One statement each half second while that helps; after two that did not, one each three seconds
	bool MayEnd(const NodeMemory &now, Clock::time_point at) {
		if (ends == 0) {
			return true;
		}
		if (at - ended_at < END_EVERY) {
			return false;
		}
		if (now.used + PROGRESS <= ended_used || ends < 2) {
			return true;
		}
		ends_useless = at - ended_at >= JUDGE_AFTER;
		return ends_useless;
	}

	idx_t last_beside = NumericLimits<idx_t>::Maximum();
	bool judging = false;
	idx_t judged_used = 0;
	idx_t judged_pool = 0;
	Clock::time_point judge_at;
	bool pool_useless = false;
	Clock::time_point pinned_until = Clock::time_point::min();
	Clock::time_point room_since = Clock::time_point::max();
	idx_t room = 0;
	//! statements ended in a row without memory coming back
	idx_t ends = 0;
	idx_t ended_used = 0;
	Clock::time_point ended_at;
	bool ends_useless = false;
	bool stuck = false;
	Clock::time_point give_back_at = Clock::time_point::min();
};

//! What the guard says to the others: the doors (`closed`), the load report and the gauges
struct NodeMemoryState {
	std::atomic<bool> closed {false};
	std::atomic<bool> stuck {false};
	//! the pool's limit as an operator set it, while a lower one is in force; 0 otherwise
	std::atomic<idx_t> pool_set {0};
	std::atomic<int64_t> gave_way {0};
	std::atomic<int64_t> ended {0};
};

//! The running statements, in the order they started, and how each is ended
class MemoryPlaces {
public:
	struct Statement {
		bool writes = false;
		//! Must not wait, and must not give the statement's place back: `EndOne` holds the lock its removal takes, so a
		//! statement that is over is never ended, nor the next one on its connection. It answers what it kept alive
		//! meanwhile: let go after the lock, the last hold on a connection takes the statement's place down with it
		std::function<shared_ptr<void>()> end;
	};

	uint64_t Add(Statement statement) {
		lock_guard<mutex> guard(lock);
		statements.emplace(++last, std::move(statement));
		return last;
	}
	void Remove(uint64_t id) {
		Statement gone; // what its `end` holds goes after the lock
		lock_guard<mutex> guard(lock);
		auto entry = statements.find(id);
		if (entry != statements.end()) {
			gone = std::move(entry->second);
			statements.erase(entry);
		}
	}
	//! The guard's look, ten a second. A statement that started after the last one is not ended yet: most are over by
	//! the next, and ending them would free nothing
	void Look() {
		lock_guard<mutex> guard(lock);
		settled = looked;
		looked = last;
	}
	//! The one that started last, then the one before it; a write when nothing else is left (spec 275). What a
	//! statement holds beside the pool nobody knows, so nothing is guessed about it. False when there is none
	bool EndOne() {
		std::function<shared_ptr<void>()> end;
		shared_ptr<void> kept;
		lock_guard<mutex> guard(lock);
		auto chosen = statements.end();
		for (auto it = statements.begin(); it != statements.end(); ++it) {
			if (it->first > settled) {
				break;
			}
			if (!it->second.end) {
				continue; // ended already
			}
			if (chosen == statements.end() || chosen->second.writes || !it->second.writes) {
				chosen = it;
			}
		}
		if (chosen == statements.end()) {
			return false;
		}
		end = std::move(chosen->second.end);
		chosen->second.end = nullptr;
		kept = end();
		return true;
	}

private:
	mutex lock;
	map<uint64_t, Statement> statements;
	uint64_t last = 0;
	//! the last one that ran at this look, and at the one before
	uint64_t looked = 0;
	uint64_t settled = 0;
};

//! What the client of a statement ended for want of memory hears
static constexpr const char *NODE_SHORT_OF_MEMORY =
    "the node is short of memory, and this statement was ended to free some - run it again later or on another node";

//! The thread: ten looks a second while the database is open. Null in a container without a limit, and outside one
class MemoryGuardThread;
shared_ptr<MemoryGuardThread> StartMemoryGuard(const shared_ptr<PolicyStore> &store, DatabaseInstance &db,
                                               const string &cgroup = "/sys/fs/cgroup");
void StopMemoryGuard(MemoryGuardThread &guard);

} // namespace acl
} // namespace duckdb
