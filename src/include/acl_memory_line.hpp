//===----------------------------------------------------------------------===//
// acl_memory_line.hpp — the line statements wait in for memory (specs 247, 248)
//
// What a statement asks is told by its plan (acl_stream_place.hpp): a READ - rows that come from a scan as the client
// takes them - asks its scan's buffers, which duckdb cannot spill; a COMPUTATION - a sort, a join, an aggregation -
// asks its session's operator_memory_limit, and nothing without one. Computing is a node's main work: it waits
// only when all that was promised does not fit the pool, the reads for each other within a limit that moves with the
// free memory. A read starts when there is room for ONE of the threads it could use, and is given more by what is left:
// what it holds goes with its threads (spec 254). It is counted for those while it starts; after its `warmup` the reads
// that run are counted by what is at work in the pool, at most what they asked. Each kind has its own order (priority,
// then arrival; spec 085), so a read that waits holds no computation back. Header-only: tested on its own
// (test/cpp/test_acl_memory_line.cpp).
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/common.hpp"
#include "duckdb/common/helper.hpp"
#include "duckdb/common/limits.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/vector.hpp"

#include <chrono>
#include <cmath>
#include <condition_variable>
#include <functional>

namespace duckdb {
namespace acl {

struct MemoryAsk {
	//! its scan's buffers, held while its client takes the rows (0 = no read): asked for `threads`, granted for as many
	idx_t read = 0;
	//! the threads its scan can keep busy; the line says how many it may use
	idx_t threads = 1;
	//! its session's operator_memory_limit, when its plan computes (0 = it does not, or the session has none)
	idx_t compute = 0;
	//! its plan changes data: ended last when the node is short of memory (spec 259)
	bool writes = false;
	//! The reads' limit as this statement's session has it (percentages): its threads after the first take at most this
	//! part of what is left for reads ...
	idx_t free_percent = 100;
	//! ... and all reads together, it included, take at most this part of the pool
	idx_t max_percent = 100;
	//! How long after its start a read is counted as it asked: by then its scan holds what it will hold
	std::chrono::milliseconds warmup {0};
	//! Its place among the running ones (the line fills it in)
	uint64_t ticket = 0;
	//! What it takes of the room its kind has, in percent (the line fills it in): 100 = the next one waits
	double percent = 0;

	bool Any() const {
		return read > 0 || compute > 0;
	}
	idx_t Total() const {
		return read + compute;
	}
};

//! The pool as it is now
struct MemoryRoom {
	//! memory_limit (0 = none: everything fits)
	idx_t limit = 0;
	//! what is at work in the pool: used, less the caches duckdb evicts by itself
	idx_t working = 0;
};

class MemoryLine {
public:
	using Clock = std::chrono::steady_clock;
	using RoomNow = std::function<MemoryRoom()>;

	//! Wait until `ask` fits the room (`room` is asked at each look: memory frees elsewhere) or `deadline`; a read fits
	//! with one thread, and `ask` says how many it was given. False when it did not fit in time (counted as refused) or
	//! `interrupted` said so (`was_interrupted`)
	bool Acquire(MemoryAsk &ask, const RoomNow &room, Clock::time_point deadline,
	             const std::function<bool()> &interrupted, bool &was_interrupted, int64_t priority = 0) {
		was_interrupted = false;
		auto threads = MaxValue<idx_t>(ask.threads, 1);
		ask.read /= threads;
		ask.threads = 1;
		std::unique_lock<std::mutex> guard(lock);
		auto now = room();
		working = now.working;
		ask.percent = PercentOf(ask, now.limit);
		ask.ticket = next_ticket++;
		SettleDemandLocked();
		waiting.push_back(Waiter {priority, clock(), ask});
		bool admitted = false;
		while (true) {
			if (HeadLocked(ask) == ask.ticket && FitsLocked(ask, now)) {
				admitted = true;
				break;
			}
			if (interrupted && interrupted()) {
				was_interrupted = true;
				break;
			}
			if (clock() >= deadline) {
				refused++;
				break;
			}
			cv.wait_for(guard, std::chrono::milliseconds(LOOK_MS));
			now = room();
			working = now.working;
		}
		SettleDemandLocked();
		for (auto it = waiting.begin(); it != waiting.end(); ++it) {
			if (it->ask.ticket == ask.ticket) {
				waiting.erase(it);
				break;
			}
		}
		if (admitted) {
			RunLocked(ask, threads, now);
		}
		cv.notify_all();
		return admitted;
	}

	//! A statement that must not wait (what it would wait for waits for it) takes its place at once: counted, whether
	//! or not it fits - which it answers
	bool Join(MemoryAsk &ask, const RoomNow &room) {
		lock_guard<mutex> guard(lock);
		auto now = room();
		working = now.working;
		auto threads = MaxValue<idx_t>(ask.threads, 1);
		ask.read /= threads;
		ask.ticket = next_ticket++;
		SettleDemandLocked();
		auto fits = FitsLocked(ask, now);
		RunLocked(ask, threads, now);
		return fits;
	}

	//! A statement ended
	void Release(const MemoryAsk &ask) {
		{
			lock_guard<mutex> guard(lock);
			SettleDemandLocked();
			for (auto it = running.begin(); it != running.end(); ++it) {
				if (it->ask.ticket == ask.ticket) {
					running.erase(it);
					break;
				}
			}
		}
		cv.notify_all();
	}

	//! Nobody takes this statement's rows (or somebody does again): it holds its memory and is no demand
	void SetForgotten(const MemoryAsk &ask, bool forgotten) {
		lock_guard<mutex> guard(lock);
		SettleDemandLocked();
		for (auto &statement : running) {
			if (statement.ask.ticket == ask.ticket) {
				statement.forgotten = forgotten;
			}
		}
	}

	//! Whether a statement whose turn it is waits because it does not fit
	bool Stuck(const RoomNow &room) const {
		lock_guard<mutex> guard(lock);
		if (waiting.empty()) {
			return false;
		}
		auto now = room();
		for (auto &waiter : waiting) {
			if (waiter.ask.ticket == HeadLocked(waiter.ask) && !FitsLocked(waiter.ask, now)) {
				return true;
			}
		}
		return false;
	}

	struct Snapshot {
		//! the reads among those that hold memory
		idx_t reading = 0;
		//! what they count for: the reads' buffers, as asked or as held; the computations' limits
		idx_t read_bytes = 0;
		idx_t compute_bytes = 0;
		idx_t queued = 0;
		//! what is held for clients that take it and what the waiting ones ask, in percent of the room their kind has
		//! (above 100 they wait), averaged over `demand_window`: an autoscaler looks now and then, and a line that
		//! comes and goes between its looks still shows here
		idx_t demand_percent = 0;
		int64_t refused = 0;
	};
	Snapshot Now(const MemoryRoom &room) {
		lock_guard<mutex> guard(lock);
		working = room.working;
		SettleDemandLocked();
		auto counted = CountLocked(clock(), working);
		Snapshot now;
		now.reading = counted.reads;
		now.read_bytes = counted.ReadBytes();
		now.compute_bytes = counted.compute;
		now.queued = waiting.size();
		now.demand_percent = idx_t(demand + 0.5);
		now.refused = refused;
		return now;
	}

	//! How long a waiting statement takes to gain one priority level (spec 085); a test shortens it
	std::chrono::milliseconds age_step {5000};
	//! The time constant of `demand`; a test shortens it
	std::chrono::milliseconds demand_window {30000};
	//! What the waits, the aging, the warm-up and the demand are measured with; a test moves its own
	std::function<Clock::time_point()> clock {Clock::now};

private:
	//! How often a waiting statement looks again: memory freed elsewhere wakes nobody
	static constexpr int64_t LOOK_MS = 100;

	struct Waiter {
		int64_t priority;
		Clock::time_point arrived;
		MemoryAsk ask;
	};
	struct Running {
		MemoryAsk ask;
		Clock::time_point started;
		bool forgotten;

		bool Starting(Clock::time_point now) const {
			return now - started < ask.warmup;
		}
	};

	//! What the running statements count for
	struct Counted {
		idx_t reads = 0;
		idx_t computing = 0;
		//! the computations' limits
		idx_t compute = 0;
		//! what the reads asked that started a moment ago
		idx_t starting = 0;
		//! what the others asked, and what they hold of it at most: all of them no more than is at work in the pool
		idx_t settled_asked = 0;
		idx_t settled = 0;

		idx_t ReadBytes() const {
			return starting + settled;
		}
	};
	Counted CountLocked(Clock::time_point now, idx_t at_work) const {
		Counted counted;
		for (auto &statement : running) {
			auto &ask = statement.ask;
			counted.compute += ask.compute;
			counted.computing += ask.compute > 0 ? 1 : 0;
			counted.reads += ask.read > 0 ? 1 : 0;
			(statement.Starting(now) ? counted.starting : counted.settled_asked) += ask.read;
		}
		counted.settled = MinValue(counted.settled_asked, at_work);
		return counted;
	}

	bool FitsLocked(const MemoryAsk &ask, const MemoryRoom &room) const {
		if (room.limit == 0) {
			return true;
		}
		auto counted = CountLocked(clock(), room.working);
		auto promised = counted.compute + counted.ReadBytes();
		// the first of its kind always runs: a statement must run eventually
		if (ask.compute > 0 && counted.computing > 0 && promised + ask.compute > room.limit) {
			return false;
		}
		if (ask.read > 0 && counted.reads > 0) {
			if (promised + ask.Total() > room.limit) {
				return false;
			}
			if (ask.read > LeftForReads(ask, counted, room)) {
				return false;
			}
		}
		return true;
	}

	//! What the pool has free, and at most what the reads may still have of it
	static idx_t LeftForReads(const MemoryAsk &ask, const Counted &counted, const MemoryRoom &room) {
		// what has just started holds little yet, and a computation may still grow to its limit
		auto taken = MinValue(MaxValue(room.working, counted.compute) + counted.starting, room.limit);
		auto most = idx_t(double(room.limit) * double(ask.max_percent) / 100);
		return MinValue(room.limit - taken, most - MinValue(most, counted.ReadBytes()));
	}

	//! `ask`, for one thread so far, starts: with its threads, and counted for them
	void RunLocked(MemoryAsk &ask, idx_t threads, const MemoryRoom &now) {
		ask.threads = ThreadsLocked(ask, threads, now);
		ask.read *= ask.threads;
		ask.percent = PercentOf(ask, now.limit);
		running.push_back(Running {ask, clock(), false});
	}

	//! The threads of a read that starts: all it can use on a node with nothing else to do. Beside others it leaves
	//! most of the room to the next ones, or a few large reads would hold every small one back
	idx_t ThreadsLocked(const MemoryAsk &ask, idx_t wanted, const MemoryRoom &room) const {
		if (room.limit == 0 || ask.read == 0) {
			return wanted;
		}
		auto counted = CountLocked(clock(), room.working);
		if (counted.reads == 0 && counted.computing == 0 && ask.compute == 0) {
			return wanted;
		}
		auto left = double(LeftForReads(ask, counted, room));
		if (counted.reads > 0) {
			left = left * double(ask.free_percent) / 100;
		}
		// the limits of the computations stay promised, its own included
		auto promised = MinValue(counted.compute + counted.ReadBytes() + ask.compute, room.limit);
		left = MinValue(left, double(room.limit - promised));
		return MaxValue<idx_t>(MinValue(idx_t(left / double(ask.read)), wanted), 1);
	}

	static double PercentOf(const MemoryAsk &ask, idx_t limit) {
		if (limit == 0) {
			return 0;
		}
		auto percent = 100.0 * double(ask.compute) / double(limit);
		if (ask.read > 0) {
			auto room = double(limit) * double(ask.max_percent) / 100;
			percent = MaxValue(percent, room > 0 ? 100.0 * double(ask.read) / room : 100.0);
		}
		return MinValue(percent, 100.0); // a statement alone runs whatever it asks: that is no wait
	}

	//! The computations stand in one order; the reads in one for each share of the pool a session may have, so one that
	//! waits for a small share holds back none that has a larger
	static bool SameOrder(const MemoryAsk &a, const MemoryAsk &b) {
		return (a.read > 0) == (b.read > 0) && (a.read == 0 || a.max_percent == b.max_percent);
	}

	//! The ticket served next in the order of `ask`: the highest priority after aging, the earliest arrival among
	//! equals
	uint64_t HeadLocked(const MemoryAsk &ask) const {
		auto now = clock();
		auto step = MaxValue<int64_t>(age_step.count(), 1);
		uint64_t head = NumericLimits<uint64_t>::Maximum();
		int64_t best = 0;
		for (auto &waiter : waiting) {
			if (!SameOrder(waiter.ask, ask)) {
				continue;
			}
			auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(now - waiter.arrived).count();
			auto effective = waiter.priority + waited / step;
			if (head == NumericLimits<uint64_t>::Maximum() || effective > best ||
			    (effective == best && waiter.ask.ticket < head)) {
				head = waiter.ask.ticket;
				best = effective;
			}
		}
		return head;
	}

	//! The average up to `now`. What is asked changes at the calls that settle it, and as a read's warm-up ends: that
	//! shows at the next look, and Now is one
	double DemandLocked(Clock::time_point now) const {
		double asked = 0;
		auto counted = CountLocked(now, working);
		auto holds = counted.settled_asked > 0 ? double(counted.settled) / double(counted.settled_asked) : 0;
		for (auto &statement : running) {
			if (statement.forgotten) {
				continue;
			}
			// a statement that computes as well asks its limit all along
			bool settled = statement.ask.compute == 0 && !statement.Starting(now);
			asked += settled ? statement.ask.percent * holds : statement.ask.percent;
		}
		for (auto &waiter : waiting) {
			asked += waiter.ask.percent;
		}
		std::chrono::duration<double, std::milli> passed = now - demand_at;
		auto window = demand_window.count() > 0 ? double(demand_window.count()) : 1.0;
		return asked + (demand - asked) * std::exp(-passed.count() / window);
	}
	//! Before anything asked changes
	void SettleDemandLocked() {
		auto now = clock();
		demand = DemandLocked(now);
		demand_at = now;
	}

	mutable mutex lock;
	std::condition_variable cv;
	//! what was at work in the pool at the last look (the demand's: an average needs no newer)
	idx_t working = 0;
	int64_t refused = 0;
	double demand = 0;
	Clock::time_point demand_at = Clock::now();
	uint64_t next_ticket = 0;
	vector<Waiter> waiting;
	vector<Running> running;
};

} // namespace acl
} // namespace duckdb
