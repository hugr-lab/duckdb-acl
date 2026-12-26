//===----------------------------------------------------------------------===//
// acl_memory_line.hpp — the line statements wait in for memory (spec 247)
//
// What a statement asks is told by its plan (acl_stream_place.hpp): a READ - rows that come from a scan as the client
// takes them - asks its scan's buffers, which duckdb cannot spill; a COMPUTATION - a sort, a join, an aggregation -
// asks its session's operator_memory_limit, and nothing without one. Computing is a node's main work: it waits
// only when all that was promised does not fit the pool, the reads for each other within a limit that moves with the
// free memory. Each kind has its
// own order (priority, then arrival; spec 085), so a read that waits holds no computation back.
// Header-only: tested on its own (test/cpp/test_acl_memory_line.cpp).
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
	//! its scan's buffers, held while its client takes the rows (0 = no read)
	idx_t read = 0;
	//! its session's operator_memory_limit, when its plan computes (0 = it does not, or the session has none)
	idx_t compute = 0;
	//! The reads' limit as this statement's session has it (percentages): it asks at most this part of what is free ...
	idx_t free_percent = 100;
	//! ... and all reads together, it included, at most this part of the pool
	idx_t max_percent = 100;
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
	//! Wait until `ask` fits the room (`room` is asked at each look: memory frees elsewhere) or `deadline`. False when
	//! it did not fit in time (counted as refused) or `interrupted` said so (`was_interrupted`)
	bool Acquire(MemoryAsk &ask, const std::function<MemoryRoom()> &room,
	             std::chrono::steady_clock::time_point deadline, const std::function<bool()> &interrupted,
	             bool &was_interrupted, int64_t priority = 0) {
		was_interrupted = false;
		std::unique_lock<std::mutex> guard(lock);
		ask.percent = PercentOf(ask, room().limit);
		auto ticket = next_ticket++;
		SettleDemandLocked();
		waiting.push_back(Waiter {ticket, priority, std::chrono::steady_clock::now(), ask});
		bool admitted = false;
		while (true) {
			if (HeadLocked(ask) == ticket && FitsLocked(ask, room())) {
				admitted = true;
				break;
			}
			if (interrupted && interrupted()) {
				was_interrupted = true;
				break;
			}
			if (std::chrono::steady_clock::now() >= deadline) {
				refused++;
				break;
			}
			cv.wait_for(guard, std::chrono::milliseconds(LOOK_MS));
		}
		SettleDemandLocked();
		for (auto it = waiting.begin(); it != waiting.end(); ++it) {
			if (it->ticket == ticket) {
				waiting.erase(it);
				break;
			}
		}
		if (admitted) {
			Count(ask, 1);
		}
		cv.notify_all();
		return admitted;
	}

	//! A statement ended; `forgotten` as SetForgotten left it
	void Release(const MemoryAsk &ask, bool forgotten) {
		{
			lock_guard<mutex> guard(lock);
			SettleDemandLocked();
			Count(ask, -1);
			if (forgotten) {
				unwanted -= ask.percent;
			}
			if (reads + computing == 0) {
				taken_percent = unwanted = 0; // no rounding is carried on
			}
		}
		cv.notify_all();
	}

	//! Nobody takes this statement's rows (or somebody does again): it holds its memory and is no demand
	void SetForgotten(const MemoryAsk &ask, bool forgotten) {
		lock_guard<mutex> guard(lock);
		SettleDemandLocked();
		unwanted += forgotten ? ask.percent : -ask.percent;
	}

	//! Whether a statement whose turn it is waits because it does not fit
	bool Stuck(const std::function<MemoryRoom()> &room) const {
		lock_guard<mutex> guard(lock);
		if (waiting.empty()) {
			return false;
		}
		auto now = room();
		for (auto &waiter : waiting) {
			if (waiter.ticket == HeadLocked(waiter.ask) && !FitsLocked(waiter.ask, now)) {
				return true;
			}
		}
		return false;
	}

	struct Snapshot {
		//! the reads among those that hold memory
		idx_t reading = 0;
		//! what they were promised: the reads' buffers, the computations' limits
		idx_t read_bytes = 0;
		idx_t compute_bytes = 0;
		idx_t queued = 0;
		//! what is held for clients that take it and what the waiting ones ask, in percent of the room their kind has
		//! (above 100 they wait), averaged over `demand_window`: an autoscaler looks now and then, and a line that
		//! comes and goes between its looks still shows here
		idx_t demand_percent = 0;
		int64_t refused = 0;
	};
	Snapshot Now() const {
		lock_guard<mutex> guard(lock);
		Snapshot now;
		now.reading = reads;
		now.read_bytes = held.read;
		now.compute_bytes = held.compute;
		now.queued = waiting.size();
		now.demand_percent = idx_t(DemandLocked(std::chrono::steady_clock::now()) + 0.5);
		now.refused = refused;
		return now;
	}

	//! How long a waiting statement takes to gain one priority level (spec 085); a test shortens it
	std::chrono::milliseconds age_step {5000};
	//! The time constant of `demand`; a test shortens it
	std::chrono::milliseconds demand_window {30000};

private:
	//! How often a waiting statement looks again: memory freed elsewhere wakes nobody
	static constexpr int64_t LOOK_MS = 100;

	struct Waiter {
		uint64_t ticket;
		int64_t priority;
		std::chrono::steady_clock::time_point arrived;
		MemoryAsk ask;
	};

	bool FitsLocked(const MemoryAsk &ask, const MemoryRoom &room) const {
		if (room.limit == 0) {
			return true;
		}
		auto promised = held.Total();
		// the first of its kind always runs: a statement must run eventually
		if (ask.compute > 0 && computing > 0 && promised + ask.compute > room.limit) {
			return false;
		}
		if (ask.read > 0 && reads > 0) {
			if (promised + ask.Total() > room.limit) {
				return false;
			}
			// a read that has just started holds little yet: what was promised counts where it is more
			auto taken = MinValue(MaxValue(room.working, promised), room.limit);
			if (double(ask.read) > double(room.limit - taken) * double(ask.free_percent) / 100 ||
			    double(held.read + ask.read) > double(room.limit) * double(ask.max_percent) / 100) {
				return false;
			}
		}
		return true;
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
		auto now = std::chrono::steady_clock::now();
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
			    (effective == best && waiter.ticket < head)) {
				head = waiter.ticket;
				best = effective;
			}
		}
		return head;
	}

	void Count(const MemoryAsk &ask, int64_t sign) {
		if (sign > 0) {
			held.read += ask.read;
			held.compute += ask.compute;
			taken_percent += ask.percent;
		} else {
			held.read -= ask.read;
			held.compute -= ask.compute;
			taken_percent -= ask.percent;
		}
		reads += ask.read > 0 ? sign : 0;
		computing += ask.compute > 0 ? sign : 0;
	}

	//! The average up to `now`: what is asked has not changed since `demand_at`
	double DemandLocked(std::chrono::steady_clock::time_point now) const {
		auto asked = taken_percent - unwanted;
		for (auto &waiter : waiting) {
			asked += waiter.ask.percent;
		}
		std::chrono::duration<double, std::milli> passed = now - demand_at;
		auto window = demand_window.count() > 0 ? double(demand_window.count()) : 1.0;
		return asked + (demand - asked) * std::exp(-passed.count() / window);
	}
	//! Before anything asked changes
	void SettleDemandLocked() {
		auto now = std::chrono::steady_clock::now();
		demand = DemandLocked(now);
		demand_at = now;
	}

	mutable mutex lock;
	std::condition_variable cv;
	MemoryAsk held;
	//! what the running statements take in percent, and the part of it nobody wants (a forgotten result)
	double taken_percent = 0;
	double unwanted = 0;
	int64_t reads = 0;
	int64_t computing = 0;
	int64_t refused = 0;
	double demand = 0;
	std::chrono::steady_clock::time_point demand_at = std::chrono::steady_clock::now();
	uint64_t next_ticket = 0;
	vector<Waiter> waiting;
};

} // namespace acl
} // namespace duckdb
