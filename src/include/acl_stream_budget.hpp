//===----------------------------------------------------------------------===//
// acl_stream_budget.hpp — the line producing statements wait in (spec 080, spec 187, spec 246)
//
// A quack statement's stream holds what it produces until the client fetches it. Since spec 187 those
// batches live in duckdb's buffer pool (acl_stream_pool.hpp) and the share the streams may hold together
// is `acl_node_stream_budget`; this is the line a statement waits in before it starts producing: it is
// admitted when nothing else produces, or when the caller's `room` says one more stream fits (its first
// batch, in the budget and in the pool). The line is ordered by priority then arrival (spec 085); a
// statement that finds no room WAITS - a sticky session's next statement waits on its node for
// capacity - up to a timeout, then fails with the reason. A Flight read waits in the same line for what it was
// promised (spec 246); the door holds one chunk of it, so it is no quack stream for the batches' budget.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/common.hpp"
#include "duckdb/common/mutex.hpp"

#include <chrono>
#include <cmath>
#include <condition_variable>
#include <functional>

namespace duckdb {
namespace acl {

class StreamBudget {
public:
	//! Wait until this statement heads the line and `room(producing)` says it fits beside the statements producing - or
	//! nothing else produces: a statement must run eventually - or `timeout` passes. The line is ordered by priority,
	//! then arrival (spec 085: a resource group's `queue_priority`); a waiting statement gains one level per `age_step`
	//! it has waited, so no priority starves another past the timeout. `room` is asked under the line's
	//! lock (polled while waiting: the memory it reads frees elsewhere); `interrupted` is polled too (the
	//! client went away). True when admitted (one more producing); false on the timeout (counted as
	//! refused). Throws nothing of its own.
	//! `promise` (spec 246): the memory the statement may take while it produces, 0 = none stated; `room` is told what
	//! the producing ones were promised together, and Release gives the same number back.
	//! `batches` false: a Flight read, counted in `reading` and not in `producing`.
	bool Acquire(const std::function<bool(idx_t producing, idx_t promised)> &room, std::chrono::milliseconds timeout,
	             const std::function<bool()> &interrupted, bool &was_interrupted, int64_t priority = 0,
	             idx_t promise = 0, bool batches = true);
	//! A producing statement ended
	void Release(idx_t promise = 0, bool batches = true);

	struct Snapshot {
		idx_t producing = 0;
		//! the Flight reads among those that hold a promise
		idx_t reading = 0;
		idx_t promised = 0;
		idx_t queued = 0;
		//! what the statement next in the line asks (0: none waits, or it asks nothing)
		idx_t head_promise = 0;
		//! what the producing statements were promised and the waiting ones ask, averaged over `demand_window`: an
		//! autoscaler looks now and then, and a line that comes and goes between its looks still shows here
		idx_t demand = 0;
		int64_t refused = 0;
	};
	Snapshot Now() const;

	//! How long a waiting statement takes to gain one priority level (spec 085); a test shortens it
	std::chrono::milliseconds age_step {5000};
	//! The time constant of `demand`; a test shortens it
	std::chrono::milliseconds demand_window {30000};

private:
	struct Waiter {
		uint64_t ticket;
		int64_t priority;
		std::chrono::steady_clock::time_point arrived;
		idx_t promise;
	};
	mutable mutex lock;
	std::condition_variable cv;
	idx_t promised = 0;
	idx_t producing = 0;
	idx_t reading = 0;
	int64_t refused = 0;
	double demand = 0;
	std::chrono::steady_clock::time_point demand_at = std::chrono::steady_clock::now();
	uint64_t next_ticket = 0;
	vector<Waiter> waiting;
	//! The ticket served next: the highest priority after aging, the earliest arrival among equals
	uint64_t HeadLocked(std::chrono::steady_clock::time_point now) const;
	void LeaveLocked(uint64_t ticket);
	//! The average up to `now`: what is asked has not changed since `demand_at`
	double DemandLocked(std::chrono::steady_clock::time_point now) const;
	//! Before anything asked changes
	void SettleDemandLocked();
};

// header-only, so the invariant test compiles it on its own (test/cpp/test_acl_stream_budget.cpp)
inline uint64_t StreamBudget::HeadLocked(std::chrono::steady_clock::time_point now) const {
	uint64_t head = 0;
	int64_t best = 0;
	bool any = false;
	for (auto &waiter : waiting) {
		auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(now - waiter.arrived).count();
		auto step = age_step.count() > 0 ? age_step.count() : 1;
		auto effective = waiter.priority + waited / step;
		if (!any || effective > best || (effective == best && waiter.ticket < head)) {
			head = waiter.ticket;
			best = effective;
			any = true;
		}
	}
	return head;
}

inline double StreamBudget::DemandLocked(std::chrono::steady_clock::time_point now) const {
	auto asked = double(promised);
	for (auto &waiter : waiting) {
		asked += double(waiter.promise);
	}
	std::chrono::duration<double, std::milli> passed = now - demand_at;
	auto window = demand_window.count() > 0 ? double(demand_window.count()) : 1.0;
	return asked + (demand - asked) * std::exp(-passed.count() / window);
}

inline void StreamBudget::SettleDemandLocked() {
	auto now = std::chrono::steady_clock::now();
	demand = DemandLocked(now);
	demand_at = now;
}

inline void StreamBudget::LeaveLocked(uint64_t ticket) {
	for (auto it = waiting.begin(); it != waiting.end(); ++it) {
		if (it->ticket == ticket) {
			waiting.erase(it);
			return;
		}
	}
}

inline bool StreamBudget::Acquire(const std::function<bool(idx_t producing, idx_t promised)> &room,
                                  std::chrono::milliseconds timeout, const std::function<bool()> &interrupted,
                                  bool &was_interrupted, int64_t priority, idx_t promise, bool batches) {
	was_interrupted = false;
	std::unique_lock<std::mutex> guard(lock);
	auto ticket = next_ticket++;
	auto arrived = std::chrono::steady_clock::now();
	SettleDemandLocked();
	waiting.push_back(Waiter {ticket, priority, arrived, promise});
	auto deadline = arrived + timeout;
	auto fits = [&]() {
		return HeadLocked(std::chrono::steady_clock::now()) == ticket &&
		       (producing + reading == 0 || !room || room(producing, promised));
	};
	// judged once per look: the room is what the producing statements hold, and one admitted just before may count
	// its bytes after this look - a second look refused a statement that had fitted, its wait not over
	bool admitted = false;
	while (true) {
		if (fits()) {
			admitted = true;
			break;
		}
		if (interrupted && interrupted()) {
			was_interrupted = true;
			break;
		}
		if (std::chrono::steady_clock::now() >= deadline) {
			break;
		}
		cv.wait_for(guard, std::chrono::milliseconds(100));
	}
	SettleDemandLocked();
	if (!admitted) {
		// leaving the line: whoever is its head now is served next
		LeaveLocked(ticket);
		if (!was_interrupted) {
			refused++;
		}
		cv.notify_all();
		return false;
	}
	LeaveLocked(ticket);
	(batches ? producing : reading)++;
	promised += promise;
	cv.notify_all();
	return true;
}

inline void StreamBudget::Release(idx_t promise, bool batches) {
	{
		lock_guard<mutex> guard(lock);
		SettleDemandLocked();
		auto &held = batches ? producing : reading;
		if (held > 0) {
			held--;
		}
		promised = promised >= promise ? promised - promise : 0;
	}
	cv.notify_all();
}

inline StreamBudget::Snapshot StreamBudget::Now() const {
	lock_guard<mutex> guard(lock);
	Snapshot now;
	now.producing = producing;
	now.reading = reading;
	now.promised = promised;
	now.queued = waiting.size();
	now.refused = refused;
	auto at = std::chrono::steady_clock::now();
	now.demand = idx_t(DemandLocked(at));
	if (!waiting.empty()) {
		auto head = HeadLocked(at);
		for (auto &waiter : waiting) {
			if (waiter.ticket == head) {
				now.head_promise = waiter.promise;
			}
		}
	}
	return now;
}

} // namespace acl
} // namespace duckdb
