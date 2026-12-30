//===----------------------------------------------------------------------===//
// acl_stream_pool.hpp — a quack stream's batches inside duckdb's buffer pool (spec 187)
//
// A producing quack statement seals its result into batches that wait in the stream's buffer, then in
// the served map until the client acknowledges them - memory duckdb's buffer manager never saw, so
// `memory_limit` did not bound a node full of clients (design/083: +1 GiB over a 256 MB limit). Each
// sealed batch now takes its bytes from the pool before it is published (tag EXTENSION: duckdb evicts
// its caches for it) and gives them back when the batch's memory is freed, wherever that happens.
// A batch the pool refuses PARKS its producer, as a full stream buffer does; the batch the client waits
// for next (no earlier batch of its stream still in the buffer) is admitted anyway, accounted without
// eviction, so a stream cannot deadlock. What the client holds unacknowledged is the fetch window's
// (spec 077), and a stream short of room keeps its window at one batch.
// Header-only: the decision is tested on its own (test/cpp/test_acl_stream_pool.cpp).
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/mutex.hpp"
#include "duckdb/common/optional_ptr.hpp"
#include "duckdb/common/vector.hpp"
#include "duckdb/parallel/interrupt.hpp"

#include <chrono>
#include <functional>
#include <map>
#include <set>

namespace duckdb {
namespace acl {

class StreamPool {
public:
	//! One stream's batches admitted and still in its buffer, by index with their bytes: the head rule reads them
	struct Stream {
		std::map<idx_t, idx_t> pending;
		//! The batches taken: all up to `taken_to`, and those beyond it
		idx_t taken_to = 0;
		std::set<idx_t> taken;
		//! The stream's last batch found no room: its fetch window stays at one batch until a batch finds room again
		bool short_of_room = false;
		//! A batch of this stream ever found no room: a reconnect cache keeping every payload of it lets them go
		bool pressed = false;
		//! The stream was aborted (spec 230): its producers wait for nothing, their batches are dropped by its buffer
		bool closed = false;
		//! When the client last took a batch, or the first one was made (spec 247)
		std::chrono::steady_clock::time_point moved = std::chrono::steady_clock::now();
	};

	//! A client sends its batches at once and a little out of order: this many get in before their turn
	static constexpr idx_t LOAD_AHEAD = 16;
	enum class Admit : uint8_t {
		AGAIN,    //! admitted before: a retry after the stream buffer said full - the batch carries its bytes
		RESERVED, //! the pool gave the bytes (evicting what it could)
		FORCED,   //! the head of its stream: accounted without eviction, whatever the room
		PARKED,   //! no room: the producer waits for a pop or a free (`interrupt` fires)
		CLOSED,   //! the stream was aborted: nothing accounted, the buffer drops the batch
	};

	//! The decision for batch `index` of `stream`, `bytes` large. `budget` (0 = none) bounds what the streams hold
	//! together; `reserve(n)` asks the pool (false = refused), `force(n)` accounts without asking. With no room a batch
	//! gets in only as the head of its stream - no earlier batch of it still in the buffer: the client waits for it -
	//! the stream buffer's own rule. A parked batch has an earlier one pending, whose pop wakes it, so no stream
	//! deadlocks. What the client holds unacknowledged is bounded by the fetch window, which a stream short of room
	//! keeps at one batch (the FETCH handler reads `short_of_room`). `retry`: the caller asks again for a batch that
	//! was parked, and it is one park. `load`: the batches are a client's, who numbers them (spec 269) - sent
	//! backwards, each would be the head, so past LOAD_AHEAD waiting ones it is only the one after those taken
	Admit Decide(Stream &stream, idx_t index, idx_t bytes, idx_t budget, const std::function<bool(idx_t)> &reserve,
	             const std::function<void(idx_t)> &force, optional_ptr<const InterruptState> interrupt,
	             bool retry = false, bool load = false) {
		lock_guard<mutex> guard(lock);
		if (stream.pending.count(index) > 0) {
			return Admit::AGAIN;
		}
		if (stream.closed) {
			return Admit::CLOSED;
		}
		bool in_budget = budget == 0 || held + bytes <= budget;
		Admit answer;
		if (in_budget && reserve(bytes)) {
			stream.short_of_room = false;
			answer = Admit::RESERVED;
		} else {
			stream.short_of_room = true;
			stream.pressed = true;
			bool head = stream.pending.empty() ||
			            (stream.pending.begin()->first > index && (!load || stream.pending.size() < LOAD_AHEAD)) ||
			            (load && index == stream.taken_to + 1);
			if (!head) {
				if (interrupt) {
					waiters.push_back(*interrupt);
				}
				parked += retry ? 0 : 1;
				return Admit::PARKED;
			}
			force(bytes);
			forced++;
			answer = Admit::FORCED;
		}
		if (stream.pending.empty()) {
			stream.moved = std::chrono::steady_clock::now(); // there was nothing to take until now
		}
		stream.pending.emplace(index, bytes);
		held += bytes;
		return answer;
	}

	//! The server took batch `index` of `stream` off its buffer: it blocks no later batch now
	void Popped(Stream &stream, idx_t index) {
		vector<InterruptState> wakes;
		{
			lock_guard<mutex> guard(lock);
			stream.pending.erase(index);
			stream.taken.insert(index);
			while (!stream.taken.empty() && *stream.taken.begin() <= stream.taken_to + 1) {
				stream.taken_to = MaxValue(stream.taken_to, *stream.taken.begin());
				stream.taken.erase(stream.taken.begin());
			}
			stream.moved = std::chrono::steady_clock::now();
			wakes = TakeWaitersLocked();
		}
		Wake(wakes);
	}

	//! Batch `index` of `stream` was freed (sent and acknowledged, or dropped with its stream): its bytes leave the
	//! streams' total - the caller gives them back to the pool
	void Freed(Stream &stream, idx_t index, idx_t bytes) {
		vector<InterruptState> wakes;
		{
			lock_guard<mutex> guard(lock);
			held = held >= bytes ? held - bytes : 0;
			stream.pending.erase(index);
			wakes = TakeWaitersLocked();
		}
		Wake(wakes);
	}

	//! `stream` was aborted: whoever waits is woken - a producer of this stream finds it closed, the others wait again.
	//! Under one lock with the parking, so no producer parks behind a close it did not see
	void Close(Stream &stream) {
		vector<InterruptState> wakes;
		{
			lock_guard<mutex> guard(lock);
			stream.closed = true;
			wakes = TakeWaitersLocked();
		}
		Wake(wakes);
	}

	//! A batch being built grew by `bytes` (accounted without asking: the builder cannot wait) - it counts against
	//! the budget like a sealed one, so the producers park sooner
	void Grow(idx_t bytes) {
		lock_guard<mutex> guard(lock);
		held += bytes;
	}

	//! A batch being built gave back `bytes` (sealed and admitted, or dropped)
	void Shrink(idx_t bytes) {
		vector<InterruptState> wakes;
		{
			lock_guard<mutex> guard(lock);
			held = held >= bytes ? held - bytes : 0;
			wakes = TakeWaitersLocked();
		}
		Wake(wakes);
	}

	//! A batch gave back its build's `bytes` for its own decision, which takes them again or parks: no room was made,
	//! so nobody is woken (spec 230 - parked producers retrying woke each other without end)
	void StepAside(idx_t bytes) {
		lock_guard<mutex> guard(lock);
		held = held >= bytes ? held - bytes : 0;
	}

	//! A silent client's unread result was released (spec 230)
	void Released() {
		lock_guard<mutex> guard(lock);
		released++;
	}

	//! Whether batches of `stream` wait in its buffer for the client, which took none for `idle`
	bool Unread(const Stream &stream, std::chrono::seconds idle = std::chrono::seconds(0)) const {
		lock_guard<mutex> guard(lock);
		return !stream.pending.empty() && std::chrono::steady_clock::now() - stream.moved >= idle;
	}

	bool ShortOfRoom(const Stream &stream) const {
		lock_guard<mutex> guard(lock);
		return stream.short_of_room;
	}

	bool Pressed(const Stream &stream) const {
		lock_guard<mutex> guard(lock);
		return stream.pressed;
	}

	struct Snapshot {
		idx_t held = 0;
		int64_t parked = 0;
		int64_t released = 0;
		int64_t forced = 0;
	};
	Snapshot Now() const {
		lock_guard<mutex> guard(lock);
		Snapshot now;
		now.held = held;
		now.parked = parked;
		now.released = released;
		now.forced = forced;
		return now;
	}

private:
	vector<InterruptState> TakeWaitersLocked() {
		auto taken = std::move(waiters);
		waiters.clear();
		return taken;
	}
	//! Outside the lock; a needless wake only makes a producer retry. Never throws: a free runs in a destructor
	static void Wake(vector<InterruptState> &wakes) {
		for (auto &state : wakes) {
			try {
				state.Callback();
			} catch (std::exception &) {
				// a state that cannot be called back wakes nobody
			}
		}
	}

	mutable mutex lock;
	idx_t held = 0;
	int64_t parked = 0;
	int64_t released = 0;
	int64_t forced = 0;
	vector<InterruptState> waiters;
};

} // namespace acl
} // namespace duckdb
