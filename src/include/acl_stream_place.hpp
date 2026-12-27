//===----------------------------------------------------------------------===//
// acl_stream_place.hpp — a statement's place in the line for memory (spec 247)
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_memory_ask.hpp"
#include "acl_policy.hpp"

namespace duckdb {
namespace acl {

//! The pool now
MemoryRoom MemoryRoomNow(DatabaseInstance &db);
//! The caches in the pool, which duckdb evicts whenever it needs room
idx_t EvictableMemory(DatabaseInstance &db);

//! A statement's place in the line, held until it ends (a Flight result: until its stream is closed)
class MemoryPlace {
public:
	enum class Outcome : uint8_t { TAKEN, REFUSED, INTERRUPTED };

	//! Waits until `deadline`, by `priority` then arrival; `interrupted` is asked meanwhile. `place` stays null for a
	//! statement that asks nothing; `refusal` says why there was no room
	static Outcome Take(DatabaseInstance &db, const shared_ptr<PolicyStore> &store, MemoryAsk ask, int64_t priority,
	                    std::chrono::steady_clock::time_point deadline, const std::function<bool()> &interrupted,
	                    shared_ptr<MemoryPlace> &place, string &refusal);

	//! ... and takes it without waiting, for a statement that must not. Null when it asks nothing
	static shared_ptr<MemoryPlace> Join(DatabaseInstance &db, const shared_ptr<PolicyStore> &store, MemoryAsk ask);

	MemoryPlace(shared_ptr<PolicyStore> store, const MemoryAsk &ask);
	~MemoryPlace();
	MemoryPlace(const MemoryPlace &) = delete;
	MemoryPlace &operator=(const MemoryPlace &) = delete;

	//! Whether its client stopped taking its rows
	void SetForgotten(bool forgotten);

private:
	shared_ptr<PolicyStore> store;
	const MemoryAsk ask;
	mutex lock;
	bool forgotten = false;
};

//! `acl_stream_queue_timeout`'s default, seconds: the quack client's own HTTP timeout is duckdb's http_timeout (30 s),
//! and the refusal must reach it first
static constexpr idx_t STREAM_QUEUE_TIMEOUT_DEFAULT = 25;
//! Until when a statement that starts now waits for room (acl_stream_queue_timeout)
std::chrono::steady_clock::time_point StreamQueueDeadline(DatabaseInstance &db);

//! Whether a statement waits for memory - what ending a result nobody takes gives
bool MemoryLineStuck(DatabaseInstance &db, PolicyStore &store);

} // namespace acl
} // namespace duckdb
