//===----------------------------------------------------------------------===//
// acl_stream_place.hpp — a statement's place in the line for memory (spec 247)
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_memory_ask.hpp"
#include "acl_policy.hpp"

#include "duckdb/parser/parsed_data/transaction_info.hpp"

namespace duckdb {
namespace acl {

//! The pool now
MemoryRoom MemoryRoomNow(DatabaseInstance &db);
//! The caches in the pool, which duckdb evicts whenever it needs room
idx_t EvictableMemory(DatabaseInstance &db);

//! Around a statement that may be refused in its collector's hook (spec 253). duckdb ends a client's transaction at any
//! error by its default; nothing of a refused statement has run, so the transaction goes on. Only the refusal changes
//! the connection's rule, and it holds until the statement's error is out
class MemoryRefusalScope {
public:
	explicit MemoryRefusalScope(ClientContext &context);
	~MemoryRefusalScope();
	MemoryRefusalScope(const MemoryRefusalScope &) = delete;
	MemoryRefusalScope &operator=(const MemoryRefusalScope &) = delete;

	//! In the hook
	[[noreturn]] void Refuse(const string &refusal);

private:
	ClientContext &context;
	const TransactionInvalidationPolicy policy;
	bool refused = false;
};

//! A running statement as the node counts it, until it ends (a Flight result: until its stream is closed): its place in
//! the line for memory, when it asked for some, and how the guard ends it (spec 275: whatever it asked)
class MemoryPlace {
public:
	enum class Outcome : uint8_t { TAKEN, REFUSED, INTERRUPTED };

	//! Waits until `deadline`, by `priority` then arrival; `interrupted` is asked meanwhile. A statement that
	//! asks nothing does not wait; `refusal` says why there was no room
	static Outcome Take(DatabaseInstance &db, const shared_ptr<PolicyStore> &store, MemoryAsk ask, int64_t priority,
	                    std::chrono::steady_clock::time_point deadline, const std::function<bool()> &interrupted,
	                    shared_ptr<MemoryPlace> &place, string &refusal);

	//! ... and takes it without waiting, for a statement that must not
	static shared_ptr<MemoryPlace> Join(DatabaseInstance &db, const shared_ptr<PolicyStore> &store, MemoryAsk ask,
	                                    bool &fits);

	MemoryPlace(shared_ptr<PolicyStore> store, const MemoryAsk &ask);
	~MemoryPlace();
	MemoryPlace(const MemoryPlace &) = delete;
	MemoryPlace &operator=(const MemoryPlace &) = delete;

	//! Whether it holds a part of the line: without one, ending it gives nobody the memory they wait for
	bool InLine() const {
		return ask.Any();
	}
	//! How many threads its read may use
	idx_t Threads() const {
		return ask.threads;
	}
	//! Whether its client stopped taking its rows
	void SetForgotten(bool forgotten);
	//! spec 259: how the statement is ended when the node is short of memory (MemoryPlaces::Statement::end)
	void EndBy(std::function<shared_ptr<void>()> end);
	//! ... and that it was
	bool Ended() const {
		return ended;
	}

private:
	shared_ptr<PolicyStore> store;
	const MemoryAsk ask;
	mutex lock;
	bool forgotten = false;
	uint64_t number = 0;
	std::atomic<bool> ended {false};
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
