//===----------------------------------------------------------------------===//
// acl_stream_place.hpp — what a read is promised, and a Flight read's place in the line (spec 246)
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_policy.hpp"

namespace duckdb {
namespace acl {

//! The memory a statement of this session is promised while it produces: the session's operator_memory_limit (its
//! role's or group's session script sets it), never more than the pool; 0 = the session has none
idx_t StreamPromiseOf(ClientContext &context);

//! Whether `promise` fits the pool beside what the producing statements were `promised`
bool StreamPromiseFits(DatabaseInstance &db, idx_t promise, idx_t promised);

//! A Flight read's place in the line producing statements wait in, for as long as its stream is open. The door holds
//! one chunk a stream, so nothing of it counts in the quack batches' budget: only its promise does, and a session
//! without one takes no place.
class FlightStreamPlace {
public:
	enum class Outcome : uint8_t { TAKEN, REFUSED, INTERRUPTED };

	//! Waits up to acl_stream_queue_timeout, by `priority` then arrival; `interrupted` is asked meanwhile. `place` is
	//! null for a session without a promise; `refusal` says why there was no room
	static Outcome Take(DatabaseInstance &db, const shared_ptr<PolicyStore> &store, idx_t promise, int64_t priority,
	                    const std::function<bool()> &interrupted, unique_ptr<FlightStreamPlace> &place,
	                    string &refusal);

	FlightStreamPlace(shared_ptr<PolicyStore> store, idx_t promise);
	~FlightStreamPlace();
	FlightStreamPlace(const FlightStreamPlace &) = delete;
	FlightStreamPlace &operator=(const FlightStreamPlace &) = delete;

private:
	shared_ptr<PolicyStore> store;
	idx_t promise;
};

//! Whether the statement next in the line waits for memory promised to others - what ending a read nobody pulls gives
bool StreamLineShortOfPromise(DatabaseInstance &db, PolicyStore &store);

} // namespace acl
} // namespace duckdb
