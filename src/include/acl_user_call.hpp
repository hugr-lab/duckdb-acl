//===----------------------------------------------------------------------===//
// acl_user_call.hpp - spec 207: a call in the user's context
//
// A call that is to use the user's own secrets runs on a connection of acl's, bound to the reader's session and
// marked the user's context (acl_connection's `user_context`): the secrets service resolves the user's secrets there
// and the node's on every other connection. `acl_user_call('<SELECT …>', values…)` returns its rows; the connection
// lives exactly as long as the call (a scope), and the instance keeps a registry of the open ones.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/mutex.hpp"
#include "duckdb/common/shared_ptr.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/unordered_map.hpp"

#include <atomic>

namespace duckdb {
class ClientContext;
class ExtensionLoader;

namespace acl {

//! The open call connections of an instance, by the ops id of the session each is bound to: a session that ends
//! interrupts its calls; the count is a gauge (`acl.user_calls.open`)
class UserCallRegistry {
public:
	idx_t Add(const string &session_id, weak_ptr<ClientContext> context);
	void Remove(idx_t id);
	//! the calls of a session that ended: interrupted, never waited for (the caller may hold the store's lock)
	void InterruptSession(const string &session_id);
	int64_t Open() const;

private:
	mutable mutex lock;
	idx_t next = 1;
	unordered_map<idx_t, std::pair<string, weak_ptr<ClientContext>>> calls;
};

void RegisterAclUserCall(ExtensionLoader &loader);

} // namespace acl
} // namespace duckdb
