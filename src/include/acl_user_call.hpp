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
class DatabaseInstance;
class ExtensionLoader;

namespace acl {

//! The open call connections of an instance, by the ops id of the session each is bound to: a session that ends
//! interrupts its calls; the count is a gauge (`acl.user_calls.open`)
class UserCallRegistry {
public:
	//! spec 270: `most` (0 = no bound) is the node's, its last quarter for principals who hold less than a quarter; a
	//! call past it is refused by 0 - never made to wait: the calls it would wait for may be its own statement's
	idx_t Add(const string &session_id, const string &principal, idx_t most);
	//! the connection the call runs on, once it is made
	void Attach(idx_t id, weak_ptr<ClientContext> context);
	void Remove(idx_t id);
	//! the calls of a session that ended: interrupted, never waited for (the caller may hold the store's lock)
	void InterruptSession(const string &session_id);
	int64_t Open() const;
	//! spec 270: loads, before the instance's first call, the extensions whose fallback credentials a call holds off.
	//! Looked for once: one that comes later is seen as a file is opened (UserCallFileSystem)
	void LoadCredentialExtensions(DatabaseInstance &db);

private:
	mutex load_lock;
	bool load_tried = false;
	mutable mutex lock;
	idx_t next = 1;
	struct OpenCall {
		string session_id;
		string principal;
		weak_ptr<ClientContext> context;
	};
	unordered_map<idx_t, OpenCall> calls;
};

void RegisterAclUserCall(ExtensionLoader &loader);

} // namespace acl
} // namespace duckdb
