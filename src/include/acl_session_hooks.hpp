//===----------------------------------------------------------------------===//
// acl_session_hooks.hpp — acl's side of the acl_connection contract (spec 078)
//
// duckdb-ext-common's contracts/acl_connection.hpp is what another extension compiles against: the
// per-connection AclConnection and the AclSessionHooks registry of session observers. This is how
// acl fills them: SessionNotifier delivers the opens and the closes of the store's sessions to the
// observers - never under the store's lock (an observer may call back into acl), a session's close
// never before its open (a close that arrives while its open is being delivered waits for it), each
// exactly once, a session's renewed tokens between the two, one at a time (spec 229) - and the two calls that put a
// statement's session on its connection and take it off.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_connection.hpp"

#include "duckdb/common/mutex.hpp"
#include "duckdb/common/random_engine.hpp"

#include <atomic>
#include <condition_variable>
#include <deque>
#include <unordered_map>
#include <unordered_set>

namespace duckdb {
namespace acl {

class SessionNotifier {
public:
	//! An observer call slower than this is counted (the client's connect waits on an open)
	static constexpr int64_t SLOW_CALL_MS = 100;

	//! At load: the instance's registry, or null when the one there speaks another contract version
	void Attach(shared_ptr<AclSessionHooks> hooks_p);

	//! Under the store's lock, right before the session is inserted: from here its close waits for
	//! its open to be delivered. A no-op while nobody observes.
	void BeginOpen(const string &session_id);
	//! Outside the store's lock, before the handle is returned: every observer's OnSessionOpen, the
	//! token by reference for the call only; then any close that came meanwhile.
	void Opened(const SessionOpenInfo &info, const string &access_token);
	//! spec 229 - under the store's lock, when a session's client came with a newer token: its turn among the
	//! session's renewals, which are delivered in this order. From here the session's close waits for it.
	idx_t BeginRenewal(const string &session_id);
	//! Outside the store's lock: every observer's OnSessionRenewed once the turns before are done, the token by
	//! reference for the call only; then any close that came meanwhile. Every BeginRenewal is followed by one.
	void Renewed(const SessionOpenInfo &info, const string &access_token, idx_t turn);
	//! Outside the store's lock: returns once the renewals announced so far for the session are delivered
	void AwaitRenewals(const string &session_id);
	//! Under the store's lock, wherever a session record is removed: queued for Flush().
	void QueueClose(const string &session_id, const string &reason);
	//! Outside the store's lock: every queued close, to every observer.
	void Flush();

	//! For the gauges: observer calls that threw, and that took longer than SLOW_CALL_MS
	int64_t Failures() const {
		return failures.load();
	}
	int64_t Slow() const {
		return slow.load();
	}
	//! The observers registered now; -1 when the instance's registry speaks another contract
	int64_t ObserverCount() const;

private:
	//! One session's renewals: the turns given out, and the one being delivered
	struct Turns {
		idx_t given = 0;
		idx_t done = 0;
	};
	//! An observer's call, timed and counted; what it throws is dropped
	template <class CALL>
	void Tell(CALL &&call);
	//! Caller holds `lock`: the close that waited for the session's open and renewals is due
	void ReleaseCloseLocked(const string &session_id);

	shared_ptr<AclSessionHooks> hooks;
	bool refused = false;
	mutex lock;
	std::condition_variable turned;
	std::unordered_set<string> opening;
	std::unordered_map<string, Turns> renewing;
	std::unordered_map<string, string> deferred;
	std::deque<std::pair<string, string>> closes;
	std::atomic<int64_t> failures {0};
	std::atomic<int64_t> slow {0};

public:
	//! Set by Attach when the registry was refused (reported by the caller once)
	void MarkRefused() {
		refused = true;
	}
};

//! A statement under a session is about to run on `context`: its session goes on the connection
//! (AclConnection::Publish). False when the connection state could not be reached (another contract).
bool PublishStatementSession(ClientContext &context, AclSessionView view);
//! The statement ended (or the next one runs under no session): the session comes off, and the statement's trace
//! with it (spec 204).
void WithdrawStatementSession(ClientContext &context);
//! spec 204: the running statement's trace goes on `context` (AclConnection::PublishTrace) - with or without a
//! session. False when the connection state could not be reached (another contract).
bool PublishStatementTrace(ClientContext &context, AclStatementTrace trace);
//! spec 204: the trace of the statement running on `context`, or false (nothing published, another contract)
bool CurrentStatementTrace(ClientContext &context, AclStatementTrace &out);
//! spec 204: a W3C traceparent acl sends on - version 00, 32 + 16 lowercase hex ids not all zero, two hex flags
bool WellFormedTraceparent(const string &text);
//! spec 204: a traceparent for a statement the caller sent none for - random trace and span ids, flags 00
string MintTraceparent(RandomEngine &random);

//! spec 204: acl's own work for a statement, on a connection of acl's (a native user's write into the secrets
//! service): the statement's trace is published there while the scope lives, so what that work calls carries it.
//! A connection acl decides nothing on keeps it: its QueryBegin withdraws only what it published itself.
class StatementTraceScope {
public:
	StatementTraceScope(ClientContext &context, const AclStatementTrace *trace);
	~StatementTraceScope();

private:
	ClientContext &context;
	bool published = false;
};

} // namespace acl
} // namespace duckdb
