//===----------------------------------------------------------------------===//
//                         acl
//
// acl_trace.hpp
//
// Spec 222: a client traces its own statements. A session whose principal holds the explicit `trace` capability is
// switched into tracing (`SET SESSION TRACE`); each statement it runs leaves a record - the client's text, the
// outcome and the error it was told, the virtual objects, the timings, the rows; with `explain` too the plan and the
// per-object profile in virtual names. The records live here, in the instance's memory (weighed into its buffer
// pool), and are read through `platform.traces`: a principal its own, `observe` everyone's with literals as `?`.
// Never an audit event (spec 069): the audit sees only that a session is traced.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/common.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/unordered_map.hpp"
#include "acl_audit.hpp"
#include "acl_pool_bytes.hpp"
#include "acl_principal.hpp"

#include <deque>

namespace duckdb {
class ExtensionLoader;
namespace acl {

struct PolicyStore;

//! The node's defaults and limits (the GLOBAL settings' own defaults)
constexpr int64_t TRACE_DEFAULT_MINUTES = 15;
constexpr int64_t TRACE_MAX_MINUTES = 60;       // acl_trace_max_minutes
constexpr int64_t TRACE_KEEP_MINUTES = 60;      // acl_trace_keep_minutes
constexpr int64_t TRACE_MAX_RECORDS = 10000;    // acl_trace_max_records: per session
constexpr int64_t TRACE_MAX_BYTES = 64LL << 20; // acl_trace_max_bytes: the node's
constexpr idx_t TRACE_MAX_TEXT = 256 * 1024;    // a statement's text, cut past it
constexpr idx_t TRACE_MAX_SCOPES = 4096;        // read scopes kept for the views that read them

//! One operator of a traced statement's plan (with `explain`): spec 074's node, named by the virtual object it scans
struct TracePlanNode {
	int64_t id = 0;
	int64_t parent = -1;
	int64_t depth = 0;
	string type;
	//! a scan's virtual object; `policy` for a scan of something the client did not name (a row policy's lookup, a
	//! guard's read); '' for any other operator
	string object;
	int64_t rows = 0;
	int64_t rows_scanned = 0;
	int64_t timing_us = 0;
	int64_t filters = 0;
	int64_t projections = 0;
	bool dynamic_filters = false;
};

//! A virtual object's share of a traced statement (with `explain`)
struct TraceObjectProfile {
	string object;
	int64_t scans = 0;
	int64_t rows = 0;
	int64_t rows_scanned = 0;
	int64_t timing_us = 0;
	int64_t filters = 0;
	int64_t projections = 0;
	bool dynamic_filters = false;
};

struct TraceRecord {
	int64_t ts_us = 0;
	//! when the record goes: the trace's end + acl_trace_keep_minutes
	int64_t expires_us = 0;
	int64_t seq = 0;
	//! who reads it back: `<issuer>|<subject>` (TraceIdentity); '' for a principal with no subject - read by its
	//! session
	string identity;
	string session;
	string door;
	string subject;
	vector<string> roles;
	string statement;
	//! ok / error / denied
	string outcome;
	//! what the client was told; `error_class` its class alone (what `observe` reads)
	string error;
	string error_class;
	string text;
	bool text_truncated = false;
	vector<AuditObject> objects;
	int64_t decide_us = -1;
	int64_t exec_us = -1;
	int64_t rows_out = -1;
	int64_t params = -1;
	//! the principal held `explain`: what follows is recorded
	bool explained = false;
	int64_t rows_scanned = -1;
	int64_t bytes_read = -1;
	int64_t peak_memory = -1;
	vector<TraceObjectProfile> objects_profile;
	vector<TracePlanNode> plan;
	bool plan_truncated = false;

	idx_t Bytes() const;
};

//! Who reads: every record (`observe`), or a principal's own - by identity, or by session for one with no subject
struct TraceReadScope {
	bool all = false;
	//! literals as `?`, the error its class (`observe`)
	bool redact = false;
	string identity;
	string session;
};

class TraceRegistry {
public:
	TraceRegistry() = default;
	TraceRegistry(const TraceRegistry &) = delete;
	TraceRegistry &operator=(const TraceRegistry &) = delete;

	//! Keep a record: a credential statement's literals replaced, the text cut at TRACE_MAX_TEXT; the oldest of its
	//! session past `max_records`, then the oldest of the node past `max_bytes`, dropped (and counted)
	void Add(TraceRecord record, int64_t max_records, int64_t max_bytes);
	//! The records a scope reads, newest first; what has expired is dropped first
	vector<TraceRecord> Read(const TraceReadScope &scope);
	//! A scope kept under a fresh random key - what a read of `platform.traces` carries in place of the reader
	string NoteScope(TraceReadScope scope);
	bool ScopeOf(const string &key, TraceReadScope &out);
	//! How many records a session left (what `RESET SESSION TRACE` answers)
	int64_t CountOf(const string &session);

	int64_t HeldBytes();
	int64_t HeldRecords();
	int64_t Recorded() const {
		return recorded.load();
	}
	int64_t Dropped() const {
		return dropped.load();
	}

	//! the bytes held, counted in the instance's buffer pool (spec 190)
	PoolHeld pool;

private:
	void DropFront();           // under lock
	void Purge(int64_t now_us); // under lock

	mutex lock;
	std::deque<shared_ptr<TraceRecord>> records;
	unordered_map<string, int64_t> per_session;
	idx_t bytes = 0;
	int64_t next_seq = 0;
	//! the soonest a kept record expires: a purge before it has nothing to do
	int64_t earliest_expiry = NumericLimits<int64_t>::Maximum();
	unordered_map<string, TraceReadScope> scopes;
	std::deque<string> scope_order;
	std::atomic<int64_t> recorded {0};
	std::atomic<int64_t> dropped {0};
};

//! `<issuer>|<subject>` of a principal with a subject; '' for a role a gateway asserts (a role is not a person)
string TraceIdentity(const Principal &principal);
//! The text with every string and number literal as `?` and its comments gone, read on duckdb's tokens; a text the
//! tokenizer cannot read whole is `?` from where it stops
string RedactLiterals(const string &text);
//! ... and a statement that carries a credential kept up to its object's name: `CREATE SECRET s (redacted)` (spec 281)
string RedactCredentials(const string &text);
//! Whether a text holds a statement that carries a credential - `CREATE | ALTER SECRET | USER`, `ATTACH`, a `SET` of a
//! setting named for one - or a call of a function that takes one (`create_user`, `reset_user_password`, `acl_*`), read
//! on duckdb's tokens, behind `ACL`, `EXPLAIN` or `PREPARE … AS` too
bool CarriesCredential(const string &text);

//! spec 222's functions: `acl_session_trace(session, minutes)` (the statements' target) and `acl_traces([key])`
void RegisterAclTrace(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);

} // namespace acl
} // namespace duckdb
