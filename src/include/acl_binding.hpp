//===----------------------------------------------------------------------===//
// acl_binding.hpp
//
// Spec 200: a connection bound to a principal. A door binds the connection it makes for a client's session (C++,
// never SQL); a gateway or an application that embeds duckdb binds a connection of its own to a role
// (`acl_bind_role`). Every statement on a bound connection is the principal's: the text is the client's as written,
// parsed by duckdb with our statements' rules, and a principal written in it is refused. A binding is never changed
// nor cleared: a new user is a new connection.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/main/client_context_state.hpp"

#include <atomic>
#include <deque>
#include <unordered_set>

namespace duckdb {
class ClientContext;

namespace acl {

//! What the door says about the statement it is about to run - the trace and lineage context of its call (spec 069 /
//! 107: a header, else the connection's own settings, else the session's record), and the bulk load it composed
struct BoundCall {
	string correlation_id;
	string traceparent;
	string lineage_parent;
	string lineage_root;
	string lineage_job;
	//! spec 049 / 173: the statement is the Flight door's own composed load (INSERT, CREATE TABLE, MERGE, DELETE over
	//! its arrow_scan) - the exemption the text form `ACL INGEST` carried, now the door's to set and never a text's
	bool ingest = false;
	//! spec 201: a native connection's call (Flight's `x-acl-statement-mode: native`) - each statement the client wrote
	//! no marker before is decided as if written `ACL NATIVE`; passthrough judged per statement
	bool native = false;
	//! spec 223: a pool's call that acts for a user - the handle of the pool session's record of that user; the call's
	//! statements are decided as the user's (never a session of the user's: `session_connection` false) on the pool's
	//! connection. Set by the door under the connection's `exec`, for the call alone
	string acting;
	//! spec 223: who `acting` stands for - "<issuer>\x1f<subject>", the same across the records of one user: what a
	//! text decided on the connection is decided for (a prepared statement's later execution, its record renewed)
	string acting_key;
};

struct PolicyStore;

class AclBinding : public ClientContextState {
public:
	static constexpr const char *KEY = "acl_binding";
	enum class Kind : uint8_t { SESSION, ROLE };

	AclBinding(Kind kind, string value, string door, case_insensitive_map_t<string> claims = {},
	           string door_connection = string(), bool user_call = false, int64_t user_call_statement = 0);

	//! a door's session (its handle) or a role
	const Kind kind;
	const string value;
	//! the door that bound it (`flight`, `quack`), or `gateway` for acl_bind_role
	const string door;
	//! ROLE: the claims the binding carries - they replace the role's default claims of the same name
	const case_insensitive_map_t<string> claims;
	//! the quack door's connection id - what the request headers it noted are kept by (spec 107)
	const string door_connection;
	//! spec 207: acl's own connection for a call in the user's context, bound to the reader's session - what runs
	//! there is published with `user_context` (the secrets service resolves the user's secrets there and nowhere
	//! else) and opens no call of its own. Set only by acl's code (BindUserCall)
	const bool user_call;
	//! duckdb-ext-common spec 023: the id of the caller's statement the call is part of - what the call's connection
	//! publishes as its statement (0 = none)
	const int64_t user_call_statement;
	//! spec 270: a function granted AS USER was admitted on this call's connection - from here on it opens remote files
	//! only (UserCallFileSystem). Set by the rewriter as it decides the call's text, before anything is bound
	std::atomic<bool> remote_files_only {false};

	BoundCall Call() const;
	void SetCall(BoundCall call);

	//! The door's own statements on the connection (a session's scripts, spec 181) run as the node, unbound, while
	//! one is open - set only by the door's C++
	bool Internal() const {
		return internal.load() > 0;
	}
	void EnterInternal() {
		internal++;
	}
	void LeaveInternal() {
		internal--;
	}

	//! The connection's binding, if it has one
	static shared_ptr<AclBinding> Get(ClientContext &context);

	//! spec 200 stage 4: the texts acl decided on this connection (by StatementTextHash) - what may run on it. `mode`:
	//! the role the session views the catalog as, or "" - a text decided in one mode is not decided in another (spec
	//! 273)
	void NoteDecided(uint64_t text_hash, const string &mode);
	bool Decided(uint64_t text_hash, const string &mode) const;
	//! spec 271: this text was read again and not decided - what was decided of it before, for whichever user and mode,
	//! no longer lets it run
	void NoteUndecided(uint64_t text_hash);

	//! The grammar extension a bound connection parses with: duckdb's grammar, ours around each statement
	static constexpr const char *GRAMMAR = "acl_bound";

private:
	mutable mutex lock;
	BoundCall call;
	std::atomic<idx_t> internal {0};
	//! bounded: the oldest decided text goes first
	static constexpr idx_t MAX_DECIDED = 4096;
	unordered_set<uint64_t> decided;
	struct DecidedText {
		uint64_t text;
		uint64_t key; // in `decided`: the text, the user and the mode it was decided for
	};
	std::deque<DecidedText> decided_order;
};

//! The role the session bound here views the catalog as (spec 120.3), or ""
string BoundViewAs(PolicyStore &store, const AclBinding &binding);

//! spec 200 stage 4b: an ordinary connection parses with `acl` - the ACL prefix covering one statement, the management
//! statements under it, ATTACH … LINEAGE - switched on as the connection opens (and, at load, on each one open); a
//! connection owner who sets its grammar extensions names `acl` among them to keep reading prefixes
void ActivateAclGrammar(ClientContext &context);

//! Binds `context`'s connection to a door's session. Throws if the connection is bound already.
void BindSession(ClientContext &context, const string &handle, const string &door,
                 const string &door_connection = string());
//! spec 207: binds acl's own connection for a call in the user's context to the reader's session. Throws if bound.
void BindUserCall(ClientContext &context, const string &handle, const string &door, int64_t statement = 0);
//! spec 207: `context` is acl's connection for a call in the user's context
bool IsUserCallConnection(const ClientContext &context);
//! Binds `context`'s connection to a role (acl_bind_role). Throws if the connection is bound already.
void BindRole(ClientContext &context, const string &role, case_insensitive_map_t<string> claims);

//! The door's call context for the statements it runs while this lives, cleared after
class BoundCallScope {
public:
	BoundCallScope(ClientContext &context, BoundCall call);
	~BoundCallScope();

private:
	shared_ptr<AclBinding> binding;
};

//! The door's own statements on a bound connection, run as the node while this lives (spec 181's scripts)
class DoorInternalScope {
public:
	explicit DoorInternalScope(ClientContext &context);
	~DoorInternalScope();

private:
	shared_ptr<AclBinding> binding;
};

} // namespace acl
} // namespace duckdb
