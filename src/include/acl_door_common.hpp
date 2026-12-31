//===----------------------------------------------------------------------===//
// acl_door_common.hpp — what both doors do the same way, written once
//
// The Flight door and the quack door each grew a PEM reader, a JSON escaper and
// the serve preconditions of their own, and the copies had started to disagree
// (the 2026-09-03 review): one escaper emitted control bytes raw, one door refused
// a cleartext non-local bind and the other did not. A door is a place where a
// disagreement is a hole, so the shared parts live here, compiled into every build.
//===----------------------------------------------------------------------===//
#pragma once

#include "acl_policy.hpp"

#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/execution/expression_executor_state.hpp"

namespace duckdb {
namespace acl {

//! The store an acl_* scalar belongs to, reached through the function's own info (AclScalarInfo), so
//! nothing here is a process global (spec 041). The shared form is for a callback that may outlive
//! the call - the quack door's live discovery document (specs 062/063). Once three copies: the admin
//! functions, the Flight door and the quack door each had their own.
PolicyStore &StoreOf(ExpressionState &state);

//! spec 120.5: for the duration of an admin function that creates objects, the statement's author (StatementAuthor) is
//! what the policy writers record as `created_by` - read on the thread that runs the function, cleared on the way out
class AuthorScope {
public:
	explicit AuthorScope(ExpressionState &state);
	//! a principal's own CREATE (spec 016/018): the rewriter's follow-up names its author - the follow-up carries no
	//! decision of its own; such a write is never source-gated, so no roles are kept
	explicit AuthorScope(const string &author);
	~AuthorScope();
	AuthorScope(const AuthorScope &) = delete;
	AuthorScope &operator=(const AuthorScope &) = delete;

private:
	string author;
	string roles; // the author's roles, when the source gate bound it (spec 118.3) - else empty
	const string *previous_author = nullptr;
	const string *previous_roles = nullptr;
};
shared_ptr<PolicyStore> SharedStoreOf(ExpressionState &state);

//! The argument readers every acl_* scalar uses. `fn` and `what` name the function and the argument
//! in the refusal of a NULL; an optional argument past the last column answers its fallback.
string RequiredArg(DataChunk &args, idx_t col, idx_t row, const char *fn, const char *what);
//! spec 152: a role argument - required and never '' (every role is '' for a function grant alone, spec 072: a grant,
//! a mapping or a scope stored for '' would name no role)
string RoleArg(DataChunk &args, idx_t col, idx_t row, const char *fn);
string OptionalArg(DataChunk &args, idx_t col, idx_t row, const string &fallback);
//! spec 116: a virtual or physical name argument, read with the key rules and returned as its
//! canonical key (`'sales."Order Items"'` -> `sales.Order Items`); a malformed name is refused
string KeyArg(DataChunk &args, idx_t col, idx_t row, const char *fn, const char *what);
//! A name given as text, as its canonical key ('' stays '')
string NameKey(const string &text, const char *fn, const char *what);
//! spec 116: a catalog name argument - one identifier, as its key (`"a.b"` for a name with a dot)
string CatalogArg(DataChunk &args, idx_t col, idx_t row, const char *fn, const char *what);
string CatalogKey(const string &text, const char *fn, const char *what);
string Trimmed(string value);

//! A JSON string literal, quotes included: `"` and `\` escaped, every control byte below 0x20 as
//! `\u00XX`. Anything that reaches a JSON document from a token - a subject, a role, a claim - goes
//! through this, or a client parsing `acl_sessions()` breaks on the first odd byte.
string JsonQuote(const string &value);

//! A certificate or key argument: inline PEM if it opens with the armor, otherwise a path/URI read
//! through duckdb's own filesystem (the spec 023/053 pattern - a local file works out of the box,
//! an operator's secret manager or object store rides httpfs). `fn` names the calling function in
//! a refusal; `what` is "certificate" or "private key". A non-PEM document is refused here rather
//! than reaching the TLS stack as a cryptic init error.
string ReadPemArg(ClientContext &context, const string &arg, const char *what, const char *fn);
//! spec 140: seconds between a door's re-reads of its certificate when it was served from local files
//! (acl_door_certificate_refresh, GLOBAL; 0 = read once, at serve)
idx_t DoorCertificateRefresh(DatabaseInstance &db);

//! spec 280: how many connections (quack) or calls (Flight) of one address a door serves at once before it knows whose
//! they are (acl_max_unidentified_per_address, GLOBAL; 0 = no limit), and what the audit says of a refusal
int64_t MostUnidentifiedPerAddress(DatabaseInstance &db);
string UnidentifiedRefusal(const string &address);

//! The host part of a listen uri as either door writes it: `quack:host:port`, `grpc://host:port`,
//! `grpc+tls://host:port` or a bare `host:port`; a bracketed IPv6 literal keeps its brackets.
string ListenHost(const string &uri);

//! What no door may serve past (specs 041/053, one rule for both): a policy source is configured,
//! anonymous admin is off - and, unless TLS terminates here or the
//! caller opted into a cleartext server explicitly (`cleartext_ok`: quack's `plain` mode, for a
//! TLS-terminating proxy upstream), the bind is loopback only, because a cleartext door must not
//! leave the machine. `fn` names the calling function in the refusal.
void RefuseUnlessServable(ClientContext &context, PolicyStore &store, const char *fn, const string &host, bool has_tls,
                          bool cleartext_ok);

} // namespace acl
} // namespace duckdb
