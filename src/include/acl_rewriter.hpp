// The AST rewriter (specs/001): resolves virtual names to their replacement form (RENAME or
// SUBQUERY), bakes claim constants, substitutes virtual-function arguments, gates functions and
// capabilities - all before bind. Every denial throws, so a recognized ACL prefix never falls back
// to the native parser (FALLBACK would silently re-parse it).

#pragma once

#include "acl_audit.hpp"
#include "acl_policy.hpp"
#include "acl_profile.hpp"

namespace duckdb {
class SQLStatement;

namespace acl {

//! The bounded taxonomy every refusal names (spec 069): the one dimension a denial counter carries,
//! beside the free text a client reads. Grows by a spec, never by a message.
enum class Reason : uint8_t {
	NO_ACCESS,
	CAPABILITY,
	READ_ONLY,
	FUNCTION_DENIED,
	STATEMENT_TYPE,
	UNCHECKED_PREDICATE,
	SETTING_DENIED,
	PARSE,
	PRINCIPAL,
	MGMT_UNAUTHORIZED,
	DDL_HOME,
	DRAINING,
	AT_CAPACITY,
	WRONG_RESOURCE_GROUP, // spec 096: a node of another resource group than the principal's
	TYPE_DENIED,          // spec 099: a type of a catalog other than `system`
	SOURCE_ERROR,
	UNAVAILABLE,
	WRITE_POLICY,
	POLICY_ERROR,
	ACT_AS // spec 223: a pool's call acting for a user that cannot be run as the user
};
const char *ReasonCode(Reason reason);

//! Note the reason of the refusal about to be thrown. Thread-local, so a refusal thrown anywhere
//! under the rewrite names its code without the exception carrying it: the override that catches
//! the exception takes it back once, and a code nobody noted falls to the phase the override was in.
void NoteDenyReason(Reason reason);
//! The reason noted since the last take, cleared; empty when nothing was noted.
string TakeDenyReason();

//! What the rewrite of one batch decided, per statement (spec 069): the class, every object it
//! touched with the capability the decision needed, and what the decision cost. The entry of the
//! statement being rewritten is the last one, so a refusal thrown mid-walk leaves what was decided
//! up to it.
struct LineageJob;

struct AuditTrail {
	struct Statement {
		string statement;
		vector<AuditObject> objects;
		int64_t rewrite_us = -1;
		string detail; // what the walk found the statement to be beyond its class: `drain`
		//! spec 074: the physical names the rewrite resolved the statement's relations to - what a
		//! scan in the execution profile is attributed to (its attached database), never emitted
		vector<string> physical;
		//! spec 155: the physical leaf names the rewrite put where the client named a virtual object of another name
		//! (physical leaf, virtual leaf) - what a principal's error says instead
		vector<std::pair<string, string>> renamed;
		//! spec 222: each physical name resolved (a key), with the virtual name it stands for; the parameters the
		//! statement takes (a count - never a value)
		vector<std::pair<string, string>> physical_virtual;
		int64_t params = -1;
		//! spec 177: the lazy sources (NodeTraits::lazy_sources) it reads, attached by the rewrite - each execution
		//! attaches them again if they went idle since
		vector<string> lazy_sources;
		//! spec 074: whether an execution follows (a dropped statement has none) and the hash of the
		//! text the executing statement carries - what the profile matches its execution by, so a
		//! follow-up, a nested query or a later statement never takes this one's note
		bool executes = true;
		uint64_t text_hash = 0;
		//! spec 107: the statement's lineage job, captured before the rewrite (null when out of scope)
		shared_ptr<LineageJob> lineage;
		//! spec 200 stage 3: the catalog records the statement writes at its end (no statement after it)
		vector<RecordCall> records;
		//! spec 114: the session's catalog / schema the statement was read under (a USE earlier in the
		//! batch included); empty = none in force
		string use_catalog;
		string use_schema;
		//! spec 143: the origin of each result column, noted before the rewrite (see ResultOrigin)
		vector<ResultOrigin> origins;
	};
	vector<Statement> statements;
	//! spec 143: note each statement's result origins - a Flight session's batch, the one door that writes them
	bool origins = false;
	//! spec 200 stage 4b: a prefixed statement as the client wrote it - its text past the prefix's head, what
	//! `current_query()` answers (duckdb's statement text holds the head: a token, a session handle); unset otherwise
	optional_ptr<const string> client_text;
};

//! Rewrite every statement of one ACL batch in place, under one verified principal
//! `metadata_only` (spec 120.3, the override's one decision for a view-as session): listings answer, nothing reads rows
void RewriteStatements(vector<unique_ptr<SQLStatement>> &statements, const Principal &principal,
                       const ParserOptions &options, PolicyStore &store, AuditTrail *trail = nullptr,
                       bool metadata_only = false);

//! Rewrite a policy template into a bindable form by baking every marker to NULL: used at write time
//! to derive the column names and types of a query-defined object (spec 010). `expression` picks the
//! shape - a full SELECT (views, table-function macros) or a single expression (scalar macros).
//! `param_types` types the NULLs a probe substitutes for acl_arg(n) - an untyped NULL binds to the
//! wrong type whenever the result depends on an argument, so a declared signature makes the probe
//! meaningful (and a declared RETURNS makes it unnecessary).
string BakeTemplateForProbe(const string &sql, const ParserOptions &options, bool expression,
                            const vector<string> &param_types);

//! spec 042 / 194: the stream a statement drains - the id the drain call (`acl_quack_scan_data` /
//! `scan_data_from_quack_client`) carries as its first argument when that call is the direct source of ONE INSERT
//! (`INSERT INTO t SELECT * FROM <drain>('<id>', …)`, no WHERE, no CTE), read on duckdb's AST; '' otherwise
string DrainedStreamId(const vector<unique_ptr<SQLStatement>> &statements);

//! The (qualifier, column) pairs an expression names. Every reference must be qualified: without a
//! side we cannot tell whose column it is, and a reference is only visible when its columns are.
vector<std::pair<string, string>> QualifiedColumnRefs(const string &expression, const ParserOptions &options);

} // namespace acl
} // namespace duckdb
