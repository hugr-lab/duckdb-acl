//===----------------------------------------------------------------------===//
// acl_profile.hpp - spec 074: the execution profile
//
// duckdb's QueryProfiler is per connection and its tree dies with the query. This module registers
// a ClientContextState on every connection of the instance (ExtensionCallback::OnConnectionOpened)
// whose QueryEnd - called by duckdb after profiler->EndQuery(), for a statement, a stream's end and
// each execution of a prepared statement - walks the tree once and emits one `profile` event through
// the audit pipeline (spec 069): the statement's own wall time, thread time, rows, bytes, memory, a
// rollup per source and the plan, preorder. Numbers and names of attached catalogs and operator
// types; never the statement's text, a literal, a path or a claim value.
//
// Profiling is decided BEFORE a statement (the profiler starts at parse), per connection: a door
// sets it around what it runs; the gateway path gets it from the connection's next statement on.
//===----------------------------------------------------------------------===//
#pragma once

#include "acl_audit.hpp"
#include "duckdb/common/types/value.hpp"

namespace duckdb {
class ClientContext;
class ExtensionLoader;
class DatabaseInstance;
class SQLStatement;
class ParsedExpression;

namespace acl {
class AuditPipeline;
struct PolicyStore;
struct GuardRead;
struct LineageJob;
struct PhysicalLineage;

//! spec 151 / 200: a record a principal's DDL / USE writes into the virtual catalog - the system scalar of that name
//! with its constants - run in C++ at the statement's end (its transaction's, or after its autocommit's commit)
struct RecordCall {
	string function;
	vector<Value> args;
};

//! spec 143: where a result column comes from, read off the statement as the client wrote it - a column of one
//! virtual object, the columns a star expands to (one span, its length the result's to say), or nothing. Names
//! only; the Flight door writes them into the result's Arrow schema with the comments and tags the principal's
//! listing says.
struct ResultOrigin {
	enum class Kind : uint8_t { NONE, COLUMN, STAR };
	Kind kind = Kind::NONE;
	//! the object as a listing names it (table_catalog, table_schema, table_name); empty for a star over
	//! something that is no virtual object (a span that takes its columns and gives them no origin)
	string catalog, schema, table;
	string column; // COLUMN: as written
	//! the name the result gives the column when it can be read off the text (an alias, a reference's last part);
	//! empty when it cannot (an expression with no alias) or for a star. The door checks it against the field, so a
	//! shift (an item that makes several columns) is caught
	string name;
};

//! What the override knows at decision time and the profile needs at execution time: the seq of
//! the statement event, the batch's shared identity (door, session, principal, trace ids), the
//! statement's class and objects, and the physical names its relations resolved to.
struct ProfileNote {
	int64_t decision_seq = -1;
	//! duckdb-ext-common spec 023: acl's id of the decided statement - what its connection publishes
	//! (`AclSessionView::statement`), and a user call's connection carries
	int64_t statement_id = 0;
	//! StatementTextHash of the text the executing statement carries (`SQLStatement::query`, what
	//! duckdb reports as the current query while it runs - the same for a PREPARE and each of its
	//! executions): the note is taken by the execution whose text it is, and by nothing else.
	uint64_t text_hash = 0;
	//! spec 074 slice 3: the operator's profile level on the statement's session (-1 none)
	int8_t session_profile_override = -1;
	//! spec 078: the session's open and expiry (unix seconds) - with proto's session id, principal,
	//! door and trace, what the statement's AclConnection says while it runs (no session: empty id)
	int64_t session_opened_at = 0;
	int64_t session_expires_at = 0;
	//! spec 273: the role its session viewed the catalog as when it was decided, or ""
	string view_as;
	AuditEvent proto;
	string statement;
	vector<AuditObject> objects;
	vector<string> physical;
	//! spec 155: the physical leaf names the rewrite substituted, with the virtual leaf each stands for
	vector<std::pair<string, string>> renamed;
	//! spec 177: the lazy sources it reads - attached again before each execution
	vector<string> lazy_sources;
	//! spec 107: the statement's lineage job; each execution of it is a run (QueryEnd)
	shared_ptr<LineageJob> lineage;
	//! spec 200 stage 3: the catalog records the statement writes when it has run (RecordCall)
	vector<RecordCall> records;
	//! spec 143: the origin of each result column (a Flight session's top-level SELECT only; empty otherwise)
	vector<ResultOrigin> origins;
	//! spec 222: a session's statement - its trace deadline when decided (unix microseconds, 0 none; a door refreshes
	//! it before an execution), the statement as the client wrote it, the decision's own time, and each physical name
	//! the rewrite resolved with the virtual one it stands for (a traced plan names its scans by them)
	int64_t trace_until_us = 0;
	string client_text;
	int64_t rewrite_us = -1;
	int64_t params = -1;
	vector<std::pair<string, string>> physical_virtual;
};

//! spec 107, the pre-optimize hook: whether the running statement was decided under a principal's
//! virtual catalog (then its lineage is the worker's). For `ACL NATIVE` it also answers its principal
//! and door; for a statement nobody decided, both stay empty.
bool StatementDecidedVirtual(ClientContext &context, Principal &principal, string &door);
//! spec 120.5: who the running statement was decided for, as an object's `created_by` records it - `<issuer>|<subject>`
//! for a token, the role for a gateway's ACL ROLE; empty for the anonymous gateway and for a statement nobody decided
//! (the operator's own SQL)
string StatementAuthor(ClientContext &context);
//! spec 200: whether a query runs on the connection now - a parse then is duckdb's own, during a statement's bind or
//! execution (a type, a column list, a pragma's expansion), not a statement the client sent
bool QueryActive(ClientContext &context);
//! spec 200: whether the running statement was decided under an ACL prefix or a binding - any, the anonymous gateway's
//! included (false: the connection owner's own SQL)
bool StatementDecided(ClientContext &context);
//! spec 120.5: the principal the running statement was decided for (false: none - the operator, the anonymous gateway)
bool StatementPrincipal(ClientContext &context, Principal &out);
//! spec 107: the running statement's physical lineage, emitted by QueryEnd with its outcome.
void SetPhysicalLineage(ClientContext &context, shared_ptr<PhysicalLineage> lineage);
//! spec 107: the running statement is a PREPARE - no execution, so no run at its QueryEnd.
void MarkPreparing(ClientContext &context);

//! spec 112 §2: a door executing one prepared statement over a batch of parameter rows (Flight's
//! DoPut) - every execution inside the scope counts towards ONE run, handed on at the scope's end,
//! RUN_FAIL if any execution failed. A scope that executed nothing hands nothing on.
void LineageBatchBegin(ClientContext &context);
void LineageBatchEnd(ClientContext &context);
//! The scope form: begun at construction, ended by End() or the destructor, once
struct LineageBatchScope {
	explicit LineageBatchScope(ClientContext &context_p) : context(context_p) {
		LineageBatchBegin(context);
	}
	~LineageBatchScope() {
		End();
	}
	void End() {
		if (open) {
			open = false;
			LineageBatchEnd(context);
		}
	}
	LineageBatchScope(const LineageBatchScope &) = delete;
	LineageBatchScope &operator=(const LineageBatchScope &) = delete;

private:
	ClientContext &context;
	bool open = true;
};
//! spec 112: a door around its own Connection::Prepare - that is no execution, so no run (a SQL
//! `PREPARE` the hook sees; the door's Prepare it does not)
struct LineagePrepareScope {
	explicit LineagePrepareScope(ClientContext &context);
	~LineagePrepareScope();
	LineagePrepareScope(const LineagePrepareScope &) = delete;
	LineagePrepareScope &operator=(const LineagePrepareScope &) = delete;

private:
	ClientContext &context;
};

//! The hash a note and an execution are matched by; never the text.
uint64_t StatementTextHash(const string &text);
//! spec 157 / 159 / 196: a read's key (128 bits of the SHA-256 of its kind, object and text, hex)
string WriteGuardKey(const GuardRead &read);
//! spec 200: the guards' carrier is a marker in the statement itself - `system.main.acl_guard('<key>[,<key>…]')`, a
//! conjunct where the statement's node filters what it reads (a SELECT's WHERE - a set operation's first branch, a
//! CTE's body -, an UPDATE / DELETE's condition, a MERGE's ON, an INSERT's or a CTAS's / COPY's query, EXPLAIN's
//! statement, each part of a MultiStatement). duckdb rebinds a prepared statement at each execution, so every
//! execution's plan carries it; the pre-optimize hook takes it (TRUE in its place) and binds the reads. A view is no
//! carrier (its SQL is stored): its record carries the keys (`guards :=`). False when the statement has no such place.
unique_ptr<ParsedExpression> GuardMarker(const string &keys);
bool AttachGuardMarker(SQLStatement &statement, const string &keys);
//! spec 157 / 159: each read the keys name bound alone - a read that does not bind, or a key no longer known, refuses
void BindGuardReads(ClientContext &context, optional_ptr<PolicyStore> store, const vector<string> &keys);
//! spec 157: before a marked write is optimized, bind the role's reads its decision noted - a read that does not bind,
//! or a token no longer known, refuses the write, which is never changed for it
void RegisterWriteGuardOptimizer(DatabaseInstance &db, const shared_ptr<PolicyStore> &store);

//! The override, on its thread, per decided statement of a batch: parse and execution are one
//! Query() on one thread, so a queue on the thread meets the batch's first execution, which takes
//! it whole onto the connection - a nested query on another connection of the thread finds it empty.
void PushProfileNote(ProfileNote note);
//! The override, before a new batch: a note nobody executed (a refusal ended the batch) must not
//! name the next statement.
void ClearProfileNotes();
//! The override, on a parse it decided nothing about (no prefix): the statement that follows on
//! this thread is nobody's, and ends the note its connection kept for re-executions.
void PushProfileBoundary();
//! A door whose Prepare and execution are different calls (Flight): the note the Prepare left on
//! this connection (a PREPARE's tree is its own, so the note survives it), taken into the
//! reservation - and given back to the connection right before an execution, which takes it when
//! its text is the prepared one. `false` when the Prepare left none.
bool TakeConnectionProfileNote(ClientContext &context, ProfileNote &out);
void SetConnectionProfileNote(ClientContext &context, ProfileNote note);
//! spec 271: the text was read on the connection and not decided - a note given back for it lets nothing run any more
void DistrustGivenNote(ClientContext &context, uint64_t text_hash);

//! A door, before a statement on a connection it owns: decides from the level in force (see
//! ProfileLevelFor) and the caller's trace context whether the statement is profiled, and sets the
//! connection's profiler accordingly - never over a client's own `enable_profiling`, in either
//! direction. `session_override` is the operator's level on the session (-1 none).
//! `traced` (spec 222): the session is traced - its statements are profiled for their records whatever the level
void ProfileConnectionFor(ClientContext &context, const shared_ptr<AuditPipeline> &pipeline, const Principal &principal,
                          const string &door, const string &traceparent, int8_t session_override, bool traced = false);

//! The level in force for a statement (spec 074 slice 3), first answer wins: the operator's
//! override on the session (`acl_session_profile`), the registered policy's rule for this principal
//! and door, the connection's own `acl_profile_level` (a SET SESSION on an operator's connection,
//! else the instance's GLOBAL).
ProfileLevel ProfileLevelFor(ClientContext &context, AuditPipeline &pipeline, const Principal &principal,
                             const string &door, int8_t session_override);

//! The sampled flag of a W3C traceparent (`00-<trace>-<span>-<flags>`): flags & 1. False when the
//! text is not one.
bool TraceSampled(const string &traceparent);

void RegisterAclProfile(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);

} // namespace acl
} // namespace duckdb
