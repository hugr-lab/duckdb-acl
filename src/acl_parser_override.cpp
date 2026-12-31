#include "acl_parser_override.hpp"
#include "acl_list_items.hpp"

#include "acl_admin_sql.hpp"
#include "acl_mgmt_answer.hpp"
#include "acl_platform.hpp"
#include "acl_attach_lineage.hpp"
#include "acl_audit_pipeline.hpp"
#include "acl_binding.hpp"
#include "acl_grammar.hpp"
#include "acl_grammar_util.hpp"
#include "acl_profile.hpp"
#include "acl_lineage.hpp"
#include "acl_rewriter.hpp"
#include "acl_scan_util.hpp"
#include "acl_session_hooks.hpp"
#include "acl_statement_depth.hpp"
#ifdef ACL_TSQL_ENABLED
#include "acl_tds_door.hpp"
#endif
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/operator/cast_operators.hpp"
#include "duckdb/common/query_location.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/exception/parser_exception.hpp"
#include "duckdb/common/helper.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/main/connection_manager.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/extension_callback_manager.hpp"
#include "duckdb/planner/extension_callback.hpp"
#include "duckdb/parser/grammar_extension.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/peg/compiled_grammar.hpp"
#include "duckdb/parser/parsed_data/create_info.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/attach_statement.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/multi_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"

#include <algorithm>
#include <cstring>

namespace duckdb {
namespace acl {

bool &InAclParse() {
	static thread_local bool in_parse = false;
	return in_parse;
}

namespace {

//! spec 204: a statement the caller sent no traceparent for gets one acl makes (random ids, flags 00), marked
//! `trace_minted` on its events - so the node's own work for it (a write into the secrets service) carries one trace
//! from acl's event to tresor-server's audit
void MintTraceWhenMissing(PolicyStore &store, AuditEvent &proto) {
	if (proto.traceparent.empty()) {
		proto.traceparent = MintTraceparent(store.trace_ids);
		proto.trace_minted = true;
	}
}

struct AclPrefix {
	enum class Kind { NONE, ROLE, TOKEN, SESSION, ADMIN, INGEST };
	Kind kind = Kind::NONE;
	string value;
	//! The statement's trace (spec 069): `TRACE '<correlation id>'` / `PARENT '<traceparent>'`,
	//! written after the principal by whoever composes the prefix, carried onto every event about it
	string correlation_id;
	string traceparent;
	//! spec 107: the client's lineage context - `LINEAGE PARENT '<ns/job/run>' [ROOT '<...>'] [JOB '<name>']`
	LineageContext lineage;
	//! spec 200: ROLE - the claims that replace the role's default claims of the same name (a role binding's)
	case_insensitive_map_t<string> claims;
	//! spec 223: SESSION - `value` is a pool's record of a user (a call that acts for the user): the statement is the
	//! user's on the pool's connection, never a session of the user's own
	bool acting = false;
};

//! spec 150 / 200: the prefix a head stands for, held to the prefix's rules - each marker once, a lineage parent a run
//! reference
AclPrefix PrefixOf(const GrammarPrefix &head) {
	AclPrefix prefix;
	switch (head.kind) {
	case GrammarPrefix::Kind::ROLE:
		prefix.kind = AclPrefix::Kind::ROLE;
		break;
	case GrammarPrefix::Kind::TOKEN:
		prefix.kind = AclPrefix::Kind::TOKEN;
		break;
	case GrammarPrefix::Kind::SESSION:
		// a session stands for a token a door already verified (spec 040)
		prefix.kind = AclPrefix::Kind::SESSION;
		break;
	case GrammarPrefix::Kind::INGEST:
		// spec 049: the door's own composition for its ingest INSERT - the remainder is the INSERT itself
		prefix.kind = AclPrefix::Kind::INGEST;
		break;
	case GrammarPrefix::Kind::ADMIN:
		prefix.kind = AclPrefix::Kind::ADMIN;
		break;
	}
	prefix.value = head.value;
	prefix.claims = head.claims;
	// each marker at most once: the one the door or the gateway composed is the statement's, and a second one
	// written in the SQL text behind it must not replace it (the 2026-09-04 review)
	if (head.lineage_written > 1) {
		throw ParserException("acl_rewrite: ACL LINEAGE may be written once in a prefix");
	}
	using MarkerKind = GrammarPrefix::MarkerKind;
	// a marker is written once whatever its value - an empty one included
	bool written[GrammarPrefix::MARKER_KINDS] = {};
	for (auto &marker : head.markers) {
		auto &seen = written[static_cast<uint8_t>(marker.kind)];
		if (seen) {
			throw ParserException("acl_rewrite: ACL %s may be written once%s", MarkerWords(marker.kind),
			                      marker.kind == MarkerKind::TRACE || marker.kind == MarkerKind::PARENT ? " in a prefix"
			                                                                                            : "");
		}
		seen = true;
		if (marker.kind == MarkerKind::TRACE || marker.kind == MarkerKind::PARENT) {
			(marker.kind == MarkerKind::TRACE ? prefix.correlation_id : prefix.traceparent) = marker.value;
			continue;
		}
		// spec 107: `LINEAGE [PARENT '<ns/job/run>'] [ROOT '<ns/job/run>'] [JOB '<name>']`
		string *target = marker.kind == MarkerKind::LINEAGE_PARENT ? &prefix.lineage.parent
		                 : marker.kind == MarkerKind::LINEAGE_ROOT ? &prefix.lineage.root_parent
		                                                           : &prefix.lineage.job;
		// spec 109: a parent the transport would have to drop is refused here, where the client can still hear
		// it - judged before the bound, which would cut its runId
		string malformed;
		if (marker.kind != MarkerKind::LINEAGE_JOB && !LineageRunRefCheck(marker.value, malformed)) {
			throw ParserException("acl_rewrite: ACL %s: %s", MarkerWords(marker.kind), malformed);
		}
		*target = BoundLineage(marker.value);
	}
	return prefix;
}

//===--------------------------------------------------------------------===//
// ACL ADMIN management grammar (spec 008)
//
// Recognized forms compile - with NO side effects at parse time - into synthesized
// `SELECT acl_<fn>(<constants>)` statements that run through the normal pipeline into the existing
// admin functions. Values travel as ConstantExpression nodes, never as SQL text. Anything that does
// not start with a management form stays the native ADMIN passthrough (`ACL ADMIN CREATE TABLE ...`
// is still plain DDL); a management form with a typo is an error, never a fallthrough.
//===--------------------------------------------------------------------===//

//! Token reader over the management text (words, dotted identifiers, quoted values)

//! A parse error of the rest carries the offset of what was parsed, and duckdb draws it under the whole text - the
//! prefix, a token or a session handle included, the caret in the wrong place (the 2026-10-24 review). Drawn here
//! against the text that was parsed, or - a compiler's own segment - not drawn at all.
//! With errors as JSON the position is left as it is: duckdb sends it unrendered, and it counts in the client's
//! own text - the rest.
template <class FUNC>
void ParseOfRest(const string *parsed, bool errors_as_json, FUNC &&parse) {
	try {
		parse();
	} catch (ParserException &ex) {
		ErrorData error(ex);
		if (errors_as_json || error.ExtraInfo().find("position") == error.ExtraInfo().end()) {
			throw;
		}
		if (parsed) {
			error.AddErrorLocation(*parsed);
			throw ParserException(error.ExtraInfo(), error.RawMessage());
		}
		auto info = error.ExtraInfo();
		info.erase("position");
		info.erase("location");
		throw ParserException(info, error.RawMessage());
	}
}

bool ErrorsAsJson(const ParserOptions &options) {
	return options.context && Settings::Get<ErrorsAsJSONSetting>(*options.context);
}

//! spec 223: a statement a pool runs for a user reads nothing of the pool's connection - its variables (a session
//! script's, `acl_session_*`) and settings are the pool's. `getvariable` / `current_setting` anywhere in the statement
//! as rewritten (the principal's own call, or a policy body's, expanded) refuse it - read on duckdb's tokens of the
//! statement as duckdb prints it
void RefuseConnectionReads(SQLStatement &statement) {
	auto tokens = SqlTokens(statement.ToString());
	for (idx_t i = 0; i + 1 < tokens.size(); i++) {
		auto name = tokens[i].text;
		if (name.size() >= 2 && name.front() == '"' && name.back() == '"') {
			name = name.substr(1, name.size() - 2);
		}
		bool setting = StringUtil::CIEquals(name, "current_setting");
		if (setting && i + 3 < tokens.size() && tokens[i + 2].text == "'acl_metadata_max_rows'" &&
		    tokens[i + 3].text == ")") {
			continue; // acl's own listing bound (spec 115), a node setting - never a principal's text
		}
		// spec 272: and what lists them, the pool's prepared statements with them
		static const case_insensitive_set_t READS = {"getvariable", "duckdb_variables", "duckdb_settings",
		                                             "duckdb_prepared_statements", "which_secret"};
		if (tokens[i + 1].text == "(" && (READS.count(name) || setting)) {
			NoteDenyReason(Reason::ACT_AS);
			throw BinderException("acl: act_as - a statement run for a user reads no variable or setting of the "
			                      "pool's connection (%s)",
			                      StringUtil::Lower(name));
		}
	}
}

//! spec 120.3: the one refusal of a view-as session outside the rewriter
[[noreturn]] void RefuseInViewAs() {
	NoteDenyReason(Reason::STATEMENT_TYPE);
	throw BinderException("acl: a view-as session reads metadata only - RESET SESSION VIEW AS leaves it");
}

//! The principal a prefix stands for. A role is itself, a token is verified here, and a session is a
//! handle a door already exchanged a token for (spec 040) - so this is the one place that turns any
//! of the three into a principal, and the one place that refuses.
void ResolvePrincipal(PolicyStore &store, const AclPrefix &prefix, Principal &out) {
	if (prefix.kind == AclPrefix::Kind::SESSION || prefix.kind == AclPrefix::Kind::INGEST) {
		string reason;
		if (!store.SessionPrincipal(prefix.value, out, reason)) {
			NoteDenyReason(Reason::PRINCIPAL);
			throw BinderException("acl_rewrite: session %s", reason);
		}
		// a session is a connection of the client's own (spec 050), so a setting may live on it
		// (spec 068); the ingest prefix carries the door's composed INSERT and sets nothing. Spec 223: a pool's record
		// of a user is no connection of the user's - the pool's is shared by every user it acts for
		out.session_connection = prefix.kind == AclPrefix::Kind::SESSION && !prefix.acting;
		PolicyStore::SessionRef ref;
		if (store.SessionRefOf(prefix.value, ref)) {
			out.session = ref.id; // the ops id, for what the statement records about its session
		}
		return;
	}
	bool is_token = prefix.kind == AclPrefix::Kind::TOKEN;
	if (!store.VerifyPrincipal(is_token, prefix.value, out)) {
		NoteDenyReason(Reason::PRINCIPAL);
		throw BinderException("acl_rewrite: %s verification failed", is_token ? "token" : "role");
	}
	if (!is_token) {
		// spec 200: the gateway chose the role, and so its claims - they replace the role's defaults of that name
		for (auto &claim : prefix.claims) {
			out.claims[claim.first] = claim.second;
		}
	}
}

//! The audit's view of one prefixed batch (spec 069): filled as the override learns who and what,
//! emitted once per statement decided - or once for the refusal that ended the batch, naming the
//! statement it stopped at and what had been decided up to it. Every event is emitted whatever the
//! level (the counters are a state of the node) and recorded only where the level says so.
struct StatementAudit {
	StatementAudit(AuditPipeline *audit, PrincipalTextRegistry &texts) : audit(audit), texts(texts) {
		TakeDenyReason();    // a stale note from a refusal nobody audited must not name this one
		ClearProfileNotes(); // spec 074: nor may a note of a statement nobody executed
		proto.kind = "statement";
		proto.door = "gateway";
	}

	AuditPipeline *audit;
	//! spec 155: where a principal's decided statements are known, whatever the audit level or sink
	PrincipalTextRegistry &texts;
	AuditEvent proto; // what every event of the batch shares: door, session, principal, trace
	int8_t session_level = -1;
	int8_t session_profile = -1;   // spec 074 slice 3: the operator's profile level on the session
	int64_t session_opened_at = 0; // spec 078: for the statement's AclConnection
	int64_t session_expires_at = 0;
	string view_as; // spec 273: the bound session's mode as the statement is decided
	AuditTrail trail;
	//! What the override was doing when an exception nobody noted escaped: it names the code
	Reason phase = Reason::PARSE;
	//! spec 117: the class a refusal names when it came before any statement was compiled (`manage`)
	string refused_statement;
	//! spec 222: the session's store and trace deadline (unix microseconds, 0 none), and the statement as the client
	//! wrote it - what a traced statement's record says, refused or run
	PolicyStore *session_store = nullptr;
	int64_t session_trace_until = 0;
	string client_text;

	//! The batch runs under a session: its door, its ops id and its own level name the events
	void OnSession(PolicyStore &store, const string &handle) {
		PolicyStore::SessionRef ref;
		if (store.SessionRefOf(handle, ref)) {
			proto.door = ref.door;
			proto.session = ref.id;
			proto.principal = ref.principal; // known before anything is judged: a parse refusal names it too
			session_level = ref.audit_level;
			session_profile = ref.profile_override;
			session_opened_at = ref.opened_at;
			session_expires_at = ref.expires_at;
			session_store = &store;
			session_trace_until = ref.trace_until_us;
		}
	}

	void Decided(const AuditTrail::Statement &stmt, bool allowed, const string &code, const string &reason) {
		if (allowed && stmt.executes && stmt.statement != "native" && proto.detail != "anonymous") {
			// spec 155: whichever connection runs it, and whenever, its error is a principal's
			PrincipalText text;
			text.renamed = stmt.renamed;
			text.lazy_sources = stmt.lazy_sources;
			for (auto &object : stmt.objects) {
				NamePath path;
				string ignored;
				if (!NamePath::TryFromKey(object.name, path, ignored) || path.Parts().empty()) {
					continue;
				}
				// a name a CREATE / DROP / temp offers is the client's own: its leaf is said back as the table's,
				// never its parts as a schema or a database the statement resolved
				if (object.capability == "create" || object.capability == "drop" || object.capability == "temp") {
					text.target_leaves.push_back(StringUtil::Lower(path.Parts().back()));
					continue;
				}
				for (auto &part : path.Parts()) {
					text.object_parts.push_back(StringUtil::Lower(part));
				}
			}
			texts.Note(stmt.text_hash, std::move(text));
		}
		if (!audit) {
			return;
		}
		AuditEvent event = proto;
		if (stmt.statement == "manage" || stmt.statement == "native" || stmt.statement == "secrets") {
			event.kind = "admin"; // spec 200: a bound connection's batch may hold a native statement beside queries
		}
		event.level = allowed ? AuditLevel::DECISIONS : AuditLevel::DENIED;
		event.recorded = audit->Records(event.level, session_level);
		event.statement = stmt.statement;
		event.objects = stmt.objects;
		event.rewrite_us = stmt.rewrite_us;
		if (!stmt.detail.empty()) {
			event.detail = stmt.detail; // what the walk found it to be (`drain`), judged on the AST
		}
		event.allowed = allowed;
		event.reason_code = code;
		event.reason = reason;
		auto seq = audit->Emit(std::move(event));
		if (allowed && stmt.executes) {
			// spec 074: what the execution's profile needs to name this decision and its sources
			ProfileNote note;
			note.decision_seq = seq;
			note.statement_id = audit->NextStatementId();
			note.text_hash = stmt.text_hash;
			note.session_profile_override = session_profile;
			note.session_opened_at = session_opened_at;
			note.view_as = view_as;
			note.session_expires_at = session_expires_at;
			note.proto = proto;
			note.statement = stmt.statement;
			note.objects = stmt.objects;
			note.physical = stmt.physical;
			note.renamed = stmt.renamed;
			note.lazy_sources = stmt.lazy_sources;
			note.origins = stmt.origins;
			note.records = stmt.records; // spec 200 stage 3
			if (!proto.session.empty()) {
				// spec 222: what a traced execution records - the session may be traced from its next execution on (a
				// prepared statement), so a session's statement carries its text whether or not it is traced now
				note.trace_until_us = session_trace_until;
				// the text a record keeps, and one byte past it to say it was cut (TraceRegistry::Add)
				note.client_text = client_text.substr(0, TRACE_MAX_TEXT + 1);
				note.rewrite_us = stmt.rewrite_us;
				note.params = stmt.params;
				note.physical_virtual = stmt.physical_virtual;
			}
			if (stmt.lineage) {
				stmt.lineage->decision_seq = seq; // spec 107: the run names its decision
				note.lineage = stmt.lineage;
			}
			PushProfileNote(std::move(note));
		}
	}

	void Allowed() {
		for (auto &stmt : trail.statements) {
			Decided(stmt, true, string(), string());
		}
	}

	void Denied(const std::exception &ex) {
		auto code = TakeDenyReason();
		if (code.empty()) {
			code = ReasonCode(phase);
		}
		AuditTrail::Statement last;
		if (trail.statements.empty()) {
			last.statement = refused_statement;
		} else {
			last = trail.statements.back();
			if (proto.kind == "admin") {
				// a management batch is authorized as a whole: the refusal names every call in it
				// rather than whichever happened to be compiled last
				last.objects.clear();
				for (auto &stmt : trail.statements) {
					last.objects.insert(last.objects.end(), stmt.objects.begin(), stmt.objects.end());
				}
			}
		}
		ErrorData error(ex);
		Decided(last, false, code, AuditReasonText(code, error.RawMessage()));
		RecordRefusal(last, code, error);
	}

	//! spec 222: a refusal of a traced session's statement is its record - it never reaches an execution
	void RecordRefusal(const AuditTrail::Statement &last, const string &code, const ErrorData &error) {
		if (!session_store || proto.session.empty() || session_trace_until <= 0) {
			return;
		}
		try {
			auto now = Timestamp::GetCurrentTimestamp().value;
			if (session_trace_until <= now) {
				return;
			}
			TraceRecord record;
			record.ts_us = now;
			record.identity = TraceIdentity(proto.principal);
			record.session = proto.session;
			record.door = proto.door;
			record.subject = proto.principal.subject;
			record.roles = proto.principal.roles;
			record.statement = last.statement;
			record.outcome = "denied";
			// what the client is told: a store's failure by its class alone (spec 211), any other refusal as raised
			auto shown = PolicyStoreRefusal(error);
			record.error = shown.empty() ? error.RawMessage() : shown;
			record.error_class = code;
			record.text = client_text;
			record.objects = last.objects;
			record.decide_us = last.rewrite_us;
			session_store->RecordTrace(std::move(record), session_trace_until);
		} catch (...) { // NOLINT: a record is never worth the refusal
		}
	}
};

//! spec 211: a principal refused by the policy store is told the failure's class only (PolicyStoreRefusal) - the
//! store's text is the operator's, in the audit's reason Denied recorded; the anonymous operator reads it as it is
void ThrowPrincipalStoreRefusal(const std::exception &ex, const StatementAudit &audit) {
	if (audit.proto.detail == "anonymous") {
		return;
	}
	auto refusal = PolicyStoreRefusal(ErrorData(ex));
	if (!refusal.empty()) {
		throw BinderException(refusal);
	}
}

//! The admin function a compiled management statement calls (`SELECT acl_<fn>(...)`), or ""
string MgmtCallName(SQLStatement &stmt) {
	if (stmt.type != StatementType::SELECT_STATEMENT) {
		return string();
	}
	auto &node = *stmt.Cast<SelectStatement>().node;
	if (node.type != QueryNodeType::SELECT_NODE) {
		return string();
	}
	auto &select = node.Cast<SelectNode>();
	if (select.from_table && select.from_table->type == TableReferenceType::TABLE_FUNCTION) {
		// the compiled form that answers rows (`SELECT * FROM acl_check_catalog(...)`, spec 039)
		auto &function = select.from_table->Cast<TableFunctionRef>().function;
		if (function && function->GetExpressionClass() == ExpressionClass::FUNCTION) {
			return function->Cast<FunctionExpression>().FunctionName().GetIdentifierName();
		}
		return string();
	}
	if (select.select_list.size() != 1 || select.select_list[0]->GetExpressionClass() != ExpressionClass::FUNCTION) {
		return string();
	}
	return select.select_list[0]->Cast<FunctionExpression>().FunctionName().GetIdentifierName();
}

//! spec 093: the audit object of a compiled `ACL CLUSTER` call - the item's identity, never its spec
//! (a source's path is a physical name, and the audit carries none): `<kind>:<name>`
AuditObject ClusterAuditObject(SQLStatement &stmt, const string &call) {
	auto &select = stmt.Cast<SelectStatement>().node->Cast<SelectNode>();
	if (select.from_table && select.from_table->type == TableReferenceType::TABLE_FUNCTION) {
		// spec 178: a read the platform part compiled to a table function (`SELECT * FROM acl_cluster_…(…)`) writes
		// no item - its name is the object
		return AuditObject {call, "cluster"};
	}
	auto &args = select.select_list[0]->Cast<FunctionExpression>().GetArguments();
	auto arg = [&](idx_t i) {
		return i < args.size() ? args[i].GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue().ToString()
		                       : string();
	};
	string kind, name;
	if (call == "acl_cluster_extension") {
		kind = "extension";
		name = arg(2);
	} else if (call == "acl_cluster_attach" || call == "acl_cluster_detach") {
		kind = "source";
		name = arg(1);
	} else {
		kind = "setting";
		name = arg(2);
	}
	return AuditObject {kind + ":" + name, "cluster"};
}

//! Is `name_lower` *called* anywhere in the query - the identifier followed by its open parenthesis?
//! Allocation-free, because every unprefixed statement passes through here, so it must not copy the
//! query to lowercase.
//!
//! The parenthesis is not pedantry: the resolver embeds the name it is looking up as a literal in its
//! own catalog SQL, so a bare occurrence says nothing about what the statement does. A call is what a
//! generated ingest statement always contains and a quoted name never is.
//! The table function a quack server generates to drain a client's streamed insert. Never a name a
//! client can author: it is on the denylist for a principal, and this statement is the server's own.
//! Two names: the embedded door (spec 063) drains through `acl_quack_scan_data`, but a stock quack
//! co-loaded and serving alongside still generates the original `scan_data_from_quack_client`. The
//! fence catches BOTH, so either server's unprefixed drain fails closed here.
constexpr const char *STREAM_SCAN = "acl_quack_scan_data";
constexpr const char *STREAM_SCAN_LEGACY = "scan_data_from_quack_client";

bool CallsFunctionNamed(const string &query, const char *name_lower, idx_t name_size) {
	if (query.size() < name_size) {
		return false;
	}
	auto end = query.end();
	auto ci_match = [](char a, char b) {
		return StringUtil::CharacterToLower(a) == b;
	};
	for (auto it = query.begin();;) {
		it = std::search(it, end, name_lower, name_lower + name_size, ci_match);
		if (it == end) {
			return false;
		}
		auto after = it + UnsafeNumericCast<int64_t>(name_size);
		if (after != end && *after == '"') {
			after++; // a quoted identifier is the same call: `"name"(...)`
		}
		while (after != end && StringUtil::CharacterIsSpace(*after)) {
			after++;
		}
		if (after != end && *after == '(') {
			return true;
		}
		++it;
	}
}

//! quack drains a client's streamed INSERT with a statement the *server* generates on the client's
//! own connection - `INSERT INTO <schema>.<table> SELECT * FROM scan_data_from_quack_client('<id>')`
//! - and generates it unprefixed, so it arrives here as an ordinary native statement and would run
//! with the operator's rights and no policy at all.
//!
//! Measured, not hypothesised (spec 041): where the published name resolves to a physical table of
//! matching width, a client bulk-inserted rows its own predicate forbids. The refusal lives here, at
//! the one place every unprefixed statement passes, rather than only in the probe quack authorizes
//! first - what actually writes is this statement, and it names this function every time.
//!
//! Spec 042 attaches the principal here instead of refusing, when it can be recovered; the refusal
//! below is what remains when it cannot.
bool DrainsQuackClientStream(const string &query) {
	return CallsFunctionNamed(query, STREAM_SCAN, strlen(STREAM_SCAN)) ||
	       CallsFunctionNamed(query, STREAM_SCAN_LEGACY, strlen(STREAM_SCAN_LEGACY));
}

//! spec 196: a drain the rewrite exempted (its trail says so) is noted on its session with the hash of the text it was
//! decided in - the text the door then runs, so its completion hook takes the note for that exact text only
void NoteDrain(PolicyStore &store, const Principal &principal, const AuditTrail &trail, const string &query) {
	if (principal.ingest_stream.empty()) {
		return;
	}
	for (auto &statement : trail.statements) {
		if (statement.detail == "drain") {
			store.NoteSessionDrain(principal.session, principal.ingest_stream, StatementTextHash(query));
			return;
		}
	}
}

//! Recover the principal a generated ingest statement belongs to and rewrite it as an ordinary
//! insert (spec 042). quack builds the stream id as `connection_id + ":" + uuid`, and
//! `acl_quack_authenticate` bound that connection id to a session - so the statement carries the key
//! to its own principal, and nothing has to be journalled ahead of time.
//!
//! Every step that does not succeed throws: the rewrite is the exception here and the refusal is the
//! rule, which is the opposite of how the rest of the override reads.
ParserOverrideResult DrainUnderPrincipal(PolicyStore &store, vector<unique_ptr<SQLStatement>> statements,
                                         const string &query, ParserOptions &options, StatementAudit &audit) {
	static constexpr const char *REFUSED = "acl: a streamed insert carries no principal, so it would be written "
	                                       "outside the policy";
	audit.phase = Reason::PRINCIPAL;
	// spec 194: the id is the drain call's constant on duckdb's AST - the INSERT's direct source, nothing else
	auto stream_id = DrainedStreamId(statements);
	if (stream_id.empty()) {
		throw BinderException("%s (its stream is not one this door opened)", REFUSED);
	}
	auto colon = stream_id.find(':');
	if (colon == string::npos || colon == 0) {
		throw BinderException("%s (its stream names no connection)", REFUSED);
	}
	auto connection_id = stream_id.substr(0, colon);
	string handle;
	if (!store.SessionHandleFor(connection_id, handle)) {
		throw BinderException("%s (its connection has no session)", REFUSED);
	}
	audit.OnSession(store, handle);
	Principal principal;
	string reason;
	if (!store.SessionPrincipal(handle, principal, reason)) {
		throw BinderException("%s (its session is %s)", REFUSED, reason.empty() ? "not usable" : reason.c_str());
	}
	principal.session = audit.proto.session;
	if (!store.SessionViewAsOf(principal.session).empty()) {
		RefuseInViewAs(); // spec 120.3: a drain is a write
	}
	// the one exemption this path carries, and it is bound to this exact stream: the principal may
	// read the source the server is filling for it, and no other
	principal.ingest_stream = stream_id;
	audit.proto.principal = principal;
	audit.phase = Reason::POLICY_ERROR;
	RewriteStatements(statements, principal, options, store, &audit.trail);
	NoteDrain(store, principal, audit.trail, query);
	return ParserOverrideResult(std::move(statements));
}

//! What the audit's detail says of an administrator: the strongest of what it holds, by name
const char *RightsDetail(const PolicyStore::AdminRights &rights) {
	if (rights.passthrough) {
		return "passthrough";
	}
	if (rights.operate && !rights.Policy() && rights.catalogs.empty()) {
		return rights.cluster ? "cluster" : "operate"; // spec 118: the node's / fleet's, not the ACL's
	}
	if (rights.MayAdminister()) {
		return "manage";
	}
	return rights.observe ? "observe" : "none";
}

//! The audit trail of a compiled management batch: one `manage` entry per call (a cluster item by its
//! identity), and the text the execution's profile note is matched by (spec 074 / 117) - the call's own
void NoteManagementStatement(SQLStatement &stmt, StatementAudit &audit) {
	stmt.query = stmt.ToString();
	audit.trail.statements.emplace_back();
	auto &entry = audit.trail.statements.back();
	entry.statement = "manage";
	auto call = MgmtCallName(stmt);
	entry.objects.push_back(StringUtil::StartsWith(call, "acl_cluster_") ? ClusterAuditObject(stmt, call)
	                                                                     : AuditObject {call, "manage"});
	entry.text_hash = StatementTextHash(stmt.query);
}

void NoteManagement(vector<unique_ptr<SQLStatement>> &statements, StatementAudit &audit) {
	for (auto &stmt : statements) {
		NoteManagementStatement(*stmt, audit);
	}
}

//! spec 120.3: the role the session is viewed as (empty: not in view-as mode, or not a session of the client's own).
//! Judged again on every batch: a viewer that no longer holds the policy bundle - or a viewed role that came to
//! hold administration, or was dropped - KEEPS the mode, and `lost` says why: the batch is refused (addendum - it
//! used to leave the mode and run as the viewer, under the client's view-as label)
string ViewAsOf(PolicyStore &store, const AclPrefix &prefix, string &lost) {
	if (prefix.kind != AclPrefix::Kind::SESSION && prefix.kind != AclPrefix::Kind::INGEST) {
		return string();
	}
	PolicyStore::SessionRef ref;
	if (!store.SessionRefOf(prefix.value, ref)) {
		return string();
	}
	auto role = store.SessionViewAsOf(ref.id);
	if (role.empty()) {
		return role;
	}
	Principal viewer;
	string reason;
	if (!store.SessionPrincipal(prefix.value, viewer, reason)) {
		return string(); // the session's own refusal follows where the principal is resolved
	}
	lost = store.ViewAsRefusal(store.AdminRightsOf(viewer), role);
	return role;
}

//! Every statement is the view-as mode's own (SET / RESET SESSION VIEW AS, platform.view_as)
bool OnlyViewAsCalls(vector<unique_ptr<SQLStatement>> &statements) {
	for (auto &statement : statements) {
		if (!statement || MgmtCallName(*statement) != "acl_session_view_as") {
			return false;
		}
	}
	return !statements.empty();
}

//===--------------------------------------------------------------------===//
// spec 200: a connection bound to a principal
//
// Every statement on it is the principal's. Its text is the client's as written - no door composes anything - and
// duckdb reads it statement by statement with our statements among its own: each is decided by its type. A
// principal named in the text is refused; `ACL NATIVE` and the management statements stand for one statement each.
//===--------------------------------------------------------------------===//

//! The context a bound connection's statement carries: the door's call (a header), else (the quack door's) the request
//! headers it noted, else the connection's own settings, else what the session's record says (spec 069 / 107)
void BoundContext(PolicyStore &store, const AclBinding &binding, ClientContext &context, AclPrefix &prefix) {
	auto call = binding.Call();
	string cid = call.correlation_id;
	string tp = call.traceparent;
	string lp = call.lineage_parent;
	string lr = call.lineage_root;
	string lj = call.lineage_job;
	auto fill = [](string &target, const string &value) {
		if (target.empty()) {
			target = value;
		}
	};
	if (!binding.door_connection.empty()) {
		lock_guard<mutex> guard(store.quack_lineage_lock);
		auto noted = store.quack_lineage.find(binding.door_connection);
		if (noted != store.quack_lineage.end()) {
			fill(lp, noted->second[0]);
			fill(lr, noted->second[1]);
			fill(lj, noted->second[2]);
		}
	}
	if (!call.acting.empty()) {
		// spec 223: a pool's call acting for a user takes its trace and lineage from its own headers - never what the
		// pool's connection or the pool's session set
		prefix.correlation_id = cid;
		prefix.traceparent = tp;
		prefix.lineage.parent = BoundLineage(lp);
		prefix.lineage.root_parent = BoundLineage(lr);
		prefix.lineage.job = BoundLineage(lj);
		return;
	}
	string set_cid, set_tp, set_lp, set_lr, set_lj;
	TraceFromContext(context, set_cid, set_tp);
	LineageFromContext(context, set_lp, set_lr, set_lj);
	fill(cid, set_cid);
	fill(tp, set_tp);
	fill(lp, set_lp);
	fill(lr, set_lr);
	fill(lj, set_lj);
	if (binding.kind == AclBinding::Kind::SESSION) {
		PolicyStore::SessionContext record;
		if (store.SessionUse(binding.value, &record)) {
			fill(cid, record.correlation_id);
			fill(tp, record.traceparent);
			fill(lp, record.lineage_parent);
			fill(lr, record.lineage_root_parent);
			fill(lj, record.lineage_job);
		}
	}
	prefix.correlation_id = cid;
	prefix.traceparent = tp;
	prefix.lineage.parent = BoundLineage(lp);
	prefix.lineage.root_parent = BoundLineage(lr);
	prefix.lineage.job = BoundLineage(lj);
}

//! spec 200: the statements one principal stands for - a binding's, or a prefix's one - as duckdb read them, ours among
//! them, each decided by its type. `bound`: the principal is the connection's (a prefix in its text is refused as one
//! the connection does not take)
ParserOverrideResult Decide(PolicyStore &store, const AclPrefix &prefix, vector<unique_ptr<SQLStatement>> statements,
                            const string &query, ParserOptions &options, StatementAudit &audit, bool bound) {
	bool session = prefix.kind == AclPrefix::Kind::SESSION || prefix.kind == AclPrefix::Kind::INGEST;
	bool ingest = prefix.kind == AclPrefix::Kind::INGEST;
	// `ACL ADMIN`: the trusted gateway's own anonymous hatch - native unless a management statement
	bool anonymous = prefix.kind == AclPrefix::Kind::ADMIN;
	audit.phase = Reason::PARSE;
	//! TRACE (spec 222): `SET | RESET SESSION TRACE` on the caller's own session - its right is the trace capability,
	//! not an administration scope (another session's, by its id, is MANAGE: the operate bundle's)
	enum class Kind : uint8_t { QUERY, NATIVE, MANAGE, PLATFORM, SECRETS, TRACE };
	vector<Kind> kinds;
	vector<unique_ptr<SQLStatement>> compiled(statements.size());
	idx_t queries = 0;
	idx_t natives = 0;
	idx_t manages = 0;
	idx_t secrets = 0;
	idx_t traces = 0;
	for (idx_t i = 0; i < statements.size(); i++) {
		auto &statement = statements[i];
		if (IsPrincipalPrefixStatement(*statement)) {
			NoteDenyReason(Reason::PRINCIPAL);
			if (bound) {
				throw BinderException("acl: this connection is bound to its principal - a statement naming one (ACL "
				                      "ROLE | TOKEN | SESSION | INGEST | ADMIN) is refused here");
			}
			throw BinderException("acl_rewrite: one ACL prefix per statement - a prefix inside a prefixed statement is "
			                      "refused");
		}
		if (auto native = TakeNativeStatement(*statement)) {
			if (IsPrincipalPrefixStatement(*native) || ManagementStatementOf(*native) || TakeNativeStatement(*native)) {
				NoteDenyReason(Reason::STATEMENT_TYPE);
				throw BinderException("acl: ACL NATIVE stands before one statement of duckdb's");
			}
			statement = std::move(native);
			kinds.push_back(Kind::NATIVE);
			natives++;
			continue;
		}
		if (prefix.acting && statement->type == StatementType::TRANSACTION_STATEMENT) {
			// spec 223: a transaction is the pool session's - a user's statement runs in none of its own
			NoteDenyReason(Reason::ACT_AS);
			throw BinderException("acl: act_as - a statement run for a user is one statement: BEGIN / COMMIT / "
			                      "ROLLBACK are the pool session's");
		}
		if (auto management = ManagementStatementOf(*statement)) {
			if (prefix.acting &&
			    (management->function == "acl_session_trace" || management->function == "acl_session_view_as")) {
				// spec 223: a mode is a session's - the user has none here
				NoteDenyReason(Reason::ACT_AS);
				throw BinderException("acl: act_as - SET SESSION TRACE / VIEW AS is a session's, and a statement run "
				                      "for a user has none");
			}
			if (management->secrets) {
				// compiled once the capability is judged: the service is looked up only for a principal holding it
				kinds.push_back(Kind::SECRETS);
				secrets++;
			} else if (management->function == "acl_session_trace" && management->current_session) {
				compiled[i] = CompileMgmtStatement(*management, audit.proto.session);
				kinds.push_back(Kind::TRACE);
				traces++;
			} else {
				compiled[i] = CompileMgmtStatement(*management, audit.proto.session);
				kinds.push_back(Kind::MANAGE);
				manages++;
			}
			continue;
		}
		if (anonymous) {
			// the anonymous hatch runs duckdb's statement as it is
			kinds.push_back(Kind::NATIVE);
			natives++;
			continue;
		}
		try {
			// spec 117: `SELECT platform.f(…)` / `CALL platform.f(…)` at the top level is a management call
			if (CompilePlatformCall(*statement, compiled[i])) {
				kinds.push_back(Kind::PLATFORM);
				manages++;
				continue;
			}
		} catch (std::exception &) {
			// a call written wrongly (a parameter where authorization is carried, an argument it does not take) is a
			// management refusal of a known principal - audited as the grammar's would be
			audit.proto.kind = "admin";
			audit.refused_statement = "manage";
			if (!anonymous) {
				try {
					Principal known;
					ResolvePrincipal(store, prefix, known);
					audit.proto.principal = known;
				} catch (std::exception &) { // NOLINT: the principal's own refusal is not this one's
				}
			}
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw;
		}
		kinds.push_back(Kind::QUERY);
		queries++;
	}
	if (queries == 0 && !statements.empty()) {
		audit.proto.kind = "admin";
		audit.refused_statement = secrets > 0 ? "secrets" : manages > 0 || traces > 0 ? "manage" : "native";
	}
	if (traces > 0 && traces != statements.size()) {
		NoteDenyReason(Reason::STATEMENT_TYPE);
		throw BinderException("acl: SET | RESET SESSION TRACE goes in a batch of its own - its right is the trace "
		                      "capability, not an administration scope");
	}
	if (secrets > 0 && secrets != statements.size()) {
		NoteDenyReason(Reason::STATEMENT_TYPE);
		throw BinderException("acl admin: GRANT / REVOKE SECRET goes in a batch of its own - its right is the secrets "
		                      "capability, not an administration scope");
	}
	if (manages > 0 && queries > 0) {
		// spec 117: management statements and queries are judged by different rights and run in different worlds
		NoteDenyReason(Reason::STATEMENT_TYPE);
		throw BinderException("acl admin: a batch mixing management statements and queries is refused - send each "
		                      "kind in a batch of its own");
	}
	if (ingest && (statements.size() != 1 || kinds[0] != Kind::QUERY)) {
		NoteDenyReason(Reason::STATEMENT_TYPE);
		throw BinderException(
		    "acl_rewrite: the ingest prefix carries exactly one INSERT, MERGE, DELETE or CREATE TABLE statement");
	}

	// spec 120.3: a session viewed as a role reads that role's metadata - judged on the session's own principal
	string lost;
	auto viewing = ViewAsOf(store, prefix, lost);
	if (!viewing.empty() && (secrets > 0 || natives > 0 || traces > 0 || ingest)) {
		RefuseInViewAs();
	}
	audit.phase = Reason::PRINCIPAL;
	Principal principal;
	if (anonymous) {
		audit.proto.door = "admin";
		audit.proto.detail = "anonymous";
		if (!store.AnonymousAdminAllowed()) {
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw BinderException("acl admin: a bare ACL ADMIN is disabled - authenticate the principal "
			                      "(ACL TOKEN '<jwt>' ACL ...) or SET GLOBAL acl_allow_anonymous_admin=true");
		}
	} else {
		ResolvePrincipal(store, prefix, principal);
		audit.proto.principal = principal;
	}
	// said before the rights: the door serves no platform catalog to anyone
	for (idx_t i = 0; i < statements.size(); i++) {
		if (kinds[i] == Kind::PLATFORM && !principal.session.empty() &&
		    store.SessionDoorOf(principal.session) == "quack") {
			// the platform catalog is absent on the quack door - its functions too; the grammar stays
			NoteDenyReason(Reason::NO_ACCESS);
			throw BinderException("acl_rewrite: the platform catalog is not served on the quack door - write the "
			                      "management statement itself (GRANT ..., CREATE ROLE ...)");
		}
	}
	PolicyStore::AdminRights rights;
	if (secrets > 0) {
		audit.proto.detail = "secrets";
		// the anonymous gateway's call reaches the service, which authorizes it once more (tresor spec 009)
		if (!anonymous && !store.PrincipalMainCap(principal, "secrets")) {
			NoteDenyReason(Reason::CAPABILITY);
			throw BinderException("acl: managing secrets needs the secrets capability - granted by name on the "
			                      "principal's MAIN catalog grant, never implied");
		}
		for (idx_t i = 0; i < statements.size(); i++) {
			if (kinds[i] == Kind::SECRETS) {
				compiled[i] = CompileSecretsCall(*ManagementStatementOf(*statements[i]), store);
			}
		}
	}
	if (traces > 0) {
		// spec 222: the session's own principal holds the trace capability - checked again when the call runs, on the
		// session the call names (an operator's, a script's), so the right stays the role's
		audit.proto.detail = "trace";
		if (!anonymous && !store.PrincipalMainCap(principal, "trace")) {
			NoteDenyReason(Reason::CAPABILITY);
			throw BinderException("acl: tracing needs the trace capability - granted by name on the principal's MAIN "
			                      "catalog grant, never implied");
		}
	}
	if (anonymous) {
		rights.passthrough = true; // the anonymous hatch is god mode by definition
		rights.unrestricted_manage = true;
		rights.cluster = true;
		rights.operate = true;
		rights.observe = true;
	} else if (manages > 0 || natives > 0) {
		rights = store.AdminRightsOf(principal);
		audit.proto.detail = RightsDetail(rights);
		if (!rights.MayAdminister()) {
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw BinderException("acl admin: the principal has no ACL administration scope");
		}
		if (natives > 0 && !rights.passthrough) {
			// a manage scope administers the ACL; running SQL outside the virtual catalog is god mode
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw BinderException("acl admin: native SQL outside the virtual catalog requires a passthrough scope");
		}
	}

	vector<unique_ptr<SQLStatement>> result;
	if (queries == 0) {
		// management, secrets, native: one statement each, in order; the management calls judged together (spec 152:
		// a batch's targets and grants in either order)
		vector<unique_ptr<SQLStatement>> managed;
		for (idx_t i = 0; i < statements.size(); i++) {
			if (kinds[i] == Kind::MANAGE || kinds[i] == Kind::PLATFORM) {
				NoteManagementStatement(*compiled[i], audit);
				managed.push_back(std::move(compiled[i]));
			} else if (kinds[i] == Kind::TRACE) {
				// spec 222: judged by the capability above; it answers as every management statement does (spec 179)
				NoteManagementStatement(*compiled[i], audit);
				audit.trail.statements.back().objects.back().capability = "trace";
				vector<unique_ptr<SQLStatement>> own;
				own.push_back(std::move(compiled[i]));
				AnswerManagement(own);
				compiled[i] = std::move(own[0]);
			} else if (kinds[i] == Kind::SECRETS) {
				// the execution must find its decision (spec 074 / 078): what puts the session on the connection while
				// the service's call runs
				compiled[i]->query = compiled[i]->ToString();
				audit.trail.statements.emplace_back();
				audit.trail.statements.back().statement = "secrets";
				audit.trail.statements.back().objects.push_back(AuditObject {MgmtCallName(*compiled[i]), "secrets"});
				audit.trail.statements.back().text_hash = StatementTextHash(compiled[i]->query);
			} else {
				audit.trail.statements.emplace_back();
				audit.trail.statements.back().statement = "native";
				audit.trail.statements.back().text_hash = StatementTextHash(statements[i]->query);
			}
		}
		if (!managed.empty()) {
			if (!viewing.empty() && !OnlyViewAsCalls(managed)) {
				RefuseInViewAs();
			}
			audit.phase = Reason::MGMT_UNAUTHORIZED;
			AuthorizeMgmt(managed, rights);
			RefuseWritesOnPartialNode(managed, store); // spec 176
			AuthorizeRoleTargets(managed, rights, store);
			WakeLazySourcesForCalls(managed, store); // spec 177
			QualifyBodies(managed, store);           // spec 160
			AuthorizeBodies(managed, rights, store, principal);
			AuthorizeSources(managed, rights, store);
			AnswerManagement(managed); // spec 179
		}
		idx_t next = 0;
		for (idx_t i = 0; i < statements.size(); i++) {
			if (kinds[i] == Kind::MANAGE || kinds[i] == Kind::PLATFORM) {
				result.push_back(std::move(managed[next++]));
			} else if (kinds[i] == Kind::SECRETS || kinds[i] == Kind::TRACE) {
				result.push_back(std::move(compiled[i]));
			} else {
				result.push_back(std::move(statements[i]));
			}
		}
		return ParserOverrideResult(std::move(result));
	}

	if (!lost.empty()) {
		NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
		throw BinderException("acl: the view-as mode can no longer be kept (%s) - connect again", lost);
	}
	if (!viewing.empty()) {
		// rewritten as the viewed role would have them; the audit keeps who looked and says as whom
		Principal viewed;
		if (!store.VerifyPrincipal(false, viewing, viewed)) {
			RefuseInViewAs();
		}
		viewed.session = principal.session;
		viewed.session_connection = principal.session_connection;
		principal = std::move(viewed);
		audit.proto.detail = "view_as";
	}
	if (ingest) {
		audit.proto.detail = "ingest";
		auto &statement = *statements[0];
		bool insert_form = statement.type == StatementType::INSERT_STATEMENT ||
		                   statement.type == StatementType::MERGE_INTO_STATEMENT ||
		                   statement.type == StatementType::DELETE_STATEMENT;
		bool create_form = statement.type == StatementType::CREATE_STATEMENT &&
		                   statement.Cast<CreateStatement>().info &&
		                   statement.Cast<CreateStatement>().info->type == CatalogType::TABLE_ENTRY;
		if (!insert_form && !create_form) {
			NoteDenyReason(Reason::STATEMENT_TYPE);
			throw BinderException(
			    "acl_rewrite: the ingest prefix carries exactly one INSERT, MERGE, DELETE or CREATE TABLE statement");
		}
		principal.arrow_ingest = true;
	}
	audit.trail.origins = audit.proto.door == "flight"; // spec 143
	// queries in runs - a USE applies to the rest of its run (spec 114) - and each native statement as it stands
	vector<unique_ptr<SQLStatement>> run;
	auto flush = [&]() {
		if (run.empty()) {
			return;
		}
		if (session && !ingest) {
			// spec 042: a quack client's drain - the one exemption, keyed by the exact stream its INSERT reads
			principal.ingest_stream = DrainedStreamId(run);
		}
		vector<shared_ptr<LineageJob>> lineage_jobs;
		for (auto &statement : run) {
			lineage_jobs.push_back(CaptureLineageJob(store, *statement, principal, audit.proto.door, prefix.lineage));
		}
		auto before = audit.trail.statements.size();
		audit.phase = Reason::POLICY_ERROR;
		RewriteStatements(run, principal, options, store, &audit.trail, !viewing.empty());
		if (prefix.acting) {
			for (auto &statement : run) {
				RefuseConnectionReads(*statement);
			}
		}
		for (idx_t j = 0; before + j < audit.trail.statements.size() && j < lineage_jobs.size(); j++) {
			auto &entry = audit.trail.statements[before + j];
			entry.lineage = lineage_jobs[j];
			if (lineage_jobs[j]) {
				lineage_jobs[j]->use_catalog = entry.use_catalog; // spec 114
				lineage_jobs[j]->use_schema = entry.use_schema;
			}
		}
		for (auto &statement : run) {
			result.push_back(std::move(statement));
		}
		run.clear();
	};
	for (idx_t i = 0; i < statements.size(); i++) {
		if (kinds[i] == Kind::QUERY) {
			run.push_back(std::move(statements[i]));
			continue;
		}
		flush();
		audit.trail.statements.emplace_back();
		audit.trail.statements.back().statement = "native";
		audit.trail.statements.back().text_hash = StatementTextHash(statements[i]->query);
		result.push_back(std::move(statements[i]));
	}
	flush();
	NoteDrain(store, principal, audit.trail, query);
	return ParserOverrideResult(std::move(result));
}

//! A bound connection's statements: the binding stands for the prefix a door or a gateway used to write
ParserOverrideResult Bound(PolicyStore &store, AclBinding &binding, vector<unique_ptr<SQLStatement>> statements,
                           const string &query, ParserOptions &options, StatementAudit &audit) {
	bool session = binding.kind == AclBinding::Kind::SESSION;
	auto call = binding.Call();
	bool ingest = session && call.ingest;
	AclPrefix prefix;
	prefix.kind = !session ? AclPrefix::Kind::ROLE : ingest ? AclPrefix::Kind::INGEST : AclPrefix::Kind::SESSION;
	prefix.value = binding.value;
	prefix.claims = binding.claims;
	if (session && !call.acting.empty()) {
		// spec 223: the pool's call acts for a user - the statement is the user's, by the pool session's record of the
		// user the door set for this call (under the connection's exec)
		prefix.value = call.acting;
		prefix.acting = true;
		if (options.context && !options.context->transaction.IsAutoCommit()) {
			// one transaction, one principal: the pool session's open transaction is the pool's
			NoteDenyReason(Reason::ACT_AS);
			audit.OnSession(store, prefix.value);
			throw BinderException("acl: act_as - the pool session has a transaction open; a statement run for a user "
			                      "runs in none");
		}
	}
	BoundContext(store, binding, *options.context, prefix);
	audit.proto.correlation_id = prefix.correlation_id;
	audit.proto.traceparent = prefix.traceparent;
	MintTraceWhenMissing(store, audit.proto);
	if (session) {
		audit.OnSession(store, prefix.value);
	}
	if (audit.proto.door == "gateway" || !session) {
		audit.proto.door = binding.door;
	}
	return Decide(store, prefix, std::move(statements), query, options, audit, true);
}

} // namespace

namespace {

//! The parser of the connection without our grammar (`acl`, `acl_bound`): duckdb's own and the grammar extensions the
//! connection owner switched on
ParserOptions WithoutAclGrammar(const ParserOptions &options) {
	ParserOptions inner = options;
	if (!options.context) {
		return inner;
	}
	auto &config = ClientConfig::GetConfig(*options.context);
	vector<string> names;
	for (auto &name : config.active_grammar_extensions) {
		if (!StringUtil::CIEquals(name, "acl") && !StringUtil::CIEquals(name, AclBinding::GRAMMAR)) {
			names.push_back(name);
		}
	}
	inner.compiled_grammar = CompiledGrammar::Create(*options.context, names);
	return inner;
}

//! spec 201: one statement's text read as an ordinary connection reads it (`acl`, the connection's other grammar
//! extensions beside it) - a native connection's statement naming a principal, decided as the CLI's would be
unique_ptr<SQLStatement> ParseAsOrdinary(const ParserOptions &options, const string &text) {
	ParserOptions inner = options;
	auto &config = ClientConfig::GetConfig(*options.context);
	vector<string> names;
	for (auto &name : config.active_grammar_extensions) {
		if (!StringUtil::CIEquals(name, "acl") && !StringUtil::CIEquals(name, AclBinding::GRAMMAR)) {
			names.push_back(name);
		}
	}
	names.push_back("acl");
	inner.compiled_grammar = CompiledGrammar::Create(*options.context, names);
	Parser parser(inner);
	parser.ParseQuery(text);
	if (parser.statements.size() != 1) {
		throw BinderException("acl_rewrite: an ACL prefix covers one statement");
	}
	return std::move(parser.statements[0]);
}

//! One statement's text read by duckdb's parser as its own text - the client's, past a prefix (a parse error drawn
//! against it); a parser override of another extension only where `native`
unique_ptr<SQLStatement> ParseOneStatement(const ParserOptions &options, const string &text, bool native) {
	auto inner = WithoutAclGrammar(options);
	if (!native) {
		inner.parser_override_setting = AllowParserOverride::DEFAULT_OVERRIDE;
	}
	Parser parser(inner);
	ParseOfRest(&text, ErrorsAsJson(options), [&]() { parser.ParseQuery(text); });
	if (parser.statements.size() != 1) {
		throw BinderException("acl_rewrite: the ACL prefix stands before one statement");
	}
	return std::move(parser.statements[0]);
}

//! spec 201: whether a statement its client wrote no marker before is NATIVE by its call (Flight's
//! `x-acl-statement-mode: native`, a connection that sees the node's physical catalog as it is) - its USE too; never a
//! management statement, a statement a marker or a principal already stands before, nor a door's own load
bool NativeByMode(const AclBinding &binding, SQLStatement &statement) {
	auto call = binding.Call();
	if (call.ingest || binding.kind != AclBinding::Kind::SESSION) {
		return false;
	}
	return call.native && !ManagementStatementOf(statement) && !IsNativeStatement(statement) &&
	       !IsPrincipalPrefixStatement(statement);
}

//! spec 193: a statement the management rules read but the routing rules call duckdb's (`DROP FUNCTION category
//! CASCADE` drops a macro named category) is duckdb's - unless the client's `ACL` marker stood in front of it
unique_ptr<SQLStatement> RouteManagement(PolicyStore &store, const ParserOptions &options,
                                         unique_ptr<SQLStatement> statement, const string &text, bool native) {
	if (!ManagementStatementOf(*statement) || MarkedManagementStatement(*statement) || !store.grammar) {
		return statement;
	}
	auto routes = store.grammar->RouteStatements(text);
	if (!routes.empty() && routes[0].Mgmt()) {
		return statement;
	}
	return ParseOneStatement(options, text, native);
}

//! spec 276: how many statements an ATOMIC text may have - fewer than the decided texts a connection remembers, or its
//! first ones would be forgotten before they run
constexpr idx_t MAX_ATOMIC_STATEMENTS = 1000;

//! spec 276: the client's statements of an ATOMIC text, which tsql hands over between a BEGIN and a COMMIT of its own;
//! none when the statement is no such text. Each is decided by itself and before the first one runs, so none may make
//! what a later one names. Each gets a text of its own: its decision is found by it
vector<unique_ptr<SQLStatement>> TakeAtomicText(SQLStatement &statement) {
	vector<unique_ptr<SQLStatement>> result;
#ifdef ACL_TSQL_ENABLED
	if (statement.type != StatementType::MULTI_STATEMENT) {
		return result;
	}
	auto &parts = statement.Cast<MultiStatement>().statements;
	if (parts.size() < 3 || !BeginsAtomicText(*parts.front())) {
		return result;
	}
	if (parts.size() - 2 > MAX_ATOMIC_STATEMENTS) {
		NoteDenyReason(Reason::STATEMENT_TYPE);
		throw BinderException("acl: an ATOMIC text has at most %llu statements", MAX_ATOMIC_STATEMENTS);
	}
	for (idx_t i = 1; i + 1 < parts.size(); i++) {
		auto &part = *parts[i];
		switch (part.type) {
		case StatementType::SELECT_STATEMENT:
		case StatementType::INSERT_STATEMENT:
		case StatementType::UPDATE_STATEMENT:
		case StatementType::DELETE_STATEMENT:
		case StatementType::MERGE_INTO_STATEMENT:
			break;
		case StatementType::SET_STATEMENT:
			if (part.Cast<SetStatement>().scope == SetScope::VARIABLE) {
				break; // T-SQL's options (SET NOCOUNT ON); the rewriter refuses any other variable
			}
			DUCKDB_EXPLICIT_FALLTHROUGH;
		default:
			NoteDenyReason(Reason::STATEMENT_TYPE);
			throw BinderException("acl: an ATOMIC text takes SELECT, INSERT, UPDATE, DELETE, MERGE and options, as SET "
			                      "NOCOUNT ON - send a %s statement alone",
			                      StatementTypeToString(part.type));
		}
		part.query = part.ToString();
		part.stmt_location = QueryLocation(0, part.query.size());
	}
	for (idx_t i = 1; i + 1 < parts.size(); i++) {
		result.push_back(std::move(parts[i]));
	}
#endif
	return result;
}

} // namespace

unique_ptr<SQLStatement> DecideBoundStatement(ParserOptions &options, unique_ptr<SQLStatement> statement,
                                              const string &text) {
	if (InAclParse() || !options.context || !statement) {
		return statement; // the decision's own parse (a template, a policy text): no statement of the client's
	}
	auto &context = *options.context;
	auto binding = AclBinding::Get(context);
	if (!binding || binding->Internal()) {
		return statement; // on no bound connection, or the door's own statement: as duckdb read it
	}
	if (QueryActive(context)) {
		// duckdb's own parse inside a statement that runs (a type, a column list), as duckdb read it - or a client's
		// text read while a result is open: that one never runs, whatever was decided of the text before (spec 271)
		auto hash = StatementTextHash(text);
		binding->NoteUndecided(hash);
		DistrustGivenNote(context, hash);
		return statement;
	}
	auto store = PolicyStore::Of(DatabaseInstance::GetDatabase(context));
	if (!store) {
		throw BinderException("acl: the policy store is gone - the statement is refused");
	}
	if (IsPrincipalPrefixStatement(*statement) && binding->kind == AclBinding::Kind::SESSION &&
	    binding->Call().native) {
		// spec 201: a native connection is the node's own, as its CLI is - a statement naming a principal (`ACL ROLE
		// "r" …`) is decided under it, read as an ordinary connection reads it
		// spec 272: the right is asked for now - a text prepared again comes here without the door's own check
		Principal principal;
		string reason;
		if (!store->SessionPrincipal(binding->value, principal, reason) ||
		    !store->AdminRightsOf(principal).passthrough) {
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw BinderException("acl admin: native SQL outside the virtual catalog requires a passthrough scope");
		}
		auto decided = ParseAsOrdinary(options, text);
		binding->NoteDecided(StatementTextHash(text), BoundViewAs(*store, *binding));
		return decided;
	}
	AclParseGuard guard;
	StatementAudit audit(store->audit.get(), store->principal_texts);
	audit.client_text = text; // spec 222: a bound connection's statement is the client's text as it is
	try {
		RequireStatementDepth(*statement, options); // spec 267: before anything goes down its tree
		statement = RouteManagement(*store, options, std::move(statement), text, false);
		if (NativeByMode(*binding, *statement)) {
			statement = MakeNativeStatement(std::move(statement), text); // spec 201: as if written `ACL NATIVE`
		}
	} catch (std::exception &ex) {
		audit.Denied(ex);
		ThrowPrincipalStoreRefusal(ex, audit);
		throw BinderException(ErrorData(ex).RawMessage());
	}
	// what duckdb will give the statement once it is decided: its decision's note is found by it
	statement->query = text;
	auto mode = BoundViewAs(*store, *binding);
	audit.view_as = mode;
	try {
		auto statements = TakeAtomicText(*statement);
		const auto atomic = statements.size(); // spec 276
		if (atomic == 0) {
			statements.push_back(std::move(statement));
		}
		auto result = Bound(*store, *binding, std::move(statements), text, options, audit);
		if (atomic > 0 && audit.proto.kind == "admin") {
			NoteDenyReason(Reason::STATEMENT_TYPE);
			throw BinderException("acl: an ATOMIC text takes no management statement - send it alone");
		}
		if (result.statements.size() != MaxValue<idx_t>(atomic, 1)) {
			throw InternalException("acl: a bound statement was decided into %llu statements",
			                        result.statements.size());
		}
		auto hash = StatementTextHash(text);
		if (atomic == 0) {
			for (auto &entry : audit.trail.statements) {
				entry.text_hash = hash;
			}
		} else {
			// between tsql's BEGIN and COMMIT again
			auto &parts = statement->Cast<MultiStatement>().statements;
			for (idx_t i = 0; i < atomic; i++) {
				parts[i + 1] = std::move(result.statements[i]);
			}
			result.statements.clear();
			result.statements.push_back(std::move(statement));
		}
		audit.Allowed();
		if (BoundViewAs(*store, *binding) != mode) {
			// the session's mode changed while this was decided: it is not known which it was decided in
			throw BinderException(
			    "acl: the session's view-as mode changed while the statement was read - run it again");
		}
		binding->NoteDecided(hash, mode);
		if (result.statements[0]->type == StatementType::MULTI_STATEMENT) {
			// spec 250: the TDS door runs the parts by themselves, and an option before a statement has its own text
			// - spec 276: as each statement of an ATOMIC one has; its BEGIN and COMMIT run under the whole text
			for (auto &part : result.statements[0]->Cast<MultiStatement>().statements) {
				if (part->query.empty()) {
					continue;
				}
				binding->NoteDecided(StatementTextHash(part->query), mode);
			}
		}
		return std::move(result.statements[0]);
	} catch (ParserException &ex) {
		audit.Denied(ex);
		// a refusal, never a text another extension's parser may take instead (duckdb's fallback after a parse error)
		throw BinderException(ErrorData(ex).RawMessage());
	} catch (std::exception &ex) {
		audit.Denied(ex);
		ThrowPrincipalStoreRefusal(ex, audit);
		throw;
	}
}

namespace {

//! spec 200 stage 4b: what follows a prefix's head when no rule read it - refused in its own words, or read by
//! duckdb's parser as its own text (another extension's statement, which the rewriter refuses unless NATIVE): the
//! statement the prefix stands before
unique_ptr<SQLStatement> ReadUnreadRest(PolicyStore &store, const AclPrefix &prefix, const string &rest,
                                        ParserOptions &options, const string &session) {
	auto heads = ReadStatementHeads(rest, 3);
	if (heads.empty() || heads[0].empty()) {
		NoteDenyReason(Reason::PARSE);
		throw BinderException("acl_rewrite: the ACL prefix stands before a statement - none follows it");
	}
	auto &first = heads[0];
	auto word = [&](idx_t i) {
		return i < first.size() && first[i].kind == HeadToken::Kind::WORD ? first[i].word : string();
	};
	bool json = ErrorsAsJson(options);
	auto &grammar = *store.grammar;
	auto parse_rest = [&](const string &text, bool native) {
		return ParseOneStatement(options, text, native);
	};
	if (word(0) == "acl") {
		auto next = word(1);
		if (next == "role" || next == "token" || next == "session" || next == "ingest" || next == "admin") {
			NoteDenyReason(Reason::PRINCIPAL);
			throw BinderException("acl_rewrite: one ACL prefix per statement - a prefix inside a prefixed statement is "
			                      "refused");
		}
		if (next == "native") {
			// `ACL NATIVE <statement>` whose statement no rule reads: duckdb's parser reads it, another
			// extension's included (spec 067) - gated on the passthrough scope, never on the syntax
			auto at = first.size() > 2 ? first[2].offset : rest.size();
			auto text = rest.substr(at);
			return MakeNativeStatement(parse_rest(text, true), text);
		}
		// `ACL <management statement>` no rule reads: refused in its form's words (the secrets service's in its)
		auto at = first.size() > 1 ? first[1].offset : rest.size();
		auto marked = rest.substr(at);
		auto marked_routes = grammar.RouteStatements(marked);
		ParseOfRest(nullptr, json, [&]() {
			if (!marked_routes.empty() && marked_routes[0].Secrets()) {
				ParseSecretsBatch(marked, store, grammar, options);
			} else {
				ParseMgmtBatch(marked, session, grammar, options);
			}
		});
		throw BinderException("acl admin: the management statement does not read");
	}
	auto routes = grammar.RouteStatements(rest);
	if (!routes.empty() && routes[0].Mgmt()) {
		ParseOfRest(nullptr, json, [&]() {
			if (routes[0].Secrets()) {
				ParseSecretsBatch(rest, store, grammar, options);
			} else {
				ParseMgmtBatch(rest, session, grammar, options);
			}
		});
		throw BinderException("acl admin: the management statement does not read");
	}
	// a marker word where the head's markers end, whose value did not read: said in the words a client knows, rather
	// than as the statement's syntax error
	auto lead = word(0);
	bool after_lineage =
	    !prefix.lineage.parent.empty() || !prefix.lineage.root_parent.empty() || !prefix.lineage.job.empty();
	if (lead == "trace" || (lead == "parent" && !after_lineage)) {
		throw BinderException("acl_rewrite: ACL %s requires a quoted value", StringUtil::Upper(lead));
	}
	if (lead == "lineage") {
		auto next = word(1);
		if (next == "parent" || next == "root" || next == "job") {
			throw BinderException("acl_rewrite: ACL LINEAGE %s requires a quoted value", StringUtil::Upper(next));
		}
		throw BinderException("acl_rewrite: ACL LINEAGE needs PARENT, ROOT or JOB");
	}
	if (after_lineage && (lead == "parent" || lead == "root" || lead == "job")) {
		throw BinderException("acl_rewrite: ACL LINEAGE %s requires a quoted value", StringUtil::Upper(lead));
	}
	if (prefix.kind == AclPrefix::Kind::ADMIN) {
		// the anonymous hatch is native: whatever duckdb's parser reads
		return parse_rest(rest, true);
	}
	return parse_rest(rest, false);
}

//! A refusal of the prefixed statement's decision: never a parse error (duckdb would offer the text after it to
//! another extension's parser), and never a position counted in the whole text - drawn under it, the head (a token, a
//! session handle) would be shown. Called from a handler, it rethrows what that handler holds.
[[noreturn]] void RethrowDecisionRefusal(std::exception &ex, bool errors_as_json) {
	ErrorData error(ex);
	auto info = error.ExtraInfo();
	if (!errors_as_json) {
		info.erase("position");
		info.erase("location");
	}
	auto type = error.Type() == ExceptionType::PARSER ? ExceptionType::BINDER : error.Type();
	if (type == error.Type() && info == error.ExtraInfo()) {
		throw;
	}
	throw Exception(info, type, error.RawMessage());
}

} // namespace

unique_ptr<SQLStatement> DecidePrefixedStatement(ParserOptions &options, PrefixedRead read) {
	if (InAclParse() || !options.context) {
		// a prefix inside the decision's own parse (the rest of another prefix, a policy text): nobody's statement
		throw BinderException("acl_rewrite: one ACL prefix per statement - a prefix inside a prefixed statement is "
		                      "refused");
	}
	auto &context = *options.context;
	if (QueryActive(context)) {
		// spec 267: a text a principal's own running statement reads (json_serialize_sql's argument) is no statement of
		// anyone's: decided here, it would show its reader what it became. The operator's `query('ACL …')` is one
		Principal reader;
		string reader_door;
		if (StatementDecidedVirtual(context, reader, reader_door)) {
			throw BinderException("acl_rewrite: an ACL prefix stands before a statement of its own - a text read "
			                      "inside a principal's statement takes none");
		}
	}
	auto store = PolicyStore::Of(DatabaseInstance::GetDatabase(context));
	if (!store) {
		throw BinderException("acl: the policy store is gone - the statement is refused");
	}
	bool json = ErrorsAsJson(options);
	AclParseGuard guard;
	// the decision is audited whatever happens to it (spec 069): one event for the statement decided, or one for the
	// refusal - emitted here, after the decision, never on its path
	StatementAudit audit(store->audit.get(), store->principal_texts);
	// spec 201: on a native connection the statement is its person's, under the principal it names - the event carries
	// the connection's session and door, which name them
	auto native_connection = AclBinding::Get(context);
	PolicyStore::SessionRef native_session;
	bool on_native = native_connection && native_connection->kind == AclBinding::Kind::SESSION &&
	                 native_connection->Call().native && store->SessionRefOf(native_connection->value, native_session);
	try {
		if (!read.head_refusal.empty()) {
			NoteDenyReason(Reason::PARSE);
			throw BinderException(read.head_refusal);
		}
		auto prefix = PrefixOf(read.head);
		audit.proto.correlation_id = prefix.correlation_id;
		audit.proto.traceparent = prefix.traceparent;
		// what the prefix leaves out, the connection's own acl_correlation_id / acl_traceparent say (the bound path
		// and the profile read them too) - before a trace is minted in their place
		string set_cid, set_tp;
		TraceFromContext(context, set_cid, set_tp);
		if (audit.proto.correlation_id.empty()) {
			audit.proto.correlation_id = BoundTrace(set_cid);
		}
		if (audit.proto.traceparent.empty()) {
			audit.proto.traceparent = BoundTrace(set_tp);
		}
		MintTraceWhenMissing(*store, audit.proto);
		// spec 222: the statement past the prefix's head - never a token or a handle
		audit.client_text = read.text.substr(MinValue<idx_t>(read.rest_offset, read.text.size()));
		if (prefix.kind == AclPrefix::Kind::SESSION) {
			audit.OnSession(*store, prefix.value); // known before anything is judged: a refusal names it too
		} else if (on_native) {
			audit.proto.session = native_session.id;
			audit.proto.door = native_session.door;
		}
		if (read.more_statements) {
			// a statement after it would run as whoever runs the text: the text is refused whole, before any of it
			NoteDenyReason(Reason::STATEMENT_TYPE);
			throw BinderException("acl_rewrite: an ACL prefix covers one statement, the last of its text - write each "
			                      "statement under a prefix of its own");
		}
		if (prefix.kind == AclPrefix::Kind::INGEST) {
			// spec 200: the Flight door's load is what the door sets on its bound connection - never a text's
			NoteDenyReason(Reason::PRINCIPAL);
			throw BinderException("acl_rewrite: ACL INGEST is no text form - a bulk load is the Flight door's own, "
			                      "set on its session's connection");
		}
		auto statement = std::move(read.statement);
		if (!statement) {
			audit.phase = Reason::PARSE;
			statement = ReadUnreadRest(*store, prefix, read.rest, options, audit.proto.session);
			RequireStatementDepth(*statement, options);
		} else {
			RequireStatementDepth(*statement, options); // spec 267: before anything goes down its tree
			auto rest = read.text.substr(MinValue<idx_t>(read.rest_offset, read.text.size()));
			statement =
			    RouteManagement(*store, options, std::move(statement), rest, prefix.kind == AclPrefix::Kind::ADMIN);
		}
		// what duckdb gives the statement once it is decided: its decision's note is found by it
		statement->query = read.text;
		vector<unique_ptr<SQLStatement>> statements;
		statements.push_back(std::move(statement));
		auto client_text = read.text.substr(MinValue<idx_t>(read.rest_offset, read.text.size()));
		audit.trail.client_text = &client_text;
		auto result = Decide(*store, prefix, std::move(statements), read.text, options, audit, false);
		audit.trail.client_text = nullptr;
		if (result.statements.size() != 1) {
			throw InternalException("acl: a prefixed statement was decided into %llu statements",
			                        result.statements.size());
		}
		auto hash = StatementTextHash(read.text);
		for (auto &entry : audit.trail.statements) {
			entry.text_hash = hash;
		}
		audit.Allowed();
		auto decided = std::move(result.statements[0]);
		decided->query = read.text; // what its note is found by, whatever the rewrite made of it
		if (decided->type == StatementType::CREATE_STATEMENT) {
			// duckdb keeps a CREATE's text in its catalog (`duckdb_tables().sql`): the statement's own, never the head
			// in front of it - a token is written nowhere. Carried by a statement duckdb does not write it on.
			auto &info = *decided->Cast<CreateStatement>().info;
			if (info.sql.empty() || info.sql == read.text) {
				info.sql = read.text.substr(MinValue<idx_t>(read.rest_offset, read.text.size()));
			}
			auto multi = make_uniq<MultiStatement>();
			multi->statements.push_back(std::move(decided));
			decided = std::move(multi);
		}
		return decided;
	} catch (std::exception &ex) {
		audit.Denied(ex);
		ThrowPrincipalStoreRefusal(ex, audit);
		RethrowDecisionRefusal(ex, json);
	}
}

unique_ptr<SQLStatement> DecideTopStatement(ParserOptions &options, unique_ptr<SQLStatement> statement,
                                            const string &text) {
	if (InAclParse() || !options.context || !statement) {
		return statement;
	}
	PushProfileBoundary(); // spec 074: nobody's statement follows on this thread
	if (QueryActive(*options.context)) {
		return statement;
	}
	auto store = PolicyStore::Of(DatabaseInstance::GetDatabase(*options.context));
	// The one thing done to a statement nobody prefixed - and only while a door of ours is open (spec 043): a quack
	// server's own drain of a client's streamed insert carries no principal - recovered from its stream (spec 042),
	// else refused
	if (!store || !store->DoorOpen() || !DrainsQuackClientStream(text)) {
		return statement;
	}
	AclParseGuard guard;
	StatementAudit audit(store->audit.get(), store->principal_texts);
	audit.proto.detail = "drain";
	statement->query = text;
	vector<unique_ptr<SQLStatement>> statements;
	statements.push_back(std::move(statement));
	try {
		auto result = DrainUnderPrincipal(*store, std::move(statements), text, options, audit);
		if (result.statements.size() != 1) {
			throw InternalException("acl: a drain was decided into %llu statements", result.statements.size());
		}
		auto hash = StatementTextHash(text);
		for (auto &entry : audit.trail.statements) {
			entry.text_hash = hash;
		}
		audit.Allowed();
		return std::move(result.statements[0]);
	} catch (std::exception &ex) {
		audit.Denied(ex);
		ThrowPrincipalStoreRefusal(ex, audit);
		throw BinderException(ErrorData(ex).RawMessage());
	}
}

namespace {} // namespace

//! spec 114: `USE SCHEMA <name>[;]` as the one statement of the text -> `SET acl_use_schema = '<name>'`,
//! which the rewriter reads as USE of that schema in the session's catalog; `<name>` may be a nested schema's
//! path (`raw.eu`, spec 116: each part an identifier). `USE <catalog>.<schema path>` of three parts or more - beyond
//! duckdb's grammar - becomes `SET schema = '...'`, read the same way. Any other text unchanged. Read by the routing
//! rules (spec 193: `AclRouteUseSchema` / `AclRouteUseLong`, the path's parts by their matcher - a word, a digit-led
//! one written together, or a double-quoted name)
string UseSchemaAsSet(AclGrammarCache &grammar, const string &text) {
	bool open = false;
	auto routes = grammar.RouteStatements(text, 256, &open);
	// one statement only (a `;` after it opens no other), never a text ending inside a comment, a string or a name
	// (duckdb refuses it); a USE of 256 tokens is no path duckdb reads either
	if (open || routes.size() != 1 || routes[0].truncated || !routes[0].Use() || routes[0].use_path.empty()) {
		return text;
	}
	auto value = "'" + StringUtil::Replace(routes[0].use_path, "'", "''") + "'";
	return routes[0].use_schema ? "SET acl_use_schema = " + value : "SET schema = " + value;
}

namespace {

//! spec 200 stage 4b: the grammars are finished when the extension that loads acl has loaded - a module building acl in
//! registers its management rules after LoadAclCore, and a grammar compiled before would lack them (RegisterMgmtRules
//! refuses a registration after the first compile)
struct AclGrammarLoadCallback : ExtensionCallback {
	AclGrammarLoadCallback(string extension_p, weak_ptr<PolicyStore> store_p)
	    : extension(std::move(extension_p)), store(std::move(store_p)) {
	}
	string extension;
	weak_ptr<PolicyStore> store;

	void OnExtensionLoaded(DatabaseInstance &db, const string &name) override {
		auto owner = store.lock();
		if (!owner || !owner->grammar || owner->grammar->Loaded() || !StringUtil::CIEquals(name, extension)) {
			return;
		}
		// a grammar that does not compile fails the load, never a connection silently
		owner->grammar->FinishLoad();
		// the connections open before - the one loading, a gateway's pool
		for (auto &context : db.GetConnectionManager().GetConnectionList()) {
			ActivateAclGrammar(*context);
		}
	}
};

} // namespace

void RegisterAclParser(ExtensionLoader &loader, shared_ptr<PolicyStore> store) {
	// spec 200 stage 4b: no parser override - every connection parses with our grammar (`acl`, switched on as it
	// opens), a bound one with its own (`acl_bound`); each statement decided when duckdb reaches it
	auto grammar = make_shared_ptr<AclGrammarCache>();
	store->grammar = grammar; // spec 193: the doors route a client's text on the same rules
	auto &callbacks = DBConfig::GetConfig(loader.GetDatabaseInstance()).GetCallbackManager();
	callbacks.Register(grammar->Extension());
	callbacks.Register(grammar->BoundExtension());
	callbacks.Register(make_shared_ptr<AclGrammarLoadCallback>(loader.GetRegisteredExtensionName().GetIdentifierName(),
	                                                           weak_ptr<PolicyStore>(store)));
}

} // namespace acl
} // namespace duckdb
