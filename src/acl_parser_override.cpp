#include "acl_parser_override.hpp"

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
#include "duckdb/main/extension_callback_manager.hpp"
#include "duckdb/parser/grammar_extension.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/parsed_data/create_info.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/attach_statement.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"

#include <algorithm>
#include <cstring>

namespace duckdb {
namespace acl {
namespace {

struct AclPrefix {
	enum class Kind { NONE, ROLE, TOKEN, SESSION, ADMIN, INGEST };
	//! What the remainder is, decided by the marker the CLIENT writes (the gateway only prepends the
	//! principal, so the client itself asks for anything beyond an ordinary query):
	//!   <sql>              -> QUERY:  rewritten inside the principal's virtual catalog
	//!   ACL <mgmt>         -> MANAGE: an ACL management statement (needs a manage/passthrough scope)
	//!   ACL NATIVE <sql>   -> NATIVE: plain SQL outside the virtual catalog (needs passthrough)
	//! `ACL ADMIN ...` is the gateway's own anonymous form of the same thing - NATIVE unless it
	//! carries a marker or a management statement.
	enum class Mode { QUERY, MANAGE, NATIVE };
	Kind kind = Kind::NONE;
	Mode mode = Mode::QUERY;
	bool marked = false; // an explicit `ACL [NATIVE]` marker was written
	string value;
	string rest;
	//! The statement's trace (spec 069): `TRACE '<correlation id>'` / `PARENT '<traceparent>'`,
	//! written after the principal by whoever composes the prefix, carried onto every event about it
	string correlation_id;
	string traceparent;
	//! spec 107: the client's lineage context - `LINEAGE PARENT '<ns/job/run>' [ROOT '<...>'] [JOB '<name>']`
	LineageContext lineage;
	//! spec 200: ROLE - the claims that replace the role's default claims of the same name (a role binding's)
	case_insensitive_map_t<string> claims;
};

//! spec 150: the prefix's head as the rule read it, held to the prefix's rules - each marker once, a
//! lineage parent a run reference, an INGEST with no mode marker, an ADMIN native unless marked - and its rest.
//! A text that does not start with the word ACL is nobody's prefix and costs no tokenizing.
AclPrefix ReadAclPrefix(AclGrammarCache &grammar, const string &query, ParserOptions &options) {
	AclPrefix prefix;
	idx_t pos = 0;
	SkipWhitespace(query, pos);
	if (!StringUtil::CIEquals(ReadWord(query, pos), "acl")) {
		return prefix; // not our syntax
	}
	GrammarPrefix head;
	if (!grammar.ReadPrefix(query, options, head)) {
		return prefix; // "ACL <unknown>" -> leave for the native parser (NONE)
	}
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
	if (prefix.kind == AclPrefix::Kind::INGEST) {
		if (head.mode_written) {
			throw ParserException("acl_rewrite: ACL INGEST carries no mode marker - the remainder is the INSERT");
		}
	} else if (prefix.kind == AclPrefix::Kind::ADMIN) {
		// the gateway's own hatch: native by default, management when marked (or written bare)
		prefix.marked = head.mode_written;
		prefix.mode = head.mode_written && !head.native ? AclPrefix::Mode::MANAGE : AclPrefix::Mode::NATIVE;
	} else {
		prefix.marked = head.mode_written;
		prefix.mode = !head.mode_written ? AclPrefix::Mode::QUERY
		              : head.native      ? AclPrefix::Mode::NATIVE
		                                 : AclPrefix::Mode::MANAGE;
	}
	prefix.rest = query.substr(head.rest_start);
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

//! True while this override is parsing the remainder of an ACL statement. The inner parse may run
//! other extensions' overrides (the native context does), and this keeps ours out of it: a nested
//! `ACL …` prefix must stay unparseable, or the inner parse would verify a second principal and the
//! outer one would rewrite what the inner one already produced.
bool &InAclParse() {
	static thread_local bool in_parse = false;
	return in_parse;
}

struct AclParseGuard {
	AclParseGuard() {
		InAclParse() = true;
	}
	~AclParseGuard() {
		InAclParse() = false;
	}
};

//! A statement of a batch parsed on its own: a parse error's position counts in the batch, where duckdb draws it
void ParseSegment(Parser &parser, const AttachLineageSegment &segment) {
	try {
		parser.ParseQuery(segment.text);
	} catch (ParserException &ex) {
		ErrorData error(ex);
		auto extra_info = error.ExtraInfo();
		auto entry = extra_info.find("position");
		idx_t at = 0;
		if (segment.offset == 0 || entry == extra_info.end() ||
		    !TryCast::Operation(string_t(entry->second), at, false)) {
			throw;
		}
		// `location` is `[start,length]`: the length is kept, the start moves with `position`
		idx_t length = 0;
		auto location = extra_info.find("location");
		if (location != extra_info.end()) {
			auto &range = location->second;
			auto comma = range.find(',');
			if (comma == string::npos || range.size() < comma + 2 ||
			    !TryCast::Operation(string_t(range.substr(comma + 1, range.size() - comma - 2)), length, false)) {
				length = 0;
			}
		}
		extra_info.erase("position"); // a location past what QueryLocation holds is none, never the segment's
		extra_info.erase("location");
		Exception::SetQueryLocation(QueryLocation(at + segment.offset, length), extra_info);
		throw ParserException(extra_info, error.RawMessage());
	}
}

//! Spec 112 §9: a batch with `ATTACH … LINEAGE '<identity>'` - each marked ATTACH parsed as the native
//! statement it is, followed by `SELECT acl_lineage_source('<alias>', '<identity>')`. Nothing happens
//! here: the call runs only if the ATTACH did (a batch stops at its first failure), and every statement is
//! parsed - an identity judged - before any runs. False = no marker, the text is the native parser's untouched.
bool ParseAttachLineage(const string &text, ParserOptions &options, vector<unique_ptr<SQLStatement>> &out) {
	if (!MayCarryAttachLineage(text)) {
		return false;
	}
	if (options.context) {
		auto &config = ClientConfig::GetConfig(*options.context);
		if (config.connected_grammar || config.current_dialect) {
			// a grammar of the connection owner's choosing reads the text by its own rules: the sugar is the default
			// grammar's, never added to another (as the prefix is not, spec 150)
			return false;
		}
	}
	bool found = false;
	auto segments = SplitAttachLineage(text, found);
	if (!found) {
		return false;
	}
	AclParseGuard guard;
	for (auto &segment : segments) {
		Parser parser(options);
		ParseSegment(parser, segment);
		if (!segment.marked) {
			for (auto &statement : parser.statements) {
				out.push_back(std::move(statement));
			}
			continue;
		}
		if (parser.statements.size() != 1 || parser.statements[0]->type != StatementType::ATTACH_STATEMENT) {
			throw ParserException("LINEAGE '<identity>' ends an ATTACH statement");
		}
		auto &info = *parser.statements[0]->Cast<AttachStatement>().info;
		auto alias = info.name.GetIdentifierName();
		if (alias.empty()) {
			throw ParserException("ATTACH … LINEAGE names the source it describes: write AS <alias>");
		}
		// judged as acl_lineage_source judges it, before the ATTACH runs: a refused identity attaches nothing
		if (segment.identity.empty()) {
			throw ParserException("ATTACH … LINEAGE: the identity is empty - leave LINEAGE out instead");
		}
		auto refusal = LineageIdentityRefusal(segment.identity);
		if (!refusal.empty()) {
			throw ParserException("ATTACH … LINEAGE: %s", refusal);
		}
		// the ATTACH keeps its text as written: the lineage hook reads the identity back from it, so the
		// ATTACH's own NAMESPACE event already names the source as itself
		parser.statements[0]->query = segment.original;
		out.push_back(std::move(parser.statements[0]));
		auto call = MakeAdminCall("acl_lineage_source", {Value(alias), Value(segment.identity)});
		call->query = call->ToString();
		out.push_back(std::move(call));
	}
	return true;
}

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

//! Whatever else leaves the override carrying a position of some text of its own is drawn by duckdb under the whole
//! text - the prefix included: the position is dropped (a parse of the rest drew its own, ParseOfRest). Called from a
//! handler, it rethrows what that handler holds.
[[noreturn]] void RethrowUnlocated(std::exception &ex, bool errors_as_json) {
	ErrorData error(ex);
	auto info = error.ExtraInfo();
	if (errors_as_json || (info.find("position") == info.end() && info.find("location") == info.end())) {
		throw;
	}
	info.erase("position");
	info.erase("location");
	throw Exception(info, error.Type(), error.RawMessage());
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
		// (spec 068); the ingest prefix carries the door's composed INSERT and sets nothing
		out.session_connection = prefix.kind == AclPrefix::Kind::SESSION;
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
	AuditTrail trail;
	//! What the override was doing when an exception nobody noted escaped: it names the code
	Reason phase = Reason::PARSE;
	//! spec 117: the class a refusal names when it came before any statement was compiled (`manage`)
	string refused_statement;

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
			note.text_hash = stmt.text_hash;
			note.session_profile_override = session_profile;
			note.session_opened_at = session_opened_at;
			note.session_expires_at = session_expires_at;
			note.proto = proto;
			note.statement = stmt.statement;
			note.objects = stmt.objects;
			note.physical = stmt.physical;
			note.renamed = stmt.renamed;
			note.lazy_sources = stmt.lazy_sources;
			note.origins = stmt.origins;
			note.records = stmt.records; // spec 200 stage 3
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
	}
};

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
ParserOverrideResult DrainStreamUnderPrincipal(PolicyStore &store, const string &query, ParserOptions &options,
                                               StatementAudit &audit) {
	static constexpr const char *REFUSED = "acl: a streamed insert carries no principal, so it would be written "
	                                       "outside the policy";
	audit.phase = Reason::PARSE;
	vector<unique_ptr<SQLStatement>> statements;
	{
		AclParseGuard guard;
		ParserOptions inner = options;
		inner.parser_override_setting = AllowParserOverride::DEFAULT_OVERRIDE;
		Parser parser(inner);
		parser.ParseQuery(query);
		statements = std::move(parser.statements);
	}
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

//! One prefixed batch, decided. Every refusal throws; the caller turns the outcome into the audit's
//! events, so this only has to say what it is doing (`audit.phase`) and whom it is doing it for.
ParserOverrideResult Prefixed(PolicyStore &store, const AclPrefix &prefix, ParserOptions &options,
                              StatementAudit &audit, AclGrammarCache &grammar, const string &query) {
	if (prefix.kind == AclPrefix::Kind::INGEST) {
		// spec 200: the Flight door's load is what the door sets on its bound connection - never a text's
		NoteDenyReason(Reason::PRINCIPAL);
		throw BinderException("acl_rewrite: ACL INGEST is no text form - a bulk load is the Flight door's own, set on "
		                      "its session's connection");
	}
	auto mode = prefix.mode;
	bool anonymous = prefix.kind == AclPrefix::Kind::ADMIN;
	bool principal_prefix = prefix.kind == AclPrefix::Kind::ROLE || prefix.kind == AclPrefix::Kind::TOKEN ||
	                        prefix.kind == AclPrefix::Kind::SESSION;
	// the batch's statements by their heads on the routing rules, read once (spec 193): whose statements it holds
	auto heads = grammar.RouteStatements(prefix.rest);
	if ((anonymous || principal_prefix) && !prefix.marked && StartsWithMgmt(heads)) {
		// the trusted gateway may write management statements unmarked, and (spec 117) so may a principal:
		// under its prefix the leading phrase is ours whatever duckdb's grammar grows - a principal holds no
		// physical rights for a GRANT of duckdb's to mean. An explicit `ACL NATIVE` means "plain SQL, do not
		// interpret it" and must never be re-routed here.
		mode = AclPrefix::Mode::MANAGE;
	}
	if (mode == AclPrefix::Mode::MANAGE || (principal_prefix && mode == AclPrefix::Mode::QUERY)) {
		RefuseRepeatedPrefix(heads);
	}
	if (mode != AclPrefix::Mode::QUERY) {
		// management, or native SQL outside the virtual catalog - an event of its own kind from the first
		// refusal on, whoever is refused (spec 117: the grammar and the call are audited alike)
		audit.proto.kind = "admin";
		audit.refused_statement = mode == AclPrefix::Mode::MANAGE ? "manage" : "native";
	}
	if (principal_prefix && mode == AclPrefix::Mode::QUERY && BatchHasMgmtStatement(heads)) {
		// spec 117: the first statement is a query and a later one management - refused, never split
		NoteDenyReason(Reason::STATEMENT_TYPE);
		throw BinderException("acl admin: a batch mixing management statements and queries is refused - send each "
		                      "kind in a batch of its own");
	}

	// spec 082: GRANT / REVOKE SECRET manage the node's secrets service, not the ACL - judged by the
	// explicit `secrets` capability below, never by an administration scope
	bool secrets = mode == AclPrefix::Mode::MANAGE && IsSecretsStart(heads);
	// spec 120.3: a session viewed as a role reads that role's metadata; management (but leaving the mode),
	// secrets and native SQL are refused - judged on the session's own principal, never the viewed role
	string lost;
	auto viewing = ViewAsOf(store, prefix, lost);
	if (!viewing.empty() && (secrets || mode == AclPrefix::Mode::NATIVE || prefix.kind == AclPrefix::Kind::INGEST)) {
		RefuseInViewAs();
	}

	Principal principal;
	PolicyStore::AdminRights rights;
	rights.passthrough = true; // the anonymous hatch is god mode by definition
	rights.unrestricted_manage = true;
	rights.cluster = true;
	rights.operate = true;
	rights.observe = true;
	if (anonymous) {
		audit.proto.door = "admin";
		audit.proto.detail = "anonymous";
		if (!store.AnonymousAdminAllowed()) {
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw BinderException("acl admin: a bare ACL ADMIN is disabled - authenticate the principal "
			                      "(ACL TOKEN '<jwt>' ACL ...) or SET GLOBAL acl_allow_anonymous_admin=true");
		}
	} else if (secrets) {
		audit.phase = Reason::PRINCIPAL;
		ResolvePrincipal(store, prefix, principal);
		audit.proto.principal = principal;
		audit.proto.detail = "secrets";
		if (!store.PrincipalMainCap(principal, "secrets")) {
			NoteDenyReason(Reason::CAPABILITY);
			throw BinderException("acl: managing secrets needs the secrets capability - granted by name on the "
			                      "principal's MAIN catalog grant, never implied");
		}
	} else if (mode != AclPrefix::Mode::QUERY) {
		// leaving the virtual catalog - as management or as native SQL - is a granted capability
		audit.phase = Reason::PRINCIPAL;
		ResolvePrincipal(store, prefix, principal);
		audit.proto.principal = principal;
		rights = store.AdminRightsOf(principal);
		audit.proto.detail = RightsDetail(rights);
		// spec 097 / 117: observe reads and administers nothing - "may administer" is a bundle that writes,
		// a catalog's manage or a point grant on a platform function, asked of the set, never an order
		if (!rights.MayAdminister()) {
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw BinderException("acl admin: the principal has no ACL administration scope");
		}
	}
	if (secrets) {
		// compiled to the service catalog's own calls, which the service authorizes once more: it
		// manages only for a principal it knows as an administrator (tresor spec 009)
		audit.phase = Reason::PARSE;
		vector<unique_ptr<SQLStatement>> statements;
		ParseOfRest(nullptr, ErrorsAsJson(options),
		            [&]() { statements = ParseSecretsBatch(prefix.rest, store, grammar, options); });
		for (auto &stmt : statements) {
			// the execution must find its decision (spec 074's note, matched by the text the statement
			// carries): that note is what puts the session on the connection while the service's call
			// runs (spec 078) - without it the call reaches the service as the node's own work
			stmt->query = stmt->ToString();
			audit.trail.statements.emplace_back();
			audit.trail.statements.back().statement = "secrets";
			audit.trail.statements.back().objects.push_back(AuditObject {MgmtCallName(*stmt), "secrets"});
			audit.trail.statements.back().text_hash = StatementTextHash(stmt->query);
		}
		return ParserOverrideResult(std::move(statements));
	}
	if (mode == AclPrefix::Mode::MANAGE) {
		// the management grammar (spec 008): compiled to admin-function calls, no native parse
		audit.phase = Reason::PARSE;
		vector<unique_ptr<SQLStatement>> statements;
		ParseOfRest(nullptr, ErrorsAsJson(options), // CURRENT is this session
		            [&]() { statements = ParseMgmtBatch(prefix.rest, audit.proto.session, grammar, options); });
		if (!viewing.empty() && !OnlyViewAsCalls(statements)) {
			RefuseInViewAs();
		}
		NoteManagement(statements, audit);
		audit.phase = Reason::MGMT_UNAUTHORIZED;
		AuthorizeMgmt(statements, rights);
		RefuseWritesOnPartialNode(statements, store); // spec 176
		AuthorizeRoleTargets(statements, rights, store);
		WakeLazySourcesForCalls(statements, store); // spec 177
		QualifyBodies(statements, store);           // spec 160
		AuthorizeBodies(statements, rights, store, principal);
		AuthorizeSources(statements, rights, store);
		AnswerManagement(statements); // spec 179: (ok, message), once every authorizer has judged the call
		return ParserOverrideResult(std::move(statements));
	}
	if (mode == AclPrefix::Mode::NATIVE) {
		audit.trail.statements.emplace_back();
		audit.trail.statements.back().statement = "native";
		if (!rights.passthrough) {
			// a manage scope administers the ACL; running SQL outside the virtual catalog is god mode
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw BinderException("acl admin: native SQL outside the virtual catalog requires a passthrough scope");
		}
	}

	// Re-parse the remainder. Foreign syntax reaches this parse two ways (spec 067), and both stay
	// safe by construction. A foreign parser_override runs only in the NATIVE context (the setting
	// below) - it may hand back arbitrary AST, and NATIVE rewrites nothing and requires passthrough,
	// so another extension's syntax is no more privileged there than the SQL it already allows. A
	// foreign parse_function (the PEG peeler) runs in EVERY context - `options` carries the
	// extension list and the compiled-grammar cache through - but what it claims becomes an opaque
	// ExtensionStatement planned by its own extension, which the rewriter's statement gate
	// default-denies in the virtual context: we cannot enumerate what we cannot see. When upstream
	// lands grammar-extension registration, extended-grammar statements arrive as ordinary AST the
	// rewriter walks node by node - unknown nodes denied - through this same call, unchanged.
	// `in_acl_parse` keeps *this* override out of its own inner parse, so a nested `ACL …` prefix
	// stays unparseable.
	audit.phase = Reason::PARSE;
	ParserOptions inner = options;
	if (mode != AclPrefix::Mode::NATIVE) {
		inner.parser_override_setting = AllowParserOverride::DEFAULT_OVERRIDE;
	}
	vector<unique_ptr<SQLStatement>> statements;
	bool attach_lineage = false;
	if (mode == AclPrefix::Mode::NATIVE) {
		ParseOfRest(&prefix.rest, ErrorsAsJson(options),
		            [&]() { attach_lineage = ParseAttachLineage(prefix.rest, inner, statements); });
	}
	if (!attach_lineage) {
		AclParseGuard guard;
		Parser parser(inner);
		// spec 114: `USE SCHEMA s` - a form duckdb's grammar lacks - is the session's default schema
		bool one_use = heads.size() == 1 && heads[0].Use();
		auto rest = mode == AclPrefix::Mode::QUERY && one_use ? UseSchemaAsSet(grammar, prefix.rest) : prefix.rest;
		ParseOfRest(&rest, ErrorsAsJson(options), [&]() { parser.ParseQuery(rest); });
		statements = std::move(parser.statements);
	}

	if (mode == AclPrefix::Mode::QUERY && principal_prefix) {
		// spec 117: `SELECT platform.f(…)` / `CALL platform.f(…)` at the top level is a management call - the
		// same acl_* call the grammar compiles to, judged by the same authorizer. Anywhere else in a query the
		// rewriter refuses it; a batch of calls and queries is refused here.
		vector<unique_ptr<SQLStatement>> compiled(statements.size());
		idx_t calls = 0;
		try {
			for (idx_t i = 0; i < statements.size(); i++) {
				if (CompilePlatformCall(*statements[i], compiled[i])) {
					calls++;
				}
			}
		} catch (std::exception &) {
			// a call written wrongly (a parameter where authorization is carried, an argument it does not take)
			// is a management refusal of a known principal - audited as the grammar's would be
			audit.proto.kind = "admin";
			audit.refused_statement = "manage";
			try {
				ResolvePrincipal(store, prefix, principal);
				audit.proto.principal = principal;
			} catch (std::exception &) { // NOLINT: the principal's own refusal is not this one's
			}
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw;
		}
		if (calls > 0) {
			if (calls != statements.size()) {
				NoteDenyReason(Reason::STATEMENT_TYPE);
				throw BinderException("acl admin: a batch mixing management statements and queries is refused - "
				                      "send each kind in a batch of its own");
			}
			if (!viewing.empty() && !OnlyViewAsCalls(compiled)) {
				audit.proto.kind = "admin";
				audit.refused_statement = "manage";
				RefuseInViewAs();
			}
			audit.proto.kind = "admin";
			audit.refused_statement = "manage";
			audit.phase = Reason::PRINCIPAL;
			ResolvePrincipal(store, prefix, principal);
			audit.proto.principal = principal;
			if (!principal.session.empty() && store.SessionDoorOf(principal.session) == "quack") {
				// the platform catalog is absent on the quack door - its functions too; the grammar stays
				NoteDenyReason(Reason::NO_ACCESS);
				throw BinderException("acl_rewrite: the platform catalog is not served on the quack door - write the "
				                      "management statement itself (GRANT ..., CREATE ROLE ...)");
			}
			rights = store.AdminRightsOf(principal);
			audit.proto.detail = RightsDetail(rights);
			if (!rights.MayAdminister()) {
				NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
				throw BinderException("acl admin: the principal has no ACL administration scope");
			}
			NoteManagement(compiled, audit);
			audit.phase = Reason::MGMT_UNAUTHORIZED;
			AuthorizeMgmt(compiled, rights);
			RefuseWritesOnPartialNode(compiled, store); // spec 176
			AuthorizeRoleTargets(compiled, rights, store);
			WakeLazySourcesForCalls(compiled, store); // spec 177
			QualifyBodies(compiled, store);           // spec 160
			AuthorizeBodies(compiled, rights, store, principal);
			AuthorizeSources(compiled, rights, store);
			AnswerManagement(compiled); // spec 179
			return ParserOverrideResult(std::move(compiled));
		}
	}

	if (mode == AclPrefix::Mode::NATIVE) {
		// spec 074 / 078: each statement's execution finds its decision by its text - the note is also
		// what shows the session on the connection while it runs, so a statement of the batch past the
		// first must not run as the node's own work (spec 083): one entry per statement
		for (idx_t i = 0; i < statements.size(); i++) {
			if (i > 0) {
				audit.trail.statements.emplace_back();
				audit.trail.statements.back().statement = "native";
			}
			audit.trail.statements.back().text_hash = StatementTextHash(statements[i]->query);
		}
		return ParserOverrideResult(std::move(statements)); // no rewrite: the native context
	}

	audit.phase = Reason::PRINCIPAL;
	ResolvePrincipal(store, prefix, principal);
	audit.proto.principal = principal;
	if (!lost.empty()) {
		NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
		throw BinderException("acl: the view-as mode can no longer be kept (%s) - connect again", lost);
	}
	if (!viewing.empty()) {
		// the statements are rewritten as the viewed role would have them - as `ACL ROLE "<r>"` - on this
		// session's connection; the audit keeps who looked (the session's principal) and says as whom
		Principal viewed;
		if (!store.VerifyPrincipal(false, viewing, viewed)) {
			RefuseInViewAs();
		}
		viewed.session = principal.session;
		viewed.session_connection = principal.session_connection;
		principal = std::move(viewed);
		audit.proto.detail = "view_as";
	}

	if (prefix.kind == AclPrefix::Kind::SESSION && DrainsQuackClientStream(prefix.rest)) {
		// Since quack f4328c5 the drain of a client's streamed insert is a statement the CLIENT
		// composes and the door authorizes like any other: `INSERT ... SELECT * FROM
		// scan_data_from_quack_client('<id>', ...)`, under this very session. The stream registry is
		// the session's own (quack keeps it on the connection), so the id names a stream only this
		// principal's connection could fill - the one exemption spec 042 grants, keyed by the exact
		// id the statement carries, and the rewriter retargets the call to the door's own function.
		// The id is read on the AST (spec 194): the constant of the drain call that is the one INSERT's direct
		// source - the rewriter exempts that call, constant-for-constant, and marks the statement's audit entry.
		// A text that mentions the function in a literal, or calls it in another shape, gets no exemption - the
		// gate then denies a real call, and a literal is just a literal (the 2026-09-08 review).
		principal.ingest_stream = DrainedStreamId(statements);
	}
	// spec 107: a statement lineage covers is copied as written, before the rewrite renames it
	vector<shared_ptr<LineageJob>> lineage_jobs;
	for (auto &statement : statements) {
		lineage_jobs.push_back(CaptureLineageJob(store, *statement, principal, audit.proto.door, prefix.lineage));
	}
	audit.phase = Reason::POLICY_ERROR;                 // an unnoted failure under the rewrite is the policy's
	audit.trail.origins = audit.proto.door == "flight"; // spec 143
	RewriteStatements(statements, principal, options, store, &audit.trail, !viewing.empty());
	NoteDrain(store, principal, audit.trail, query);
	for (idx_t i = 0; i < audit.trail.statements.size() && i < lineage_jobs.size(); i++) {
		audit.trail.statements[i].lineage = lineage_jobs[i];
		if (lineage_jobs[i]) {
			lineage_jobs[i]->use_catalog = audit.trail.statements[i].use_catalog; // spec 114
			lineage_jobs[i]->use_schema = audit.trail.statements[i].use_schema;
		}
	}
	return ParserOverrideResult(std::move(statements));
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

//! A text duckdb's grammar - ours among it - does not read: a statement headed as a management statement is refused in
//! its form's words, as a batch of them is (the routing rules find it, spec 193); any other as duckdb refused it
void RefuseUnreadManagement(PolicyStore &store, AclGrammarCache &grammar, const string &query,
                            const ParserException &refusal, const string &current_session, ParserOptions &options) {
	ErrorData error(refusal);
	auto position = error.ExtraInfo().find("position");
	idx_t at = 0;
	if (position == error.ExtraInfo().end() || !TryCast::Operation(string_t(position->second), at, false)) {
		return;
	}
	auto routes = grammar.RouteStatements(query);
	for (idx_t i = 0; i < routes.size(); i++) {
		auto start = routes[i].start;
		auto end = i + 1 < routes.size() ? routes[i + 1].start : query.size();
		if (at < start || (at >= end && i + 1 < routes.size())) {
			continue;
		}
		auto &route = routes[i];
		if (route.mode && !route.native && route.rest.IsValid()) {
			// `ACL <management statement>`: what the marker stands before
			ParseMgmtBatch(query.substr(route.rest.GetIndex(), end - route.rest.GetIndex()), current_session, grammar,
			               options);
		} else if (route.Secrets()) {
			ParseSecretsBatch(query.substr(start, end - start), store, grammar, options);
		} else if (route.Mgmt()) {
			ParseMgmtBatch(query.substr(start, end - start), current_session, grammar, options);
		}
		return;
	}
}

ParserOverrideResult Bound(PolicyStore &store, AclBinding &binding, const string &query, ParserOptions &options,
                           StatementAudit &audit, AclGrammarCache &grammar) {
	bool session = binding.kind == AclBinding::Kind::SESSION;
	bool ingest = session && binding.Call().ingest;
	// the binding stands for the prefix a door or a gateway used to write
	AclPrefix prefix;
	prefix.kind = !session ? AclPrefix::Kind::ROLE : ingest ? AclPrefix::Kind::INGEST : AclPrefix::Kind::SESSION;
	prefix.value = binding.value;
	prefix.claims = binding.claims;
	BoundContext(store, binding, *options.context, prefix);
	audit.proto.correlation_id = prefix.correlation_id;
	audit.proto.traceparent = prefix.traceparent;
	if (session) {
		audit.OnSession(store, binding.value);
	}
	if (audit.proto.door == "gateway" || !session) {
		audit.proto.door = binding.door;
	}

	// the statements as duckdb reads them, ours among them - each decided by its type
	audit.phase = Reason::PARSE;
	vector<unique_ptr<SQLStatement>> statements;
	try {
		// spec 114: `USE SCHEMA <s>` / `USE <catalog>.<schema path>` - forms duckdb's grammar lacks - as the one
		// statement of the text are the session's default schema (read by the routing rules, as on a gateway)
		statements = grammar.ParseStatements(UseSchemaAsSet(grammar, query), options);
	} catch (ParserException &refusal) {
		RefuseUnreadManagement(store, grammar, query, refusal, audit.proto.session, options);
		throw;
	}
	enum class Kind : uint8_t { QUERY, NATIVE, MANAGE, PLATFORM, SECRETS };
	vector<Kind> kinds;
	vector<unique_ptr<SQLStatement>> compiled(statements.size());
	idx_t queries = 0;
	idx_t natives = 0;
	idx_t manages = 0;
	idx_t secrets = 0;
	for (idx_t i = 0; i < statements.size(); i++) {
		auto &statement = statements[i];
		if (IsPrincipalPrefixStatement(*statement)) {
			NoteDenyReason(Reason::PRINCIPAL);
			throw BinderException("acl: this connection is bound to its principal - a statement naming one (ACL ROLE | "
			                      "TOKEN | SESSION | INGEST | ADMIN) is refused here");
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
		if (auto management = ManagementStatementOf(*statement)) {
			if (management->secrets) {
				compiled[i] = CompileSecretsCall(*management, store);
				kinds.push_back(Kind::SECRETS);
				secrets++;
			} else {
				compiled[i] = CompileMgmtStatement(*management, audit.proto.session);
				kinds.push_back(Kind::MANAGE);
				manages++;
			}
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
			audit.proto.kind = "admin";
			audit.refused_statement = "manage";
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
			throw;
		}
		kinds.push_back(Kind::QUERY);
		queries++;
	}
	if (queries == 0 && !statements.empty()) {
		audit.proto.kind = "admin";
		audit.refused_statement = secrets > 0 ? "secrets" : manages > 0 ? "manage" : "native";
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
	if (!viewing.empty() && (secrets > 0 || natives > 0 || ingest)) {
		RefuseInViewAs();
	}
	audit.phase = Reason::PRINCIPAL;
	Principal principal;
	ResolvePrincipal(store, prefix, principal);
	audit.proto.principal = principal;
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
		if (!store.PrincipalMainCap(principal, "secrets")) {
			NoteDenyReason(Reason::CAPABILITY);
			throw BinderException("acl: managing secrets needs the secrets capability - granted by name on the "
			                      "principal's MAIN catalog grant, never implied");
		}
	}
	if (manages > 0 || natives > 0) {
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
			} else if (kinds[i] == Kind::SECRETS) {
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

ParserOverrideResult AclParserOverride(ParserExtensionInfo *info, const string &query, ParserOptions &options) {
	if (InAclParse()) {
		return ParserOverrideResult(); // our own inner parse: decline, and let the others try
	}
	auto &store = *info->Cast<AclParserInfo>().store;
	auto binding = options.context ? AclBinding::Get(*options.context) : nullptr;
	if (binding && !binding->Internal()) {
		if (QueryActive(*options.context)) {
			// duckdb's own parse inside a statement already decided (a type, a column list, a pragma's expansion):
			// nobody's statement - and no prefix is read here either
			return ParserOverrideResult();
		}
		// spec 200: everything on a bound connection is its principal's - and what its decision parses itself (the
		// rewrite's own SQL) is no statement of the client's
		AclParseGuard guard;
		StatementAudit audit(store.audit.get(), store.principal_texts);
		try {
			auto result = Bound(store, *binding, query, options, audit, *info->Cast<AclParserInfo>().grammar);
			audit.Allowed();
			return result;
		} catch (std::exception &ex) {
			audit.Denied(ex);
			throw; // the text is the client's own: a position in it is drawn where it is
		}
	}
	AclPrefix prefix;
	try {
		prefix = ReadAclPrefix(*info->Cast<AclParserInfo>().grammar, query, options);
	} catch (std::exception &ex) {
		// a prefix that does not read (an unterminated quote, a bare ACL TOKEN) is a refusal too, and
		// counted as one: nobody is known yet, so it is the gateway's, and a parse
		StatementAudit audit(store.audit.get(), store.principal_texts);
		audit.Denied(ex);
		RethrowUnlocated(ex, ErrorsAsJson(options));
	}
	if (prefix.kind == AclPrefix::Kind::NONE) {
		// The one thing we do to a statement nobody prefixed - and only while a door of ours is open.
		// The refusal exists because a client *we serve* caused the statement; with no door open, a
		// plain quack server's ingest is its own business, and taking it would mean anyone who merely
		// loads this extension loses quack's bulk loading (spec 043, found by the throughput benchmark,
		// whose un-ACL'd baseline could not load at all).
		if (store.DoorOpen() && DrainsQuackClientStream(query)) {
			StatementAudit audit(store.audit.get(), store.principal_texts);
			audit.proto.detail = "drain";
			try {
				auto result = DrainStreamUnderPrincipal(store, query, options, audit);
				audit.Allowed();
				return result;
			} catch (std::exception &ex) {
				audit.Denied(ex);
				throw;
			}
		}
		PushProfileBoundary(); // spec 074: nobody's statement follows on this thread
		vector<unique_ptr<SQLStatement>> attach;
		if (ParseAttachLineage(query, options, attach)) {
			return ParserOverrideResult(std::move(attach)); // spec 112 §9: the operator's ATTACH, named
		}
		return ParserOverrideResult(); // fall through to the native parser
	}

	// the decision is audited whatever happens to it (spec 069): one event per statement decided, or
	// one for the refusal - the events are emitted here, after the decision, never on its path
	StatementAudit audit(store.audit.get(), store.principal_texts);
	audit.proto.correlation_id = prefix.correlation_id;
	audit.proto.traceparent = prefix.traceparent;
	if (prefix.kind == AclPrefix::Kind::SESSION || prefix.kind == AclPrefix::Kind::INGEST) {
		audit.OnSession(store, prefix.value); // known before anything is judged: a parse error names it too
	}
	try {
		auto result = Prefixed(store, prefix, options, audit, *info->Cast<AclParserInfo>().grammar, query);
		audit.Allowed();
		return result;
	} catch (std::exception &ex) {
		audit.Denied(ex);
		RethrowUnlocated(ex, ErrorsAsJson(options));
	}
}

} // namespace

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

void RegisterAclParser(DBConfig &config, shared_ptr<PolicyStore> store) {
	ParserExtension extension;
	extension.parser_override = AclParserOverride;
	auto parser_info = make_shared_ptr<AclParserInfo>(std::move(store));
	parser_info->grammar = make_shared_ptr<AclGrammarCache>();
	parser_info->store->grammar = parser_info->grammar; // spec 193: the doors route a client's text on the same rules
	config.GetCallbackManager().Register(parser_info->grammar->Extension());
	extension.parser_info = std::move(parser_info);
	ParserExtension::Register(config, extension);
}

} // namespace acl
} // namespace duckdb
