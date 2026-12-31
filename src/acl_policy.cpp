#include "acl_policy.hpp"
#include "acl_session_state.hpp"
#include "acl_lineage.hpp"
#include "acl_platform.hpp"

#include "acl_audit_pipeline.hpp"
#include "acl_body_walk.hpp"
#include "acl_rewriter.hpp"
#include "acl_share.hpp"
#include "acl_statement_depth.hpp"
#include "acl_token.hpp"
#include "duckdb/common/error_data.hpp"
#include "utf8proc_wrapper.hpp"

#include <algorithm>
#include "duckdb/catalog/catalog_entry/duck_schema_entry.hpp"
#include "duckdb/catalog/catalog_set.hpp"
#include "duckdb/catalog/dependency_list.hpp"
#include "duckdb/catalog/duck_catalog.hpp"
#include "duckdb/parser/parsed_data/create_schema_info.hpp"
#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_data.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/database_manager.hpp"

#include <chrono>
#include <map>
#include <set>
#include <random>
#include "duckdb/parser/expression/columnref_expression.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/expression/window_expression.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/tableref/pivotref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"
#include "duckdb/parser/parser.hpp"

namespace duckdb {
namespace acl {

const char *MetadataSurfaceOf(const string &name) {
	// The written name decides the shape (spec 035). These surfaces describe the same catalog, but
	// each answers with its own columns, and a client that selects a column by name - which is what a
	// program does - breaks on any other shape.
	static const case_insensitive_map_t<string> SURFACES = {
	    {"information_schema.tables", "tables"},
	    {"information_schema.columns", "columns"},
	    {"information_schema.schemata", "schemata"},
	    {"duckdb_tables", "duckdb_tables"},
	    {"duckdb_views", "duckdb_views"},
	    {"duckdb_columns", "duckdb_columns"},
	    {"duckdb_schemas", "duckdb_schemas"},
	    {"duckdb_databases", "databases"},
	    {"duckdb_functions", "duckdb_functions"}, // spec 098: the functions this principal may call
	    {"duckdb_types", "duckdb_types"},         // spec 099: the system catalog's types, nothing else
	    // spec 113: dbt-duckdb reads the indexes and foreign keys of a table it replaces - a principal declares neither
	    {"duckdb_indexes", "duckdb_indexes"},
	    {"duckdb_constraints", "duckdb_constraints"},
	};
	auto entry = SURFACES.find(name);
	if (entry != SURFACES.end()) {
		return entry->second.c_str();
	}
	// duckdb's own qualified spellings of the same surfaces - the system catalog holds information_schema and the
	// duckdb_* views (`system.information_schema.tables`, `system.main.duckdb_tables`); dbt-duckdb's introspection
	// writes them (spec 113). `system` is reserved: no virtual catalog takes the name
	auto lower = StringUtil::Lower(name);
	if (StringUtil::StartsWith(lower, "system.information_schema.")) {
		entry = SURFACES.find(name.substr(7));
	} else if (StringUtil::StartsWith(lower, "system.main.duckdb_")) {
		entry = SURFACES.find(name.substr(12));
	}
	return entry == SURFACES.end() ? nullptr : entry->second.c_str();
}

string PolicyStoreRefusal(const ErrorData &error) {
	auto &extra = error.ExtraInfo();
	auto store_class = extra.find(POLICY_STORE_CLASS);
	if (store_class == extra.end() && !StringUtil::StartsWith(error.RawMessage(), "acl catalog: ")) {
		return string();
	}
	string text = "acl: the policy store failed";
	if (store_class != extra.end() && !store_class->second.empty()) {
		text += " (" + store_class->second + ")";
	}
	return text + " - the statement is refused";
}

namespace {

//! Whether an expression is just a column reference: then `virtual = physical` renames rather than
//! computes. Anything else (NULL, amount * 2, a function call) has no physical column behind it, so
//! the relation cannot be written through.
bool IsPlainColumnReference(const string &expr) {
	// a quoted physical name (either quote) stays a computed reading (its relation read-only), as it always was: a
	// write maps the virtual column to the physical name as written
	return !expr.empty() && expr.front() != '"' && expr.front() != '`' && PlainColumnName(expr);
}

} // namespace

bool PlainColumnName(const string &text) {
	// spec 150 4a: duckdb's own reading - one column reference of one part (a bare word in any script, a quoted name),
	// never a constant (NULL, TRUE) or anything computed; duckdb's special values (`current_date`, `user`) parse as
	// column references too and are read so, as before 4a
	try {
		// one token of the text the parser reads (a Unicode space outside quotes is a space to it): `(b)` reads as the
		// column b too, but it is written as an expression; `a<NBSP>b` is `a b`
		string spaced;
		auto &read = Parser::StripUnicodeSpaces(text, spaced) ? spaced : text;
		if (Parser::Tokenize(read).size() != 1) {
			return false;
		}
		auto list = Parser(ParserOptions::Builtin()).ParseExpressionList(read);
		return list.size() == 1 && list[0]->GetExpressionType() == ExpressionType::COLUMN_REF &&
		       list[0]->GetAlias().empty() && list[0]->Cast<ColumnRefExpression>().ColumnNames().size() == 1;
	} catch (std::exception &) {
		return false;
	}
}

bool RenameOnlyColumns(const vector<std::pair<string, string>> &columns) {
	if (columns.empty()) {
		return false;
	}
	for (auto &column : columns) {
		// spec 171: a bare name (no expression) reads the source's column of its name, as a rename reads another
		if (!column.first.empty() && column.second.empty()) {
			continue;
		}
		if (!IsPlainColumnReference(column.second)) {
			return false;
		}
	}
	return true;
}

namespace {

//! spec 278: a call of the system catalog's function, written bare (or `main.`) in a stored body, written whole - as a
//! principal's own is: duckdb looks in the node's default database first, where a macro may have its name
class SystemCalls {
public:
	explicit SystemCalls(DatabaseInstance &db)
	    : transaction(CatalogTransaction::GetSystemTransaction(db)), system(Catalog::GetSystemCatalog(db)) {
	}

	void Pin(QueryNode &node) {
		std::set<const ParsedExpression *> table_calls;
		std::set<const ParsedExpression *> done; // walked once: a second walk per level doubles with each nested query
		BodyVisitor visitor;
		visitor.node = [&](QueryNode &each) {
			if (each.type == QueryNodeType::SELECT_NODE) {
				PinItems(each.Cast<SelectNode>().select_list, done);
			}
		};
		visitor.ref = [&](TableRef &ref) {
			if (ref.type == TableReferenceType::TABLE_FUNCTION) {
				table_calls.insert(ref.Cast<TableFunctionRef>().function.get());
			} else if (ref.type == TableReferenceType::PIVOT && ref.Cast<PivotRef>().aggregates.size() > 1) {
				PinItems(ref.Cast<PivotRef>().aggregates, done); // one alone names no column
			}
		};
		visitor.expr = [&](unique_ptr<ParsedExpression> &expr) {
			if (!done.count(expr.get())) {
				Pin(*expr, table_calls.count(expr.get()) > 0);
			}
		};
		VisitBodyNode(node, visitor);
	}

	//! Whether a name in it changed
	bool Pin(ParsedExpression &expr, bool table = false) {
		bool pinned = false;
		if (expr.GetExpressionClass() == ExpressionClass::FUNCTION) {
			pinned = Pin(expr.Cast<FunctionExpression>().GetQualifiedNameMutable(), table);
		} else if (expr.GetExpressionClass() == ExpressionClass::WINDOW) {
			pinned = Pin(expr.Cast<WindowExpression>().GetQualifiedNameMutable(), false);
		} else if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			auto &subquery = expr.Cast<SubqueryExpression>().SubqueryMutable();
			if (subquery && subquery->node) {
				Pin(*subquery->node);
				pinned = true;
			}
		}
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](unique_ptr<ParsedExpression> &child) { pinned = Pin(*child) || pinned; });
		return pinned;
	}

private:
	//! What names a column keeps the name its text gives it; an item with nothing to pin is left alone (a marker is
	//! named by what replaces it)
	void PinItems(vector<unique_ptr<ParsedExpression>> &items, std::set<const ParsedExpression *> &done) {
		for (auto &item : items) {
			done.insert(item.get());
			vector<unique_ptr<ParsedExpression>> written;
			written.push_back(item->Copy());
			if (Pin(*item)) {
				KeepItemNames(written);
				item->SetAlias(written[0]->GetAlias());
			}
		}
	}

	bool Pin(QualifiedName &name, bool table) {
		auto &path = name.Path();
		if (path.size() > 2 || (path.size() == 2 && !StringUtil::CIEquals(path[0].GetIdentifierName(), "main"))) {
			return false;
		}
		auto type = table ? CatalogType::TABLE_FUNCTION_ENTRY : CatalogType::SCALAR_FUNCTION_ENTRY;
		for (auto schema : {"main", "pg_catalog"}) {
			auto entry = system.GetSchema(transaction, Identifier(schema), OnEntryNotFound::RETURN_NULL);
			if (entry && entry->GetEntry(transaction, type, name.Name())) {
				name = QualifiedName(Identifier("system"), Identifier(schema), name.Name());
				return true;
			}
		}
		return false;
	}

	CatalogTransaction transaction;
	Catalog &system;
};

} // namespace

unique_ptr<SelectStatement> PolicyStore::InstantiateSelect(const string &sql, const ParserOptions &options, bool cached,
                                                           bool principals) {
	auto db = instance.lock();
	auto parse = [&]() -> unique_ptr<QueryNode> {
		Parser parser(options);
		parser.ParseQuery(sql);
		if (parser.statements.size() != 1 || parser.statements[0]->type != StatementType::SELECT_STATEMENT) {
			throw BinderException("acl_rewrite: rewrite template is not a single SELECT");
		}
		RequireStatementDepth(*parser.statements[0], options);
		auto &node = parser.statements[0]->Cast<SelectStatement>().node;
		if (db && !principals) {
			SystemCalls(*db).Pin(*node);
		}
		return std::move(node);
	};
	auto node = cached ? select_cache.GetCopy(db.get(), principals ? "principal's " + sql : sql, parse) : parse();
	auto statement = make_uniq<SelectStatement>();
	statement->node = std::move(node);
	return statement;
}

unique_ptr<ParsedExpression> PolicyStore::InstantiateExpr(const string &expr, const ParserOptions &options) {
	auto db = instance.lock();
	return expr_cache.GetCopy(db.get(), expr, [&]() -> unique_ptr<ParsedExpression> {
		auto expressions = Parser(options).ParseExpressionList(expr);
		if (expressions.size() != 1) {
			throw BinderException("acl_rewrite: scalar template must be a single expression");
		}
		RequireExpressionDepth(*expressions[0], options);
		if (db) {
			SystemCalls(*db).Pin(*expressions[0]);
		}
		return std::move(expressions[0]);
	});
}

namespace {

//! How often SessionOpen sweeps by itself. A constant rather than a setting: it trades a little
//! staleness for not walking the map on every arrival, and no deployment needs to tune that.
constexpr int64_t SWEEP_INTERVAL_SECONDS = 60;

//! Seconds since the epoch, for judging a session's `exp` the same way the verifier judged it.
int64_t NowSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

//! A handle a client cannot guess: 128 bits from the platform's entropy source, hex-encoded. Never
//! derived from the token, so holding one tells nothing about it (spec 040).
string MintHandle() {
	return MintRandomHex(16);
}

//! One session lifecycle event (spec 069), at level `all`: opened, refused (with why), or closed
//! (with how and for how long). Nothing when the effective level does not record it. Safe under the
//! store's lock: emitting takes the audit queue's lock and reads two settings, nothing of the store's.
void SessionEvent(AuditPipeline *hooks, const Principal &principal, const string &door, const string &id,
                  int8_t session_level, const string &detail, const string &reason_code, const string &reason,
                  int64_t duration_us, bool decision = false) {
	if (!hooks) {
		return;
	}
	// always emitted - the counters are a state of the node whatever the level - and recorded only
	// where the level says so: an opened/closed session is `all`, a refused one is a denial, and an exception to a
	// rule (a seat on a draining node, spec 066's addendum) a decision
	AuditEvent event;
	event.level = !reason_code.empty() ? AuditLevel::DENIED : decision ? AuditLevel::DECISIONS : AuditLevel::ALL;
	event.recorded = hooks->Records(event.level, session_level);
	event.kind = "session";
	event.door = door;
	event.session = id;
	event.principal = principal;
	event.detail = detail;
	event.allowed = reason_code.empty();
	event.reason_code = reason_code;
	event.reason = AuditReasonText(reason_code, reason);
	event.duration_us = duration_us;
	hooks->Emit(std::move(event));
}

//! A JWT verification, counted by its result (spec 069): not an event - the session or statement
//! it was for is one - but a rate the node reports
void CountJwt(AuditPipeline *hooks, const char *result) {
	if (hooks) {
		hooks->Hooks().Counters().Add("acl.jwt.verifications", {{"result", result}});
	}
}

} // namespace

string TablePolicy::CastItems(const vector<std::pair<string, string>> &casts) {
	auto quoted = [](const string &name) {
		return "\"" + StringUtil::Replace(name, "\"", "\"\"") + "\"";
	};
	vector<string> items;
	for (auto &cast : casts) {
		items.push_back("CAST(" + quoted(cast.first) + " AS " + cast.second + ") AS " + quoted(cast.first));
	}
	return "* REPLACE (" + StringUtil::Join(items, ", ") + ")";
}

string TablePolicy::ProjectionSql() const {
	vector<string> items;
	for (auto &item : projection) {
		items.push_back(item.sql);
	}
	return StringUtil::Join(items, ", ");
}

idx_t TablePolicy::EstimatedBytes() const {
	idx_t bytes = sizeof(TablePolicy);
	auto texts = [&](const vector<string> &list) {
		for (auto &text : list) {
			bytes += TextBytes(text);
		}
	};
	auto pairs = [&](const vector<std::pair<string, string>> &list) {
		for (auto &pair : list) {
			bytes += TextBytes(pair.first) + TextBytes(pair.second);
		}
	};
	auto names = [&](const case_insensitive_set_t &set) {
		for (auto &name : set) {
			bytes += TextBytes(name) + 32; // a node of the set
		}
	};
	for (auto *text : {&phys, &canonical, &rls, &query, &invoker_query, &invoker_before, &invoker_after, &versions,
	                   &wrap_sql, &returning_refused, &distinct_guard}) {
		bytes += text->capacity();
	}
	for (auto &item : projection) {
		bytes += sizeof(item) + TextBytes(item.name) + TextBytes(item.sql);
	}
	texts(write_order);
	texts(granted_columns.test.names);
	pairs(granted_columns.masks);
	pairs(renames);
	pairs(injections);
	pairs(on_insert);
	pairs(on_update);
	pairs(casts);
	names(caps);
	names(write_columns);
	names(visible_columns);
	names(excluded_columns);
	return bytes;
}

string TablePolicy::ReadFrom() const {
	auto where = rls.empty() ? string() : " WHERE " + rls;
	// spec 116: `phys` is a stored key; the binder reads it as SQL
	auto source = NamePath::KeyToSql(phys);
	if (casts.empty()) {
		return " FROM " + source + where;
	}
	// the last part of the physical name: what a projection item may qualify a column by
	string parent, last;
	NamePath::SplitLeaf(phys, parent, last);
	return " FROM (SELECT " + CastItems(casts) + " FROM " + source + where + ") AS \"" +
	       StringUtil::Replace(last, "\"", "\"\"") + "\"";
}

//! `std::random_device` rather than duckdb's own utilities, deliberately: `RandomEngine` seeds from
//! the clock off Linux, and the encryption util refuses to generate randomness unless OpenSSL arrived
//! with httpfs (its mbedTLS fallback demands `force_mbedtls_unsafe`). On glibc, libc++ and MSVC the
//! device is the OS CSPRNG - `getrandom`, `arc4random` and `rand_s` respectively.
//!
//! The one implementation that was not is MinGW's before GCC 9.2, where it returned a fixed sequence.
//! That failure is silent and total, so it is checked for rather than assumed: two independent
//! devices agreeing on 64 bits means the device is deterministic, and a credential from it would be
//! guessable by anyone with the same toolchain. Refusing to mint beats minting that.
bool LegacyPrincipalView(const string &view_sql) {
	if (!StringUtil::Contains(StringUtil::Lower(view_sql), "__acl_")) {
		return false; // a prefilter: the names those builds wrote all start so
	}
	unique_ptr<SQLStatement> statement;
	try {
		Parser parser(ParserOptions::Builtin());
		parser.ParseQuery(view_sql);
		if (parser.statements.size() != 1 || parser.statements[0]->type != StatementType::SELECT_STATEMENT) {
			return false;
		}
		statement = std::move(parser.statements[0]);
	} catch (std::exception &) {
		return false; // no body of those builds: its read refuses at bind
	}
	auto &node = *statement->Cast<SelectStatement>().node;
	for (auto &entry : node.cte_map.map) {
		auto name = StringUtil::Lower(entry.first.GetIdentifierName());
		for (string prefix : {"__acl_read_", "__acl_probe_"}) {
			if (StringUtil::StartsWith(name, prefix) && name.size() > prefix.size() &&
			    name.find_first_not_of("0123456789", prefix.size()) == string::npos) {
				return true;
			}
		}
	}
	return false;
}

string MintRandomHex(idx_t bytes) {
	std::random_device source;
	{
		std::random_device other;
		if (source() == other() && source() == other()) {
			throw InternalException("acl: this build's std::random_device is deterministic, so a credential minted "
			                        "from it would be guessable - refusing to mint one");
		}
	}
	string out(bytes * 2, '\0');
	idx_t i = 0;
	while (i < bytes) {
		auto word = static_cast<uint32_t>(source());
		for (idx_t byte = 0; byte < 4 && i < bytes; byte++, i++) {
			auto value = static_cast<data_t>((word >> (8 * byte)) & 0xFF);
			out[2 * i] = Blob::HEX_TABLE[value >> 4];
			out[2 * i + 1] = Blob::HEX_TABLE[value & 0x0F];
		}
	}
	return out;
}

//! Spec 040 addendum (2026-09-14): one try around everything that talks to the policy source. The
//! issuer lookup, the role mapping and the role claims are all reads of it, and a source fails with
//! an exception whose text can name a DSN or a catalog - which the doors used to hand straight to a
//! client that had not authenticated yet (Flight as a Status message; quack, since its f4328c5, as
//! the callback's error). A door gets the refusal it already knows how to speak, and the operator
//! gets the reason in the audit. `acl_session_open()` is the exception, in both senses: the gateway
//! calls it for itself, it is the trusted side, and an operator debugging a dead source needs the
//! text - so that one still throws.
//!
//! The catch is deliberately every exception, not the source's alone, and every one of them is
//! `source_error` to a door: a door must not learn the difference between a catalog that is down and
//! a bug of ours, and the audit keeps the text either way.
string PolicyStore::SessionOpen(const string &token, const string &door, const string &replacing, string *placement,
                                vector<string> *placement_groups, bool despite_drain, bool per_call, string *refusal) {
	DeliverSessionNotices deliver(session_notices); // a sweep inside may have ended sessions
	Principal principal; // as far as verification got, so a refusal can still name who was trying
	try {
		SessionOpenInfo opened;
		auto handle = SessionOpenBody(token, door, principal, opened, replacing, placement, placement_groups,
		                              despite_drain, per_call, refusal);
		if (!handle.empty()) {
			// spec 078: the observers, before the handle is anyone's - outside the store's lock, the
			// verified token by reference for the call only
			session_notices.Opened(opened, token);
		}
		return handle;
	} catch (std::exception &ex) {
		if (door == "session") {
			throw; // the operator's own call (acl_session_open): they are who the reason is for
		}
		TakeDenyReason(); // the note is this refusal's: it must not name the thread's next one
		if (refusal) {
			*refusal = "source_error";
		}
		SessionEvent(audit.get(), principal, door, "", -1, "refused", "source_error", ErrorData(ex).RawMessage(), -1);
		return string();
	}
}

vector<string> CanonicalDoors(const vector<string> &names, const string &what) {
	vector<string> out;
	for (auto &name : names) {
		auto door = StringUtil::Lower(name);
		if (door != "flight" && door != "quack" && door != "tds") {
			throw InvalidInputException("%s: \"%s\" is no door - flight, quack, tds", what, name);
		}
		out.push_back(std::move(door));
	}
	std::sort(out.begin(), out.end());
	out.erase(std::unique(out.begin(), out.end()), out.end());
	return out;
}

vector<string> DoorsOfSetting(const string &text) {
	vector<string> names;
	for (auto &item : StringUtil::Split(text, ',')) {
		auto name = item;
		StringUtil::Trim(name);
		if (!name.empty()) {
			names.push_back(std::move(name));
		}
	}
	return CanonicalDoors(names, "acl_default_doors");
}

string PrincipalIdentity(const Principal &principal) {
	string out;
	// each part after its length, each list after its count: a value that holds a separator is never two parts
	auto add = [&](const string &part) {
		out += std::to_string(part.size()) + ":" + part;
	};
	add(principal.issuer);
	add(principal.subject);
	auto roles = principal.roles;
	std::sort(roles.begin(), roles.end());
	out += std::to_string(roles.size()) + ";";
	for (auto &role : roles) {
		add(role);
	}
	vector<pair<string, string>> claims(principal.claims.begin(), principal.claims.end());
	std::sort(claims.begin(), claims.end());
	out += std::to_string(claims.size()) + ";";
	for (auto &claim : claims) {
		add(claim.first);
		add(claim.second);
	}
	return out;
}

string TokenRefusalCode(const string &message) {
	auto code = TakeDenyReason();
	if (!code.empty()) {
		return code;
	}
	// a token the policy refuses always says so; anything else without a note is the node's - a catalog read that
	// failed between freshness checks
	return StringUtil::StartsWith(message, "acl_rewrite: token rejected") ? "principal" : "source_error";
}

string PolicyStore::JudgeToken(const string &token, Principal &out, string &reason, bool ignore_exp,
                               int64_t *expires_at) {
	TakeDenyReason(); // a note nobody audited must not name this refusal
	try {
		if (VerifyPrincipal(true, token, out, ignore_exp, expires_at)) {
			return string();
		}
		reason = "acl_rewrite: token verification failed";
		return "principal";
	} catch (std::exception &ex) {
		reason = ErrorData(ex).RawMessage();
		return TokenRefusalCode(reason);
	}
}

string PolicyStore::VerifySessionToken(const string &token, Principal &principal, int64_t &expires_at, string &issuer,
                                       bool role_claims, string &reason) {
	if (LooksLikeTicket(token)) {
		// spec 192: a native user's ticket, refused as a token is (the door learns nothing, the audit why)
		TakeDenyReason();
		try {
			VerifyTicketPrincipal(token, principal, false, &expires_at);
		} catch (std::exception &ex) {
			reason = ErrorData(ex).RawMessage();
			return TokenRefusalCode(reason);
		}
		if (catalog && role_claims) {
			CatalogLoadRoleClaims(principal);
		}
	} else if (LooksLikeJwt(token, issuer)) {
		// the real path: whatever refuses a token in the prefix refuses it here, and for the same
		// reason - a session must never be a way to get in with something a prefix would reject
		TakeDenyReason(); // a note a refusal nobody audited left on this thread must not name this one
		// the source's own failure is the door's source_error (SessionOpen's guard), so the model is
		// read before the try below; inside it everything is the token's or its keys'
		Identity();
		try {
			VerifyJwtPrincipal(token, issuer, principal, false, &expires_at);
		} catch (std::exception &ex) {
			// the door refuses; it does not learn why. The audit does: the keys' source, when that is
			// what failed (a note the read left), else the principal - as far as it was verified
			CountJwt(audit.get(), "failed");
			reason = ErrorData(ex).RawMessage();
			return TokenRefusalCode(reason);
		}
		CountJwt(audit.get(), "ok");
		// The role-default claims, exactly as the ACL TOKEN path merges them (VerifyPrincipal): a
		// session is what `ACL SESSION` replays verbatim, so a claim the prefix path would carry and
		// the session lacked made the SAME token answer differently through a door than through a
		// gateway - an RLS predicate on a role default baked NULL and returned nothing (the 2026-09-03
		// review). Explicit token claims win, both here and there; the memory side is merged inside.
		if (catalog && role_claims) {
			CatalogLoadRoleClaims(principal);
		}
	} else if (!VerifyPrincipal(true, token, principal)) {
		reason = "acl_rewrite: token verification failed";
		return "stub"; // the dev stub: refused naming nobody
	}
	return string();
}

idx_t PolicyStore::QuackSeats() const {
	auto db = instance.lock();
	if (!db) {
		return 0;
	}
	auto read = [&](const char *name) -> idx_t {
		Value value;
		return DBConfig::GetConfig(*db).TryGetCurrentSetting(name, value) && !value.IsNull() ? value.GetValue<idx_t>()
		                                                                                     : 0;
	};
	auto per_client = read("acl_quack_client_depth");
	return per_client == 0 ? 0 : MaxValue<idx_t>(1, read("acl_quack_server_max_connections") / per_client);
}

string PolicyStore::SessionOpenBody(const string &token, const string &door, Principal &principal,
                                    SessionOpenInfo &opened, const string &replacing, string *placement,
                                    vector<string> *placement_groups, bool despite_drain, bool per_call,
                                    string *refusal) {
	// a refusal is a session event too (spec 069): the reason a client never learns is what the
	// operator's record carries
	auto refused = [&](const Principal &who, const char *code, const string &reason) {
		if (refusal) {
			*refusal = code; // spec 227: the door answers by it, the reason stays the audit's
		}
		SessionEvent(audit.get(), who, door, "", -1, "refused", code, reason, -1);
		return string();
	};
	// Spec 066: a draining node seats nobody new. A connection-long session is refused before verifying anything -
	// there is nothing to decide with the result, and the drain path stays free of JWKS reads - so a driver, a
	// front's client, quack and the gateway contract go elsewhere. The one exception (its 2026-10-20 addendum) is a
	// session of ONE call for a principal who holds the node's own rights: an operator without a session there ends the
	// drain, and nothing new holds it. Established sessions never come back through here.
	auto draining_now = !despite_drain && draining.load(std::memory_order_relaxed);
	auto drain_refusal = [&](const Principal &who) {
		return refused(who, "draining", "acl: node is draining - not accepting new sessions");
	};
	if (draining_now && !per_call) {
		return drain_refusal(Principal());
	}
	int64_t expires_at = 0;
	string issuer;
	string reason;
	auto code = VerifySessionToken(token, principal, expires_at, issuer, true, reason);
	if (!code.empty()) {
		return refused(code == "stub" ? Principal() : principal, code == "stub" ? "principal" : code.c_str(), reason);
	}
	if (draining_now && !MayOperateNode(principal)) {
		return drain_refusal(principal);
	}
	// spec 259: nobody new on a node short of memory. One who has a session here keeps it, and an operator gets in
	if (node_memory.closed && replacing.empty() && !MayOperateNode(principal)) {
		return refused(principal, "at_capacity", "acl: the node is short of memory - a new session is refused");
	}
	// spec 251: the right to the door, before anything else is said of the node. The gateway's own call
	// (acl_session_open) comes through none
	if (door != "session") {
		auto doors = DoorsFor(principal.roles);
		if (std::find(doors.begin(), doors.end(), door) == doors.end()) {
			return refused(principal, "door", "acl: no role of the principal may use the door " + door);
		}
	}
	// The session's own audit level (spec 069): the door's policy - the extended extension's rule
	// per role, user and door - answers once, here; no opinion means the instance's level applies.
	int8_t session_level = -1;
	AuditLevel chosen;
	if (audit && audit->LevelForSession(principal, door, chosen)) {
		session_level = static_cast<int8_t>(chosen);
	}
	// spec 085: the principal's resource groups, resolved once for the session's whole life - a read of
	// the policy, so before the lock (a source that fails is the door's source_error, above)
	auto limits = ResolveResourceLimits(principal);
	if (!limits.admitted) {
		// spec 096: this node serves another resource group - the front sends the client elsewhere
		if (placement) {
			*placement = limits.refusal;
		}
		if (placement_groups) {
			*placement_groups = limits.groups;
		}
		return refused(principal, "wrong_resource_group", limits.refusal);
	}
	auto native_key = LooksLikeTicket(token) ? NativeUserKey(principal.subject) : 0;
	// Minted before the lock because it needs none, so that checking the cap and inserting happen in
	// ONE critical section: doing them in two let concurrent opens step over the cap between them.
	auto now = NowSeconds();
	auto cap = MaxSessions();
	auto skew = JwtClockSkew();
	auto idle_timeout = SessionIdleTimeout();
	auto exp_binds = SessionExpEveryUse();
	auto handle = MintHandle();
	auto id = MintHandle().substr(0, 12);
	auto quack_seats = door == "quack" ? QuackSeats() : 0;
	auto identity = PrincipalIdentity(principal);
	lock_guard<mutex> guard(lock);
	// Sweep before making room rather than after running out: at most once a minute on a quiet door,
	// and always when the map is at its cap, so the cost lands on arrivals and never on a reader.
	// spec 223: a pool's records of its users hold no seat - the pool's session does
	if (now - last_sweep >= SWEEP_INTERVAL_SECONDS ||
	    (cap > 0 && sessions.size() - acting_records >= static_cast<idx_t>(cap))) {
		SweepLocked(now, skew, idle_timeout, exp_binds);
	}
	// the session this open replaces (a door's re-authentication) ends with it: it holds no seat
	idx_t occupied = sessions.size() - acting_records - (!replacing.empty() && sessions.count(replacing) ? 1 : 0);
	if (cap > 0 && occupied >= static_cast<idx_t>(cap)) {
		// Refusing rather than evicting: making room by ending somebody else's session would let an
		// arriving stranger disconnect a working client, which is the worse of the two failures
		// (spec 044). The Flight door says the node is full (spec 227), quack refuses as it does any login.
		return refused(principal, "at_capacity",
		               "acl: at acl_max_sessions - a new session is refused, never an old one ended");
	}
	auto of_principal = [&](const Session &session) {
		return session.principal.subject == principal.subject && session.principal.issuer == principal.issuer &&
		       (!principal.subject.empty() || PrincipalIdentity(session.principal) == identity);
	};
	auto replaced = replacing.empty() ? sessions.end() : sessions.find(replacing);
	bool own_seat = replaced != sessions.end() && of_principal(replaced->second); // it takes none it did not have
	// spec 269: the last quarter of the node's sessions, and of quack's seats, is for those who hold little of them
	auto past_share = [&](idx_t most, idx_t held, bool quack_only) {
		if (most == 0 || own_seat || !InLastQuarter(most, held)) {
			return false;
		}
		idx_t own = 0;
		idx_t of_door = 0;
		for (auto &entry : sessions) {
			auto &session = entry.second;
			if (!session.acting_for.empty() || entry.first == replacing || (quack_only && session.door != door)) {
				continue;
			}
			of_door++;
			own += of_principal(session) ? 1 : 0;
		}
		return PastOwnShare(most, of_door, own);
	};
	if (past_share(cap > 0 ? static_cast<idx_t>(cap) : 0, occupied, false) || past_share(quack_seats, occupied, true)) {
		return refused(
		    principal, "at_capacity",
		    "acl: the node is nearly full and the principal holds its share of it - a new session is refused");
	}
	if (!limits.charged.empty()) {
		// spec 085: the group's own cap, in the same critical section as the node's
		idx_t live = 0;
		for (auto &entry : sessions) {
			// the session this open replaces (a quack connection re-authenticating) is ending, not live
			if (entry.second.limits.charged == limits.charged && entry.first != replacing) {
				live++;
			}
		}
		if (live >= limits.charged_max) {
			return refused(principal, "at_capacity",
			               "acl: resource group \"" + limits.charged + "\" is at its max_sessions (" +
			                   std::to_string(limits.charged_max) + ") - a new session is refused");
		}
	}
	// a seat on a draining node is the drain's own right's: a decision of the audit's, on record at the default level
	SessionEvent(audit.get(), principal, door, id, session_level, "opened", "",
	             draining_now ? "seated while draining for one call: the principal holds the node's own rights" : "",
	             -1, draining_now);
	// spec 078: from here a close of this session waits for its open to reach the observers
	session_notices.BeginOpen(id);
	opened.session_id = id;
	opened.principal = principal;
	opened.door = door;
	opened.token_issuer = issuer;
	opened.opened_at = now;
	opened.expires_at = expires_at;
	Session session {std::move(principal), id, expires_at, now};
	session.native_key = native_key;
	session.native_judged_at = now;
	session.door = door;
	session.opened_at = now;
	session.audit_level = session_level;
	session.limits = std::move(limits);
	sessions[handle] = std::move(session);
	return handle;
}

void PolicyStore::SessionEndBound(const string &external_id, const char *how, const string &note) {
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	auto now = NowSeconds();
	lock_guard<mutex> guard(lock);
	auto binding = session_bindings.find(external_id);
	if (binding == session_bindings.end()) {
		return;
	}
	auto entry = sessions.find(binding->second);
	if (entry != sessions.end()) {
		SessionClosed(entry->second, how, now, note);
		sessions.erase(entry);
	}
	session_bindings.erase(binding);
}

void PolicyStore::AuditSessionRefused(const string &door, const char *reason_code, const string &reason) {
	SessionEvent(audit.get(), Principal(), door, "", -1, "refused", reason_code, reason, -1);
}

void PolicyStore::AuditSessionRefused(const string &door, const string &handle, const char *reason_code,
                                      const string &reason) {
	Principal principal;
	string why;
	PolicyStore::SessionRef ref;
	auto known = SessionPrincipal(handle, principal, why) && SessionRefOf(handle, ref);
	SessionEvent(audit.get(), known ? principal : Principal(), door, known ? ref.id : string(), -1, "refused",
	             reason_code, reason, -1);
}

void PolicyStore::AuditSessionScript(const string &door, const string &handle, const SessionScript *script,
                                     const string &error_class, const char *detail, bool call) {
	call = call || (script && script->call);
	if (!audit) {
		return;
	}
	Principal principal;
	string why;
	PolicyStore::SessionRef ref;
	auto known = SessionPrincipal(handle, principal, why) && SessionRefOf(handle, ref);
	auto outcome = string(detail);
	auto ran = outcome == "script_ran" || outcome == "call_script_ran";
	auto refused = outcome == "refused" || outcome == "call_refused";
	// names only: the level, whose script it is and the error's class - the SQL and the message may carry names a
	// source's error puts there, or a connection string
	string reason;
	if (!script) {
		reason = call ? "the call's user context scripts could not be run (" + error_class + ")"
		              : "the session's scripts could not be resolved (" + error_class + ")";
	} else {
		string owner = script->level == "group" ? "resource group \"" + script->group + "\""
		               : script->level == "role"
		                   ? "role \"" + script->role + "\""
		                   : "role \"" + script->role + "\" in resource group \"" + script->group + "\"";
		// spec 212: a user context script runs on a call's connection - a failure fails the call, not the session
		reason = string(call ? "the user context script of " : "the session script of ") + owner +
		         (ran ? string(" ran")
		              : " failed (" + error_class + ")" +
		                    (refused ? string()
		                     : call  ? " - ON ERROR CONTINUE, the call runs"
		                             : " - ON ERROR CONTINUE, the session is served"));
	}
	AuditEvent event;
	// a script that ran is a decision of the node's (what ran on the principal's connection, as the node); one that
	// failed is the operator's to know, served on or not - a denial's level
	event.level = ran ? AuditLevel::DECISIONS : AuditLevel::DENIED;
	event.recorded = audit->Records(event.level, known ? ref.audit_level : static_cast<int8_t>(-1));
	event.kind = "session";
	event.door = door;
	event.session = known ? ref.id : string();
	event.principal = known ? principal : Principal();
	event.detail = outcome;
	event.allowed = !refused;
	event.reason_code = ran ? "" : call ? "call_script" : "session_script";
	event.reason = AuditReasonText(event.reason_code, reason);
	event.duration_us = -1;
	audit->Emit(std::move(event));
}

void PolicyStore::AuditSessionTrace(const Principal &principal, const string &door, const string &id,
                                    const string &detail) {
	int8_t level = -1;
	{
		lock_guard<mutex> guard(lock);
		for (auto &entry : sessions) {
			if (entry.second.id == id) {
				level = entry.second.audit_level;
				break;
			}
		}
	}
	SessionEvent(audit.get(), principal, door, id, level, detail, "", "", -1, true);
}

void PolicyStore::AuditSessionMove(const string &door, const string &handle, bool refused, const char *reason_code,
                                   const string &what) {
	Principal principal;
	string why;
	PolicyStore::SessionRef ref;
	auto known = SessionPrincipal(handle, principal, why) && SessionRefOf(handle, ref);
	SessionEvent(audit.get(), known ? principal : Principal(), door, known ? ref.id : string(),
	             known ? ref.audit_level : static_cast<int8_t>(-1), refused ? "move_refused" : "moved",
	             refused ? reason_code : "", what, -1);
}

void PolicyStore::SessionMarkDeclaredViewAs(const string &handle) {
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry != sessions.end()) {
		entry->second.declared_view_as = true;
	}
}

bool PolicyStore::SessionDeclaredViewAs(const string &id) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			return entry.second.declared_view_as;
		}
	}
	return false;
}

void PolicyStore::TouchPoolLocked(const Session &session, int64_t now) {
	if (session.acting_for.empty()) {
		return;
	}
	auto pool = sessions.find(session.acting_for);
	if (pool != sessions.end()) {
		pool->second.last_used = now;
	}
}

string PolicyStore::SessionActingFor(const string &handle) {
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	return entry == sessions.end() ? string() : entry->second.acting_for;
}

string PolicyStore::SessionActing(const string &pool_handle, const string &token, const string &pool_client,
                                  string &why) {
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	why = "act_as: the user's token is refused";
	Principal pool;
	string pool_reason;
	if (!SessionPrincipal(pool_handle, pool, pool_reason)) {
		why = "acl: this session is no longer usable - reconnect";
		return string();
	}
	SessionRef pool_ref;
	if (!SessionRefOf(pool_handle, pool_ref)) {
		why = "acl: this session is no longer usable - reconnect";
		return string();
	}
	// spec 227: every refusal below names the pool - the token's own too, whose event has no user
	Actor actor;
	actor.subject = pool.subject;
	actor.issuer = pool.issuer;
	actor.client = pool_client;
	actor.roles = pool.roles;
	actor.session = pool_ref.id;
	// the user, verified as a door verifies a bearer - every call: an expired token is refused, the pool refreshes it
	Principal user;
	int64_t expires_at = 0;
	string issuer, reason;
	auto code = VerifySessionToken(token, user, expires_at, issuer, false, reason);
	if (code == "stub") {
		user = Principal();
	}
	if (code.empty() && user.subject.empty()) {
		// spec 270: a record is found by its user again - of users nobody can tell apart it would be one for all
		code = "malformed";
		reason = "the token names no subject";
	}
	user.actor = std::move(actor); // after the verification, which may replace the whole principal
	if (!code.empty()) {
		SessionEvent(audit.get(), user, "flight", "", -1, "refused", "act_as", "act_as: " + reason, -1);
		return string();
	}
	// the user's roles cut to what the pool's roles may act for; a role that administers never crosses
	auto targets = ActForTargets(pool.roles);
	vector<string> kept;
	for (auto &role : user.roles) {
		if (std::binary_search(targets.begin(), targets.end(), role)) {
			kept.push_back(role);
		}
	}
	auto refuse = [&](const string &text) {
		SessionEvent(audit.get(), user, "flight", "", -1, "refused", "act_as", "act_as: " + text, -1);
		why = "act_as: " + text;
		return string();
	};
	if (kept.empty()) {
		return refuse("this pool may act for none of the user's roles");
	}
	for (auto &role : kept) {
		if (RolePrivileged(role)) {
			return refuse("a role the user holds administers - no pool acts for it");
		}
	}
	user.roles = std::move(kept);
	if (catalog) {
		CatalogLoadRoleClaims(user); // the kept roles' defaults - a cut role's never stay
	}
	int8_t level = -1;
	AuditLevel chosen;
	if (audit && audit->LevelForSession(user, "flight", chosen)) {
		level = static_cast<int8_t>(chosen);
	}
	auto now = NowSeconds();
	auto skew = JwtClockSkew();
	auto idle = SessionIdleTimeout();
	auto cap = MaxActingRecords();
	auto fingerprint = PrincipalIdentity(user);
	auto key = user.issuer + "\x1f" + user.subject;
	auto handle = MintHandle();
	auto id = MintHandle().substr(0, 12);
	SessionOpenInfo opened;
	{
		lock_guard<mutex> guard(lock);
		auto pool_entry = sessions.find(pool_handle);
		if (pool_entry == sessions.end()) {
			why = "acl: this session is no longer usable - reconnect";
			return string();
		}
		if (pool_entry->second.per_call || !pool_entry->second.view_as.empty() ||
		    !pool_entry->second.acting_for.empty()) {
			return refuse("a pool acts from a session of its own, in no other mode"); // the door refuses first
		}
		auto held = pool_entry->second.acting.find(key);
		if (held != pool_entry->second.acting.end()) {
			auto record = sessions.find(held->second);
			if (record != sessions.end()) {
				bool expired = record->second.expires_at > 0 && record->second.expires_at + skew < now;
				bool stale = idle > 0 && record->second.last_used + idle < now;
				// its token is over and lives on the clock skew alone, while this call's token lives longer: kept, the
				// record would end under the statement that starts now
				auto held_until = record->second.expires_at;
				expired =
				    expired || (held_until > 0 && held_until <= now && (expires_at == 0 || expires_at > held_until));
				if (!expired && !stale && PrincipalIdentity(record->second.principal) == fingerprint) {
					record->second.last_used = now;
					pool_entry->second.last_used = now;
					why.clear();
					return held->second;
				}
				// its token lapsed, its principal changed, or it idled: a new record now, then the old one ends
				// (expired / client) - tresor revokes its grant and makes a new one for the new record
				auto old = record->second;
				auto old_handle = held->second;
				SessionClosed(old, expired ? "expired" : stale ? "idle" : "client", now);
				sessions.erase(old_handle);
				pool_entry = sessions.find(pool_handle);
				if (pool_entry == sessions.end()) {
					why = "acl: this session is no longer usable - reconnect";
					return string();
				}
			} else {
				pool_entry->second.acting.erase(held);
			}
		}
		if (draining.load(std::memory_order_relaxed)) {
			return refuse("node is draining - not accepting new sessions");
		}
		// a pool holds at most acl_max_acting_records: at the cap its own oldest idle record ends - the pool's own,
		// never another's session
		if (cap > 0 && pool_entry->second.acting.size() >= static_cast<idx_t>(cap)) {
			string oldest;
			int64_t oldest_used = 0;
			for (auto &record : pool_entry->second.acting) {
				auto found = sessions.find(record.second);
				if (found != sessions.end() && (oldest.empty() || found->second.last_used < oldest_used)) {
					oldest = record.second;
					oldest_used = found->second.last_used;
				}
			}
			auto found = sessions.find(oldest);
			if (found != sessions.end()) {
				auto evicted = found->second;
				SessionClosed(evicted, "idle", now, "act_as: the pool is at acl_max_acting_records");
				sessions.erase(oldest);
				pool_entry = sessions.find(pool_handle);
			}
		}
		SessionEvent(audit.get(), user, "flight", id, level, "opened", "", "act_as", -1);
		session_notices.BeginOpen(id);
		opened.session_id = id;
		opened.principal = user;
		opened.door = "flight";
		opened.token_issuer = issuer;
		opened.opened_at = now;
		opened.expires_at = expires_at;
		Session record {std::move(user), id, expires_at, now};
		record.door = "flight";
		record.opened_at = now;
		record.audit_level = level;
		record.limits = pool_entry->second.limits;
		record.limits.charged.clear(); // spec 085: the pool's seat is the one charged to its group
		record.limits.charged_max = 0;
		record.acting_for = pool_handle;
		pool_entry->second.acting[key] = handle;
		pool_entry->second.last_used = now;
		sessions[handle] = std::move(record);
		acting_records++;
	}
	// spec 078: the observers, before the handle is anyone's - the user's token, for tresor's delegation
	session_notices.Opened(opened, token);
	why.clear();
	return handle;
}

//! The close event of a session being removed (spec 069): how it ended, and for how long it lived.
//! Caller holds the lock; the event itself takes nothing of the store's.
void PolicyStore::SessionClosed(const Session &session, const char *how, int64_t now, const string &note) {
	sessions_ended++; // spec 238: a door looks which of its connections went with it
	// spec 223: a pool session's records of its users end with it, first; a record leaves its pool's list. Only
	// OTHER entries are erased here - every caller erases this one itself after the call
	if (!session.acting.empty()) {
		auto records = session.acting;
		for (auto &record : records) {
			auto found = sessions.find(record.second);
			if (found != sessions.end() && found->second.acting_for.empty() == false) {
				SessionClosed(found->second, how, now, "act_as: the pool session ended");
				sessions.erase(found);
			}
		}
	}
	if (!session.acting_for.empty()) {
		if (acting_records > 0) {
			acting_records--;
		}
		auto pool = sessions.find(session.acting_for);
		if (pool != sessions.end()) {
			pool->second.acting.erase(session.principal.issuer + "\x1f" + session.principal.subject);
		}
	}
	session_notices.QueueClose(session.id, how); // spec 078: delivered once the lock is released
	user_calls.InterruptSession(session.id);     // spec 207: a session that ends ends its calls
	// spec 175: every removal passes here - the end of a session is the node's last activity until another. A record
	// swept as idle or expired ended when it was last used, not when the sweep found it (a sweep is no activity)
	bool lapsed = how && (string(how) == "idle" || string(how) == "expired");
	auto ended = lapsed ? MinValue<int64_t>(now, session.last_used) : now;
	if (ended > sessions_quiet_since.load()) {
		sessions_quiet_since.store(ended);
	}
	if (!session.view_as.empty()) {
		// every removal passes here, before its binding goes: the ids it was bound to are never seated again
		for (auto &entry : sessions) {
			if (&entry.second != &session) {
				continue;
			}
			for (auto &binding : session_bindings) {
				if (binding.second == entry.first) {
					view_as_ended[binding.first] = now;
				}
			}
			break;
		}
	}
	auto lived = session.opened_at > 0 ? (now - session.opened_at) * 1000000 : -1;
	SessionEvent(audit.get(), session.principal, session.door, session.id, session.audit_level, how, "", note, lived);
}

bool PolicyStore::SessionPrincipal(const string &handle, Principal &out, string &reason) {
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	// Read before the lock, for the reason SweepLocked gives.
	auto now = NowSeconds();
	auto skew = JwtClockSkew();
	auto idle = SessionIdleTimeout();
	auto exp_binds = SessionExpEveryUse();
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry == sessions.end()) {
		reason = "unknown";
		return false;
	}
	if (ExpJudged(entry->second, exp_binds) && entry->second.expires_at + skew < now) {
		SessionClosed(entry->second, "expired", now);
		sessions.erase(entry); // it can never come back, so do not keep it around
		reason = "expired";
		return false;
	}
	if (idle > 0 && entry->second.last_used + idle < now) {
		SessionClosed(entry->second, "idle", now);
		sessions.erase(entry);
		reason = "idle";
		return false;
	}
	entry->second.last_used = now;
	TouchPoolLocked(entry->second, now); // spec 223: a record in use keeps its pool's session alive
	out = entry->second.principal;
	return true;
}

void PolicyStore::SessionRenewed(const string &handle, const string &token, int64_t expires_at) {
	string issuer;
	if (expires_at <= NowSeconds() || session_notices.ObserverCount() <= 0 || LooksLikeTicket(token) ||
	    !LooksLikeJwt(token, issuer)) {
		return; // under 'connect' (spec 059) a live session is served on a lapsed token: never announced
	}
	SessionOpenInfo info;
	idx_t turn = 0;
	bool newer = false;
	{
		lock_guard<mutex> guard(lock);
		auto entry = sessions.find(handle);
		if (entry == sessions.end()) {
			return;
		}
		auto &session = entry->second;
		info.session_id = session.id;
		newer = session.expires_at > 0 && expires_at > MaxValue(session.expires_at, session.renewed_until);
		if (newer) {
			session.renewed_until = expires_at;
			info.principal = session.principal;
			info.door = session.door;
			info.token_issuer = issuer;
			info.opened_at = session.opened_at;
			info.expires_at = expires_at;
			// in this critical section: the turns follow the order of the tokens, and a close comes after
			turn = session_notices.BeginRenewal(session.id);
		}
	}
	if (newer) {
		session_notices.Renewed(info, token, turn);
	} else {
		session_notices.AwaitRenewals(info.session_id);
	}
}

bool PolicyStore::SessionAlive(const string &handle) {
	// The same three judgements as SessionPrincipal, minus every side effect: no bump - a periodic
	// sweep that touched the clock would keep every session it looks at alive forever - and no erase,
	// which stays the business of the paths that answer a caller.
	auto now = NowSeconds();
	auto skew = JwtClockSkew();
	auto idle = SessionIdleTimeout();
	auto exp_binds = SessionExpEveryUse();
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry == sessions.end()) {
		return false;
	}
	if (ExpJudged(entry->second, exp_binds) && entry->second.expires_at + skew < now) {
		return false;
	}
	if (idle > 0 && entry->second.last_used + idle < now) {
		return false;
	}
	return true;
}

bool PolicyStore::SessionTouch(const string &handle) {
	JudgeNativeSession(handle); // spec 279: a long result is a use as well
	// SessionAlive with the bump: a reader pulling a stream is a client at work, and its session must
	// not die of idleness under it (spec 070). The three judgements are the same.
	auto now = NowSeconds();
	auto skew = JwtClockSkew();
	auto idle = SessionIdleTimeout();
	auto exp_binds = SessionExpEveryUse();
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry == sessions.end()) {
		return false;
	}
	if (ExpJudged(entry->second, exp_binds) && entry->second.expires_at + skew < now) {
		return false;
	}
	if (idle > 0 && entry->second.last_used + idle < now) {
		return false;
	}
	entry->second.last_used = now;
	TouchPoolLocked(entry->second, now); // spec 223: a record in use keeps its pool's session alive
	return true;
}

string PolicyStore::SessionReason(const string &handle) {
	// Read-only, like SessionAlive: no bump, no erase - so a client that got NULL from SessionSql can
	// call this next and still learn the true reason rather than "unknown" (spec 054).
	auto now = NowSeconds();
	auto skew = JwtClockSkew();
	auto idle = SessionIdleTimeout();
	auto exp_binds = SessionExpEveryUse();
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry == sessions.end()) {
		return "unknown";
	}
	if (ExpJudged(entry->second, exp_binds) && entry->second.expires_at + skew < now) {
		return "expired";
	}
	if (idle > 0 && entry->second.last_used + idle < now) {
		return "idle";
	}
	return "live";
}

//! Caller holds the lock, and has read the two settings *before* taking it. Reading a setting goes
//! through the catalog to the DatabaseInstance; it executes no SQL today, but the parser override takes
//! this same lock on every unprefixed statement (spec 043), so anything that did would deadlock on a
//! non-recursive mutex. Passing them in removes the possibility rather than relying on it.
idx_t PolicyStore::SweepLocked(int64_t now, int64_t skew, int64_t idle, bool exp_binds) {
	idx_t removed = 0;
	for (auto entry = sessions.begin(); entry != sessions.end();) {
		bool expired = ExpJudged(entry->second, exp_binds) && entry->second.expires_at + skew < now;
		// No `last_used > 0` guard: a session without a timestamp is a bug, and letting one live forever
		// is the wrong way to be wrong about it. Every session gets its stamp at SessionOpen.
		bool stale = idle > 0 && entry->second.last_used + idle < now;
		if (expired || stale) {
			SessionClosed(entry->second, expired ? "expired" : "idle", now);
			entry = sessions.erase(entry);
			removed++;
			continue;
		}
		++entry;
	}
	// Unconditionally, not only when this pass removed something: SessionPrincipal erases a session it
	// finds dead and leaves its binding behind, so a connection whose session died on use would keep a
	// row here forever - the same unbounded growth this spec is about, one map to the left.
	for (auto binding = session_bindings.begin(); binding != session_bindings.end();) {
		binding = sessions.count(binding->second) == 0 ? session_bindings.erase(binding) : std::next(binding);
	}
	// a day is longer than any client keeps retrying a connection whose session is gone
	for (auto ended = view_as_ended.begin(); ended != view_as_ended.end();) {
		ended = ended->second + 86400 < now ? view_as_ended.erase(ended) : std::next(ended);
	}
	last_sweep = now;
	return removed;
}

idx_t PolicyStore::SessionSweep() {
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	auto now = NowSeconds();
	auto skew = JwtClockSkew();
	auto idle = SessionIdleTimeout();
	auto exp_binds = SessionExpEveryUse();
	lock_guard<mutex> guard(lock);
	return SweepLocked(now, skew, idle, exp_binds);
}

PolicyStore::SessionTally PolicyStore::SessionTallyBesides(const string &besides) {
	return Tally(besides, true);
}

PolicyStore::SessionTally PolicyStore::Tally(const string &besides, bool judge_live) {
	// The live total, not the map size: a dead session lingers until the next sweep now that resolving
	// one no longer erases it (spec 054), and "how many sessions are live right now" must not count
	// the not-yet-swept dead. Judged read-only, like SessionAlive. The doors and groups count every record.
	int64_t now = 0, skew = 0, idle = 0;
	bool exp_binds = false;
	if (judge_live) {
		now = NowSeconds();
		skew = JwtClockSkew();
		idle = SessionIdleTimeout();
		exp_binds = SessionExpEveryUse();
	}
	// the doors of the base are always listed, at zero when idle: a gauge that vanishes at zero is
	// one a dashboard cannot tell from a node that stopped reporting
	std::map<string, int64_t> doors {{"flight", 0}, {"quack", 0}, {"session", 0}};
	if (tds_runs) {
		doors["tds"] = 0;
	}
	std::map<string, std::pair<idx_t, idx_t>> groups;
	SessionTally tally;
	{
		lock_guard<mutex> guard(lock);
		for (auto &entry : sessions) {
			auto &session = entry.second;
			if (!besides.empty() && session.per_call && session.id == besides) {
				continue;
			}
			if (!session.acting_for.empty()) {
				continue; // spec 223: a pool's record of a user holds nothing of its own - its pool's session does
			}
			bool expired = ExpJudged(session, exp_binds) && session.expires_at + skew < now;
			bool stale = idle > 0 && session.last_used + idle < now;
			if (judge_live && !expired && !stale) {
				tally.live++;
			}
			doors[session.door]++;
			tally.last_used = MaxValue<int64_t>(tally.last_used, session.last_used);
			if (!session.limits.charged.empty()) {
				auto &count = groups[session.limits.charged];
				count.first++;
				count.second = session.limits.charged_max;
			}
		}
	}
	tally.by_door.assign(doors.begin(), doors.end());
	tally.by_group.assign(groups.begin(), groups.end());
	return tally;
}

vector<PolicyStore::SessionInfo> PolicyStore::SessionList() {
	auto now = NowSeconds();
	// the instance level is read BEFORE the lock: it reaches for a setting, and a session's own
	// level is only meaningful next to the one it falls back to
	auto instance = audit ? audit->InstanceLevel() : AuditLevel::DECISIONS;
	auto instance_profile = audit ? audit->InstanceProfileLevel() : ProfileLevel::OFF;
	// spec 074 slice 3: the profile level in force is the operator's override, else the registered
	// policy's answer for this principal and door, else the instance's - and the policy is another
	// extension's code, asked AFTER the lock is released, never under it
	struct ProfileAsk {
		idx_t index;
		Principal principal;
		string door;
	};
	vector<ProfileAsk> asks;
	vector<SessionInfo> out;
	auto now_us = Timestamp::GetCurrentTimestamp().value; // spec 222: a trace past its end is no trace
	{
		lock_guard<mutex> guard(lock);
		out.reserve(sessions.size());
		for (auto &entry : sessions) {
			SessionInfo info;
			auto own_profile = entry.second.profile_override;
			if (own_profile >= 0) {
				info.profile_level = ProfileLevelName(static_cast<ProfileLevel>(own_profile));
				info.profile_source = "override";
			} else {
				info.profile_level = ProfileLevelName(instance_profile);
				info.profile_source = "instance";
				asks.push_back(ProfileAsk {out.size(), entry.second.principal, entry.second.door});
			}
			info.id = entry.second.id;
			info.subject = entry.second.principal.subject;
			info.groups = entry.second.limits.groups;
			info.charged_group = entry.second.limits.charged;
			info.trace_until_us = entry.second.trace_until_us > now_us ? entry.second.trace_until_us : 0;
			info.actor_session = entry.second.principal.actor.session;
			info.roles = entry.second.principal.roles;
			info.expires_at = entry.second.expires_at;
			info.idle_seconds = now - entry.second.last_used;
			info.door = entry.second.door;
			// the level IN FORCE, and which of the three decided it. A session with none of its own is
			// the instance's, whoever last cleared it: `source` describes where the level comes from
			// now, not who touched it last.
			auto own = entry.second.audit_level;
			info.level = AuditLevelName(own < 0 ? instance : static_cast<AuditLevel>(own));
			info.level_source = own < 0 ? "instance" : (entry.second.level_from_operator ? "override" : "policy");
			out.push_back(std::move(info));
		}
	}
	for (auto &ask : asks) {
		ProfileLevel policy_level;
		if (audit && audit->ProfileForSession(ask.principal, ask.door, policy_level)) {
			out[ask.index].profile_level = ProfileLevelName(policy_level);
			out[ask.index].profile_source = "policy";
		}
	}
	return out;
}

bool PolicyStore::SessionUse(const string &id, const string &vcat, const string &schema) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			entry.second.use_catalog = vcat;
			entry.second.use_schema = schema;
			return true;
		}
	}
	return false;
}

void PolicyStore::SessionUseOf(const string &id, string &vcat, string &schema) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			vcat = entry.second.use_catalog;
			schema = entry.second.use_schema;
			return;
		}
	}
}

bool PolicyStore::SessionViewAs(const string &id, const string &role) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			entry.second.view_as = role;
			return true;
		}
	}
	return false;
}

string PolicyStore::SessionViewAsOf(const string &id) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			return entry.second.view_as;
		}
	}
	return string();
}

string PolicyStore::SessionViewAsBy(const string &handle) {
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	return entry == sessions.end() ? string() : entry->second.view_as;
}

string PolicyStore::SessionDoorOf(const string &id) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			return entry.second.door;
		}
	}
	return string();
}

void PolicyStore::AuditSignInRefused(const string &door, const string &login, const char *reason_code,
                                     const string &reason) {
	Principal who;
	who.issuer = NATIVE_ISSUER;
	who.subject = login;
	SessionEvent(audit.get(), who, door, "", -1, "refused", reason_code, reason, -1);
}

idx_t PolicyStore::SessionKillPrincipal(const string &issuer, const string &subject) {
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	auto now = NowSeconds();
	idx_t ended = 0;
	lock_guard<mutex> guard(lock);
	for (auto entry = sessions.begin(); entry != sessions.end();) {
		auto &principal = entry->second.principal;
		if (principal.issuer != issuer || !StringUtil::CIEquals(principal.subject, subject)) {
			++entry;
			continue;
		}
		auto handle = entry->first;
		NoteKilledLocked(handle, now);
		SessionClosed(entry->second, "killed", now);
		entry = sessions.erase(entry);
		for (auto binding = session_bindings.begin(); binding != session_bindings.end();) {
			binding = binding->second == handle ? session_bindings.erase(binding) : std::next(binding);
		}
		ended++;
	}
	return ended;
}

void PolicyStore::NoteKilledLocked(const string &handle, int64_t now) {
	static constexpr int64_t KEPT_SECONDS = 600;
	for (auto it = killed_sessions.begin(); it != killed_sessions.end();) {
		it = it->second + KEPT_SECONDS < now ? killed_sessions.erase(it) : std::next(it);
	}
	killed_sessions[handle] = now;
}

bool PolicyStore::SessionKilled(const string &handle) {
	lock_guard<mutex> guard(lock);
	return killed_sessions.count(handle) > 0;
}

bool PolicyStore::SessionKill(const string &id) {
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	auto now = NowSeconds();
	lock_guard<mutex> guard(lock);
	for (auto entry = sessions.begin(); entry != sessions.end(); ++entry) {
		if (entry->second.id == id) {
			auto handle = entry->first;
			NoteKilledLocked(handle, now);
			SessionClosed(entry->second, "killed", now);
			sessions.erase(entry);
			for (auto binding = session_bindings.begin(); binding != session_bindings.end();) {
				binding = binding->second == handle ? session_bindings.erase(binding) : std::next(binding);
			}
			return true;
		}
	}
	return false;
}

string PolicyStore::SessionSql(const string &handle, const string &sql) {
	return SessionSql(handle, sql, string(), string());
}

bool PolicyStore::SessionRefOf(const string &handle, SessionRef &out) {
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry == sessions.end()) {
		return false;
	}
	out.id = entry->second.id;
	out.door = entry->second.door;
	out.audit_level = entry->second.audit_level;
	out.principal = entry->second.principal;
	out.correlation_id = entry->second.correlation_id;
	out.traceparent = entry->second.traceparent;
	out.profile_override = entry->second.profile_override;
	out.opened_at = entry->second.opened_at;
	out.expires_at = entry->second.expires_at;
	out.limits = entry->second.limits;
	out.trace_until_us = entry->second.trace_until_us;
	return true;
}

bool PolicyStore::SessionTraceOf(const string &id, Principal &principal, string &door, int64_t &until_us) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			principal = entry.second.principal;
			door = entry.second.door;
			until_us = entry.second.trace_until_us;
			return true;
		}
	}
	return false;
}

bool PolicyStore::SetSessionTrace(const string &id, int64_t until_us) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			entry.second.trace_until_us = until_us;
			return true;
		}
	}
	return false;
}

bool PolicyStore::SessionHandleForCall(const string &id, string &handle, string &door, string &why) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id != id) {
			continue;
		}
		if (!entry.second.view_as.empty()) {
			why = "a view-as session reads metadata only";
			return false;
		}
		handle = entry.first;
		door = entry.second.door;
		return true;
	}
	why = "the session is gone";
	return false;
}

bool PolicyStore::SetSessionProfile(const string &id, int8_t level) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			entry.second.profile_override = level;
			return true;
		}
	}
	return false;
}

void PolicyStore::AuditIngest(const string &handle, int64_t rows, const string &error, const char *reason_code) {
	if (!audit) {
		return;
	}
	SessionRef ref;
	SessionRefOf(handle, ref);
	AuditEvent event;
	event.kind = "ingest";
	event.door = ref.door;
	event.session = ref.id;
	event.principal = ref.principal;
	event.allowed = error.empty();
	event.rows = rows;
	event.level = event.allowed ? AuditLevel::DECISIONS : AuditLevel::DENIED;
	if (!event.allowed) {
		// Our own refusal carries our prefix - the rewriter's error() inside the written value, or
		// the door's load check - and names virtual objects only, so it is kept from the prefix on.
		// Anything else is the physical source refusing the write, and its text carries the row it
		// refused ("Duplicate key \"id: 7, ssn: ...\""): only the class of the error is kept.
		auto ours = OwnRefusal(error);
		if (!ours.empty()) {
			event.reason_code = "write_policy";
			event.reason = ours;
		} else {
			event.reason_code = "source_error";
			auto colon = error.find(':');
			auto klass = colon == string::npos ? string("error") : error.substr(0, colon);
			event.reason = "acl: the source refused the write (" + TruncateUtf8(klass, 64) + ")";
		}
		if (reason_code) {
			event.reason_code = reason_code; // the caller knows better than the text (spec 070: cancelled)
		}
	}
	event.recorded = audit->Records(event.level, ref.audit_level);
	audit->Emit(std::move(event));
}

void PolicyStore::AuditDoor(const string &door, const string &detail, bool allowed, const string &reason_code,
                            const string &reason, const string &handle, const Principal *principal, int64_t rows) {
	if (!audit) {
		return;
	}
	AuditEvent event;
	event.kind = "door";
	event.door = door;
	event.detail = detail;
	event.allowed = allowed;
	event.reason_code = reason_code;
	event.reason = AuditReasonText(reason_code, reason);
	event.rows = rows; // spec 070: what a stream handed out before it ended
	int8_t session_level = -1;
	SessionRef ref;
	if (!handle.empty() && SessionRefOf(handle, ref)) {
		event.session = ref.id;
		event.principal = ref.principal;
		session_level = ref.audit_level;
	}
	if (principal) {
		event.principal = *principal;
	}
	event.level = allowed ? AuditLevel::ALL : AuditLevel::DENIED;
	event.recorded = audit->Records(event.level, session_level);
	audit->Emit(std::move(event));
}

void PolicyStore::AuditPolicy(const string &detail, const string &reason) {
	if (!audit) {
		return;
	}
	AuditEvent event;
	event.kind = "policy";
	event.detail = detail;
	// a source that did not answer, or a build mistake (an extension from another acl_audit.hpp,
	// spec 069's contract stamp): both are refusals the operator must see, at `denied` already
	event.allowed = detail != "source_error" && detail != "contract_mismatch";
	if (!event.allowed) {
		event.reason_code = detail == "source_error" ? "source_error" : "policy_error";
		event.reason = reason;
	}
	event.level = event.allowed ? AuditLevel::ALL : AuditLevel::DENIED;
	event.recorded = audit->Records(event.level, -1);
	audit->Emit(std::move(event));
}

void PolicyStore::AuditRecordNotUndone(const string &object, const string &reason, const string &why) {
	if (!audit) {
		return;
	}
	audit->Hooks().Counters().Add("acl.policy.records_not_undone", {{"reason", reason}});
	AuditEvent event;
	event.kind = "policy";
	event.detail = "record_not_undone";
	event.objects.push_back(AuditObject {object, "relation"});
	event.allowed = true;
	event.reason = "a client's ROLLBACK did not take back what its DDL recorded: " + why;
	// a warning the operator must see whenever anything is recorded, though it refuses nothing (as role_union_widens)
	event.level = AuditLevel::DENIED;
	event.recorded = audit->Records(event.level, -1);
	audit->Emit(std::move(event));
}

void PolicyStore::CountSourceReset(const string &database, const string &level, const string &outcome) {
	if (audit) { // spec 214: what a node's resets of its sources' caches did, by source, level and outcome
		audit->Hooks().Counters().Add("acl.source.cache_resets",
		                              {{"database", database}, {"level", level}, {"outcome", outcome}}, 1);
	}
}

void PolicyStore::CountWriteRetry(const char *version_key) {
	if (audit) { // spec 219: another node's commit took the version row first; this write took it again
		audit->Hooks().Counters().Add("acl.policy.write_retries", {{"version", version_key}}, 1);
	}
}

void PolicyStore::AuditWriteFailed(const char *stage, const string &error_class, bool conflict) {
	if (!audit) {
		return;
	}
	// spec 219: the store refused a write - counted, and an event the operator sees at `denied`: its stage and class
	// only (the store's text carries the SQL acl sent - policy values; spec 069), what the principal was told already
	audit->Hooks().Counters().Add("acl.policy.write_failures",
	                              {{"stage", stage}, {"class", error_class}, {"conflict", conflict ? "true" : "false"}},
	                              1);
	AuditEvent event;
	event.kind = "policy";
	event.detail = "write_failed";
	event.allowed = false;
	event.reason_code = conflict ? "write_conflict" : "store_error";
	event.reason = string("the policy store refused a write at ") + stage + " (" + error_class + ")" +
	               (conflict ? " - another writer committed first, past every retry" : "");
	event.level = AuditLevel::DENIED;
	event.recorded = audit->Records(event.level, -1);
	audit->Emit(std::move(event));
}

void PolicyStore::CountCacheLoad(const char *kind, int64_t count) {
	if (audit) {
		audit->Hooks().Counters().Add("acl.policy.cache_loads", {{"kind", kind}}, count);
	}
}

void PolicyStore::CountCheck(int64_t check_us, int64_t reads, int64_t read_us) {
	if (!audit) {
		return;
	}
	const char *cache = reads > 0 ? "miss" : "hit";
	auto &counters = audit->Hooks().Counters();
	counters.Add("acl.policy.checks", {{"cache", cache}}, 1);
	counters.Add("acl.policy.check_us", {{"cache", cache}}, check_us);
	if (read_us > 0) {
		counters.Add("acl.policy.read_us", {}, read_us);
	}
}

void PolicyStore::CountQueue(const char *line, const char *ask, const char *outcome,
                             std::chrono::steady_clock::duration waited) {
	if (!audit) {
		return;
	}
	auto us = std::chrono::duration_cast<std::chrono::microseconds>(waited).count();
	if (us < 1000 && string(outcome) == "admitted") {
		outcome = "at_once"; // it found room: the look itself is no wait
		us = 0;
	}
	auto &counters = audit->Hooks().Counters();
	counters.Add("acl.streams.queue_passed", {{"ask", ask}, {"line", line}, {"outcome", outcome}}, 1);
	counters.Add("acl.streams.queue_wait_us", {{"ask", ask}, {"line", line}}, us);
}

void PolicyStore::CountCacheEvent(const char *counter, int64_t count) {
	if (audit) {
		audit->Hooks().Counters().Add(counter, {}, count);
	}
}

void PolicyStore::AuditRoleUnionWidens(const string &object, const string &capability,
                                       const vector<UnionWidening> &pairs) {
	if (!audit || pairs.empty()) {
		return;
	}
	audit->Hooks().Counters().Add("acl.policy.role_union_widens", {{"capability", capability}});
	std::set<string> roles;
	for (auto &pair : pairs) {
		roles.insert(pair.role_a);
		roles.insert(pair.role_b);
	}
	auto role_list = StringUtil::Join(vector<string>(roles.begin(), roles.end()), ", ");
	bool recorded = audit->Records(AuditLevel::DENIED, -1); // the floor is stamped only by a recorded event
	if (recorded) {
		auto now = int64_t(
		    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch())
		        .count());
		lock_guard<mutex> guard(union_floor_lock);
		if (union_floor.size() > 4096) {
			union_floor.clear();
		}
		// spec 167: a union of versions is its own event - the columns' event of the same roles must not floor it
		bool versions = pairs[0].columns.size() == 1 && pairs[0].columns[0] == UnionWidening::EVERY_VERSION;
		auto &last = union_floor[StringUtil::Lower(object) + '\x1f' + capability + '\x1f' + role_list +
		                         (versions ? "\x1fversions" : "")];
		if (last != 0 && now - last < 60) {
			return; // counted above, recorded once a minute
		}
		last = now;
	}
	// the policy's own names - an object, roles, the items they list - never a value nor a predicate's text
	vector<string> parts;
	for (idx_t i = 0; i < pairs.size() && i < UnionWidening::REPORTED; i++) {
		auto &pair = pairs[i];
		if (pair.columns.size() == 1 && pair.columns[0] == UnionWidening::EVERY_VERSION) {
			// spec 167: B reads every version, A another slice of the current one only
			parts.push_back(pair.role_a + "'s rows in every version " + pair.role_b + " reads");
			continue;
		}
		parts.push_back(pair.role_b + "'s " +
		                (pair.columns.size() == 1 && pair.columns[0] == "*"
		                     ? string("columns outside the lists read")
		                     : "columns " + StringUtil::Join(pair.columns, ", ")) +
		                " on " + pair.role_a + "'s rows");
	}
	AuditEvent event;
	event.kind = "policy";
	event.detail = "role_union_widens";
	event.objects.push_back(AuditObject {object, capability});
	event.allowed = true;
	event.reason = "the union of roles " + role_list +
	               " may show cells none of them reads: " + StringUtil::Join(parts, "; ") +
	               (pairs.size() > UnionWidening::REPORTED ? "; and more" : ""); // cut at 512 bytes by Emit
	// a warning the operator must see whenever anything is recorded, though it refuses nothing (serving.md's levels)
	event.level = AuditLevel::DENIED;
	event.recorded = recorded;
	audit->Emit(std::move(event));
}

void PolicyStore::AuditConnection(const string &kind, const string &name, const string &fingerprint) {
	if (!audit) {
		return;
	}
	// spec 095: what the secrets service changed under the policy - whom this node lets in may differ
	// now. The object and a fingerprint of the connection, never a value of it.
	AuditEvent event;
	event.kind = "policy";
	event.detail = "connection_changed";
	event.allowed = true;
	event.objects.push_back(AuditObject {name, kind});
	event.reason = kind + " " + name + " now resolves to connection " + fingerprint;
	event.level = AuditLevel::DECISIONS;
	event.recorded = audit->Records(event.level, -1);
	audit->Emit(std::move(event));
}

void PolicyStore::AuditKeys(const string &issuer, bool ok, const string &error, const char *detail,
                            const char *reason_code) {
	if (!audit) {
		return;
	}
	AuditEvent event;
	event.kind = "keys";
	event.objects.push_back(AuditObject {issuer, "keys"});
	event.detail = detail ? detail : (ok ? "refreshed" : "refresh_failed");
	event.allowed = ok;
	if (!ok) {
		event.reason_code = reason_code ? reason_code : "source_error";
		event.reason = error;
	}
	event.level = ok ? AuditLevel::ALL : AuditLevel::DENIED;
	event.recorded = audit->Records(event.level, -1);
	audit->Emit(std::move(event));
}

void PolicyStore::AuditSourceUnreadable(const string &database, const string &error_class) {
	if (!audit) {
		return;
	}
	audit->Hooks().Counters().Add("acl.listing.sources_unreadable", {{"class", error_class}});
	// the floor is stamped only by a recorded event: one dropped at `off` must not silence the next minute
	bool recorded = audit->Records(AuditLevel::DENIED, -1);
	if (recorded) {
		// a steady clock: a wall clock set back would silence the source until it caught up again
		auto now = int64_t(
		    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch())
		        .count());
		lock_guard<mutex> guard(unreadable_floor_lock);
		if (unreadable_floor.size() > 4096) {
			unreadable_floor.clear(); // bounded: a flood of sources is a flood too, and a reset is cheap
		}
		auto &last = unreadable_floor[StringUtil::Lower(database) + '\x1f' + error_class];
		if (last != 0 && now - last < 60) {
			return; // counted above, recorded once a minute
		}
		last = now;
	}
	// a database the node attached is the operator's name; no principal's data rides on the event
	AuditEvent event;
	event.kind = "policy";
	event.detail = "source_unreadable";
	event.objects.push_back(AuditObject {database, "source"});
	event.allowed = false;
	event.reason_code = "source_error";
	event.reason = UnreadSourceMark(database, error_class);
	event.level = AuditLevel::DENIED;
	event.recorded = recorded;
	audit->Emit(std::move(event));
}

shared_ptr<PolicyStore> PolicyStore::Of(DatabaseInstance &db) {
	auto handle = db.GetObjectCache().Get<PolicyStoreHandle>(PolicyStoreHandle::ObjectType());
	return handle ? handle->store.lock() : nullptr;
}

PolicyStoreHandle::~PolicyStoreHandle() {
	auto locked = store.lock();
	if (locked && locked->memory_guard) {
		StopMemoryGuard(*locked->memory_guard); // spec 259
	}
	if (locked && locked->lineage_worker) {
		StopLineageWorker(*locked->lineage_worker); // spec 107: before the audit it emits into
	}
	if (locked && locked->audit) {
		locked->audit->Stop(); // the instance is going: drain now, with the file system still whole
	}
}

void LineageFromContext(ClientContext &context, string &parent, string &root_parent, string &job) {
	Value value;
	if (context.TryGetCurrentSetting("acl_lineage_parent", value) && !value.IsNull()) {
		parent = value.ToString();
	}
	if (context.TryGetCurrentSetting("acl_lineage_root_parent", value) && !value.IsNull()) {
		root_parent = value.ToString();
	}
	if (context.TryGetCurrentSetting("acl_lineage_job", value) && !value.IsNull()) {
		job = value.ToString();
	}
}

void TraceFromContext(ClientContext &context, string &correlation_id, string &traceparent) {
	// bounded where they are read (BoundTrace): a principal sets them on its own session, any length, any byte
	Value value;
	if (context.TryGetCurrentSetting("acl_correlation_id", value) && !value.IsNull()) {
		correlation_id = BoundTrace(value.ToString());
	}
	if (context.TryGetCurrentSetting("acl_traceparent", value) && !value.IsNull()) {
		traceparent = BoundTrace(value.ToString());
	}
}

string ValidUtf8(string text) {
	if (!text.empty() && !Utf8Proc::IsValid(text.data(), text.size())) {
		Utf8Proc::MakeValid(&text[0], text.size());
	}
	return text;
}

string OwnRefusal(const string &error) {
	idx_t at = 0;
	while (true) {
		if (error.compare(at, 12, "acl_rewrite:") == 0 || error.compare(at, 4, "acl:") == 0) {
			return error.substr(at);
		}
		// "Invalid Input Error: " - the name of a type, letters and spaces only
		auto end = error.find(" Error: ", at);
		if (end == string::npos) {
			return string();
		}
		for (auto i = at; i < end; i++) {
			if (!StringUtil::CharacterIsAlpha(error[i]) && error[i] != ' ') {
				return string();
			}
		}
		at = end + 8;
	}
}

string TruncateUtf8(const string &text, idx_t max_bytes) {
	if (text.size() <= max_bytes) {
		return text;
	}
	auto cut = max_bytes;
	// back off to the start of the character the cut would split (a continuation byte is 10xxxxxx)
	while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xC0) == 0x80) {
		cut--;
	}
	return text.substr(0, cut);
}

string BoundTrace(const string &value) {
	string clean;
	clean.reserve(value.size());
	for (auto c : value) {
		if (static_cast<unsigned char>(c) >= 0x20 && c != 0x7f) {
			clean += c;
		}
	}
	return TruncateUtf8(clean, 128);
}

string BoundLineage(const string &value) {
	// a parent names a run (`<namespace>/<job>/<runId>`), a job a name: bounded like a trace id
	return TruncateUtf8(value, 512);
}

string LineageMarkers(const string &parent, const string &root_parent, const string &job) {
	if (parent.empty() && root_parent.empty() && job.empty()) {
		return string();
	}
	auto quoted = [](const string &value) {
		return "'" + StringUtil::Replace(BoundLineage(value), "'", "''") + "'";
	};
	string out = "LINEAGE ";
	if (!parent.empty()) {
		out += "PARENT " + quoted(parent) + " ";
	}
	if (!root_parent.empty()) {
		out += "ROOT " + quoted(root_parent) + " ";
	}
	if (!job.empty()) {
		out += "JOB " + quoted(job) + " ";
	}
	return out;
}

string TraceMarkers(const string &correlation_id, const string &traceparent) {
	// bounded, and quoted the way every other prefix value is: a trace names a request, it does not
	// carry a payload, and an id that could not fit a log line is not one
	auto marker = [](const char *keyword, const string &value) {
		return string(keyword) + " '" + StringUtil::Replace(BoundTrace(value), "'", "''") + "' ";
	};
	string out;
	if (!correlation_id.empty()) {
		out += marker("TRACE", correlation_id);
	}
	if (!traceparent.empty()) {
		out += marker("PARENT", traceparent);
	}
	return out;
}

vector<std::pair<string, int64_t>> PolicyStore::SessionCountsByDoor() {
	return Tally(string(), false).by_door;
}

void PolicyStore::NoteSessionDrain(const string &id, const string &stream, uint64_t text_hash) {
	if (id.empty()) {
		return;
	}
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			entry.second.drain_stream = stream;
			entry.second.drain_text_hash = text_hash;
			return;
		}
	}
}

std::pair<string, uint64_t> PolicyStore::TakeSessionDrain(const string &handle) {
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry == sessions.end()) {
		return {};
	}
	std::pair<string, uint64_t> drain(std::move(entry->second.drain_stream), entry->second.drain_text_hash);
	entry->second.drain_stream.clear();
	entry->second.drain_text_hash = 0;
	return drain;
}

bool PolicyStore::SetSessionTrace(const string &id, const string &name, const string &value) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id != id) {
			continue;
		}
		if (StringUtil::CIEquals(name, "acl_correlation_id")) {
			entry.second.correlation_id = BoundTrace(value);
		} else if (StringUtil::CIEquals(name, "acl_traceparent")) {
			entry.second.traceparent = BoundTrace(value);
		} else if (StringUtil::CIEquals(name, "acl_lineage_parent")) {
			entry.second.lineage_parent = BoundLineage(value);
		} else if (StringUtil::CIEquals(name, "acl_lineage_root_parent")) {
			entry.second.lineage_root_parent = BoundLineage(value);
		} else if (StringUtil::CIEquals(name, "acl_lineage_job")) {
			entry.second.lineage_job = BoundLineage(value);
		} else {
			return false;
		}
		return true;
	}
	return false;
}

string PolicyStore::SessionSql(const string &handle, const string &sql, const string &correlation_id,
                               const string &traceparent) {
	return SessionSql(handle, sql, correlation_id, traceparent, string(), string(), string());
}

void PolicyStore::JudgeNativeSession(const string &handle) {
	string login;
	{
		auto now = NowSeconds();
		lock_guard<mutex> guard(lock);
		auto entry = sessions.find(handle);
		if (entry == sessions.end() || entry->second.native_key == 0 ||
		    now - entry->second.native_judged_at < NATIVE_JUDGED_EVERY_SECONDS) {
			return;
		}
		entry->second.native_judged_at = now; // by one of the statements that come now
		login = entry->second.principal.subject;
	}
	uint64_t key = 0;
	try {
		if (NativeUserStorages().empty()) {
			return;
		}
		key = NativeUserKey(login);
	} catch (std::exception &) {
		return; // the storage does not answer: that ends no session, the next look asks again
	}
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	auto now = NowSeconds();
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry == sessions.end() || entry->second.native_key == key) {
		return;
	}
	NoteKilledLocked(handle, now);
	SessionClosed(entry->second, "killed", now, "the user was dropped, or has a new password");
	sessions.erase(entry);
	for (auto binding = session_bindings.begin(); binding != session_bindings.end();) {
		binding = binding->second == handle ? session_bindings.erase(binding) : std::next(binding);
	}
}

bool PolicyStore::SessionUse(const string &handle, SessionContext *context) {
	JudgeNativeSession(handle);
	// as SessionSql judges (spec 054): a dead session is left in place for SessionReason and the sweep, never erased;
	// a live one is bumped - using it keeps it alive (spec 044)
	auto now = NowSeconds();
	auto skew = JwtClockSkew();
	auto idle = SessionIdleTimeout();
	auto exp_binds = SessionExpEveryUse();
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry == sessions.end()) {
		return false;
	}
	if (ExpJudged(entry->second, exp_binds) && entry->second.expires_at + skew < now) {
		return false;
	}
	if (idle > 0 && entry->second.last_used + idle < now) {
		return false;
	}
	entry->second.last_used = now;
	TouchPoolLocked(entry->second, now); // spec 223: a record in use keeps its pool's session alive
	if (context) {
		context->correlation_id = entry->second.correlation_id;
		context->traceparent = entry->second.traceparent;
		context->lineage_parent = entry->second.lineage_parent;
		context->lineage_root_parent = entry->second.lineage_root_parent;
		context->lineage_job = entry->second.lineage_job;
	}
	return true;
}

string PolicyStore::SessionSql(const string &handle, const string &sql, const string &correlation_id,
                               const string &traceparent, const string &lineage_parent,
                               const string &lineage_root_parent, const string &lineage_job) {
	SessionContext record;
	if (!SessionUse(handle, &record)) {
		return string();
	}
	// what the caller carries (a header, the composing connection's settings) wins; else what the
	// client SET on the session itself, wherever the composition is evaluated
	auto &cid = correlation_id.empty() ? record.correlation_id : correlation_id;
	auto &tp = traceparent.empty() ? record.traceparent : traceparent;
	auto &lp = lineage_parent.empty() ? record.lineage_parent : lineage_parent;
	auto &lr = lineage_root_parent.empty() ? record.lineage_root_parent : lineage_root_parent;
	auto &lj = lineage_job.empty() ? record.lineage_job : lineage_job;
	return "ACL SESSION '" + StringUtil::Replace(handle, "'", "''") + "' " + TraceMarkers(cid, tp) +
	       LineageMarkers(lp, lr, lj) + sql;
}

void PolicyStore::SetDoorOpen(bool open) {
	door_open.store(open);
}

bool PolicyStore::DoorOpen() {
	return door_open.load();
}

bool ClientSettingAllowed(const string &name) {
	// TimeZone and Calendar (ICU) decide how a TIMESTAMPTZ and a date part are RENDERED for this
	// client and nothing else: not what a name resolves to (search_path), not what is read
	// (file_search_path, enable_external_access), not what a statement may cost (threads, memory).
	// Everything outside this list stays refused; growing it is a spec, not a line. The two trace
	// settings (spec 069) name the request a session's statements belong to, and change nothing
	// about what a statement reads or costs.
	// spec 107 adds the client's lineage context (the job and the external run a statement is a step
	// of): metadata of the lineage event, nothing a statement reads or costs
	// spec 119: a session may lower the metadata row bound for itself (the setting refuses a raise)
	// spec 135: the list is the session state's own (PORTABLE_SETTINGS): what a client may SET is what a moved
	// session carries, one list for both
	// never operator_memory_limit (spec 068, the owner 2026-12-13): the memory budget is a session script's or the
	// operator's - a principal neither raises nor lowers it
	return PortableSetting(name) != nullptr;
}

bool PolicyStore::SetDraining(bool value) {
	return draining.exchange(value);
}

bool PolicyStore::ClusterNode() {
	return node_traits.cluster_node && node_traits.cluster_node();
}

string PolicyStore::NodeGroup() {
	return node_traits.node_group ? node_traits.node_group() : string();
}

string PolicyStore::PartialSourcesGroup() {
	return node_traits.partial_sources ? node_traits.partial_sources() : string();
}

string PolicyStore::ManagementNote(ClientContext &context, const string &function, const vector<Value> &args) {
	return node_traits.management_note ? node_traits.management_note(context, function, args) : string();
}

vector<string> PolicyStore::LazySources() {
	return node_traits.lazy_sources && node_traits.attach_on_demand ? node_traits.lazy_sources() : vector<string>();
}

int64_t PolicyStore::MetadataMaxRows() {
	auto db = instance.lock();
	Value value;
	if (db && db->TryGetCurrentSetting("acl_metadata_max_rows", value) && !value.IsNull()) {
		return value.GetValue<int64_t>();
	}
	return 0;
}

bool PolicyStore::Draining() const {
	return draining.load(std::memory_order_relaxed);
}

void PolicyStore::NoteDoorCertificate(const string &uri, const DoorCertificateStatus &status) {
	std::lock_guard<std::mutex> guard(door_certificates_lock);
	door_certificates[uri] = status;
}

void PolicyStore::ForgetDoorCertificate(const string &uri) {
	std::lock_guard<std::mutex> guard(door_certificates_lock);
	door_certificates.erase(uri);
}

vector<DoorCertificateStatus> PolicyStore::DoorCertificates() const {
	std::lock_guard<std::mutex> guard(door_certificates_lock);
	vector<DoorCertificateStatus> out;
	for (auto &entry : door_certificates) {
		out.push_back(entry.second);
	}
	return out;
}

void PolicyStore::SessionClose(const string &handle, const string &note) {
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	auto now = NowSeconds();
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry != sessions.end()) {
		SessionClosed(entry->second, "client", now, note);
		sessions.erase(entry);
	}
	for (auto binding = session_bindings.begin(); binding != session_bindings.end();) {
		binding = binding->second == handle ? session_bindings.erase(binding) : std::next(binding);
	}
}

void PolicyStore::SessionBind(const string &external_id, const string &handle) {
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	auto now = NowSeconds();
	lock_guard<mutex> guard(lock);
	// Ending what this replaces, rather than leaving it behind: a connection that authenticates again
	// used to orphan its previous session - unreachable, since the handle is never handed out twice and
	// the binding is gone, but permanent all the same (spec 044).
	auto previous = session_bindings.find(external_id);
	if (previous != session_bindings.end() && previous->second != handle) {
		auto replaced = sessions.find(previous->second);
		if (replaced != sessions.end()) {
			SessionClosed(replaced->second, "client", now);
			sessions.erase(replaced);
		}
	}
	session_bindings[external_id] = handle;
}

idx_t PolicyStore::SessionCloseAll() {
	DeliverSessionNotices deliver(session_notices); // spec 078: after the lock below is released
	auto now = NowSeconds();
	lock_guard<mutex> guard(lock);
	auto closed = sessions.size();
	for (auto &entry : sessions) {
		SessionClosed(entry.second, "door_stopped", now);
	}
	sessions.clear();
	session_bindings.clear();
	return closed;
}

bool PolicyStore::SessionViewAsEnded(const string &external_id) {
	lock_guard<mutex> guard(lock);
	return view_as_ended.count(external_id) > 0;
}

string PolicyStore::ViewAsRefusal(const AdminRights &rights, const string &role) {
	if (!rights.Policy()) {
		return "SET SESSION VIEW AS is the policy bundle's - a point grant does not reach it";
	}
	if (role.empty()) {
		return string();
	}
	if (!rights.passthrough && rights.PlatformGrant("function", "view_as") == 0) {
		return "platform.view_as is denied to this principal"; // a DENY wins over the policy bundle (spec 117)
	}
	if (!RoleDefined(role)) {
		return StringUtil::Format("role \"%s\" does not exist", role);
	}
	if (!rights.passthrough) {
		// a view never shows more than the viewer may read: a role holding administration is passthrough's to view
		Principal viewed;
		viewed.roles = {role};
		if (AdminRightsOf(viewed).Privileged()) {
			return StringUtil::Format("\"%s\" holds administration - viewing it would show more than the policy "
			                          "bundle reads (the platform's node and cluster views), so it requires a "
			                          "passthrough scope",
			                          role);
		}
	}
	return string();
}

void PolicyStore::SessionMarkPerCall(const string &handle) {
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	if (entry != sessions.end()) {
		entry->second.per_call = true;
	}
}

bool PolicyStore::SessionPerCall(const string &id) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			return entry.second.per_call;
		}
	}
	return false;
}

bool PolicyStore::SessionInViewAs(const string &handle) {
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	return entry != sessions.end() && !entry->second.view_as.empty();
}

bool PolicyStore::SessionHandleFor(const string &external_id, string &handle) {
	lock_guard<mutex> guard(lock);
	auto entry = session_bindings.find(external_id);
	if (entry == session_bindings.end()) {
		return false;
	}
	handle = entry->second;
	return true;
}

bool PolicyStore::SetSessionAuditLevel(const string &id, int8_t level) {
	lock_guard<mutex> guard(lock);
	for (auto &entry : sessions) {
		if (entry.second.id == id) {
			entry.second.audit_level = level;
			// what `acl_sessions()` reports as the source from here on: the operator outranks the
			// policy's answer (C6), and a level cleared back to the instance's says `instance`
			// whoever cleared it
			entry.second.level_from_operator = true;
			return true;
		}
	}
	return false;
}

int8_t PolicyStore::SessionAuditLevel(const string &handle) {
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	return entry == sessions.end() ? static_cast<int8_t>(-1) : entry->second.audit_level;
}

vector<std::pair<string, int64_t>> PolicyStore::JwksAges() {
	auto now = NowSeconds();
	lock_guard<mutex> guard(lock);
	vector<std::pair<string, int64_t>> out;
	for (auto &entry : jwks_cache) {
		out.emplace_back(entry.first, entry.second.fetched_at > 0 ? now - entry.second.fetched_at : -1);
	}
	return out;
}

bool PolicyStore::VerifyPrincipal(bool is_token, const string &value, Principal &out, bool ignore_exp,
                                  int64_t *expires_at) {
	if (is_token) {
		string issuer;
		if (LooksLikeTicket(value)) {
			// spec 192: a native user's ticket - never a JWT, never the dev stub; throws as a JWT's check does
			VerifyTicketPrincipal(value, out, ignore_exp, expires_at);
		} else if (LooksLikeJwt(value, issuer)) {
			// the real path (spec 007): signature + claims against the issuer registry; throws on
			// failure, so a bad JWT can never fall back to the dev stub below. Counted either way
			// (spec 069): a verification is not an event, but its rate is a state of the node.
			try {
				VerifyJwtPrincipal(value, issuer, out, ignore_exp, expires_at);
			} catch (...) {
				CountJwt(audit.get(), "failed");
				throw;
			}
			CountJwt(audit.get(), "ok");
		} else {
			lock_guard<mutex> guard(lock);
			auto entry = tokens.find(value); // dev stub for non-JWT tokens
			if (entry == tokens.end()) {
				return false;
			}
			out = entry->second;
		}
	} else {
		lock_guard<mutex> guard(lock);
		out.roles = {value};
		auto claims = role_claims.find(value);
		if (claims != role_claims.end()) {
			out.claims = claims->second;
		}
	}
	if (catalog) {
		// merge catalog-side default claims of the principal's roles (explicit claims win)
		CatalogLoadRoleClaims(out);
	}
	return true;
}

void PolicyStore::MergeMemoryRoleDefaults(Principal &out) {
	lock_guard<mutex> guard(lock);
	for (auto &role : out.roles) {
		auto defaults = role_claims.find(role);
		if (defaults == role_claims.end()) {
			continue;
		}
		for (auto &claim : defaults->second) {
			if (!out.claims.count(claim.first)) {
				out.claims[claim.first] = claim.second;
			}
		}
	}
}

namespace {

//! spec 126: the scopes a linked module brings (the platform part's `cluster`); the others are acl's own
std::atomic<bool> &ClusterScopeRegistered() {
	static std::atomic<bool> registered {false};
	return registered;
}

} // namespace

void RegisterAdminScope(AdminScope scope) {
	if (scope == AdminScope::CLUSTER) {
		ClusterScopeRegistered().store(true);
	}
}

bool TryParseAdminScope(const string &scope, AdminScope &out) {
	if (StringUtil::CIEquals(scope, "passthrough")) {
		out = AdminScope::PASSTHROUGH;
	} else if (StringUtil::CIEquals(scope, "manage")) {
		out = AdminScope::MANAGE;
	} else if (StringUtil::CIEquals(scope, "policy")) {
		out = AdminScope::POLICY;
	} else if (StringUtil::CIEquals(scope, "observe")) {
		out = AdminScope::OBSERVE;
	} else if (StringUtil::CIEquals(scope, "operate")) {
		out = AdminScope::OPERATE;
	} else if (StringUtil::CIEquals(scope, "cluster") && ClusterScopeRegistered().load()) {
		// spec 126: only where the platform part is linked - elsewhere an old row is an unknown scope (spec 097)
		out = AdminScope::CLUSTER;
	} else {
		return false;
	}
	return true;
}

AdminScope ParseAdminScope(const string &scope) {
	AdminScope out;
	if (!TryParseAdminScope(scope, out)) {
		throw BinderException("acl admin: unknown admin scope \"%s\" (expected %s)", scope,
		                      StringUtil::Join(GrantableAdminScopes(), ", "));
	}
	return out;
}

const char *AdminScopeName(AdminScope scope) {
	switch (scope) {
	case AdminScope::PASSTHROUGH:
		return "passthrough";
	case AdminScope::MANAGE:
		return "manage";
	case AdminScope::POLICY:
		return "policy";
	case AdminScope::OBSERVE:
		return "observe";
	case AdminScope::OPERATE:
		return "operate";
	case AdminScope::CLUSTER:
		return "cluster";
	}
	throw BinderException("acl admin: an administration grant needs a scope");
}

vector<string> GrantableAdminScopes() {
	vector<string> out;
	for (auto scope : {AdminScope::OBSERVE, AdminScope::OPERATE, AdminScope::CLUSTER, AdminScope::POLICY,
	                   AdminScope::MANAGE, AdminScope::PASSTHROUGH}) {
		if (scope != AdminScope::CLUSTER || ClusterScopeRegistered().load()) {
			out.emplace_back(AdminScopeName(scope));
		}
	}
	return out;
}

void PolicyStore::GrantAdmin(const string &role, AdminScope scope) {
	if (catalog) {
		CatalogGrantAdmin(role, AdminScopeName(scope));
		return;
	}
	lock_guard<mutex> guard(lock);
	admin_scopes[role].insert(AdminScopeName(scope));
}

void PolicyStore::RevokeAdmin(const string &role, const string &scope) {
	if (catalog) {
		CatalogRevokeAdmin(role, scope);
		return;
	}
	lock_guard<mutex> guard(lock);
	if (scope.empty()) {
		bool held = admin_scopes.erase(role) > 0;
		// every administration of the role: its point grants on `platform` too (spec 117)
		vector<PlatformGrantRow> kept;
		for (auto &grant : platform_grants) {
			if (!StringUtil::CIEquals(grant.role, role)) {
				kept.push_back(grant);
			}
		}
		held = held || kept.size() != platform_grants.size();
		if (!held) {
			ThrowNothingToRevoke(role, "administration");
		}
		platform_grants = std::move(kept);
		return;
	}
	auto entry = admin_scopes.find(role);
	if (entry == admin_scopes.end()) {
		throw BinderException("acl admin: role \"%s\" does not hold %s - nothing to revoke", role, scope);
	}
	{
		auto name = string(AdminScopeName(ParseAdminScope(scope)));
		for (auto &holds : entry->second) {
			bool implies = (holds == "manage" && (name == "policy" || name == "observe")) ||
			               (holds == "operate" && name == "observe") ||
			               (holds == "cluster" && (name == "operate" || name == "observe")) ||
			               (holds == "passthrough" && name != "passthrough");
			if (implies) {
				throw BinderException("acl admin: role \"%s\" holds %s, which carries %s - revoke %s (and grant what "
				                      "should stay)",
				                      role, holds, name, holds);
			}
		}
		if (!entry->second.count(name)) {
			throw BinderException("acl admin: role \"%s\" does not hold %s - nothing to revoke", role, name);
		}
		entry->second.erase(name);
		if (entry->second.empty()) {
			admin_scopes.erase(entry);
		}
	}
}

void PolicyStore::GrantPlatform(const string &role, const string &kind, const string &object, bool allowed) {
	if (catalog) {
		CatalogWritePlatformGrant(role, kind, object, allowed, false);
		return;
	}
	lock_guard<mutex> guard(lock);
	for (auto &grant : platform_grants) {
		if (StringUtil::CIEquals(grant.role, role) && StringUtil::CIEquals(grant.kind, kind) &&
		    StringUtil::CIEquals(grant.object, object)) {
			grant.allowed = allowed;
			return;
		}
	}
	platform_grants.push_back(PlatformGrantRow {role, object, kind, allowed});
}

void PolicyStore::RevokePlatform(const string &role, const string &kind, const string &object) {
	if (catalog) {
		CatalogWritePlatformGrant(role, kind, object, true, true);
		return;
	}
	lock_guard<mutex> guard(lock);
	vector<PlatformGrantRow> kept;
	for (auto &grant : platform_grants) {
		if (!(StringUtil::CIEquals(grant.role, role) && StringUtil::CIEquals(grant.kind, kind) &&
		      StringUtil::CIEquals(grant.object, object))) {
			kept.push_back(grant);
		}
	}
	if (kept.size() == platform_grants.size()) {
		ThrowNothingToRevoke(role, "grant on " + kind + " \"" + object + "\"");
	}
	platform_grants = std::move(kept);
}

namespace {

//! One `admins` row read into the rights (spec 097 / 117). The bundles are a SET: each row adds what it
//! says, and no row is compared with another.
void ApplyAdminRow(PolicyStore::AdminRights &rights, const string &scope_text, const string &vcat) {
	AdminScope scope;
	if (!TryParseAdminScope(scope_text, scope)) {
		rights.unknown_scope = true; // spec 097: grants nothing here, stays privileged
		return;
	}
	switch (scope) {
	case AdminScope::OBSERVE:
		// the report is the node's: an observe row scoped to a catalog (a function driver's) grants
		// nothing rather than more than it says - and the role is privileged either way (spec 095)
		if (vcat.empty()) {
			rights.observe = true;
		} else {
			rights.unknown_scope = true;
		}
		return;
	case AdminScope::OPERATE:
		// the node's, as observe (spec 118): scoped to a catalog it grants nothing
		if (vcat.empty()) {
			rights.operate = true;
			rights.observe = true;
		} else {
			rights.unknown_scope = true;
		}
		return;
	case AdminScope::CLUSTER:
		// the node's and the fleet's (spec 118): scoped to a catalog it grants nothing
		if (vcat.empty()) {
			rights.cluster = true;
			rights.operate = true;
			rights.observe = true;
		} else {
			rights.unknown_scope = true;
		}
		return;
	case AdminScope::MANAGE:
	case AdminScope::POLICY:
		if (!vcat.empty()) {
			rights.catalogs.insert(vcat); // a catalog-scoped row, not a global one
			return;
		}
		rights.unrestricted_manage = true;
		if (scope == AdminScope::MANAGE) {
			rights.observe = true; // spec 117: spec 009's global manage reads as policy + observe
		}
		return;
	case AdminScope::PASSTHROUGH:
		if (!vcat.empty()) {
			// spec 264: the node's, as the others are - written for one catalog it grants nothing
			rights.unknown_scope = true;
			return;
		}
		rights.passthrough = true;
		rights.cluster = ClusterScopeRegistered().load(); // spec 126: only where the platform part is linked
		rights.operate = true;
		rights.observe = true;
		return;
	}
}

} // namespace

bool PolicyStore::MayOperateNode(const Principal &principal) {
	// the node's own rights, as the authorizer judges them (specs 117, 118): a view of the node's (the observe bundle,
	// a point grant on one) or one of its operations (the operate bundle, a point grant on one; a deny winning) - the
	// person who watches a drain, ends its stragglers or resumes the node
	auto rights = AdminRightsOf(principal);
	PlatformAccess access;
	access.rights = &rights;
	for (auto &view : PlatformViews()) {
		bool scoped = false;
		if (view.view_class == PlatformViewClass::NODE && access.ReadsView(view, scoped)) {
			return true;
		}
	}
	for (auto &function : PlatformFunctions()) {
		if (function.right == PlatformRight::OPERATE && access.CallsFunction(function)) {
			return true;
		}
	}
	return false;
}

PolicyStore::AdminRights PolicyStore::AdminRightsOf(const Principal &principal) {
	AdminRights rights;
	auto point = [&](const string &key, bool allowed) {
		auto entry = rights.platform.find(key);
		if (entry == rights.platform.end()) {
			rights.platform[key] = allowed;
		} else {
			entry->second = entry->second && allowed; // a deny anywhere among the roles wins
		}
	};
	if (catalog) {
		// per-catalog management is a capability of the catalog grant, so a role manages as many
		// catalogs as it was granted; acl.admins carries the global bundles, platform_grants the point
		// grants on the system catalog (spec 117)
		vector<std::pair<string, string>> rows;
		vector<std::pair<string, bool>> platform;
		CatalogAdminRights(principal, rights.catalogs, rows, platform);
		for (auto &row : rows) {
			ApplyAdminRow(rights, row.first, row.second);
		}
		for (auto &grant : platform) {
			point(grant.first, grant.second);
		}
		return rights;
	}
	lock_guard<mutex> guard(lock);
	for (auto &role : principal.roles) {
		auto entry = admin_scopes.find(role);
		if (entry != admin_scopes.end()) {
			for (auto &scope : entry->second) {
				ApplyAdminRow(rights, scope, string()); // the memory mode has no catalogs to scope to
			}
		}
		for (auto &grant : platform_grants) {
			if (StringUtil::CIEquals(grant.role, role)) {
				point(StringUtil::Lower(grant.kind) + ":" + StringUtil::Lower(grant.object), grant.allowed);
			}
		}
	}
	return rights;
}

bool PolicyStore::AnonymousAdminAllowed() {
	// the in-memory dev mode keeps the historical behavior; a real policy source means production,
	// where the gateway's own escape hatch must be turned on deliberately
	return !catalog || CatalogAnonymousAdminAllowed();
}

//! The exec-context seam (spec 050). Thread-local: the door sets it on the thread that calls
//! Prepare, the rewriter reads it on that same thread during the parse inside that Prepare, and it
//! is cleared before the exec lock is released - no other thread ever observes a value.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
static thread_local ClientContext *temp_scan_context = nullptr;

void SetTempScanContext(ClientContext *context) {
	temp_scan_context = context;
}

ClientContext *TempScanContext() {
	return temp_scan_context;
}

//! The ingest seam (spec 049), the same discipline: set on the thread that calls Prepare, taken by
//! the rewriter during that Prepare's parse, cleared before the exec lock is released.
// A pointer to a heap shared_ptr, never the shared_ptr itself (spec 088): a thread_local with a
// non-trivial destructor is not safe at thread exit on MinGW. It is set and taken within one Prepare.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
static thread_local shared_ptr<TableFunctionInfo> *arrow_ingest_factory = nullptr;

shared_ptr<TableFunctionInfo> TakeArrowIngestFactory() {
	if (!arrow_ingest_factory) {
		return nullptr;
	}
	auto out = std::move(*arrow_ingest_factory);
	delete arrow_ingest_factory; // NOLINT(cppcoreguidelines-owning-memory)
	arrow_ingest_factory = nullptr;
	return out;
}

void SetArrowIngestFactory(shared_ptr<TableFunctionInfo> factory) {
	TakeArrowIngestFactory(); // what was set before goes, so a thread holds at most one
	if (factory) {
		arrow_ingest_factory = new shared_ptr<TableFunctionInfo>(std::move(factory)); // NOLINT
	}
}

//! Walk the connection's private temp catalog through the NO-context, NO-transaction overloads:
//! committed entries only, which is exactly right - a name only becomes resolvable once the
//! statement that created it has finished. A live Catalog::GetEntry here would throw "no active
//! transaction" (probed); this does not, because it never opens one.
static void ScanTempTables(ClientContext &context, const std::function<void(const string &, idx_t)> &callback) {
	auto &temp_db = ClientData::Get(context).temporary_objects;
	if (!temp_db) {
		return;
	}
	auto &catalog = temp_db->GetCatalog().Cast<DuckCatalog>();
	catalog.ScanSchemas([&](SchemaCatalogEntry &schema_entry) {
		schema_entry.Cast<DuckSchemaEntry>().Scan(CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
			callback(entry.name.GetIdentifierName(), entry.oid);
		});
	});
}

bool TempCatalogHas(ClientContext &context, const string &name) {
	bool found = false;
	ScanTempTables(context, [&](const string &entry, idx_t) {
		if (StringUtil::CIEquals(entry, name)) {
			found = true;
		}
	});
	return found;
}

bool TempSchemaHas(ClientContext &context, const string &schema, const string &name) {
	auto &temp_db = ClientData::Get(context).temporary_objects;
	if (!temp_db) {
		return false;
	}
	bool found = false;
	auto match = [&](CatalogEntry &entry) {
		found = found || entry.name == Identifier(name);
	};
	temp_db->GetCatalog().Cast<DuckCatalog>().ScanSchemas([&](SchemaCatalogEntry &entry) {
		if (entry.name != Identifier(schema)) {
			return;
		}
		auto &tables = entry.Cast<DuckSchemaEntry>();
		if (context.transaction.HasActiveTransaction()) {
			tables.Scan(context, CatalogType::TABLE_ENTRY, match);
		} else {
			tables.Scan(CatalogType::TABLE_ENTRY, match);
		}
	});
	return found;
}

void EnsureTempHome(ClientContext &context) {
	auto &temp_db = ClientData::Get(context).temporary_objects;
	if (!temp_db) {
		return;
	}
	auto &catalog = temp_db->GetCatalog().Cast<DuckCatalog>();
	bool found = false;
	catalog.ScanSchemas([&](SchemaCatalogEntry &schema) { found = found || schema.name == Identifier(TEMP_HOME); });
	if (found) {
		return;
	}
	// as duckdb makes the catalog's `main`, by the system's transaction - but the entry is made here: the catalog takes
	// only a temporary one, and its CreateSchema makes none
	CreateSchemaInfo info;
	info.SetQualifiedName(QualifiedName({Identifier(TEMP_HOME)}, Identifier()));
	auto entry = make_uniq<DuckSchemaEntry>(catalog, info);
	entry->temporary = true;
	catalog.GetSchemaCatalogSet().CreateEntry(
	    CatalogTransaction::GetSystemTransaction(DatabaseInstance::GetDatabase(context)), Identifier(TEMP_HOME),
	    std::move(entry), LogicalDependencyList());
}

vector<string> TempCatalogNames(ClientContext &context) {
	vector<string> names;
	ScanTempTables(context, [&](const string &entry, idx_t) { names.push_back(entry); });
	std::sort(names.begin(), names.end());
	// one the session made over a script's: the name means the session's
	names.erase(std::unique(names.begin(), names.end()), names.end());
	return names;
}

vector<std::pair<string, idx_t>> TempCatalogEntries(ClientContext &context) {
	vector<std::pair<string, idx_t>> entries;
	ScanTempTables(context, [&](const string &entry, idx_t oid) { entries.emplace_back(entry, oid); });
	return entries;
}

bool PolicyStore::PrincipalMainCap(const Principal &principal, const string &capability) {
	if (catalog) {
		return CatalogPrincipalMainCap(principal, capability);
	}
	// memory mode has no catalog grants, so nothing explicit can sit on one - fail closed
	return false;
}

namespace {

vector<string> AttachedSecretServices(const weak_ptr<DatabaseInstance> &instance) {
	vector<string> services;
	auto db = instance.lock();
	if (db) {
		for (auto &attached : DatabaseManager::Get(*db).GetDatabases()) {
			if (!attached->IsSystem() && !attached->IsTemporary() &&
			    attached->GetCatalog().GetCatalogType() == "tresor") {
				services.push_back(attached->GetName().GetIdentifierName());
			}
		}
	}
	std::sort(services.begin(), services.end());
	return services;
}

} // namespace

bool PolicyStore::SecretServiceAttached() {
	return !AttachedSecretServices(instance).empty();
}

vector<string> PolicyStore::SecretServicesAttached() {
	return AttachedSecretServices(instance);
}

string PolicyStore::SecretService(const string &named) {
	auto services = AttachedSecretServices(instance);
	if (!named.empty()) {
		for (auto &service : services) {
			if (StringUtil::CIEquals(service, named)) {
				return service;
			}
		}
		NoteDenyReason(Reason::UNAVAILABLE);
		throw BinderException("acl: \"%s\" is not a secrets service attached to this node - secrets are managed "
		                      "through the ACL only in a catalog of type tresor",
		                      named);
	}
	if (services.empty()) {
		NoteDenyReason(Reason::UNAVAILABLE);
		throw BinderException("acl: no secrets service is attached to this node (a catalog of type tresor) - "
		                      "secrets are not managed through the ACL here");
	}
	if (services.size() > 1) {
		NoteDenyReason(Reason::STATEMENT_TYPE);
		throw BinderException("acl: several secrets services are attached to this node (%s) - name one: "
		                      "IN <catalog> (CREATE SECRET), FROM <catalog> (DROP / GRANT / REVOKE SECRET)",
		                      StringUtil::Join(services, ", "));
	}
	return services[0];
}

namespace {

//! `<vcat>.main.<x>` (spec 112/115) -> `<vcat>.<x>`: the object at the catalog's root, by the name lineage
//! and a quack client give it; `main` compared case-insensitively (spec 116)
bool MainFallback(const string &vname, string &root) {
	NamePath path;
	string error;
	if (!NamePath::TryFromKey(vname, path, error) || path.Size() != 3 ||
	    !StringUtil::CIEquals(path.Parts()[1], "main")) {
		return false;
	}
	root = NamePath({path.Parts()[0], path.Parts()[2]}).ToKey();
	return true;
}

} // namespace

bool PolicyStore::ResolveTableOwnPolicy(const Principal &principal, const string &vname, TablePolicy &out) {
	if (!ResolveTable(principal, vname, out)) {
		return false;
	}
	if (out.caps.count("select")) {
		return true;
	}
	for (auto verb : {"insert", "update", "delete", "merge"}) {
		if (out.caps.count(verb)) {
			return ResolveTable(principal, vname, out, verb);
		}
	}
	return true; // no capability at all: the caps say so, the policy is no one's
}

bool PolicyStore::ResolveTable(const Principal &principal, const string &vname, TablePolicy &out,
                               const string &capability) {
	// the memory store (dev mode) takes the first role that holds the name - no union, nothing lifted
	auto resolve = [&](const string &name) {
		return catalog ? CatalogResolveTable(principal, name, out, capability) : Resolve(tables, principal, name, out);
	};
	if (resolve(vname)) {
		return true;
	}
	// spec 112: `<vcat>.main.<object>` is the object of the catalog's default schema - the name lineage
	// gives it (OpenLineage's three parts), so a client that copies it from a data catalog reaches it
	string root;
	if (MainFallback(vname, root)) {
		return resolve(root);
	}
	return false;
}

bool PolicyStore::ResolveTableFunction(const Principal &principal, const string &vname, TablePolicy &out) {
	return ResolveFunctionNamed(principal, vname, true, out);
}

bool PolicyStore::ResolveScalarFunction(const Principal &principal, const string &vname, TablePolicy &out) {
	return ResolveFunctionNamed(principal, vname, false, out);
}

bool PolicyStore::ResolveFunctionNamed(const Principal &principal, const string &vname, bool table_kind,
                                       TablePolicy &out) {
	auto resolve = [&](const string &name) {
		if (catalog) {
			return CatalogResolveFunction(principal, name, table_kind, out);
		}
		return Resolve(table_kind ? table_functions : scalar_functions, principal, name, out);
	};
	if (resolve(vname)) {
		return true;
	}
	// spec 115: `<vcat>.main.<f>` is the function at the catalog's root - only when no function is stored
	// under that very name (`main.f`, a nested schema called main): two functions are never merged
	// (spec 116: names compare case-insensitively, so `c.MAIN.f` finds a nested `main.f` above, before
	// this fallback could land it on the root `f`)
	string root;
	if (MainFallback(vname, root)) {
		return resolve(root);
	}
	return false;
}

shared_ptr<const FunctionCategoryModel> PolicyStore::FunctionModel() {
	if (catalog) {
		auto model = CatalogFunctionModel();
		if (model) {
			return model;
		}
		// a source without the category slots (spec 008): the seed, exactly as memory mode starts
	}
	lock_guard<mutex> guard(lock);
	return memory_functions;
}

void PolicyStore::EditMemoryFunctions(const std::function<void(FunctionCategoryModel &)> &edit) {
	lock_guard<mutex> guard(lock);
	auto copy = make_shared_ptr<FunctionCategoryModel>(*memory_functions);
	edit(*copy);
	memory_functions = std::move(copy);
}

FunctionDecision PolicyStore::ResolveFunction(const Principal &principal, const QualifiedName &name,
                                              FunctionKind kind) {
	// The extension's own functions administer the ACL, so a principal's query may never call them:
	// otherwise one statement (`SELECT acl_grant_admin('me','passthrough')`) defeats the whole model.
	// They stay available in the native context (ACL ADMIN / ACL NATIVE), which is not rewritten, and
	// virtual names resolve before this seam, so a granted vfunc called acl_* still works. The same
	// holds for everything else in the never set (spec 072): ducklake's and quack's own surface, the
	// pointer scans of spec 049, the two functions that take SQL past the parser override (spec 052
	// addendum), a scanner's SQL under the node's credentials - each refused ahead of the data, so no
	// grant can re-open one.
	auto model = FunctionModel();
	// the cache key: the roles (sorted, so two orderings are one principal), the name as written and
	// the kind. The verdict for one principal and one spelling never changes under one model.
	auto roles = principal.roles;
	std::sort(roles.begin(), roles.end());
	string cache_key;
	for (auto &role : roles) {
		cache_key += std::to_string(role.size()) + ":" + role; // its length says where a role ends, whatever it holds
	}
	cache_key += "\x1f" + name.ToString() + "\x1f" + FunctionKindName(kind);
	{
		lock_guard<mutex> guard(lock);
		if (function_decisions.model == model) {
			auto entry = function_decisions.decisions.find(cache_key);
			if (entry != function_decisions.decisions.end()) {
				return entry->second;
			}
		}
	}
	auto decision = model->Resolve(principal.roles, name, kind);
	if (cache_key.size() > FunctionDecisionCache::MAX_KEY_BYTES) {
		return decision;
	}
	lock_guard<mutex> guard(lock);
	if (function_decisions.model != model) {
		function_decisions.model = model;
		function_decisions.decisions.clear();
	}
	if (function_decisions.decisions.size() >= FunctionDecisionCache::CAPACITY) {
		function_decisions.decisions.clear();
	}
	function_decisions.decisions[cache_key] = decision;
	return decision;
}

bool PolicyStore::Resolve(const case_insensitive_map_t<case_insensitive_map_t<TablePolicy>> &space,
                          const Principal &principal, const string &vname, TablePolicy &out) {
	lock_guard<mutex> guard(lock);
	for (auto &role : principal.roles) {
		auto role_entry = space.find(role);
		if (role_entry == space.end()) {
			continue;
		}
		auto entry = role_entry->second.find(vname);
		if (entry != role_entry->second.end()) {
			out = entry->second;
			return true;
		}
	}
	return false;
}

} // namespace acl
} // namespace duckdb
