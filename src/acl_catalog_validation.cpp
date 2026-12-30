// The probe/bind validators of the catalog backend: what a definition is checked against where it
// is written (specs 026/027/048/065) - a predicate that binds, the columns a source exposes, a
// declaration's shape - so a stored policy never carries a name nothing judged. Split from
// acl_policy_catalog.cpp (plan 4.2).

#include "acl_result_rows.hpp"
#include "acl_grant_columns.hpp"
#include "acl_list_items.hpp"
#include "acl_name_path.hpp"
#include "acl_probe.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_rewriter.hpp"
#include "acl_types.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"

namespace duckdb {
namespace acl {
namespace acl_detail {

namespace {

//! `SELECT <sql>` parsed to its one SelectNode, or null (not one SELECT, a set operation, modifiers, a CTE)
unique_ptr<SQLStatement> ParseOneSelect(const string &sql, optional_ptr<SelectNode> &select) {
	select = nullptr;
	vector<unique_ptr<SQLStatement>> statements;
	try {
		Parser parser(ParserOptions::Builtin());
		parser.ParseQuery(sql);
		statements = std::move(parser.statements);
	} catch (std::exception &) {
		return nullptr;
	}
	if (statements.size() != 1 || statements[0]->type != StatementType::SELECT_STATEMENT) {
		return nullptr;
	}
	auto &node = *statements[0]->Cast<SelectStatement>().node;
	if (node.type != QueryNodeType::SELECT_NODE || !node.modifiers.empty() || !node.cte_map.map.empty()) {
		return nullptr;
	}
	select = &node.Cast<SelectNode>();
	if (!select->groups.group_expressions.empty() || !select->groups.grouping_sets.empty() || select->having ||
	    select->qualify || select->sample) {
		select = nullptr;
		return nullptr;
	}
	return std::move(statements[0]);
}

} // namespace

bool OneExpression(const string &text, string &problem) {
	// judged by the parser that reads the text where it is spliced - alone, and with a known tail right after it:
	// what the text does to the text around it (a comment left open, a parenthesis, a clause, a second statement)
	// shows as a tail that is no longer the one written
	optional_ptr<SelectNode> alone;
	auto alone_statement = ParseOneSelect("SELECT " + text, alone);
	if (!alone || alone->select_list.size() != 1 ||
	    (alone->from_table && alone->from_table->type != TableReferenceType::EMPTY_FROM) || alone->where_clause) {
		problem = "not one expression (a clause, a second statement or text that does not parse)";
		return false;
	}
	if (alone->select_list[0]->HasAlias()) {
		problem = "an alias";
		return false;
	}
	optional_ptr<SelectNode> placed;
	auto placed_statement =
	    ParseOneSelect("SELECT " + text + " AS __acl_a, 1 AS __acl_b FROM __acl_t WHERE true", placed);
	bool kept = placed && placed->select_list.size() == 2 && placed->where_clause &&
	            placed->where_clause->GetExpressionClass() == ExpressionClass::CONSTANT && placed->from_table &&
	            placed->from_table->type == TableReferenceType::BASE_TABLE &&
	            placed->from_table->Cast<BaseTableRef>().Table().GetIdentifierName() == "__acl_t" &&
	            placed->select_list[0]->GetAlias().GetIdentifierName() == "__acl_a" &&
	            placed->select_list[1]->GetAlias().GetIdentifierName() == "__acl_b" &&
	            placed->select_list[1]->GetExpressionClass() == ExpressionClass::CONSTANT;
	if (kept) {
		// compared as trees, in place: a copy of a star's EXCLUDE / REPLACE / RENAME sets prints them in another order
		placed->select_list[0]->ClearAlias();
		kept = placed->select_list[0]->Equals(*alone->select_list[0]);
	}
	if (!kept) {
		problem = "text that does not stay one expression where it is placed (a comment left open, a parenthesis)";
		return false;
	}
	// the golden rule: a statement's parameters are its client's - a policy text that holds one (at any depth, inside a
	// subquery too: the parser maps every one) would take the client's value into the policy
	if (!alone_statement->named_param_map.empty()) {
		problem = "a parameter ($1, ?) - a policy carries values, never asks for them";
		return false;
	}
	return true;
}

bool StoredExpressionsOk(DatabaseInstance &db, const vector<string> &texts) {
	// a verdict depends on the text alone: kept, so a read of many rows of the same policy parses it once - in the
	// instance's object cache (spec 191), never the process's: two instances share no cache
	auto &cache = db.GetObjectCache();
	for (auto &text : texts) {
		if (text.empty()) {
			continue;
		}
		bool ok;
		if (auto kept = PoolCacheGet<bool>(cache, "acl_expression_verdict", text)) {
			ok = *kept;
		} else {
			string problem;
			ok = OneExpression(text, problem);
			PoolCachePut<bool>(cache, "acl_expression_verdict", text, make_shared_ptr<const bool>(ok),
			                   TextBytes(text) * 2 + 64);
		}
		if (!ok) {
			return false;
		}
	}
	return true;
}

void RequireColumnName(const char *what, const string &name) {
	// a name as one column reference (quoted or not) - nothing else may stand where a name is pasted
	string problem;
	bool ok = OneExpression(name, problem);
	if (ok) {
		auto parsed = Parser(ParserOptions::Builtin()).ParseExpressionList(name);
		ok = parsed.size() == 1 && parsed[0]->GetExpressionClass() == ExpressionClass::COLUMN_REF;
	}
	if (!ok) {
		throw BinderException("acl admin: %s names \"%s\", which is not a column name (spec 148)", what, name);
	}
}

void RequireOneExpression(const char *what, const string &text) {
	string problem;
	if (!text.empty() && !OneExpression(text, problem)) {
		throw BinderException("acl admin: %s holds \"%s\", which is %s - write a single expression (spec 148)", what,
		                      text, problem);
	}
}

bool CatalogBackend::ProbeSchema(const string &sql, bool expression, const vector<string> &param_types,
                                 vector<std::pair<string, string>> &out) {
	vector<std::pair<string, LogicalType>> bound;
	if (!ProbeBound(sql, expression, param_types, bound)) {
		return false; // stored as "schema unknown"; acl_refresh_schema can try again later
	}
	for (auto &column : bound) {
		out.emplace_back(column.first, column.second.ToString());
	}
	return true;
}

bool CatalogBackend::ProbeTypes(const string &sql, vector<std::pair<string, LogicalType>> &out) {
	return ProbeBound(sql, false, {}, out);
}

bool CatalogBackend::ProbeBound(const string &sql, bool expression, const vector<string> &param_types,
                                vector<std::pair<string, LogicalType>> &out) {
	auto instance = Db();
	string probe;
	try {
		auto options = ParserOptions::Builtin();
		auto baked = BakeTemplateForProbe(sql, options, expression, param_types);
		probe = expression ? "SELECT (" + baked + ") AS \"value\" WHERE false"
		                   : "SELECT * FROM (" + baked + ") WHERE false";
	} catch (std::exception &) {
		return false; // an unparsable template: the definition itself will report it
	}
	ProbeConnection con(*instance);
	auto result = con.Query(probe);
	if (result->HasError()) {
		return false;
	}
	auto &types = result->GetTypes();
	for (idx_t col = 0; col < result->ColumnCount(); col++) {
		out.emplace_back(result->ColumnName(col).GetIdentifierName(), types[col]);
	}
	return true;
}

bool CatalogBackend::ProbeTypeFacts(const string &form, const string &phys, const string &view_sql,
                                    vector<TypeFact> &out) {
	string source;
	if (form == "view") {
		source = view_sql;
	} else if (!phys.empty()) {
		source = "SELECT * FROM " + NamePath::KeyToSql(phys);
	}
	vector<std::pair<string, LogicalType>> probed;
	if (source.empty() || !ProbeTypes(source, probed)) {
		return false;
	}
	for (auto &column : probed) {
		auto own = column.second.ToString();
		auto spelled = [&](bool strip_alias, bool enums_to_varchar) {
			auto exposed = ExposedType(column.second, strip_alias, enums_to_varchar).ToString();
			return exposed == own ? string() : exposed;
		};
		TypeFact fact {column.first, spelled(true, false), spelled(false, true), spelled(true, true)};
		if (!fact.as_base.empty() || !fact.as_varchar.empty() || !fact.as_both.empty()) {
			out.push_back(std::move(fact));
		}
	}
	return true;
}

vector<string> CatalogBackend::TypeFactStatements(const string &vcat, const string &vname, const string &form,
                                                  const string &phys, const string &view_sql) {
	vector<string> statements;
	statements.push_back("DELETE FROM " + Tbl("relation_types") + " WHERE \"vcat\" = " + Lit(vcat) +
	                     " AND \"vname\" = " + Lit(vname));
	vector<TypeFact> facts;
	ProbeTypeFacts(form, phys, view_sql, facts);
	auto spelled = [](const string &text) {
		return text.empty() ? string("NULL") : Lit(text);
	};
	for (auto &fact : facts) {
		statements.push_back("INSERT INTO " + Tbl("relation_types") +
		                     "(\"vcat\", \"vname\", \"column\", \"as_base\", \"as_varchar\", \"as_both\") VALUES (" +
		                     Lit(vcat) + ", " + Lit(vname) + ", " + Lit(fact.column) + ", " + spelled(fact.as_base) +
		                     ", " + spelled(fact.as_varchar) + ", " + spelled(fact.as_both) + ")");
	}
	return statements;
}

bool CatalogBackend::BareIdentifier(const string &expr) {
	string text = expr;
	StringUtil::Trim(text);
	// spec 150 4a: one column named by itself, as duckdb reads it (a quoted name, a Unicode word)
	return text.empty() || PlainColumnName(text);
}

string CatalogBackend::PredicateError(const string &source, const string &rls, bool *checked) {
	if (checked) {
		*checked = false;
	}
	if (rls.empty() || source.empty()) {
		return string();
	}
	string problem;
	if (!OneExpression(rls, problem)) {
		if (checked) {
			*checked = true; // judged: never spliced into a probe
		}
		return "the predicate is " + problem + " (spec 148: one expression)";
	}
	auto instance = Db();
	ProbeConnection con(*instance);
	auto base = con.Query("SELECT * FROM " + source + " WHERE false");
	if (base->HasError()) {
		return string(); // the object itself does not bind here; not the predicate's fault
	}
	if (checked) {
		*checked = true; // whatever the answer, the predicate was judged rather than waved through
	}
	string baked;
	try {
		auto options = ParserOptions::Builtin();
		baked = BakeTemplateForProbe("SELECT * FROM " + source + " WHERE (" + rls + ")", options, false, {});
	} catch (std::exception &error) {
		return string(error.what());
	}
	auto probe = con.Query("SELECT * FROM (" + baked + ") WHERE false");
	if (probe->HasError()) {
		return probe->GetError();
	}
	return string();
}

bool CatalogBackend::CatalogPredicateChecked(const std::function<unique_ptr<QueryResult>(const string &)> &read,
                                             const string &vcat, const string &rls) {
	if (rls.empty()) {
		return true; // nothing to judge
	}
	auto rows =
	    read("SELECT \"form\", \"phys\", \"view_sql\" FROM " + Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat));
	ResultRows rows_rows(*rows);
	vector<string> sources;
	for (idx_t row = 0; row < rows->RowCount(); row++) {
		auto text = [&](idx_t column) {
			auto value = rows_rows.GetValue(column, row);
			return value.IsNull() ? string() : value.ToString();
		};
		sources.push_back(text(0) == "view" ? "(" + text(2) + ")" : NamePath::KeyToSql(text(1)));
	}
	string problem;
	if (!sources.empty() && !OneExpression(rls, problem)) {
		return false; // judged, never spliced into a probe (spec 148) - as PredicateError answers for each
	}
	// spec 147 fix 2: one bind for a chunk of relations - each source with the predicate over it - instead of two
	// probe queries a relation (8.8 s a grant at 20,000 relations). A chunk that binds judged every relation in it; one
	// that does not is judged one by one, as before (a source that does not bind judges nothing; the predicate
	// failing over one refuses)
	constexpr idx_t CHUNK = 200;
	auto instance = Db();
	ProbeConnection con(*instance);
	auto options = ParserOptions::Builtin();
	bool any = false;
	for (idx_t start = 0; start < sources.size(); start += CHUNK) {
		auto end = MinValue<idx_t>(start + CHUNK, sources.size());
		vector<string> branches;
		bool baked = true;
		for (idx_t i = start; i < end && baked; i++) {
			try {
				branches.push_back(
				    "SELECT 1 FROM (" +
				    BakeTemplateForProbe("SELECT * FROM " + sources[i] + " WHERE (" + rls + ")", options, false, {}) +
				    ") WHERE false");
			} catch (std::exception &) { // NOLINT: judged one by one below, where the error is the answer
				baked = false;
			}
		}
		if (baked && !con.Query(StringUtil::Join(branches, " UNION ALL "))->HasError()) {
			any = true;
			continue;
		}
		for (idx_t i = start; i < end; i++) {
			bool checked = false;
			auto error = PredicateError(sources[i], rls, &checked);
			if (!checked) {
				continue; // this object cannot be bound here; it judges nothing either way
			}
			if (!error.empty()) {
				return false;
			}
			any = true;
		}
	}
	return any;
}

DeclaredList DeclaredListFrom(QueryResult &rows) {
	DeclaredList list;
	ResultRows read(rows);
	for (idx_t row = 0; row < read.Count(); row++) {
		auto name = read.GetValue(0, row);
		auto expr = read.GetValue(1, row);
		list.emplace_back(name.IsNull() ? string() : name.ToString(), expr.IsNull() ? string() : expr.ToString());
	}
	return list;
}

namespace {

string ListItem(const std::pair<string, string> &item) {
	if (IsStarItem(item)) {
		return item.second;
	}
	return item.second.empty() ? Ident(item.first) : item.second + " AS " + Ident(item.first);
}

} // namespace

string ObjectListSelect(const DeclaredList &list, const string &from) {
	vector<string> written;
	for (auto &item : list) {
		written.push_back(ListItem(item));
	}
	return "SELECT " + (written.empty() ? string("*") : StringUtil::Join(written, ", ")) + from;
}

string DistinctNamesGuard(const DeclaredList &list, const string &from) {
	// duckdb refuses a duplicate name in a UNION BY NAME's select list (a subquery would suffix it: `ssn_1`)
	return ObjectListSelect(list, from) + " UNION ALL BY NAME SELECT NULL AS \"__acl_distinct\" WHERE false";
}

bool StoredListOk(DatabaseInstance &db, const DeclaredList &list) {
	vector<string> expressions;
	for (auto &item : list) {
		if (!IsStarItem(item)) {
			expressions.push_back(item.second);
			continue;
		}
		try {
			// one star and nothing after it (an EXCLUDE set prints its names in no fixed order: not compared as text)
			auto read = ReadSelectList(item.second, "the object's column list", true);
			if (read.size() != 1 || !read[0].star) {
				return false;
			}
		} catch (std::exception &) {
			return false;
		}
	}
	return StoredExpressionsOk(db, expressions);
}

string CatalogBackend::DuplicateName(const string &source, const DeclaredList &list, string *error) {
	if (!HoldsStar(list) || !StoredListOk(*Db(), list)) {
		return string();
	}
	auto instance = Db();
	ProbeConnection con(*instance);
	if (con.Query("SELECT * FROM " + source + " WHERE false")->HasError()) {
		return string(); // the source does not bind here: judged where it does
	}
	string baked;
	try {
		// the markers a read bakes (acl_claim, acl_has_role) are NULLs here, as every probe has them
		baked = BakeTemplateForProbe(ObjectListSelect(list, " FROM " + source + " WHERE false"),
		                             ParserOptions::Builtin(), false, {});
	} catch (std::exception &ex) {
		if (error) {
			*error = ErrorData(ex).RawMessage();
		}
		return string();
	}
	auto probe = con.Query(baked);
	if (probe->HasError()) {
		if (error) {
			*error = probe->GetError();
		}
		return string();
	}
	case_insensitive_set_t seen;
	for (auto &name : probe->GetNames()) {
		if (!seen.insert(name.GetIdentifierName()).second) {
			return name.GetIdentifierName();
		}
	}
	return string();
}

bool CatalogBackend::ExposedColumns(const string &source, const DeclaredList &declared, vector<string> &out) {
	if (!declared.empty() && !HoldsStar(declared)) {
		for (auto &item : declared) {
			out.push_back(item.first);
		}
		return true;
	}
	auto instance = Db();
	ProbeConnection con(*instance);
	auto read = declared.empty() ? "SELECT * FROM " + source : ObjectListSelect(declared, " FROM " + source);
	if (!declared.empty()) {
		if (!StoredListOk(*Db(), declared)) {
			return false;
		}
		try {
			read = BakeTemplateForProbe(read, ParserOptions::Builtin(), false, {}); // markers NULL, as in every probe
		} catch (std::exception &) {
			return false;
		}
	}
	auto probe = con.Query("SELECT * FROM (" + read + ") WHERE false");
	if (probe->HasError()) {
		return false;
	}
	for (auto &name : probe->GetNames()) {
		out.push_back(name.GetIdentifierName());
	}
	return true;
}

string CatalogBackend::ProjectionSchema(const string &source, const RoleColumns &columns, const DeclaredList &own,
                                        vector<std::pair<string, string>> &out, bool *checked, bool binds) {
	if (checked) {
		*checked = false;
	}
	// spec 148: nothing is spliced into the probe that is not one expression - a FROM written after a mask bound its
	// table function here, as the node, before the shape was refused
	string problem;
	for (auto &mask : columns.masks) {
		if (!OneExpression(mask.second, problem)) {
			if (checked) {
				*checked = true;
			}
			return "the mask of \"" + mask.first + "\" is " + problem + " (spec 148: one expression)";
		}
	}
	for (auto &item : own) {
		if (!IsStarItem(item) && !item.second.empty() && !OneExpression(item.second, problem)) {
			if (checked) {
				*checked = true;
			}
			return "the object's \"" + item.first + "\" is " + problem + " (spec 148: one expression)";
		}
	}
	if (!StoredListOk(*Db(), own)) {
		if (checked) {
			*checked = true;
		}
		return "the object's column list does not read back as stored (spec 148)";
	}
	if (columns.test.All() && columns.masks.empty()) {
		return string();
	}
	auto instance = Db();
	ProbeConnection con(*instance);
	if (!binds && con.Query("SELECT * FROM " + source + " WHERE false")->HasError()) {
		return string(); // the object does not bind here; not the projection's fault
	}
	if (checked) {
		*checked = true; // whatever the answer, the projection was probed rather than waved through
	}
	// the object's read: its own columns over the source (a computed one by its expression), else the source's
	auto object = ObjectListSelect(own, " FROM " + source);
	auto sql = GrantOverSql(columns, object);
	if (ProbeSchema(sql, false, {}, out)) {
		return string();
	}
	auto probe = con.Query("SELECT * FROM (" + sql + ") WHERE false");
	return probe->HasError() ? probe->GetError() : string("the projection could not be described");
}

bool CatalogBackend::ColumnBinds(const string &source, const string &column) {
	auto instance = Db();
	ProbeConnection con(*instance);
	auto base = con.Query("SELECT * FROM " + source + " WHERE false");
	if (base->HasError()) {
		return true;
	}
	auto quoted = "\"" + StringUtil::Replace(column, "\"", "\"\"") + "\"";
	return !con.Query("SELECT " + quoted + " FROM " + source + " WHERE false")->HasError();
}

vector<std::pair<string, string>> CatalogBackend::DeclaredResult(const string &declaration,
                                                                 case_insensitive_map_t<int8_t> *marks) {
	vector<std::pair<string, string>> parts;
	for (auto &column : ReadDeclaredResult(declaration, "the declared result")) {
		if (marks && column.not_null) {
			(*marks)[column.name] = 0;
		}
		parts.emplace_back(column.name, column.type);
	}
	return parts;
}

vector<string> CatalogBackend::DeclaredTypes(const string &params) {
	vector<string> types;
	for (auto &parameter : StoredParameters(params)) {
		types.push_back(parameter.type);
	}
	return types;
}

} // namespace acl_detail

} // namespace acl
} // namespace duckdb
