//===----------------------------------------------------------------------===//
// acl_platform_rights.cpp — spec 120.2: what a role gets, and who reads a physical object
//
// platform.effective_rights(role, catalog[, object]) - per object of a catalog: the capabilities the role holds
// and the grant level that decides them, read with the resolver's own expressions (CatalogBackend::GrantDecision),
// MAIN as the resolver judges it (the role's only MAIN catalog), and what a read as the role gets - the columns
// from the role's own columns listing (what DESCRIBE answers it), the masks its grants state, the RLS and
// whether it writes, from ResolveTable, or the resolver's refusal. platform.exposures(source[, schema[, object]])
// - per virtual object, relation body or grant reading a physical source, and per role holding a grant on its
// catalog: the deciding level and the capabilities. Policy facts only: a stored body is parsed, never bound.
//===----------------------------------------------------------------------===//

#include "acl_body_walk.hpp"
#include "acl_list_items.hpp"
#include "acl_platform.hpp"
#include "acl_sql_text.hpp"
#include "acl_door_common.hpp"
#include "acl_name_path.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_result_rows.hpp"
#include "acl_rewriter.hpp"
#include "acl_statement_depth.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/statement/alter_statement.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/explain_statement.hpp"
#include "duckdb/parser/statement/delete_statement.hpp"
#include "duckdb/parser/statement/drop_statement.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/parser/statement/merge_into_statement.hpp"
#include "duckdb/parser/statement/multi_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/statement/update_statement.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/parser/parsed_data/create_view_info.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/parser/tableref/pivotref.hpp"
#include "duckdb/parser/query_node/insert_query_node.hpp"
#include "duckdb/parser/query_node/merge_query_node.hpp"
#include "duckdb/parser/query_node/recursive_cte_node.hpp"
#include "duckdb/parser/query_node/update_query_node.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/query_node/set_operation_node.hpp"
#include "duckdb/parser/tableref/expressionlistref.hpp"
#include "duckdb/parser/tableref/joinref.hpp"
#include "duckdb/parser/tableref/showref.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"

#include <algorithm>

namespace duckdb {
namespace acl {

using acl_detail::Lit;

namespace {

bool IsWriteCap(const string &cap) {
	return cap == "insert" || cap == "update" || cap == "delete" || cap == "merge";
}

//! What decides one role's caps on one object, as the platform shows it
struct Decision {
	string level; // object | schema <path> [(inherited)] | catalog | none
	vector<string> caps;
	bool main = false;
	acl_detail::CatalogBackend::GrantDecisionRow row;
};

Decision Decide(const acl_detail::CatalogBackend::GrantDecisionRow &row, bool view) {
	Decision out;
	out.row = row;
	if (!out.row.granted) {
		out.level = "none";
		return out;
	}
	out.level = out.row.level;
	if (out.level == "schema") {
		out.level =
		    "schema " + NamePath::Display(out.row.schema_path) + (out.row.schema_inherited ? " (inherited)" : "");
	}
	for (auto &cap : out.row.caps) {
		auto name = StringUtil::Lower(cap);
		// manage administers the catalog - not a right on the object (platform.admins shows it); a view is read,
		// so the grant's other caps reach nothing there
		if (name != "manage" && (!view || name == "select")) {
			out.caps.push_back(name);
		}
	}
	std::sort(out.caps.begin(), out.caps.end());
	out.main = out.row.main;
	return out;
}

void BodyTablesOfNode(QueryNode &node, vector<vector<string>> &tables);

void BodyTablesOfExpr(ParsedExpression &expr, vector<vector<string>> &tables) {
	if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
		auto &subquery = expr.Cast<SubqueryExpression>().SubqueryMutable();
		if (subquery && subquery->node) {
			BodyTablesOfNode(*subquery->node, tables);
		}
	}
	ParsedExpressionIterator::EnumerateChildren(expr,
	                                            [&](ParsedExpression &child) { BodyTablesOfExpr(child, tables); });
}

void BodyTablesOfNode(QueryNode &node, vector<vector<string>> &tables) {
	BodyVisitor visitor;
	visitor.expr = [&](unique_ptr<ParsedExpression> &child) {
		BodyTablesOfExpr(*child, tables);
	};
	visitor.ref = [&](TableRef &ref) {
		if (ref.type != TableReferenceType::BASE_TABLE) {
			return;
		}
		vector<string> parts;
		for (auto &part : ref.Cast<BaseTableRef>().GetQualifiedName().Path()) {
			parts.push_back(part.GetIdentifierName());
		}
		tables.push_back(std::move(parts));
	};
	VisitBodyNode(node, visitor);
}

//! The tables a stored body names, as written (a view's SELECT, a macro's expression)
void BodyTables(const string &body, bool expression, vector<vector<string>> &tables) {
	auto baked = BakeTemplateForProbe(body, ParserOptions::Builtin(), expression, {});
	Parser parser(ParserOptions::Builtin());
	if (expression) {
		for (auto &expr : parser.ParseExpressionList(baked)) {
			RequireExpressionDepth(*expr, ParserOptions::Builtin());
			BodyTablesOfExpr(*expr, tables);
		}
		return;
	}
	parser.ParseQuery(baked);
	for (auto &statement : parser.statements) {
		RequireStatementDepth(*statement, ParserOptions::Builtin());
		if (statement->type == StatementType::SELECT_STATEMENT) {
			BodyTablesOfNode(*statement->Cast<SelectStatement>().node, tables);
		}
	}
}

//! spec 138: a body's references as written, each a table / view name - except a one-part name that is a CTE of
//! the scope it is written in (duckdb binds a CTE before the catalog). The scope is duckdb's own (review 138): a CTE's
//! definition sees the CTEs written before it and those around it - never itself nor a later sibling - and only a
//! recursive CTE's right side sees its own name; the body after the WITH sees them all.
struct ScopedReferences {
	vector<vector<string>> &out;
	//! spec 160: where each recorded name is written, when the caller asks
	vector<QueryLocation> *locations = nullptr;
	void Node(QueryNode &node, case_insensitive_set_t scope) {
		for (auto &kv : node.cte_map.map) {
			if (kv.second->query_node) {
				Node(*kv.second->query_node, scope);
			}
			for (auto &target : kv.second->key_targets) {
				Expr(*target, scope);
			}
			for (auto &aggregate : kv.second->payload_aggregates) {
				Expr(*aggregate, scope);
			}
			scope.insert(kv.first.GetIdentifierName());
		}
		switch (node.type) {
		case QueryNodeType::SELECT_NODE: {
			auto &select = node.Cast<SelectNode>();
			if (select.from_table) {
				Ref(*select.from_table, scope);
			}
			for (auto &expr : select.select_list) {
				Expr(*expr, scope);
			}
			for (auto &expr : select.groups.group_expressions) {
				Expr(*expr, scope);
			}
			for (auto *expr : {select.where_clause.get(), select.having.get(), select.qualify.get()}) {
				if (expr) {
					Expr(*expr, scope);
				}
			}
			break;
		}
		case QueryNodeType::SET_OPERATION_NODE:
			for (auto &child : node.Cast<SetOperationNode>().children) {
				Node(*child, scope);
			}
			break;
		case QueryNodeType::RECURSIVE_CTE_NODE: {
			auto &recursive = node.Cast<RecursiveCTENode>();
			Node(*recursive.left, scope);
			auto with_self = scope;
			with_self.insert(recursive.ctename.GetIdentifierName());
			Node(*recursive.right, with_self);
			for (auto &target : recursive.key_targets) {
				Expr(*target, scope); // USING KEY's (spec 264: duckdb's iterator skips them)
			}
			break;
		}
		default:
			// a stored body is a SELECT or an expression; anything else is judged by every name it writes
			ParsedExpressionIterator::EnumerateQueryNodeChildren(
			    node, [&](unique_ptr<ParsedExpression> &child) { Expr(*child, scope); },
			    [&](TableRef &ref) {
				    if (ref.type == TableReferenceType::BASE_TABLE) {
					    Base(ref.Cast<BaseTableRef>(), case_insensitive_set_t());
				    }
			    });
			return;
		}
		if (!node.modifiers.empty()) {
			ParsedExpressionIterator::EnumerateQueryNodeModifiers(
			    node, [&](unique_ptr<ParsedExpression> &child) { Expr(*child, scope); });
		}
	}
	void Base(BaseTableRef &ref, const case_insensitive_set_t &scope) {
		Name(ref.GetQualifiedName(), scope, ref.query_location);
	}
	void Name(const QualifiedName &name, const case_insensitive_set_t &scope,
	          QueryLocation location = QueryLocation()) {
		auto &path = name.Path();
		if (path.size() == 1 && scope.count(path[0].GetIdentifierName())) {
			return; // the CTE of its scope
		}
		vector<string> parts;
		for (auto &part : path) {
			parts.push_back(part.GetIdentifierName());
		}
		out.push_back(std::move(parts));
		if (locations) {
			locations->push_back(location); // one per name, so the two stay paired
		}
	}
	void Ref(TableRef &ref, const case_insensitive_set_t &scope) {
		// what the reference holds itself: a join's conditions, a call, a VALUES' rows, an AT clause, a PIVOT's
		// aggregates and FOR (spec 264: one list, the walks of a body share it)
		VisitRefExpressions(ref, [&](unique_ptr<ParsedExpression> &child) { Expr(*child, scope); });
		switch (ref.type) {
		case TableReferenceType::BASE_TABLE:
			Base(ref.Cast<BaseTableRef>(), scope);
			break;
		case TableReferenceType::JOIN: {
			auto &join = ref.Cast<JoinRef>();
			Ref(*join.left, scope);
			Ref(*join.right, scope);
			break;
		}
		case TableReferenceType::SUBQUERY:
			Node(*ref.Cast<SubqueryRef>().subquery->node, scope);
			break;
		case TableReferenceType::PIVOT: {
			auto &pivot = ref.Cast<PivotRef>();
			Ref(*pivot.source, scope);
			for (auto &column : pivot.pivots) {
				if (column.subquery) {
					Node(*column.subquery, scope);
				}
			}
			break;
		}
		case TableReferenceType::SHOW_REF: {
			// SUMMARIZE / DESCRIBE read a query, `lone` in it a CTE as anywhere; what SHOW names duckdb looks up in the
			// catalog, whatever CTE has the name (review 138, spec 264)
			auto &show = ref.Cast<ShowRef>();
			if (show.query) {
				Node(*show.query, scope);
			} else if (!show.qualified_name.Path().empty()) {
				Name(show.qualified_name, case_insensitive_set_t());
			}
			break;
		}
		default:
			break; // no table under it
		}
	}
	void Expr(ParsedExpression &expr, const case_insensitive_set_t &scope) {
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			auto &subquery = expr.Cast<SubqueryExpression>().SubqueryMutable();
			if (subquery && subquery->node) {
				Node(*subquery->node, scope);
			}
		}
		ParsedExpressionIterator::EnumerateChildren(expr, [&](ParsedExpression &child) { Expr(child, scope); });
	}
};

Value TextList(const vector<string> &items) {
	vector<Value> values;
	for (auto &item : items) {
		values.emplace_back(item);
	}
	return Value::LIST(LogicalType::VARCHAR, std::move(values));
}

Value Nullable(const string &text) {
	return text.empty() ? Value(LogicalType::VARCHAR) : Value(text);
}

//! spec 158: the expressions of a grant's stored MASK - what a body check reads (AuthorizeSources' own split)
vector<string> ColumnExpressions(const string &list) {
	vector<string> out;
	try {
		for (auto &mask : ReadMasks(list)) {
			out.push_back(mask.second);
		}
	} catch (std::exception &) {
		out.clear(); // a MASK that does not read: the check names it
	}
	return out;
}

struct RightsInfo : TableFunctionInfo {
	RightsInfo(shared_ptr<PolicyStore> store_p, bool exposures_p) : store(std::move(store_p)), exposures(exposures_p) {
	}
	shared_ptr<PolicyStore> store;
	bool exposures;
};

struct RightsBind : TableFunctionData {
	shared_ptr<PolicyStore> store;
	bool exposures = false;
	vector<string> arguments;
};

struct RightsState : GlobalTableFunctionState {
	vector<vector<Value>> rows;
	idx_t next = 0;
};

unique_ptr<FunctionData> RightsBindFn(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                      vector<Identifier> &names) {
	auto &info = input.info->Cast<RightsInfo>();
	auto bind = make_uniq<RightsBind>();
	bind->store = info.store;
	bind->exposures = info.exposures;
	for (auto &value : input.inputs) {
		bind->arguments.push_back(value.IsNull() ? string() : value.ToString());
	}
	auto column = [&](const char *name, const LogicalType &type) {
		names.push_back(Identifier(name));
		types.push_back(type);
	};
	if (info.exposures) {
		column("source", LogicalType::VARCHAR); // the physical object or schema read
		column("catalog", LogicalType::VARCHAR);
		column("object", LogicalType::VARCHAR); // the virtual object reading it (NULL: a catalog grant)
		column("kind", LogicalType::VARCHAR);   // relation | view | schema_alias | function | grant
		column("role", LogicalType::VARCHAR);
		column("decided_by", LogicalType::VARCHAR);
		column("caps", LogicalType::LIST(LogicalType::VARCHAR));
	} else {
		column("catalog", LogicalType::VARCHAR);
		column("object", LogicalType::VARCHAR);
		column("kind", LogicalType::VARCHAR); // relation | view | schema_alias
		column("decided_by", LogicalType::VARCHAR);
		column("caps", LogicalType::LIST(LogicalType::VARCHAR));
		column("main", LogicalType::BOOLEAN);
		column("rls", LogicalType::VARCHAR);
		column("columns", LogicalType::LIST(LogicalType::VARCHAR));
		column("masks", LogicalType::LIST(LogicalType::VARCHAR));
		column("writable", LogicalType::BOOLEAN);
		column("refused", LogicalType::VARCHAR);
	}
	return std::move(bind);
}

void EffectiveRights(PolicyStore &store, const vector<string> &arguments, RightsState &state) {
	if (arguments.size() < 2 || arguments.size() > 3) {
		throw BinderException("acl_effective_rights(role, catalog[, object])");
	}
	auto &catalog = *store.catalog;
	auto role = arguments[0];
	// the catalog and the object are written as keys, as every admin function reads them - the authorizer judged
	// the same text (review: a raw part here let `'"a.b"'` name another catalog than the one judged)
	auto vcat = store.SpellCatalog(CatalogKey(arguments[1], "acl_effective_rights", "catalog"));
	string only = arguments.size() == 3 && !arguments[2].empty()
	                  ? store.SpellName(vcat, NameKey(arguments[2], "acl_effective_rights", "object"))
	                  : string();
	auto only_eq = [&](const string &column) {
		return only.empty() ? string() : " AND " + KeyEqSql(column, Lit(only));
	};
	// the objects: relations, live aliases, and - under an alias - each object this role holds a grant on (the
	// resolver applies it there) and the one asked for
	auto rows = catalog.Query(
	    "SELECT \"vname\", coalesce(\"form\", '') FROM " + catalog.Tbl("relations") + " WHERE \"vcat\" = " + Lit(vcat) +
	    only_eq("\"vname\"") + " UNION ALL SELECT \"path\", 'schema_alias' FROM " + catalog.Tbl("schemas") +
	    " WHERE \"vcat\" = " + Lit(vcat) + " AND \"phys_path\" IS NOT NULL AND \"phys_path\" <> ''" +
	    only_eq("\"path\"") + " UNION ALL SELECT oc.\"vname\", 'alias_object' FROM " + catalog.Tbl("role_object_caps") +
	    " oc WHERE oc.\"role\" = " + Lit(role) + " AND oc.\"vcat\" = " + Lit(vcat) + only_eq("oc.\"vname\"") +
	    " AND NOT EXISTS (SELECT 1 FROM " + catalog.Tbl("relations") + " r WHERE r.\"vcat\" = oc.\"vcat\" AND " +
	    KeyEqSql("r.\"vname\"", "oc.\"vname\"") + ") AND NOT EXISTS (SELECT 1 FROM " + catalog.Tbl("schemas") +
	    " s WHERE s.\"vcat\" = oc.\"vcat\" AND " + KeyEqSql("s.\"path\"", "oc.\"vname\"") + ") ORDER BY 1");
	ResultRows objects(*rows);
	vector<std::pair<string, string>> listed;
	for (idx_t i = 0; i < objects.Count(); i++) {
		listed.emplace_back(objects.GetValue(0, i).ToString(), objects.GetValue(1, i).ToString());
	}
	if (!only.empty() && listed.empty()) {
		listed.emplace_back(only, "alias_object"); // an object under an alias nobody granted by name
	}
	Principal principal;
	principal.roles = {role};
	// what the role reads, column by column: its own columns listing - the surface DESCRIBE answers it from
	map<std::pair<string, string>, vector<string>> read_columns;
	string listing_error;
	try {
		ListingScope scope;
		scope.catalogs = {NamePath::Display(vcat)};
		if (!only.empty()) {
			string parent, leaf;
			NamePath::SplitLeaf(only, parent, leaf);
			scope.tables = {leaf}; // the listing narrows by name; the schema is matched below
		}
		auto sql = catalog.MetadataListingSql(principal, "columns", string(), string(), scope);
		auto listing = catalog.Query("SELECT table_catalog, table_schema, table_name, column_name FROM (" + sql +
		                             ") ORDER BY table_schema, table_name, ordinal_position");
		ResultRows columns(*listing);
		for (idx_t i = 0; i < columns.Count(); i++) {
			auto schema = StringUtil::Lower(columns.GetValue(1, i).ToString());
			auto table = StringUtil::Lower(columns.GetValue(2, i).ToString());
			read_columns[{schema, table}].push_back(columns.GetValue(3, i).ToString());
		}
	} catch (std::exception &ex) {
		listing_error = ErrorData(ex).RawMessage();
	}
	vector<string> names;
	for (auto &object : listed) {
		names.push_back(object.first);
	}
	auto decided = catalog.GrantDecisions(role, vcat, names);
	for (idx_t o = 0; o < listed.size(); o++) {
		auto &object = listed[o];
		auto &vname = object.first;
		auto kind = object.second == "schema_alias" ? "schema_alias" : object.second == "view" ? "view" : "relation";
		auto decision = Decide(decided[o], string(kind) == "view");
		Value rls(LogicalType::VARCHAR), columns(LogicalType::LIST(LogicalType::VARCHAR)),
		    masks(LogicalType::LIST(LogicalType::VARCHAR)), writable(false), refused(LogicalType::VARCHAR);
		if (string(kind) != "schema_alias" && decision.level != "none") {
			TablePolicy policy;
			bool resolved = false;
			try {
				// spec 145: the role's own policy - under a capability it holds, never a read it may not make
				resolved = store.ResolveTableOwnPolicy(principal, vcat + "." + vname, policy);
			} catch (std::exception &ex) {
				refused = Value(ErrorData(ex).RawMessage()); // every read of it refuses with this
			}
			if (resolved) {
				// a view's grant predicates are folded into its query (ApplyGrantPolicy), a relation's into rls
				vector<string> predicates;
				for (auto &predicate : {decision.row.catalog_rls, decision.row.object_rls}) {
					auto trimmed = predicate;
					StringUtil::Trim(trimmed);
					if (!trimmed.empty()) {
						predicates.push_back("(" + trimmed + ")");
					}
				}
				rls = Nullable(policy.query.empty() || !policy.rls.empty() ? policy.rls
				                                                           : StringUtil::Join(predicates, " AND "));
				bool writes = false;
				for (auto &cap : decision.caps) {
					writes = writes || IsWriteCap(cap);
				}
				writable = Value::BOOLEAN(policy.writable && writes && !policy.exposes_nothing); // spec 156
				string schema, leaf;
				NamePath::SplitLeaf(vname, schema, leaf);
				auto key =
				    std::make_pair(StringUtil::Lower(schema.empty() ? string("main") : NamePath::Display(schema)),
				                   StringUtil::Lower(leaf));
				auto found = read_columns.find(key);
				if (policy.exposes_nothing) {
					refused = Value("the grants leave no column of it - every read and write refuses (spec 156)");
					columns = TextList({});
					masks = TextList({});
				} else if (!listing_error.empty()) {
					refused = Value("the columns listing failed: " + listing_error);
				} else if (found == read_columns.end()) {
					columns = TextList({}); // the role reads none of its columns - a read of it fails
					masks = TextList({});
				} else {
					columns = TextList(found->second);
					// the masks the role's grants state, on the columns it reads
					vector<string> stated;
					acl_detail::GrantMasks mask_items;
					try {
						mask_items = ReadMasks(decision.row.object_masks);
					} catch (std::exception &) {
						mask_items.clear(); // a MASK that does not read refuses the read: `refusal` says it
					}
					for (auto &mask : mask_items) {
						for (auto &name : found->second) {
							if (StringUtil::CIEquals(mask.first, name)) {
								stated.push_back(KeywordHelper::WriteOptionallyQuoted(mask.first, '"', true) + " AS " +
								                 mask.second);
							}
						}
					}
					masks = TextList(stated);
				}
			}
		}
		state.rows.push_back({Value(NamePath::Display(vcat)), Value(NamePath::Display(vname)), Value(kind),
		                      Value(decision.level), TextList(decision.caps), Value::BOOLEAN(decision.main), rls,
		                      columns, masks, writable, refused});
	}
}

//! how the node reads a short name: the default database, and each database's default schema (a postgres catalog's is
//! `public`) - `t` is `<default db>.<its schema>.t`, `x.t` is `x.<x's schema>.t` when x is a database, else
//! `<default db>.x.t`
struct SourceNames {
	explicit SourceNames(acl_detail::CatalogBackend &catalog) {
		Connection con(*catalog.Db());
		con.context->RunFunctionInTransaction([&]() {
			auto &manager = DatabaseManager::Get(*con.context);
			default_db = DatabaseManager::TryGetDefaultDatabase(*con.context).GetIdentifierName();
			for (auto &db : manager.GetDatabases(*con.context)) {
				string schema = "main";
				try {
					auto stated = db->GetCatalog().GetDefaultSchema();
					if (stated) {
						schema = stated->GetIdentifierName();
					}
				} catch (std::exception &) {
				}
				default_schema[db->GetName().GetIdentifierName()] = schema;
			}
		});
	}

	vector<string> Normalize(vector<string> parts) const {
		auto schema_of = [&](const string &db) {
			auto found = default_schema.find(db);
			return found == default_schema.end() ? string("main") : found->second;
		};
		if (parts.size() == 1) {
			parts.insert(parts.begin(), {default_db, schema_of(default_db)});
		} else if (parts.size() == 2) {
			if (default_schema.count(parts[0])) {
				parts.insert(parts.begin() + 1, schema_of(parts[0]));
			} else {
				parts.insert(parts.begin(), default_db);
			}
		}
		return parts;
	}

	string default_db;
	case_insensitive_map_t<string> default_schema;
};

void Exposures(PolicyStore &store, const vector<string> &arguments, RightsState &state) {
	if (arguments.empty() || arguments.size() > 3 || arguments[0].empty()) {
		throw BinderException("acl_exposures(source[, schema[, object]])");
	}
	auto &catalog = *store.catalog;
	// positional: an empty schema with an object asks for that object in any schema
	vector<string> asked(arguments.begin(), arguments.end());
	while (!asked.empty() && asked.back().empty()) {
		asked.pop_back();
	}
	vector<string> leading;
	for (auto &part : asked) {
		if (part.empty()) {
			break;
		}
		leading.push_back(part);
	}
	auto prefix = NamePath(leading).ToKey();
	SourceNames names(catalog);
	auto normalize = [&](vector<string> parts) {
		return names.Normalize(std::move(parts));
	};
	// a physical name within what is asked (or what is asked within a stored schema)
	auto within_parts = [&](const vector<string> &parts) {
		auto n = std::min(parts.size(), asked.size());
		for (idx_t i = 0; i < n; i++) {
			if (!asked[i].empty() && !StringUtil::CIEquals(parts[i], asked[i])) {
				return false;
			}
		}
		return n > 0;
	};
	auto key_parts = [&](const string &key, vector<string> &parts) {
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(key, path, error)) {
			return false;
		}
		parts = path.Parts();
		return true;
	};
	// the tables a body names that lie within what is asked; a body that does not parse is judged by its text -
	// the database named anywhere in it - and shown under what was asked
	auto body_reads = [&](const string &body, bool expression) {
		vector<string> sources;
		vector<vector<string>> tables;
		try {
			BodyTables(body, expression, tables);
		} catch (std::exception &) {
			if (SqlNamesSource(body, asked[0])) {
				sources.push_back(prefix);
			}
			return sources;
		}
		for (auto &table : tables) {
			auto parts = normalize(table);
			if (within_parts(parts)) {
				auto key = NamePath(parts).ToKey();
				if (std::find(sources.begin(), sources.end(), key) == sources.end()) {
					sources.push_back(key);
				}
			}
		}
		return sources;
	};
	struct Reader {
		string source, vcat, vname, kind;
		string role;          // a grant's body: that role only
		string decided_vname; // the name the resolver decides on (an object inside an alias)
	};
	vector<Reader> readers;
	auto add_bodies = [&](const vector<string> &sources, const Reader &base) {
		for (auto &source : sources) {
			auto reader = base;
			reader.source = source;
			readers.push_back(reader);
		}
	};
	auto text = [](const Value &value) {
		return value.IsNull() ? string() : value.ToString();
	};
	auto relations = catalog.Query("SELECT \"vcat\", \"vname\", \"phys\", coalesce(\"form\", ''), \"view_sql\", "
	                               "\"rls\" FROM " +
	                               catalog.Tbl("relations"));
	ResultRows relation_rows(*relations);
	for (idx_t i = 0; i < relation_rows.Count(); i++) {
		Reader base;
		base.vcat = relation_rows.GetValue(0, i).ToString();
		base.vname = relation_rows.GetValue(1, i).ToString();
		auto phys = text(relation_rows.GetValue(2, i));
		auto view_sql = text(relation_rows.GetValue(4, i));
		vector<string> parts;
		base.kind = view_sql.empty() ? "relation" : "view";
		if (!phys.empty() && key_parts(phys, parts) && within_parts(normalize(parts))) {
			add_bodies({NamePath(normalize(parts)).ToKey()}, base);
		}
		if (!view_sql.empty()) {
			add_bodies(body_reads(view_sql, false), base);
		}
		add_bodies(body_reads(text(relation_rows.GetValue(5, i)), true), base); // the relation's own RLS
	}
	auto columns = catalog.Query("SELECT \"vcat\", \"vname\", \"expr\" FROM " + catalog.Tbl("relation_columns") +
	                             // spec 158 stage 2: a star (no name) reads no table of its own
	                             " WHERE \"expr\" IS NOT NULL AND trim(\"expr\") <> '' AND \"name\" IS NOT NULL");
	ResultRows column_rows(*columns);
	for (idx_t i = 0; i < column_rows.Count(); i++) {
		Reader base;
		base.vcat = column_rows.GetValue(0, i).ToString();
		base.vname = column_rows.GetValue(1, i).ToString();
		base.kind = "relation"; // a computed column
		add_bodies(body_reads(column_rows.GetValue(2, i).ToString(), true), base);
	}
	auto schemas = catalog.Query("SELECT \"vcat\", \"path\", \"phys_path\" FROM " + catalog.Tbl("schemas") +
	                             " WHERE \"phys_path\" IS NOT NULL AND \"phys_path\" <> ''");
	ResultRows schema_rows(*schemas);
	for (idx_t i = 0; i < schema_rows.Count(); i++) {
		auto phys_path = schema_rows.GetValue(2, i).ToString();
		vector<string> parts;
		if (!key_parts(phys_path, parts) || !within_parts(parts)) {
			continue;
		}
		bool wildcard_above = false; // `phys, NULL, t` over an alias of phys.raw: whether raw holds t is the source's
		for (idx_t p = 0; p < parts.size() && p < asked.size(); p++) {
			wildcard_above = wildcard_above || asked[p].empty();
		}
		if (wildcard_above && asked.size() > parts.size()) {
			continue;
		}
		Reader reader;
		reader.source = phys_path;
		reader.vcat = schema_rows.GetValue(0, i).ToString();
		reader.vname = schema_rows.GetValue(1, i).ToString();
		reader.kind = "schema_alias";
		// asked inside the alias: the object the resolver decides on is the alias path + the rest (an object
		// grant there applies to it)
		if (asked.size() > parts.size()) {
			auto inner = reader.vname;
			bool named = true;
			for (idx_t p = parts.size(); p < asked.size(); p++) {
				named = named && !asked[p].empty();
				inner = NamePath::ChildKey(inner, asked[p]);
			}
			if (named) {
				reader.decided_vname = inner;
				reader.source = NamePath(asked).ToKey();
			}
		}
		readers.push_back(reader);
	}
	auto functions = catalog.Query("SELECT \"vcat\", \"vname\", \"target\", \"template\", \"kind\" FROM " +
	                               catalog.Tbl("functions"));
	ResultRows function_rows(*functions);
	for (idx_t i = 0; i < function_rows.Count(); i++) {
		Reader base;
		base.vcat = function_rows.GetValue(0, i).ToString();
		base.vname = function_rows.GetValue(1, i).ToString();
		base.kind = "function";
		auto target = text(function_rows.GetValue(2, i));
		vector<string> parts;
		if (!target.empty() && key_parts(target, parts) && within_parts(normalize(parts))) {
			add_bodies({NamePath(normalize(parts)).ToKey()}, base); // an alias of a physical function
		}
		auto body = text(function_rows.GetValue(3, i));
		if (!body.empty()) {
			add_bodies(body_reads(body, function_rows.GetValue(4, i).ToString() == "scalar"), base);
		}
	}
	// a grant's own bodies (its RLS, its masks): they read for that role, on the catalog or on one object
	for (auto object_level : {false, true}) {
		auto grants = catalog.Query(string("SELECT \"role\", \"vcat\", ") + (object_level ? "\"vname\"" : "NULL") +
		                            ", \"rls\", " + (object_level ? "\"masks\"" : "NULL") + " FROM " +
		                            catalog.Tbl(object_level ? "role_object_caps" : "role_catalogs"));
		ResultRows grant_rows(*grants);
		for (idx_t i = 0; i < grant_rows.Count(); i++) {
			Reader base;
			base.role = grant_rows.GetValue(0, i).ToString();
			base.vcat = grant_rows.GetValue(1, i).ToString();
			base.vname = text(grant_rows.GetValue(2, i));
			base.kind = "grant";
			auto sources = body_reads(text(grant_rows.GetValue(3, i)), true);
			for (auto &expression : ColumnExpressions(text(grant_rows.GetValue(4, i)))) {
				for (auto &source : body_reads(expression, true)) {
					if (std::find(sources.begin(), sources.end(), source) == sources.end()) {
						sources.push_back(source);
					}
				}
			}
			add_bodies(sources, base);
		}
	}
	// the decisions, asked once per (catalog, role) for every name its readers need - a query per row was the cost
	map<string, vector<string>> catalog_roles;
	auto roles_of = [&](const Reader &reader) -> vector<string> {
		if (!reader.role.empty()) {
			return {reader.role};
		}
		auto found = catalog_roles.find(reader.vcat);
		if (found == catalog_roles.end()) {
			auto rows = catalog.Query("SELECT DISTINCT \"role\" FROM " + catalog.Tbl("role_catalogs") +
			                          " WHERE \"vcat\" = " + Lit(reader.vcat) + " ORDER BY 1");
			ResultRows role_rows(*rows);
			vector<string> roles;
			for (idx_t r = 0; r < role_rows.Count(); r++) {
				roles.push_back(role_rows.GetValue(0, r).ToString());
			}
			found = catalog_roles.emplace(reader.vcat, std::move(roles)).first;
		}
		return found->second;
	};
	auto decided_of = [](const Reader &reader) {
		return reader.decided_vname.empty() ? reader.vname : reader.decided_vname;
	};
	struct Asked {
		vector<string> names;
		map<string, idx_t> index;
		vector<acl_detail::CatalogBackend::GrantDecisionRow> rows;
	};
	map<std::pair<string, string>, Asked> asked_for;
	for (auto &reader : readers) {
		for (auto &role : roles_of(reader)) {
			auto &entry = asked_for[{reader.vcat, role}];
			auto name = decided_of(reader);
			if (entry.index.emplace(name, entry.names.size()).second) {
				entry.names.push_back(name);
			}
		}
	}
	for (auto &entry : asked_for) {
		entry.second.rows = catalog.GrantDecisions(entry.first.second, entry.first.first, entry.second.names);
	}
	for (auto &reader : readers) {
		auto decided = decided_of(reader);
		for (auto &role : roles_of(reader)) {
			auto &entry = asked_for[{reader.vcat, role}];
			auto decision = Decide(entry.rows[entry.index[decided]], reader.kind == "view");
			// a catalog grant's body reads wherever that grant reaches: its own caps, as stated
			auto level = reader.kind == "grant" && reader.vname.empty() ? string("catalog") : decision.level;
			state.rows.push_back(
			    {Value(reader.source), Value(NamePath::Display(reader.vcat)),
			     reader.vname.empty() ? Value(LogicalType::VARCHAR) : Value(NamePath::Display(decided)),
			     Value(reader.kind), Value(role), Value(level), TextList(decision.caps)});
		}
	}
}

//! specs 231, 232: what reads a source in the policy - an object by the name the resolver decides on, or (`role` set) a
//! grant's own RLS and masks, on an object or ('') on its catalog - and which of the asked sources it reads
struct SourceReader {
	string role, vcat, vname;
	bool view = false;
	vector<bool> reads;
};

//! Every reader of one of `sources` in `vcats`, by acl_exposures' rule: a relation's physical name, a live alias, a
//! body that names it (judged by its text when it does not parse). `only` ('' = all) - one object, or the alias it is
//! under; `roles` (null = every role's) - whose grants' bodies
void EachSourceReader(acl_detail::CatalogBackend &catalog, const vector<string> &sources, const vector<string> &vcats,
                      const string &only, optional_ptr<const vector<string>> roles,
                      const std::function<void(const SourceReader &)> &found) {
	auto lits = [](const vector<string> &items) {
		vector<string> out;
		for (auto &item : items) {
			out.push_back(Lit(item));
		}
		return StringUtil::Join(out, ", ");
	};
	if (sources.empty() || vcats.empty() || (roles && roles->empty())) {
		return;
	}
	auto of_catalogs = " WHERE \"vcat\" IN (" + lits(vcats) + ")";
	auto of_object = of_catalogs + (only.empty() ? string() : " AND " + KeyEqSql("\"vname\"", Lit(only)));
	SourceNames names(catalog);
	for (auto &source : sources) {
		// spec 232: a source not attached now (a lazy one) is a database all the same - `lazy.t` is its table, not the
		// default database's
		names.default_schema.emplace(source, "main");
	}
	auto text = [](const Value &value) {
		return value.IsNull() ? string() : value.ToString();
	};
	SourceReader reader;
	auto start = [&](const string &role, const string &vcat, const string &vname) {
		reader.role = role;
		reader.vcat = vcat;
		reader.vname = vname;
		reader.view = false;
		reader.reads.assign(sources.size(), false);
	};
	auto finish = [&]() {
		if (std::find(reader.reads.begin(), reader.reads.end(), true) != reader.reads.end()) {
			found(reader);
		}
	};
	auto mark = [&](const vector<string> &parts) {
		for (idx_t s = 0; s < sources.size(); s++) {
			reader.reads[s] = reader.reads[s] || (!parts.empty() && StringUtil::CIEquals(parts[0], sources[s]));
		}
	};
	auto mark_key = [&](const string &key, bool normalize) {
		NamePath path;
		string error;
		if (!key.empty() && NamePath::TryFromKey(key, path, error)) {
			mark(normalize ? names.Normalize(path.Parts()) : path.Parts());
		}
	};
	auto mark_body = [&](const string &body, bool expression) {
		if (body.empty()) {
			return;
		}
		vector<vector<string>> tables;
		try {
			BodyTables(body, expression, tables);
		} catch (std::exception &) {
			for (idx_t s = 0; s < sources.size(); s++) {
				reader.reads[s] = reader.reads[s] || SqlNamesSource(body, sources[s]);
			}
			return;
		}
		for (auto &table : tables) {
			mark(names.Normalize(table));
		}
	};
	auto relations = catalog.Query("SELECT \"vcat\", \"vname\", \"phys\", \"view_sql\", \"rls\" FROM " +
	                               catalog.Tbl("relations") + of_object);
	ResultRows relation_rows(*relations);
	for (idx_t i = 0; i < relation_rows.Count(); i++) {
		start(string(), relation_rows.GetValue(0, i).ToString(), relation_rows.GetValue(1, i).ToString());
		auto view_sql = text(relation_rows.GetValue(3, i));
		reader.view = !view_sql.empty();
		mark_key(text(relation_rows.GetValue(2, i)), true);
		mark_body(view_sql, false);
		mark_body(text(relation_rows.GetValue(4, i)), true);
		finish();
	}
	auto columns =
	    catalog.Query("SELECT \"vcat\", \"vname\", \"expr\" FROM " + catalog.Tbl("relation_columns") + of_object +
	                  " AND \"expr\" IS NOT NULL AND trim(\"expr\") <> '' AND \"name\" IS NOT NULL");
	ResultRows column_rows(*columns);
	for (idx_t i = 0; i < column_rows.Count(); i++) {
		start(string(), column_rows.GetValue(0, i).ToString(), column_rows.GetValue(1, i).ToString());
		mark_body(column_rows.GetValue(2, i).ToString(), true);
		finish();
	}
	auto schemas =
	    catalog.Query("SELECT \"vcat\", \"path\", \"phys_path\" FROM " + catalog.Tbl("schemas") + of_catalogs +
	                  (only.empty() ? string() : " AND " + KeyPrefixSql(Lit(only), "\"path\"")) +
	                  " AND \"phys_path\" IS NOT NULL AND \"phys_path\" <> ''");
	ResultRows schema_rows(*schemas);
	for (idx_t i = 0; i < schema_rows.Count(); i++) {
		start(string(), schema_rows.GetValue(0, i).ToString(), schema_rows.GetValue(1, i).ToString());
		mark_key(schema_rows.GetValue(2, i).ToString(), false);
		finish();
	}
	auto functions = catalog.Query("SELECT \"vcat\", \"vname\", \"target\", \"template\", \"kind\" FROM " +
	                               catalog.Tbl("functions") + of_object);
	ResultRows function_rows(*functions);
	for (idx_t i = 0; i < function_rows.Count(); i++) {
		start(string(), function_rows.GetValue(0, i).ToString(), function_rows.GetValue(1, i).ToString());
		mark_key(text(function_rows.GetValue(2, i)), true);
		mark_body(text(function_rows.GetValue(3, i)), text(function_rows.GetValue(4, i)) == "scalar");
		finish();
	}
	auto of_roles = roles ? " AND \"role\" IN (" + lits(*roles) + ")" : string();
	for (auto object_level : {false, true}) {
		if (!object_level && !only.empty()) {
			continue;
		}
		auto grants = catalog.Query(string("SELECT \"role\", \"vcat\", ") + (object_level ? "\"vname\"" : "NULL") +
		                            ", \"rls\", " + (object_level ? "\"masks\"" : "NULL") + " FROM " +
		                            catalog.Tbl(object_level ? "role_object_caps" : "role_catalogs") +
		                            (object_level ? of_object : of_catalogs) + of_roles);
		ResultRows grant_rows(*grants);
		for (idx_t i = 0; i < grant_rows.Count(); i++) {
			start(grant_rows.GetValue(0, i).ToString(), grant_rows.GetValue(1, i).ToString(),
			      text(grant_rows.GetValue(2, i)));
			mark_body(text(grant_rows.GetValue(3, i)), true);
			for (auto &expression : ColumnExpressions(text(grant_rows.GetValue(4, i)))) {
				mark_body(expression, true);
			}
			finish();
		}
	}
}

//! spec 232: which of a list of names a role is allowed, without asking each name. A decision reads a role's own rows
//! only: the object's, the deepest schema's, the catalog's (GrantDecisions). So the names one own schema grant covers
//! (or none does) and no own object grant names are decided alike - one of them is asked; and what those three rows say
//! is asked once, whichever role says it
class ReachDecider {
public:
	//! names that read a source, by their folded key
	using Names = std::map<string, string>;

	ReachDecider(acl_detail::CatalogBackend &catalog_p, string vcat_p, const vector<string> &roles)
	    : catalog(catalog_p), vcat(std::move(vcat_p)) {
		vector<string> items;
		for (auto &role : roles) {
			items.push_back(Lit(role));
		}
		auto of_roles = " WHERE \"vcat\" = " + Lit(vcat) + " AND \"role\" IN (" + StringUtil::Join(items, ", ") + ")";
		auto each = [&](const string &columns, const char *table,
		                const std::function<void(Own &, const string &, const string &)> &row) {
			auto result = catalog.Query("SELECT \"role\", " + columns + " FROM " + catalog.Tbl(table) + of_roles);
			ResultRows rows(*result);
			for (idx_t r = 0; r < rows.Count(); r++) {
				auto text = [&](idx_t column) {
					auto value = rows.GetValue(column, r);
					return value.IsNull() ? string() : value.ToString();
				};
				row(own[text(0)], text(1), text(2));
			}
		};
		each("\"caps\", NULL", "role_catalogs",
		     [](Own &role, const string &caps, const string &) { role.catalog_caps = caps; });
		each("\"schema_path\", \"caps\"", "role_schemas",
		     [](Own &role, const string &path, const string &caps) { role.schemas[KeyFold(path)] = caps; });
		each("\"vname\", \"caps\"", "role_object_caps",
		     [](Own &role, const string &vname, const string &caps) { role.objects[KeyFold(vname)] = caps; });
	}

	//! the first of `names` the role holds a capability on; false: none
	bool Reaches(const string &role, const Names &names, bool view, string &reached) {
		auto &rows = own[role];
		for (auto &object : rows.objects) {
			auto named = names.find(object.first);
			if (named != names.end() && Allowed(role, rows, *named, view)) {
				reached = named->second;
				return true;
			}
		}
		if (OneOf(role, rows, names, view, string(), reached)) {
			return true;
		}
		for (auto &schema : rows.schemas) {
			if (OneOf(role, rows, names, view, schema.first, reached)) {
				return true;
			}
		}
		return false;
	}

	bool Allowed(const string &role, const string &vname) {
		return Allowed(role, own[role], {KeyFold(vname), vname}, false);
	}

private:
	//! a role's own rows in the catalog, by folded key
	struct Own {
		string catalog_caps;
		map<string, string> schemas, objects;
	};

	static bool Under(const string &name, const string &path) {
		return StringUtil::StartsWith(name, path) && (name.size() == path.size() || name[path.size()] == '.');
	}

	//! the deepest own schema grant over the name, '' = none
	static string DeepestSchema(const Own &rows, const string &name) {
		string deepest;
		for (auto &schema : rows.schemas) {
			if (schema.first.size() > deepest.size() && Under(name, schema.first)) {
				deepest = schema.first;
			}
		}
		return deepest;
	}

	//! one of the names whose deepest own schema grant is `path` and that no own object grant names - all are decided
	//! alike
	bool OneOf(const string &role, const Own &rows, const Names &names, bool view, const string &path,
	           string &reached) {
		for (auto at = path.empty() ? names.begin() : names.lower_bound(path); at != names.end();) {
			if (!path.empty() && !Under(at->first, path)) {
				if (at->first > path + ".") {
					return false; // past its names
				}
				at = names.lower_bound(path + "."); // `a-b` sorts between `a` and `a.x`
				continue;
			}
			if (rows.objects.count(at->first)) {
				++at;
				continue;
			}
			auto deepest = DeepestSchema(rows, at->first);
			if (deepest != path) {
				// another grant's names: past them at once ('/' follows '.')
				at = at->first == deepest ? std::next(at) : names.lower_bound(deepest + "/");
				continue;
			}
			if (Allowed(role, rows, *at, view)) {
				reached = at->second;
				return true;
			}
			return false;
		}
		return false;
	}

	bool Allowed(const string &role, const Own &rows, const std::pair<const string, string> &name, bool view) {
		auto deepest = DeepestSchema(rows, name.first);
		auto object = rows.objects.find(name.first);
		auto says = [](bool stated, const string &caps) {
			return stated ? "=" + caps : string();
		};
		auto key = says(object != rows.objects.end(), object != rows.objects.end() ? object->second : string()) +
		           "\x1f" + says(!deepest.empty(), deepest.empty() ? string() : rows.schemas.at(deepest)) + "\x1f" +
		           rows.catalog_caps + "\x1f" + (view ? "v" : "");
		auto known = decided.find(key);
		if (known != decided.end()) {
			return known->second;
		}
		// the resolver's own decision
		auto row = catalog.GrantDecisions(role, vcat, {name.second});
		return decided[key] = !Decide(row[0], view).caps.empty();
	}

	acl_detail::CatalogBackend &catalog;
	string vcat;
	std::unordered_map<string, Own> own;
	std::unordered_map<string, bool> decided;
};

//! spec 231: which of `sources` (attached databases) at least one of `roles` reaches - a capability held on what reads
//! it - asked only as far as the answer needs: the catalogs these roles hold, and per source no further than the first
//! object a role gets. Each with what proves it - the role, its catalog and the object ('' the catalog's own grant):
//! while those stand, so does the answer
struct ReachedSource {
	string source, role, vcat, vname;
};

vector<ReachedSource> ReachedSources(PolicyStore &store, const vector<string> &roles, const vector<string> &sources) {
	auto &catalog = *store.catalog;
	if (roles.empty() || sources.empty()) {
		return {};
	}
	vector<string> role_items;
	for (auto &role : roles) {
		role_items.push_back(Lit(role));
	}
	map<string, vector<string>> holders; // catalog -> the asked roles granted it
	auto held = catalog.Query("SELECT DISTINCT \"vcat\", \"role\" FROM " + catalog.Tbl("role_catalogs") +
	                          " WHERE \"role\" IN (" + StringUtil::Join(role_items, ", ") + ") ORDER BY 1, 2");
	ResultRows held_rows(*held);
	for (idx_t i = 0; i < held_rows.Count(); i++) {
		holders[held_rows.GetValue(0, i).ToString()].push_back(held_rows.GetValue(1, i).ToString());
	}
	// what reads each source, by catalog: the name the resolver decides on, and whether it is a view
	struct Readers {
		ReachDecider::Names objects, views;
		vector<std::pair<string, string>> grants; // a grant's own body: its role, its object ('' the catalog's)
	};
	map<string, vector<Readers>> by_catalog; // catalog -> per source, in `sources`' order
	vector<string> vcats;
	for (auto &entry : holders) {
		by_catalog[entry.first].resize(sources.size());
		vcats.push_back(entry.first);
	}
	EachSourceReader(catalog, sources, vcats, string(), &roles, [&](const SourceReader &reader) {
		auto &per_source = by_catalog[reader.vcat];
		for (idx_t s = 0; s < sources.size(); s++) {
			if (reader.reads[s] && reader.role.empty()) {
				(reader.view ? per_source[s].views : per_source[s].objects)
				    .emplace(KeyFold(reader.vname), reader.vname);
			} else if (reader.reads[s]) {
				per_source[s].grants.emplace_back(reader.role, reader.vname);
			}
		}
	});
	vector<ReachedSource> proofs(sources.size()); // no role: not reached
	for (auto &entry : by_catalog) {
		bool open = false;
		for (idx_t s = 0; s < sources.size(); s++) {
			auto &readers = entry.second[s];
			open = open || (proofs[s].role.empty() &&
			                !(readers.grants.empty() && readers.objects.empty() && readers.views.empty()));
		}
		if (!open) {
			continue; // nothing here reads a source not reached yet
		}
		ReachDecider decider(catalog, entry.first, holders[entry.first]);
		for (idx_t s = 0; s < sources.size(); s++) {
			auto &readers = entry.second[s];
			for (auto &grant : readers.grants) {
				if (proofs[s].role.empty() && decider.Allowed(grant.first, grant.second)) {
					proofs[s] = {sources[s], grant.first, entry.first, grant.second};
				}
			}
			for (auto &role : holders[entry.first]) {
				string reached;
				if (!proofs[s].role.empty()) {
					break;
				}
				if (decider.Reaches(role, readers.objects, false, reached) ||
				    decider.Reaches(role, readers.views, true, reached)) {
					proofs[s] = {sources[s], role, entry.first, reached};
				}
			}
		}
	}
	vector<ReachedSource> out;
	for (auto &proof : proofs) {
		if (!proof.role.empty()) {
			out.push_back(std::move(proof));
		}
	}
	return out;
}

struct ReachBind : TableFunctionData {
	shared_ptr<PolicyStore> store;
	vector<string> roles;
	vector<string> sources;
};

unique_ptr<FunctionData> ReachBindFn(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                     vector<Identifier> &names) {
	auto bind = make_uniq<ReachBind>();
	bind->store = input.info->Cast<RightsInfo>().store;
	auto list = [&](idx_t index, vector<string> &into) {
		if (input.inputs[index].IsNull()) {
			return;
		}
		for (auto &item : ListValue::GetChildren(input.inputs[index])) {
			if (!item.IsNull()) {
				into.push_back(item.ToString());
			}
		}
	};
	list(0, bind->roles);
	list(1, bind->sources);
	for (auto name : {"source", "role", "catalog", "object"}) {
		names.push_back(Identifier(name));
		types.push_back(LogicalType::VARCHAR);
	}
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> ReachInit(ClientContext &, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<ReachBind>();
	if (!bind.store->catalog || bind.store->catalog->FunctionMode()) {
		throw BinderException("acl: acl_reached_sources needs a policy catalog (acl_use_db)");
	}
	auto state = make_uniq<RightsState>();
	for (auto &reached : ReachedSources(*bind.store, bind.roles, bind.sources)) {
		state->rows.push_back(
		    {Value(reached.source), Value(reached.role), Value(NamePath::Display(reached.vcat)),
		     reached.vname.empty() ? Value(LogicalType::VARCHAR) : Value(NamePath::Display(reached.vname))});
	}
	return std::move(state);
}

unique_ptr<GlobalTableFunctionState> RightsInit(ClientContext &, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<RightsBind>();
	auto state = make_uniq<RightsState>();
	if (!bind.store->catalog || bind.store->catalog->FunctionMode()) {
		throw BinderException("acl: %s needs a policy catalog (acl_use_db)",
		                      bind.exposures ? "acl_exposures" : "acl_effective_rights");
	}
	if (bind.exposures) {
		Exposures(*bind.store, bind.arguments, *state);
	} else {
		EffectiveRights(*bind.store, bind.arguments, *state);
	}
	return std::move(state);
}

void RightsScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<RightsState>();
	idx_t count = 0;
	while (state.next < state.rows.size() && count < STANDARD_VECTOR_SIZE) {
		auto &row = state.rows[state.next++];
		for (idx_t c = 0; c < row.size(); c++) {
			output.data[c].SetValue(count, row[c]);
		}
		count++;
	}
	output.SetChildCardinality(count);
}

//===--------------------------------------------------------------------===//
// spec 122: acl_check_grant(role, vcat, object, rls, columns[, caps[, masks]]) - what writing the grant would say
//===--------------------------------------------------------------------===//

struct CheckGrantInfo : TableFunctionInfo {
	explicit CheckGrantInfo(shared_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	shared_ptr<PolicyStore> store;
};

struct CheckGrantBind : TableFunctionData {
	shared_ptr<PolicyStore> store;
	vector<Value> arguments;
};

unique_ptr<FunctionData> CheckGrantBindFn(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                          vector<Identifier> &names) {
	auto bind = make_uniq<CheckGrantBind>();
	bind->store = input.info->Cast<CheckGrantInfo>().store;
	bind->arguments = input.inputs;
	for (auto name : {"item", "name", "type", "status", "message"}) {
		names.push_back(Identifier(name));
		types.push_back(LogicalType::VARCHAR);
	}
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> CheckGrantInit(ClientContext &, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<CheckGrantBind>();
	auto state = make_uniq<RightsState>();
	auto &store = *bind.store;
	if (!store.catalog || store.catalog->FunctionMode()) {
		throw BinderException("acl: acl_check_grant needs a policy catalog (acl_use_db)");
	}
	WakeLazySources(store); // spec 177: the grant's probes read its object's source
	auto text = [&](idx_t index) {
		return index < bind.arguments.size() && !bind.arguments[index].IsNull() ? bind.arguments[index].ToString()
		                                                                        : string();
	};
	auto role = text(0);
	if (role.empty()) {
		throw BinderException("acl_check_grant: a grant is to a role");
	}
	// names as the write takes them: the stored spelling (spec 116)
	auto vcat = store.SpellCatalog(text(1));
	auto vname = text(2).empty() ? string() : store.SpellName(vcat, text(2));
	// spec 170: '' states no caps, as a grant written without CAPS (the platform form passes it for an omitted one)
	auto caps_text = text(5);
	StringUtil::Trim(caps_text);
	auto has_caps = !caps_text.empty();
	auto value = [](const string &text) {
		return text.empty() ? Value(LogicalType::VARCHAR) : Value(text);
	};
	for (auto &row : store.CatalogCheckGrant(role, vcat, vname, text(3), text(4), text(5), has_caps, text(6))) {
		state->rows.push_back(
		    {Value(row.item), value(row.name), value(row.type), Value(row.status), value(row.message)});
	}
	return std::move(state);
}

} // namespace

vector<string> SourcesRead(PolicyStore &store, const string &vcat, const string &vname, const vector<string> &sources) {
	vector<bool> read(sources.size(), false);
	EachSourceReader(*store.catalog, sources, {vcat}, vname, nullptr, [&](const SourceReader &reader) {
		for (idx_t s = 0; s < sources.size(); s++) {
			read[s] = read[s] || reader.reads[s];
		}
	});
	vector<string> out;
	for (idx_t s = 0; s < sources.size(); s++) {
		if (read[s]) {
			out.push_back(sources[s]);
		}
	}
	return out;
}

void BodyReferences(const string &body, bool expression, vector<vector<string>> &references) {
	auto baked = BakeTemplateForProbe(body, ParserOptions::Builtin(), expression, {});
	Parser parser(ParserOptions::Builtin());
	ScopedReferences walk {references};
	if (expression) {
		for (auto &expr : parser.ParseExpressionList(baked)) {
			RequireExpressionDepth(*expr, ParserOptions::Builtin());
			walk.Expr(*expr, case_insensitive_set_t());
		}
		return;
	}
	parser.ParseQuery(baked);
	for (auto &statement : parser.statements) {
		RequireStatementDepth(*statement, ParserOptions::Builtin());
		if (statement->type == StatementType::SELECT_STATEMENT) {
			walk.Node(*statement->Cast<SelectStatement>().node, case_insensitive_set_t());
		} else {
			throw BinderException("acl admin: a stored body is a SELECT, not a %s",
			                      StatementTypeToString(statement->type));
		}
	}
}

void StatementDatabases(SQLStatement &statement, case_insensitive_set_t &databases) {
	vector<vector<string>> references;
	ScopedReferences walk {references};
	auto catalog_of = [&](const QualifiedName &name) {
		auto catalog = name.Catalog().GetIdentifierName();
		if (!catalog.empty()) {
			databases.insert(catalog);
		}
	};
	switch (statement.type) {
	case StatementType::SELECT_STATEMENT:
		walk.Node(*statement.Cast<SelectStatement>().node, case_insensitive_set_t());
		break;
	case StatementType::INSERT_STATEMENT: {
		// the target is the node's name - its table_ref is set only for ON CONFLICT / OR REPLACE | IGNORE
		auto &node = *statement.Cast<InsertStatement>().node;
		catalog_of(node.qualified_name);
		walk.Node(node, case_insensitive_set_t());
		break;
	}
	case StatementType::UPDATE_STATEMENT:
		walk.Node(*statement.Cast<UpdateStatement>().node, case_insensitive_set_t());
		break;
	case StatementType::DELETE_STATEMENT:
		walk.Node(*statement.Cast<DeleteStatement>().node, case_insensitive_set_t());
		break;
	case StatementType::MERGE_INTO_STATEMENT:
		walk.Node(*statement.Cast<MergeIntoStatement>().node, case_insensitive_set_t());
		break;
	case StatementType::CREATE_STATEMENT: {
		auto &info = *statement.Cast<CreateStatement>().info;
		catalog_of(info.GetQualifiedName());
		if (info.type == CatalogType::TABLE_ENTRY && info.Cast<CreateTableInfo>().query) {
			walk.Node(*info.Cast<CreateTableInfo>().query->node, case_insensitive_set_t());
		} else if (info.type == CatalogType::VIEW_ENTRY && info.Cast<CreateViewInfo>().query) {
			walk.Node(*info.Cast<CreateViewInfo>().query->node, case_insensitive_set_t());
		}
		break;
	}
	case StatementType::DROP_STATEMENT:
		catalog_of(statement.Cast<DropStatement>().info->GetQualifiedName());
		break;
	case StatementType::ALTER_STATEMENT:
		catalog_of(statement.Cast<AlterStatement>().info->GetQualifiedName());
		break;
	case StatementType::EXPLAIN_STATEMENT:
		StatementDatabases(*statement.Cast<ExplainStatement>().stmt, databases);
		break;
	case StatementType::MULTI_STATEMENT:
		for (auto &part : statement.Cast<MultiStatement>().statements) {
			StatementDatabases(*part, databases);
		}
		break;
	default:
		break; // nothing else reads a source's tables after the rewrite
	}
	for (auto &parts : references) {
		if (parts.size() >= 2) {
			databases.insert(parts.front());
		}
	}
}

namespace {

//! The end of the name written at `start` - `parts` identifiers joined by dots, read on duckdb's tokens of the text
//! (spec 195) - or npos when the tokens there are not such a name (a comment between its parts, a string; the table
//! reference's span also covers its alias, sample, AT)
idx_t WrittenNameEnd(const vector<MatcherToken> &tokens, idx_t start, idx_t parts) {
	auto at = std::lower_bound(tokens.begin(), tokens.end(), start,
	                           [](const MatcherToken &token, idx_t offset) { return token.offset < offset; });
	idx_t end = string::npos;
	for (idx_t part = 0; part < parts; part++, at++) {
		if (part > 0) {
			if (at == tokens.end() || at->type != TokenType::OPERATOR || at->text != ".") {
				return string::npos;
			}
			at++;
		}
		if (at == tokens.end() || (part == 0 && at->offset != start) ||
		    (at->type != TokenType::IDENTIFIER && at->type != TokenType::KEYWORD)) {
			return string::npos;
		}
		end = at->offset + at->length;
	}
	return end;
}

//! The replacements one parsed text needs: (offset, length, the name written whole), offsets into `text`
void QualifyParsed(ClientContext &context, const string &text, const string &parsed, idx_t shift,
                   vector<std::tuple<idx_t, idx_t, string>> &replacements, vector<string> &unwritable) {
	vector<vector<string>> references;
	vector<QueryLocation> locations;
	Parser parser(ParserOptions::Builtin());
	parser.ParseQuery(parsed);
	ScopedReferences walk {references, &locations};
	for (auto &statement : parser.statements) {
		RequireStatementDepth(*statement, ParserOptions::Builtin());
		if (statement->type != StatementType::SELECT_STATEMENT) {
			return;
		}
		walk.Node(*statement->Cast<SelectStatement>().node, case_insensitive_set_t());
	}
	auto tokens = SqlTokens(text);
	for (idx_t i = 0; i < references.size() && i < locations.size(); i++) {
		vector<string> entry;
		try {
			entry = ResolvedReference(context, references[i]);
		} catch (std::exception &) {
			continue; // ambiguous or unreadable: left as written for the checks that judge it
		}
		if (entry.size() <= references[i].size()) {
			continue; // written whole (or not an object: a file, a function's result)
		}
		// a table named in a form not rewritten in place (a string, backticks, a comment between its parts, the
		// table of a SUMMARIZE / DESCRIBE / SHOW) is the caller's to refuse: it would stay one a CTE could stand in for
		auto &location = locations[i];
		auto end = string::npos;
		idx_t offset = 0;
		if (location.offset != QueryLocation::INVALID_OFFSET && location.offset >= shift) {
			offset = idx_t(location.offset) - shift;
			end = WrittenNameEnd(tokens, offset, references[i].size());
		}
		if (end == string::npos) {
			unwritable.push_back(StringUtil::Join(entry, "."));
			continue;
		}
		vector<string> quoted;
		for (auto &part : entry) {
			quoted.push_back(KeywordHelper::WriteOptionallyQuoted(part));
		}
		replacements.emplace_back(offset, end - offset, StringUtil::Join(quoted, "."));
	}
}

string ApplyReplacements(const string &text, vector<std::tuple<idx_t, idx_t, string>> replacements) {
	std::sort(replacements.begin(), replacements.end(),
	          [](const std::tuple<idx_t, idx_t, string> &a, const std::tuple<idx_t, idx_t, string> &b) {
		          return std::get<0>(a) > std::get<0>(b);
	          });
	auto out = text;
	for (auto &replacement : replacements) {
		if (std::get<0>(replacement) + std::get<1>(replacement) > out.size()) {
			return text;
		}
		out.replace(std::get<0>(replacement), std::get<1>(replacement), std::get<2>(replacement));
	}
	return out;
}

} // namespace

string QualifyWrittenNames(const string &text, const std::function<vector<string>(const vector<string> &)> &resolve,
                           vector<string> &unwritable) {
	vector<vector<string>> references;
	vector<QueryLocation> locations;
	Parser parser(ParserOptions::Builtin());
	parser.ParseQuery(text);
	if (parser.statements.size() != 1 || parser.statements[0]->type != StatementType::SELECT_STATEMENT) {
		throw BinderException("acl: a view is one SELECT");
	}
	RequireStatementDepth(*parser.statements[0], ParserOptions::Builtin());
	ScopedReferences walk {references, &locations};
	walk.Node(*parser.statements[0]->Cast<SelectStatement>().node, case_insensitive_set_t());
	vector<std::tuple<idx_t, idx_t, string>> replacements;
	auto tokens = SqlTokens(text);
	for (idx_t i = 0; i < references.size() && i < locations.size(); i++) {
		auto entry = resolve(references[i]);
		if (entry.empty() || entry == references[i]) {
			continue;
		}
		auto &location = locations[i];
		auto end = string::npos;
		idx_t offset = 0;
		if (location.offset != QueryLocation::INVALID_OFFSET) {
			offset = idx_t(location.offset);
			end = WrittenNameEnd(tokens, offset, references[i].size());
		}
		if (end == string::npos) {
			unwritable.push_back(StringUtil::Join(references[i], "."));
			continue;
		}
		vector<string> quoted;
		for (auto &part : entry) {
			quoted.push_back(KeywordHelper::WriteOptionallyQuoted(part));
		}
		replacements.emplace_back(offset, end - offset, StringUtil::Join(quoted, "."));
	}
	return ApplyReplacements(text, std::move(replacements));
}

string QualifiedBodyTables(DatabaseInstance &db, const string &text, bool select,
                           const vector<std::pair<idx_t, string>> &item_expressions, vector<string> *unwritable) {
	static constexpr const char *PREFIX = "SELECT ";
	Connection con(db);
	vector<std::tuple<idx_t, idx_t, string>> replacements;
	vector<string> unwritten;
	auto qualify = [&](const string &piece, idx_t piece_offset, bool piece_select) {
		vector<std::tuple<idx_t, idx_t, string>> found;
		vector<string> missed;
		try {
			auto parsed = piece_select ? piece : string(PREFIX) + piece;
			QualifyParsed(*con.context, piece, parsed, piece_select ? 0 : string(PREFIX).size(), found, missed);
		} catch (std::exception &) {
			return false; // not read here: the body's own checks refuse it
		}
		unwritten.insert(unwritten.end(), missed.begin(), missed.end());
		for (auto &replacement : found) {
			std::get<0>(replacement) += piece_offset;
			replacements.push_back(std::move(replacement));
		}
		return true;
	};
	con.context->RunFunctionInTransaction([&]() {
		if (qualify(text, 0, select) || item_expressions.empty()) {
			return;
		}
		// a list that is no select list as a whole (a grant's MASK): each item's expression where it is written - its
		// offset the reader's (spec 196)
		for (auto &expression : item_expressions) {
			qualify(expression.second, expression.first, false);
		}
	});
	if (unwritable) {
		*unwritable = std::move(unwritten);
	}
	return ApplyReplacements(text, std::move(replacements));
}

void RegisterAclPlatformRights(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	const LogicalType &v = LogicalType::VARCHAR;
	for (auto exposures : {false, true}) {
		auto name = exposures ? "acl_exposures" : "acl_effective_rights";
		TableFunctionSet set((Identifier(name)));
		auto arities = exposures ? vector<idx_t> {1, 2, 3} : vector<idx_t> {2, 3};
		for (auto arity : arities) {
			TableFunction function(Identifier(name), vector<LogicalType>(arity, v), RightsScan, RightsBindFn,
			                       RightsInit);
			function.function_info = make_shared_ptr<RightsInfo>(store, exposures);
			set.AddFunction(function);
		}
		loader.RegisterFunction(set);
	}
	auto names = LogicalType::LIST(v);
	TableFunction reach(Identifier("acl_reached_sources"), {names, names}, RightsScan, ReachBindFn, ReachInit);
	reach.function_info = make_shared_ptr<RightsInfo>(store, true);
	loader.RegisterFunction(reach);
	TableFunctionSet check((Identifier("acl_check_grant")));
	for (idx_t arity : {5, 6, 7}) {
		TableFunction function(Identifier("acl_check_grant"), vector<LogicalType>(arity, v), RightsScan,
		                       CheckGrantBindFn, CheckGrantInit);
		function.function_info = make_shared_ptr<CheckGrantInfo>(store);
		check.AddFunction(function);
	}
	loader.RegisterFunction(check);
}

} // namespace acl
} // namespace duckdb
