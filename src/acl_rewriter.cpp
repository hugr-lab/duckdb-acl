#include "acl_rewriter.hpp"
#include "acl_body_walk.hpp"
#include "duckdb/parser/expression/parameter_expression.hpp"
#include "acl_binding.hpp"
#include "duckdb/function/replacement_scan.hpp"
#include "acl_lineage.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_platform.hpp"

#include "acl_profile.hpp"
#include "acl_statement_depth.hpp"
#include "acl_versions.hpp"

#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/helper.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/parser/expression/between_expression.hpp"
#include "duckdb/parser/expression/case_expression.hpp"
#include "duckdb/parser/expression/columnref_expression.hpp"
#include "duckdb/parser/expression/lambda_expression.hpp"
#include "duckdb/parser/expression/window_expression.hpp"
#include "duckdb/parser/expression/conjunction_expression.hpp"
#include "duckdb/parser/expression/comparison_expression.hpp"
#include "duckdb/parser/expression/operator_expression.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/expression/star_expression.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/tableref/emptytableref.hpp"
#include "duckdb/parser/common_table_expression_info.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/cte_node.hpp"
#include "duckdb/parser/query_node/delete_query_node.hpp"
#include "duckdb/parser/query_node/insert_query_node.hpp"
#include "duckdb/parser/query_node/merge_query_node.hpp"
#include "duckdb/parser/query_node/recursive_cte_node.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/query_node/set_operation_node.hpp"
#include "duckdb/parser/query_node/update_query_node.hpp"
#include "duckdb/parser/expression/cast_expression.hpp"
#include "duckdb/parser/constraints/check_constraint.hpp"
#include "duckdb/parser/constraints/foreign_key_constraint.hpp"
#include "duckdb/parser/expression/type_expression.hpp"
#include "yyjson.hpp"
#include "duckdb/parser/parsed_data/alter_table_info.hpp"
#include "duckdb/parser/parsed_data/create_info.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/parser/parsed_data/create_secret_info.hpp"
#include "duckdb/parser/parsed_data/extra_drop_info.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/parser/parsed_data/create_type_info.hpp"
#include "duckdb/parser/parsed_data/create_view_info.hpp"
#include "duckdb/parser/parsed_data/drop_info.hpp"
#include "duckdb/parser/statement/alter_statement.hpp"
#include "duckdb/parser/statement/call_statement.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/statement/delete_statement.hpp"
#include "duckdb/parser/statement/drop_statement.hpp"
#include "duckdb/parser/statement/pragma_statement.hpp"
#include "duckdb/parser/statement/explain_statement.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/parser/statement/merge_into_statement.hpp"
#include "duckdb/parser/statement/multi_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/statement/set_statement.hpp"
#include "duckdb/parser/statement/update_statement.hpp"
#include "duckdb/parser/tableref/at_clause.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/parser/tableref/expressionlistref.hpp"
#include "duckdb/parser/tableref/joinref.hpp"
#include "duckdb/parser/tableref/pivotref.hpp"
#include "duckdb/parser/tableref/showref.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/parser/result_modifier.hpp"

#include <chrono>

namespace duckdb {
namespace acl {

const char *ReasonCode(Reason reason) {
	switch (reason) {
	case Reason::NO_ACCESS:
		return "no_access";
	case Reason::CAPABILITY:
		return "capability";
	case Reason::READ_ONLY:
		return "read_only";
	case Reason::FUNCTION_DENIED:
		return "function_denied";
	case Reason::STATEMENT_TYPE:
		return "statement_type";
	case Reason::UNCHECKED_PREDICATE:
		return "unchecked_predicate";
	case Reason::SETTING_DENIED:
		return "setting_denied";
	case Reason::PARSE:
		return "parse";
	case Reason::PRINCIPAL:
		return "principal";
	case Reason::MGMT_UNAUTHORIZED:
		return "mgmt_unauthorized";
	case Reason::DDL_HOME:
		return "ddl_home";
	case Reason::DRAINING:
		return "draining";
	case Reason::AT_CAPACITY:
		return "at_capacity";
	case Reason::WRONG_RESOURCE_GROUP:
		return "wrong_resource_group";
	case Reason::TYPE_DENIED:
		return "type_denied";
	case Reason::SOURCE_ERROR:
		return "source_error";
	case Reason::UNAVAILABLE:
		return "unavailable";
	case Reason::WRITE_POLICY:
		return "write_policy";
	case Reason::POLICY_ERROR:
		return "policy_error";
	case Reason::ACT_AS:
		return "act_as";
	}
	return "policy_error";
}

//! A fixed buffer, never a string (spec 088): a thread_local with a non-trivial destructor is not
//! safe at thread exit on MinGW. Every code is a short name from ReasonCode().
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
static thread_local char last_deny_reason[32] = {0};

void NoteDenyReason(Reason reason) {
	auto code = ReasonCode(reason);
	idx_t i = 0;
	for (; code[i] && i + 1 < sizeof(last_deny_reason); i++) {
		last_deny_reason[i] = code[i];
	}
	last_deny_reason[i] = 0;
}

string TakeDenyReason() {
	string out(last_deny_reason);
	last_deny_reason[0] = 0;
	return out;
}

namespace {

//! The id the drain call carries when it is this INSERT's whole source - a bare `SELECT *` over it, no WHERE, no CTE
//! (spec 042: anything else takes the ordinary insert path); '' otherwise
string DrainSourceId(const InsertQueryNode &node) {
	if (!node.cte_map.map.empty() || !node.select_statement || !node.select_statement->node ||
	    node.select_statement->node->type != QueryNodeType::SELECT_NODE) {
		return string();
	}
	auto &select = node.select_statement->node->Cast<SelectNode>();
	if (select.select_list.size() != 1 || select.where_clause || !select.cte_map.map.empty() || !select.from_table ||
	    select.from_table->type != TableReferenceType::TABLE_FUNCTION) {
		return string();
	}
	auto &item = *select.select_list[0];
	if (item.GetExpressionClass() != ExpressionClass::STAR) {
		return string();
	}
	auto &star = item.Cast<StarExpression>();
	if (!star.ReplaceList().empty() || !star.ExcludeList().empty()) {
		return string();
	}
	auto &tf = select.from_table->Cast<TableFunctionRef>();
	if (!tf.function || tf.function->GetExpressionClass() != ExpressionClass::FUNCTION) {
		return string();
	}
	auto &function = tf.function->Cast<FunctionExpression>();
	auto name = function.FunctionName().GetIdentifierName();
	if (!StringUtil::CIEquals(name, "acl_quack_scan_data") &&
	    !StringUtil::CIEquals(name, "scan_data_from_quack_client")) {
		return string();
	}
	if (function.GetArguments().empty()) {
		return string();
	}
	auto &arg = function.GetArguments()[0].GetExpression();
	if (arg.GetExpressionType() != ExpressionType::VALUE_CONSTANT) {
		return string();
	}
	auto value = arg.Cast<ConstantExpression>().GetLiteral().ToValue();
	if (value.IsNull() || value.type().id() != LogicalTypeId::VARCHAR) {
		return string();
	}
	return value.GetValue<string>();
}

} // namespace

string DrainedStreamId(const vector<unique_ptr<SQLStatement>> &statements) {
	if (statements.size() != 1 || statements[0]->type != StatementType::INSERT_STATEMENT) {
		return string();
	}
	return DrainSourceId(*statements[0]->Cast<InsertStatement>().node);
}

namespace {

//! A key in a message, quoted once (spec 116): a key that quotes a part of its own is printed as it is
string Shown(const string &key) {
	return key.find('"') == string::npos ? "\"" + key + "\"" : key;
}

[[noreturn]] void Deny(Reason reason, const string &what) {
	NoteDenyReason(reason);
	throw BinderException("acl_rewrite: %s", what);
}

//! The lookup key for a virtual relation is its full written path (schema.subschema.table), not just
//! the last component, so a nested virtual namespace resolves to its own physical target.
//! Spec 116: the canonical key of the written parts (a part with a `.` or a `"` quoted), so a part is
//! never read as two and `"a.b"` stays one schema beside the path `a.b`.
string VirtualKey(const QualifiedName &name) {
	return NamePath::FromQualified(name).ToKey();
}

//! The bare names duckdb reads as a value, never a column (`current_date`, `user`, ...)
bool IsValueKeyword(const string &name) {
	static const case_insensitive_set_t KEYWORDS = {
	    "current_date", "current_time", "current_timestamp", "localtime",       "localtimestamp", "current_user",
	    "user",         "session_user", "current_role",      "current_catalog", "current_schema"};
	return KEYWORDS.count(name) > 0;
}

//! The function duckdb reads a value keyword as when no column has its name (duckdb's GetSQLValueFunctionName)
string ValueFunctionOf(const string &name) {
	static const case_insensitive_map_t<string> FUNCTIONS = {{"current_catalog", "current_catalog"},
	                                                         {"current_date", "current_date"},
	                                                         {"current_schema", "current_schema"},
	                                                         {"current_role", "current_role"},
	                                                         {"current_time", "get_current_time"},
	                                                         {"current_timestamp", "get_current_timestamp"},
	                                                         {"current_user", "current_user"},
	                                                         {"localtime", "current_localtime"},
	                                                         {"localtimestamp", "current_localtimestamp"},
	                                                         {"session_user", "session_user"},
	                                                         {"user", "user"}};
	auto entry = FUNCTIONS.find(name);
	return entry == FUNCTIONS.end() ? name : entry->second;
}

//! Build a QualifiedName from a stored physical name (a key) of any depth: the last part is the name,
//! the preceding ones the (possibly nested) catalog/schema path - each part one identifier, so
//! `phys."Raw Data"."Order Items"` binds as the three names it holds (spec 116). Preserves depth beyond
//! [catalog, schema, name] for DuckDB's nested-schema support (do not collapse to three components).
QualifiedName ParsePhysName(const string &phys) {
	return NamePath::KeyToQualified(phys);
}

//! Rewrites a parsed statement tree for one principal: virtual names -> safe subqueries, claims baked.
class AclRewriter {
public:
	//! What is counted and known for one statement alone (spec 267)
	void StartStatement() {
		copied_nodes = 0;
		pivot_enums.clear();
	}

	AclRewriter(const Principal &principal, const ParserOptions &options, PolicyStore &store, bool metadata_only_p)
	    : principal(principal), store(store), metadata_only(metadata_only_p) {
		// spec 207: on acl's call connection the statement is already in the user's context - a grant AS USER admits
		// as a plain one there, never routed into another call
		in_user_call = options.context && IsUserCallConnection(*options.context);
		client_context = options.context; // the client's connection: whose replacement scans read a name as a file
		// re-parse rewrite templates with the native parser, never re-entering this override
		template_options = options;
		template_options.parser_override_setting = AllowParserOverride::DEFAULT_OVERRIDE;
		// spec 114: the catalog / schema the session chose with USE - read once per batch; a door's ingest
		// runs under the session too (only setting a USE needs the client's own connection)
		if (!principal.session.empty()) {
			session_id = principal.session; // the ops id
			if (!metadata_only) {
				// spec 120.3: the viewer's USE is not the viewed role's - a view starts at the role's MAIN catalog
				store.SessionUseOf(session_id, use_catalog, use_schema);
			}
		}
	}

	//! spec 143: the origin of each result column of a top-level SELECT, read off a copy of the statement as written
	//! (the rewrite replaces the relations) once the rewrite has decided it. A column is a virtual object's when the
	//! item is a reference to it: qualified by the relation's alias (or name), or bare when the FROM has one relation;
	//! a star over one relation is a span of its columns. Anything else - an expression, a subquery's column, a CTE's,
	//! a set operation's - has none. Empty when the column count cannot be read off the text (a second star, COLUMNS(),
	//! a star with modifiers) or nothing has an origin; the door drops a list that does not fit the result.
	vector<ResultOrigin> ResultOrigins(SelectStatement &stmt) {
		vector<ResultOrigin> out;
		if (!stmt.node || stmt.node->type != QueryNodeType::SELECT_NODE) {
			return out;
		}
		auto &node = stmt.node->Cast<SelectNode>();
		struct Relation {
			string qualifier;
			ResultOrigin origin; // kind NONE: no virtual object
		};
		vector<Relation> relations;
		std::function<void(TableRef &)> collect = [&](TableRef &ref) {
			if (ref.type == TableReferenceType::JOIN) {
				auto &join = ref.Cast<JoinRef>();
				collect(*join.left);
				collect(*join.right);
				return;
			}
			Relation relation;
			relation.qualifier = ref.alias.GetIdentifierName();
			if (ref.type != TableReferenceType::BASE_TABLE) {
				relations.push_back(relation); // a subquery, a function: columns of its own
				return;
			}
			auto &base = ref.Cast<BaseTableRef>();
			auto &name = base.GetQualifiedName();
			if (relation.qualifier.empty()) {
				relation.qualifier = base.Table().GetIdentifierName();
			}
			bool cte = name.Catalog().empty() && name.Schema().empty() &&
			           node.cte_map.map.find(base.Table()) != node.cte_map.map.end();
			string leaf;
			auto key = cte || !base.column_name_alias.empty() || PlatformObjectName(NameParts(name), leaf) ? string()
			                                                                                               : Key(name);
			TablePolicy policy;
			string head, rest, parent;
			if (!key.empty() && !MetadataSurfaceOf(key) && store.ResolveTable(principal, key, policy) &&
			    NamePath::SplitHeadKey(policy.canonical, head, rest) && NamePath::SplitLeaf(rest, parent, leaf)) {
				relation.origin.kind = ResultOrigin::Kind::COLUMN;
				relation.origin.catalog = NamePath::Unquote(head);
				relation.origin.schema = parent.empty() ? string("main") : NamePath::Display(parent);
				relation.origin.table = leaf;
			}
			relations.push_back(relation);
		};
		if (node.from_table) {
			collect(*node.from_table);
		}
		auto relation_of = [&](const string &qualifier) -> optional_ptr<Relation> {
			if (qualifier.empty()) {
				return relations.size() == 1 ? &relations[0] : nullptr;
			}
			optional_ptr<Relation> found;
			for (auto &relation : relations) {
				if (StringUtil::CIEquals(relation.qualifier, qualifier)) {
					if (found) {
						return nullptr; // two relations answer to the name: the binder's to refuse
					}
					found = &relation;
				}
			}
			return found;
		};
		bool any = false;
		bool star = false;
		for (auto &item : node.select_list) {
			ResultOrigin origin;
			// the name the result gives the item, where the text says it: its alias, a reference's last part
			auto name = item->GetAlias().GetIdentifierName();
			if (item->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
				auto &names = item->Cast<ColumnRefExpression>().ColumnNames();
				if (name.empty()) {
					name = names.back().GetIdentifierName();
				}
				// `x` or `t.x`; a longer path is a qualified name or a struct field - no origin read off it, nor off a
				// bare name duckdb reads as a value
				auto relation = names.size() == 1 && IsValueKeyword(names[0].GetIdentifierName()) ? nullptr
				                : names.size() == 1 ? relation_of(string())
				                : names.size() == 2 ? relation_of(names[0].GetIdentifierName())
				                                    : nullptr;
				if (relation && relation->origin.kind != ResultOrigin::Kind::NONE) {
					origin = relation->origin;
					origin.column = names.back().GetIdentifierName();
				}
			} else if (item->GetExpressionClass() == ExpressionClass::STAR) {
				auto &expr = item->Cast<StarExpression>();
				if (star || expr.IsColumns() || expr.Expression() || !expr.ExcludeList().empty() ||
				    !expr.ReplaceList().empty() || !expr.RenameList().empty()) {
					return {}; // how many columns it is cannot be read off the text
				}
				star = true;
				auto relation = relation_of(expr.RelationName().GetIdentifierName());
				if (relation) {
					origin = relation->origin;
				}
				origin.kind = ResultOrigin::Kind::STAR;
				name.clear(); // a span: its fields are named as the result names them
			}
			origin.name = std::move(name);
			any = any || !origin.table.empty();
			out.push_back(std::move(origin));
		}
		// a star over no virtual object takes whatever columns the others leave, unverified: beside an item that may
		// make several (an unnest of a struct, whose fields may be named like anything) the list cannot be trusted
		bool open_star = false, all_references = true;
		for (idx_t i = 0; i < out.size(); i++) {
			open_star = open_star || (out[i].kind == ResultOrigin::Kind::STAR && out[i].table.empty());
			if (out[i].kind != ResultOrigin::Kind::STAR &&
			    node.select_list[i]->GetExpressionClass() != ExpressionClass::COLUMN_REF) {
				all_references = false;
			}
		}
		return any && (!open_star || all_references) ? out : vector<ResultOrigin>();
	}

	//! spec 114: the USE a statement is read under, for its lineage job (the worker runs later)
	void NoteUseInForce(AuditTrail::Statement &entry) {
		if (!use_catalog.empty() || !use_schema.empty()) {
			entry.use_catalog = UseCatalog();
			entry.use_schema = use_schema;
		}
	}

	void RewriteStatement(SQLStatement &stmt) {
		if (metadata_only) {
			switch (stmt.type) {
			case StatementType::SELECT_STATEMENT: // a listing, a DESCRIBE, SHOW - the reads are judged per ref
			case StatementType::PRAGMA_STATEMENT: // SHOW TABLES' PRAGMA forms: answered by the listings
			case StatementType::SET_STATEMENT:    // USE, and the render settings (spec 068)
			case StatementType::TRANSACTION_STATEMENT:
			case StatementType::CALL_STATEMENT: // platform read functions only
				break;
			default:
				MetadataOnly("the statement " + StatementTypeToString(stmt.type));
			}
		}
		switch (stmt.type) {
		case StatementType::SELECT_STATEMENT:
			RewriteQueryNode(*stmt.Cast<SelectStatement>().node);
			break;
		case StatementType::INSERT_STATEMENT:
			RewriteQueryNode(*stmt.Cast<InsertStatement>().node);
			break;
		case StatementType::UPDATE_STATEMENT:
			RewriteQueryNode(*stmt.Cast<UpdateStatement>().node);
			break;
		case StatementType::DELETE_STATEMENT:
			RewriteQueryNode(*stmt.Cast<DeleteStatement>().node);
			break;
		case StatementType::MERGE_INTO_STATEMENT:
			RewriteQueryNode(*stmt.Cast<MergeIntoStatement>().node);
			break;
		case StatementType::EXPLAIN_STATEMENT: {
			// spec 052: a plan names physical objects - the scan of a RENAME-form table is
			// `phys.schema.table`, and EXPLAIN ANALYZE runs the query besides. That a principal who
			// may run a query also learns where it lands is acceptable - but only to a role that was
			// granted it. `explain` is an explicit capability on the MAIN catalog grant, never in the
			// unstated-caps default (spec 012's rule, like `temp`); without it EXPLAIN is refused,
			// physical names and all.
			if (!store.PrincipalMainCap(principal, "explain")) {
				Deny(Reason::CAPABILITY,
				     "EXPLAIN needs the explain capability on the MAIN catalog grant: a plan names the "
				     "physical objects a query resolves to");
			}
			auto &explain = stmt.Cast<ExplainStatement>();
			RewriteStatement(*explain.stmt);
			if (explain.explain_type != ExplainType::EXPLAIN_ANALYZE) {
				// spec 214: an EXPLAIN runs no DDL, so no source changed - its 'source' row goes (EXPLAIN ANALYZE runs
				// the statement: its row stays, and rides on the note as any statement's)
				follow_ups.erase(std::remove_if(follow_ups.begin(), follow_ups.end(), IsSourceRow), follow_ups.end());
			}
			if (HasCatalogRecord()) {
				// spec 151: a statement with a record writes the virtual catalog - the record would run in the
				// EXPLAIN's place, or beside a plan that made nothing
				Deny(Reason::STATEMENT_TYPE, "EXPLAIN of a statement that writes the virtual catalog's record is not "
				                             "permitted under ACL - run the statement itself");
			}
			if (replacement) {
				// the inner statement became a different one (a PRAGMA answered as a SELECT, spec 031):
				// the EXPLAIN keeps its place and explains what the principal actually runs
				explain.stmt = std::move(replacement);
			}
			break;
		}
		case StatementType::CREATE_STATEMENT:
			RewriteCreateStatement(stmt.Cast<CreateStatement>());
			break;
		case StatementType::DROP_STATEMENT:
			RewriteDropStatement(stmt.Cast<DropStatement>());
			break;
		case StatementType::ALTER_STATEMENT:
			RewriteAlterStatement(stmt.Cast<AlterStatement>());
			break;
		case StatementType::PRAGMA_STATEMENT:
			RewritePragmaStatement(stmt.Cast<PragmaStatement>());
			break;
		case StatementType::SET_STATEMENT:
			RewriteSetStatement(stmt.Cast<SetStatement>());
			break;
		case StatementType::TRANSACTION_STATEMENT:
			// BEGIN / COMMIT / ROLLBACK name no object and carry no expression, so there is nothing to
			// rewrite and nothing to gate: they are session control, not access. A client driver cannot
			// work without them - a quack client sends one before it reads anything - and refusing them
			// left a served connection unable to load its own catalog (spec 041).
			break;
		case StatementType::MULTI_STATEMENT:
			RewriteMultiStatement(stmt.Cast<MultiStatement>());
			break;
		case StatementType::CALL_STATEMENT:
			RewriteCallStatement(stmt.Cast<CallStatement>());
			break;
		default:
			Deny(Reason::STATEMENT_TYPE,
			     "statement type " + StatementTypeToString(stmt.type) + " is not permitted under ACL");
		}
	}

	//! spec 117: `CALL platform.<read function>(…)` is `SELECT * FROM platform.<read function>(…)`; a
	//! management function there was compiled by the override already, and any other CALL is refused
	void RewriteCallStatement(CallStatement &stmt) {
		if (!stmt.function || stmt.function->GetExpressionClass() != ExpressionClass::FUNCTION) {
			Deny(Reason::STATEMENT_TYPE, "statement type CALL is not permitted under ACL");
		}
		auto &function = stmt.function->Cast<FunctionExpression>();
		string leaf;
		auto platform_function =
		    PlatformObjectName(NameParts(function.GetQualifiedName()), leaf) ? FindPlatformFunction(leaf) : nullptr;
		if (!platform_function || !platform_function->table) {
			Deny(Reason::STATEMENT_TYPE, "statement type CALL is not permitted under ACL");
		}
		auto node = make_uniq<SelectNode>();
		node->select_list.push_back(make_uniq<StarExpression>());
		auto ref = make_uniq<TableFunctionRef>();
		ref->function = std::move(stmt.function);
		node->from_table = std::move(ref);
		RewriteTableRef(node->from_table);
		auto select = make_uniq<SelectStatement>();
		select->node = std::move(node);
		select->query = select->ToString();
		replacement = std::move(select);
	}

	//! spec 117: the principal's administration, once per batch
	const PolicyStore::AdminRights &AdminRights() {
		if (!rights_loaded) {
			admin_rights = store.AdminRightsOf(principal);
			rights_loaded = true;
		}
		return admin_rights;
	}

	//! spec 117: the platform catalog is absent on the quack door - quack loads a catalog whole, and the
	//! console is Flight / JDBC
	bool PlatformHidden() {
		if (platform_hidden < 0) { // the session's door, read once per batch
			platform_hidden = !principal.session.empty() && store.SessionDoorOf(principal.session) == "quack" ? 1 : 0;
		}
		return platform_hidden == 1;
	}

	//! spec 117: `FROM platform.<view>` - the view's SQL for this principal, substituted before the gate
	//! like a metadata surface; a view it does not hold does not exist for it
	unique_ptr<TableRef> BuildPlatformView(const string &leaf, const string &key, const Identifier &alias,
	                                       vector<Identifier> column_alias) {
		string sql;
		if (StringUtil::CIEquals(leaf, "traces")) {
			// spec 222: a principal's own records, on every door (quack's client reads them through its query) - the
			// node's readers every one
			if (!PlatformTracesSql(store, AdminRights(), principal, PlatformHidden(), sql)) {
				Deny(Reason::NO_ACCESS, "no access to object " + Shown(key));
			}
		} else if (PlatformHidden() || !PlatformViewSql(store, AdminRights(), leaf, sql)) {
			Deny(Reason::NO_ACCESS, "no access to object " + Shown(key));
		}
		Note("platform.main." + StringUtil::Lower(leaf), "select");
		auto select_stmt = store.InstantiateSelect(sql, template_options, false);
		auto sub = make_uniq<SubqueryRef>(std::move(select_stmt), alias);
		sub->column_name_alias = std::move(column_alias);
		return std::move(sub);
	}

	//! `PIVOT source ON col USING agg` with no IN list arrives as a MultiStatement (spec 075): duckdb's
	//! parser discovers the column set from the data first, so it emits one `CREATE TEMP TYPE
	//! __pivot_enum_<uuid> AS ENUM (SELECT DISTINCT col FROM source ...)` per pivot column and then the
	//! SELECT whose PivotRef names the enum. The enum query reads the source, so it is rewritten like any
	//! read: under RLS the enum holds the principal's slice, and a value only a hidden row carries never
	//! becomes a column. Nothing else that arrives as a MultiStatement is admitted - ALTER's forms are
	//! refused by the per-statement dispatch, and a CREATE TYPE written by hand is refused there too.
	void RewriteMultiStatement(MultiStatement &multi) {
		if (multi.statements.size() < 2) {
			Deny(Reason::STATEMENT_TYPE, "statement type MULTI is not permitted under ACL");
		}
		if (AtTdsDoor() && !IsPivotEnumCreate(*multi.statements[0])) {
			RewriteAfterOptions(multi);
			return;
		}
		for (idx_t i = 0; i + 1 < multi.statements.size(); i++) {
			auto &sub = *multi.statements[i];
			if (!IsPivotEnumCreate(sub)) {
				Deny(Reason::STATEMENT_TYPE,
				     "statement type " + StatementTypeToString(sub.type) + " is not permitted under ACL");
			}
			auto &info = sub.Cast<CreateStatement>().info->Cast<CreateTypeInfo>();
			pivot_enums.insert(info.GetQualifiedName().Name().GetIdentifierName());
			RewriteQueryNode(*info.query->Cast<SelectStatement>().node);
		}
		// the statement the pivot sits in - a SELECT, or an INSERT / CTAS whose source it is - goes
		// through its own dispatch, admitted or refused as it would be standing alone
		auto &last = *multi.statements.back();
		RewriteStatement(last);
		// spec 155 / 074: duckdb runs the parts as one query under the first part's text - each carries the
		// statement's own, which is what its decision (the note) is found by
		for (auto &part : multi.statements) {
			part->query = multi.query;
		}
		if (replacement || drop_statement || HasCatalogRecord()) {
			// a statement the rewrite would replace, drop or follow up (a PRAGMA answered as a SELECT,
			// a DDL with a catalog record) has no place behind the parser's enum steps: they would be
			// left without it, or it without them. Refused rather than reshaped. A source's row (spec 214)
			// rides on the decision's note, not as a statement: no step is split from it
			Deny(Reason::STATEMENT_TYPE,
			     "statement type " + StatementTypeToString(last.type) + " is not permitted with an implicit PIVOT");
		}
		if (trail) {
			// the class is the statement's own; the shape the parser gave it is the detail
			trail->statement = StringUtil::Lower(StatementTypeToString(last.type));
			trail->detail = "pivot";
		}
	}

	bool AtTdsDoor() {
		return !principal.session.empty() && store.SessionDoorOf(principal.session) == "tds";
	}

	//! spec 250: an option of T-SQL's SET (NOCOUNT, XACT_ABORT, ...), which tsql notes for itself in a variable
	//! `tsql_set_<option>` of the connection and nothing else reads. SQL Server's clients set some before they ask
	//! anything. The value is a constant, the connection the client's own
	bool IsTsqlOption(const SQLStatement &stmt) {
		if (stmt.type != StatementType::SET_STATEMENT || !principal.session_connection || !AtTdsDoor()) {
			return false;
		}
		auto &set = stmt.Cast<SetStatement>();
		if (set.scope != SetScope::VARIABLE || set.set_type != SetType::SET ||
		    !StringUtil::StartsWith(StringUtil::Lower(set.name.GetIdentifierName()), "tsql_set_")) {
			return false;
		}
		auto &value = set.Cast<SetVariableStatement>().value;
		return value && value->GetExpressionType() == ExpressionType::VALUE_CONSTANT;
	}

	//! spec 250: Elastic Query, and drivers as they connect, write T-SQL's options before a statement, in one text.
	//! That and no more is taken here: the door runs the parts one by one, each decided now, so nothing in them may
	//! depend on what an earlier one made. The statement keeps the text (its decision is found by it), an option gets
	//! one of its own
	void RewriteAfterOptions(MultiStatement &multi) {
		for (idx_t i = 0; i + 1 < multi.statements.size(); i++) {
			auto &option = *multi.statements[i];
			if (!IsTsqlOption(option)) {
				Deny(Reason::STATEMENT_TYPE, "a batch of several statements is not permitted under ACL: send them one "
				                             "at a time (only options, as SET NOCOUNT ON, may stand before one)");
			}
			option.query = option.ToString();
			option.stmt_location = QueryLocation(0, option.query.size());
		}
		auto &last = *multi.statements.back();
		after_options = last;
		RewriteStatement(last);
		last.query = multi.query;
		last.stmt_location = QueryLocation(0, last.query.size());
		if (replacement || drop_statement || HasCatalogRecord()) {
			Deny(Reason::STATEMENT_TYPE, "statement type " + StatementTypeToString(last.type) +
			                                 " is not permitted after options in one text: send it alone");
		}
		if (trail) {
			trail->statement = StringUtil::Lower(StatementTypeToString(last.type));
			trail->detail = "options";
		}
	}

	//! The enum step of a parser-generated PIVOT, and only that: a temporary type named by the parser,
	//! unqualified, defined by a query. A CREATE TYPE spelled by a principal never comes through here.
	bool IsPivotEnumCreate(const SQLStatement &stmt) {
		if (stmt.type != StatementType::CREATE_STATEMENT) {
			return false;
		}
		auto &create = stmt.Cast<CreateStatement>();
		if (!create.info || create.info->type != CatalogType::TYPE_ENTRY || !create.info->temporary) {
			return false;
		}
		auto &info = create.info->Cast<CreateTypeInfo>();
		auto &qualified = info.GetQualifiedName();
		if (!qualified.Catalog().empty() || !qualified.Schema().empty()) {
			return false;
		}
		return StringUtil::StartsWith(qualified.Name().GetIdentifierName(), "__pivot_enum_") && info.query &&
		       info.query->type == StatementType::SELECT_STATEMENT && info.query->Cast<SelectStatement>().node;
	}

	//! A PRAGMA that asks what is here is the question SHOW asks in an older spelling, and it is what a
	//! client sends before anything else (spec 031). The two that name the catalog are answered from the
	//! principal's own; every other PRAGMA stays denied, because a PRAGMA is otherwise a setting.
	//! Client-local settings (spec 068). A setting is process or connection state a principal has no
	//! business in, so SET stays refused - except the two rendering settings (TimeZone, Calendar): a
	//! TIMESTAMPTZ shown in the server's zone is a wrong answer, not a cosmetic one. Even those only
	//! for a principal that owns its connection - a session (spec 050) - because a per-statement
	//! prefix a gateway writes runs on a connection the gateway shares, where a setting left behind
	//! is the next principal's wrong answer. The value must be a constant (no expression may read
	//! anything on its way into a setting), and GLOBAL is never a principal's to set.
	void RewriteSetStatement(SetStatement &stmt) {
		auto &name = stmt.name.GetIdentifierName();
		if ((StringUtil::CIEquals(name, "schema") || StringUtil::CIEquals(name, "acl_use_schema")) &&
		    (stmt.scope == SetScope::AUTOMATIC || stmt.scope == SetScope::SESSION)) {
			RewriteUse(stmt); // spec 114: USE (a GLOBAL or a VARIABLE of that name stays refused below)
			return;
		}
		if (IsTsqlOption(stmt)) {
			return;
		}
		if (stmt.scope == SetScope::VARIABLE || !ClientSettingAllowed(name)) {
			Deny(Reason::SETTING_DENIED,
			     (stmt.set_type == SetType::SET ? "SET \"" : "RESET \"") + name +
			         "\" is not permitted under ACL: only the client-local rendering settings (TimeZone, Calendar) "
			         "may be set, and only on a session of the client's own");
		}
		if (stmt.scope == SetScope::GLOBAL) {
			Deny(Reason::SETTING_DENIED,
			     "SET GLOBAL \"" + name +
			         "\" is not permitted under ACL: a global setting changes the node for every principal - set it "
			         "for the session");
		}
		if (!principal.session_connection) {
			Deny(Reason::SETTING_DENIED,
			     "SET \"" + name +
			         "\" needs a session of the client's own (a door's ACL SESSION): a per-statement prefix runs on a "
			         "connection the gateway shares, where a setting would leak to the next principal");
		}
		string value;
		if (stmt.set_type == SetType::SET) {
			auto &set = stmt.Cast<SetVariableStatement>();
			if (!set.value || set.value->GetExpressionType() != ExpressionType::VALUE_CONSTANT) {
				Deny(Reason::SETTING_DENIED, "SET \"" + name + "\" takes a constant value under ACL");
			}
			auto constant = set.value->Cast<ConstantExpression>().GetLiteral().ToValue();
			value = constant.IsNull() ? string() : constant.ToString();
		}
		// the trace settings (spec 069) land on the session's record too: the door composes the prefix
		// from there, whichever connection evaluates the composition (quack's is the server's, not
		// the client's). A RESET clears it.
		if (StringUtil::CIEquals(name, "acl_correlation_id") || StringUtil::CIEquals(name, "acl_traceparent") ||
		    LineageClientSetting(name)) {
			// spec 109: a parent is judged HERE, before it lands on the record - duckdb's own check of the
			// SET runs after the rewrite, and the record composes every later statement of the session
			string malformed;
			if ((StringUtil::CIEquals(name, "acl_lineage_parent") ||
			     StringUtil::CIEquals(name, "acl_lineage_root_parent")) &&
			    !LineageRunRefCheck(value, malformed)) {
				Deny(Reason::SETTING_DENIED, name + ": " + malformed);
			}
			store.SetSessionTrace(principal.session, name, value);
		}
	}

	void RewritePragmaStatement(PragmaStatement &stmt) {
		auto name = StringUtil::Lower(stmt.info->name.GetIdentifierName());
		string sql;
		if (name == "table_info") {
			if (stmt.info->parameters.size() != 1) {
				Deny(Reason::STATEMENT_TYPE, "PRAGMA table_info needs exactly one table name");
			}
			// answered through DESCRIBE rather than through the column listing, so it goes down the
			// read path: a name the principal has no access to is refused, not answered with no rows
			sql = "SELECT CAST(row_number() OVER () - 1 AS INTEGER) AS cid, column_name AS name,"
			      " column_type AS type, \"null\" = 'NO' AS notnull, \"default\" AS dflt_value,"
			      " coalesce(key = 'PRI', false) AS pk FROM (DESCRIBE (SELECT * FROM " +
			      PragmaTargetName(*stmt.info->parameters[0]) + "))";
		} else if (name == "show_tables") {
			sql = "SELECT * FROM (SHOW TABLES)";
		} else {
			Deny(Reason::STATEMENT_TYPE, "PRAGMA \"" + name + "\" is not permitted under ACL");
		}
		auto select_stmt = store.InstantiateSelect(sql, template_options);
		RewriteQueryNode(*select_stmt->node); // the DESCRIBE / SHOW inside is the principal's own
		replacement = std::move(select_stmt);
	}

	//! The table a `PRAGMA table_info(...)` names, requoted part by part so it splices into generated
	//! SQL as the name the principal wrote - `'vs.inner'` is a schema and a table, not one identifier.
	static string PragmaTargetName(const ParsedExpression &parameter) {
		string written;
		if (parameter.GetExpressionClass() == ExpressionClass::CONSTANT) {
			auto value = parameter.Cast<ConstantExpression>().GetLiteral().ToValue();
			if (!value.IsNull()) {
				written = value.ToString();
			}
		} else if (parameter.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			vector<string> parts;
			for (auto &part : parameter.Cast<ColumnRefExpression>().ColumnNames()) {
				parts.push_back(part.GetIdentifierName());
			}
			written = NamePath(parts).ToKey();
		}
		if (written.empty()) {
			Deny(Reason::STATEMENT_TYPE, "PRAGMA table_info needs a table name");
		}
		vector<string> quoted;
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(written, path, error)) {
			path = NamePath({written});
		}
		for (auto &part : path.Parts()) {
			quoted.push_back("\"" + StringUtil::Replace(part, "\"", "\"\"") + "\"");
		}
		return StringUtil::Join(quoted, ".");
	}

	//! Statements the rewrite appends after the one being rewritten - the catalog record (a `PRAGMA acl_…`, spec 151)
	//! of an object a principal's DDL creates, drops or renames, or of its USE. They run only if the statement before
	//! them succeeded, so a failed CREATE never leaves a record behind (spec 016).
	vector<unique_ptr<SQLStatement>> follow_ups;
	//! Set when a statement is answered by a different one entirely - a PRAGMA rewritten into the
	//! SELECT that answers it (spec 031). The caller puts this in its place, so an enclosing EXPLAIN
	//! keeps explaining the statement the principal actually runs.
	unique_ptr<SQLStatement> replacement;
	//! spec 250: the statement behind T-SQL's options in one text; the door runs it by itself
	optional_ptr<SQLStatement> after_options;
	//! Set when the statement itself must not run: its record is the whole of it (a view, a USE, VIRTUAL ONLY -
	//! which registers what exists, never creates), or it is a no-op (IF NOT EXISTS on a taken name)
	bool drop_statement = false;

private:
	//! The `temp` capability, asked of the store once per batch (spec 050): -1 unknown, else 0/1.
	int temp_cap_state = -1;

	//===------------------------------------------------------------------===//
	// Session temp tables (spec 050)
	//===------------------------------------------------------------------===//

	//! The `temp` capability: explicit on the principal's MAIN catalog grant, never inherited from
	//! unstated caps (spec 012's rule holds by construction - the default set does not carry it).
	bool TempAllowed() {
		if (metadata_only) {
			return false; // spec 120.3: the session's temps are the viewer's, never the viewed role's
		}
		if (!principal.actor.Empty()) {
			// spec 223: a statement a pool runs for a user is on the pool's connection - its temps are the pool's, and
			// the user has none there (the fallback below says yes when no seam is set: this is what says no)
			return false;
		}
		if (temp_cap_state < 0) {
			temp_cap_state = store.PrincipalMainCap(principal, "temp") ? 1 : 0;
		}
		return temp_cap_state == 1;
	}

	//! spec 173: a door's bulk load is the explicit `ingest` capability on top of the operation's - here where it lands
	//! in the session (the MAIN catalog grant, beside `temp`)
	void RequireIngestCap(const TablePolicy &policy, const string &key) {
		if (!policy.caps.count("ingest")) {
			Deny(Reason::CAPABILITY,
			     "ingest into " + Shown(key) + " is not allowed: a bulk load needs the ingest capability");
		}
		Note(policy.canonical.empty() ? key : policy.canonical, "ingest");
	}

	void RequireIngestOnMain(const string &key) {
		if (principal.arrow_ingest && !store.PrincipalMainCap(principal, "ingest")) {
			Deny(Reason::CAPABILITY,
			     "ingest into " + Shown(key) + " is not allowed: a bulk load needs the ingest capability");
		}
		Note(key, "ingest");
	}

	//! A name the principal already aimed at the temp catalog: first qualifier `temp`. It binds only
	//! against the connection's private temp catalog and can never reach a physical object (probed:
	//! `temp.main.x` does not find a physical `x`, and `ATTACH ... AS temp` is refused by duckdb).
	static bool TempQualified(const QualifiedName &name) {
		auto parts = NameParts(name);
		return parts.size() >= 2 && StringUtil::CIEquals(parts.front(), "temp");
	}

	//! The written parts of a name - the same view VirtualKey joins: qualifiers first, and the
	//! object's own name as the LAST part (QualifiedName::Path() includes it).
	static vector<string> NameParts(const QualifiedName &name) {
		vector<string> parts;
		for (auto &part : name.Path()) {
			if (!part.empty()) {
				parts.push_back(part.GetIdentifierName());
			}
		}
		return parts;
	}

	//! A bare, unqualified name - the only written shape that may resolve as a session temp.
	static bool BareName(const QualifiedName &name) {
		return NameParts(name).size() == 1;
	}

	//! Whether a bare name resolves into the session's temp catalog. With the executing connection's
	//! context at hand (the Flight door sets it around Prepare) the answer is authoritative - a
	//! direct read of that connection's committed temp entries. Without one (quack owns its own
	//! Prepare) the fallback says yes and lets the temp-qualified bind decide: a miss fails inside
	//! the private temp catalog, reaching nothing physical - the only cost is the message ("does not
	//! exist" instead of "no access").
	bool TempResolves(const string &name) {
		auto *context = TempScanContext();
		return context ? TempCatalogHas(*context, name) : true;
	}

	//! The private temp catalog's qualified form of a temp name: the session's own (TEMP_HOME, spec 252), else one the
	//! node made there (a session script's, in `main`). A name neither holds is the session's: refused by its own name
	QualifiedName TempName(const Identifier &name) {
		auto text = name.GetIdentifierName();
		bool nodes = client_context && !TempSchemaHas(*client_context, TEMP_HOME, text) &&
		             TempSchemaHas(*client_context, DEFAULT_SCHEMA, text);
		return TempNameIn(nodes ? DEFAULT_SCHEMA : TEMP_HOME, name);
	}

	QualifiedName TempNameIn(const char *schema, const Identifier &name) {
		if (client_context) {
			EnsureTempHome(*client_context); // a miss there says the table is not there, never the schema
		}
		vector<Identifier> path;
		path.emplace_back("temp");
		path.emplace_back(schema);
		return QualifiedName(std::move(path), name);
	}

	//! A name written `temp.x` or `temp.main.x`, as TempName reads it; another schema of the temp catalog as written
	QualifiedName TempWritten(const QualifiedName &written) {
		auto parts = NameParts(written);
		if (parts.size() == 2 || (parts.size() == 3 && StringUtil::CIEquals(parts[1], DEFAULT_SCHEMA))) {
			return TempName(written.Name());
		}
		return written;
	}

	//! Point a DML target at the session's temp catalog when the name is the session's own temp.
	//! True = handled: the caller enforces nothing further, because no grant narrows an object only
	//! this connection can see - it is written natively and reclaimed with the connection.
	bool TryTempDmlTarget(unique_ptr<TableRef> &target_ref, QualifiedName &target_name, const string &key) {
		if (!TempAllowed()) {
			return false;
		}
		bool base_form = target_ref && target_ref->type == TableReferenceType::BASE_TABLE;
		const QualifiedName &written = base_form ? target_ref->Cast<BaseTableRef>().GetQualifiedName() : target_name;
		if (TempQualified(written)) {
			dml_target_name = key;
			auto home = TempWritten(written);
			if (base_form) {
				target_ref->Cast<BaseTableRef>().SetQualifiedName(home);
			}
			target_name = home;
			return true;
		}
		// a metadata surface always wins bare-name resolution on the read path, so no verb may ever
		// read the same name as a temp - the anti-shadow rule, kept symmetric
		if (!BareName(written) || MetadataSurfaceOf(written.Name().GetIdentifierName()) ||
		    !TempResolves(written.Name().GetIdentifierName())) {
			return false;
		}
		auto virtual_name = written.Name();
		auto phys = TempName(virtual_name);
		if (base_form) {
			auto &base = target_ref->Cast<BaseTableRef>();
			base.SetQualifiedName(phys);
			if (base.alias.empty()) {
				base.alias = virtual_name;
			}
		}
		target_name = phys;
		dml_target_name = key;
		return true;
	}

	//! `CREATE TEMP TABLE` (spec 050): a native temp object on the executing connection - which a
	//! door holds per session, so it lives exactly as long as the session and duckdb reclaims it.
	//! Admitted only under the explicit `temp` capability; nothing is registered in the policy
	//! catalog, because nothing outlives the connection or is visible beyond it.
	void RewriteCreateTempTable(CreateStatement &stmt) {
		auto &info = *stmt.info;
		if (!principal.actor.Empty()) {
			// spec 227: no grant changes it - the session is the pool's
			NoteDenyReason(Reason::CAPABILITY);
			throw BinderException(ACT_AS_NO_TEMP);
		}
		if (!TempAllowed()) {
			Deny(Reason::CAPABILITY, "temporary objects need the temp capability on the MAIN catalog grant");
		}
		if (principal.arrow_ingest) {
			RequireIngestOnMain(info.GetQualifiedName().Name().GetIdentifierName());
		}
		// only the private temp catalog may be named; any other home would be a physical write
		auto qualifiers = NameParts(info.GetQualifiedName());
		for (idx_t i = 0; i + 1 < qualifiers.size(); i++) {
			auto lowered = StringUtil::Lower(qualifiers[i]);
			if (lowered != "temp" && lowered != "main") {
				Deny(Reason::DDL_HOME,
				     "a temporary table lives in the session, not in a schema - write CREATE TEMP TABLE " +
				         info.GetQualifiedName().Name().GetIdentifierName());
			}
		}
		// anti-shadow: a granted virtual name always wins bare-name resolution, so a temp of the
		// same name could never be read back - refuse the confusion where it is written
		auto bare = info.GetQualifiedName().Name().GetIdentifierName();
		Note(bare, "temp");
		TablePolicy shadowed;
		// spec 114: and in the session's catalog, where a bare name is read after a USE
		auto in_session = use_catalog.empty() && use_schema.empty()
		                      ? string()
		                      : NamePath::ChildKey(NamePath::JoinKeys(UseCatalog(), use_schema), bare);
		// a live schema alias claims every name, so its "object" is no object - the temp is then reached as
		// temp.main.<x>, which is how a door's ingest addresses it anyway
		if (store.ResolveTable(principal, bare, shadowed) ||
		    (!in_session.empty() && store.ResolveTable(principal, in_session, shadowed) &&
		     !shadowed.from_schema_alias)) {
			Deny(Reason::DDL_HOME,
			     "\"" + bare +
			         "\" is a granted object of the catalog, so a temporary table of that name would be "
			         "unreachable - pick another name");
		}
		if (MetadataSurfaceOf(bare)) {
			Deny(Reason::DDL_HOME, "\"" + bare +
			                           "\" is a metadata surface, which always wins bare-name resolution - a temporary "
			                           "table of that name would be unreachable");
		}
		// CREATE TEMP TABLE ... AS SELECT reads before it writes, and that read is a read like any
		// other - the same rule the non-temp CTAS path applies
		auto &table_info = info.Cast<CreateTableInfo>();
		if (table_info.query && table_info.query->node) {
			RewriteQueryNode(*table_info.query->node);
		}
		RewriteColumnDefinitions(table_info);
		for (auto &constraint : table_info.constraints) {
			if (constraint && constraint->type == ConstraintType::FOREIGN_KEY) {
				auto &referenced = constraint->Cast<ForeignKeyConstraint>().referenced_table;
				if (TempQualified(referenced)) {
					referenced = TempWritten(referenced);
				}
			}
		}
		// spec 252: made in the session's own schema of the connection's temp catalog - but over a table the node made
		// under that name duckdb answers as it does for any table that is there (IF NOT EXISTS, already exists)
		auto name = info.GetQualifiedName().Name();
		bool over = info.on_conflict != OnCreateConflict::REPLACE_ON_CONFLICT;
		info.SetQualifiedName(over ? TempName(name) : TempNameIn(TEMP_HOME, name));
	}

	//! DROP of a session temp, symmetric with how it resolves. True = handled (native drop).
	bool TryTempDrop(DropInfo &info) {
		if (!TempAllowed() || info.type != CatalogType::TABLE_ENTRY) {
			return false; // temp views are not admitted, so there are none to drop
		}
		auto written = info.GetQualifiedName();
		if (TempQualified(written)) {
			info.SetQualifiedName(TempWritten(written));
			return true;
		}
		// a metadata surface always wins bare-name resolution on the read path, so no verb may ever
		// read the same name as a temp - the anti-shadow rule, kept symmetric
		if (!BareName(written) || MetadataSurfaceOf(written.Name().GetIdentifierName()) ||
		    !TempResolves(written.Name().GetIdentifierName())) {
			return false;
		}
		info.SetQualifiedName(TempName(written.Name()));
		return true;
	}

	//! The session's temp names as a SQL list literal, or "" - only with the executing context at
	//! hand (the Flight door), and only under the capability that admitted them.
	string TempNamesList() {
		auto *context = TempScanContext();
		if (!context || !TempAllowed()) {
			return string();
		}
		auto names = TempCatalogNames(*context);
		if (names.empty()) {
			return string();
		}
		vector<string> quoted;
		for (auto &name : names) {
			quoted.push_back(SqlLiteral(name));
		}
		return "[" + StringUtil::Join(quoted, ", ") + "]";
	}

	//! spec 050: the metadata surfaces list the session's own temp objects, for that session only.
	//! Only the table listings - a temp's columns are read through DESCRIBE, which goes down the
	//! read path and needs no listing row.
	void AppendTempListing(const string &surface, string &sql) {
		auto names = TempNamesList();
		if (names.empty()) {
			return;
		}
		if (surface == "tables") {
			sql = "SELECT * FROM (" + sql +
			      ") UNION ALL BY NAME (SELECT 'temp' AS table_catalog, 'main' AS table_schema, unnest(" + names +
			      ") AS table_name, 'LOCAL TEMPORARY' AS table_type)";
		} else if (surface == "duckdb_tables") {
			sql = "SELECT * FROM (" + sql +
			      ") UNION ALL BY NAME (SELECT 'temp' AS database_name, 'main' AS schema_name, unnest(" + names +
			      ") AS table_name, true AS \"temporary\")";
		} else if (surface == "show_tables") {
			sql = "SELECT name FROM ((" + sql + ") UNION ALL (SELECT unnest(" + names + ") AS name)) ORDER BY 1";
		}
	}

	//===------------------------------------------------------------------===//
	// DDL through the ACL (spec 016)
	//===------------------------------------------------------------------===//

	//! `PRAGMA acl_…(args)`: the record a statement writes, a statement of the batch (spec 151), run by RunRecord in
	//! acl_admin_functions.cpp. It answers `Success` with no row, so the client sees nothing of its arguments. Built
	//! here, never written by a principal: a principal's PRAGMA is one of the two answered names.
	unique_ptr<SQLStatement> AclRecord(const string &function, const vector<Value> &arguments) {
		auto record = make_uniq<PragmaStatement>();
		record->info->name = Identifier(function);
		for (auto &argument : arguments) {
			record->info->parameters.push_back(ConstantExpression::FromValue(argument));
		}
		return std::move(record);
	}

	//! spec 051: REPLACE is a drop in disguise - a role that may not drop must not replace (probed
	//! live: a create-only role replaced a physical table and its rows). The drop must hold on the
	//! SAME schema row that hosts the create: a parent's drop must not price a REPLACE an explicit
	//! child grant withheld (the review's refinement finding, also probed live).
	void RequireReplaceDroppable(const CreateInfo &info, const string &key, const DdlTarget &target) {
		if (info.on_conflict != OnCreateConflict::REPLACE_ON_CONFLICT) {
			return;
		}
		DdlTarget drop_target;
		if (!store.ResolveDdlTarget(principal, key, "drop", drop_target) || drop_target.vcat != target.vcat ||
		    drop_target.schema_path != target.schema_path ||
		    // spec 268: one role may create elsewhere (INTO) than another drops - priced where the replace happens
		    !NamePath::KeyEquals(drop_target.phys_schema, target.phys_schema)) {
			Deny(Reason::DDL_HOME,
			     "CREATE OR REPLACE drops \"" + key +
			         "\" before it creates, so it needs the drop capability on the schema that hosts it");
		}
		Note(key, "drop");
	}

	//! The conflict clause against the catalog's record (spec 051): the record writer upserts, so
	//! this is the only place the clause can be enforced. A view record occupies a name with nothing
	//! physical behind it, so the TABLE path needs this exactly as much as the view path (the
	//! review's finding). True = proceed; false = IF NOT EXISTS found the name taken (a no-op).
	bool AdmitRecordConflict(const CreateInfo &info, const string &vcat, const string &key, bool view) {
		if (!store.CatalogObjectExists(vcat, key, "relation")) {
			return true;
		}
		if (info.on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
			return false;
		}
		if (info.on_conflict != OnCreateConflict::REPLACE_ON_CONFLICT) {
			Deny(Reason::DDL_HOME, "" + Shown(key) + " already exists");
		}
		if (store.CatalogRelationShaped(vcat, key)) {
			// spec 268: the record is written over - the rows and columns the operator left visible would go with it
			Deny(Reason::DDL_HOME, "" + Shown(key) +
			                           " carries the operator's declarations (a predicate or columns), which are tied "
			                           "to its definition - it is not replaced");
		}
		TablePolicy existing;
		if (view && store.ResolveTable(principal, NamePath::JoinKeys(vcat, key), existing) && !existing.is_view) {
			Deny(Reason::DDL_HOME, "" + Shown(key) + " is a table - a view does not replace it");
		}
		if (store.CatalogHasWriteValues(vcat, key)) {
			// spec 172: judged before the DDL runs - its record would keep the operator's values over a new shape
			Deny(Reason::DDL_HOME, "" + Shown(key) +
			                           " computes values on a write (the operator's ON INSERT / ON UPDATE), which are "
			                           "tied to its definition - it is not replaced");
		}
		return true;
	}

	void RewriteCreateStatement(CreateStatement &stmt) {
		if (!stmt.info) {
			Deny(Reason::STATEMENT_TYPE, "unsupported CREATE form");
		}
		auto &info = *stmt.info;
		if (info.type == CatalogType::VIEW_ENTRY) {
			RewriteCreateView(stmt);
			return;
		}
		if (info.type == CatalogType::SECRET_ENTRY) {
			RewriteCreateSecret(info.Cast<CreateSecretInfo>());
			return;
		}
		if (info.type == CatalogType::SCHEMA_ENTRY) {
			RewriteCreateSchema(info);
			return;
		}
		if (info.type != CatalogType::TABLE_ENTRY) {
			Deny(Reason::STATEMENT_TYPE, "only tables and views can be created through the ACL");
		}
		if (info.temporary) {
			RewriteCreateTempTable(stmt);
			return;
		}
		// CREATE TABLE ... AS SELECT reads before it writes, and that read is a read like any other:
		// without this a role holding `create` could copy any physical table into its own schema
		auto &table_info = info.Cast<CreateTableInfo>();
		if (table_info.query && table_info.query->node) {
			RewriteQueryNode(*table_info.query->node);
		}
		RewriteColumnDefinitions(table_info);
		for (auto &constraint : table_info.constraints) {
			if (constraint && constraint->type == ConstraintType::FOREIGN_KEY) {
				// spec 265: duckdb finds the referenced table by its physical name, and answers which values it holds
				Deny(Reason::STATEMENT_TYPE, "a FOREIGN KEY names a physical table, so a table created through the "
				                             "ACL has none - a relationship is a virtual reference");
			}
		}
		auto key = Key(info.GetQualifiedName());
		DdlTarget target;
		if (!store.ResolveDdlTarget(principal, key, "create", target)) {
			Deny(Reason::DDL_HOME, "no schema of the catalog allows creating " + Shown(key));
		}
		RequireNoCaseSibling(target);
		Note(key, "create");
		if (principal.arrow_ingest) {
			// spec 173: a load that creates its table is the ingest capability on the home, beside create
			DdlTarget ingest_home;
			if (!store.ResolveDdlTarget(principal, key, "ingest", ingest_home)) {
				Deny(Reason::DDL_HOME, "no schema of the catalog allows creating " + Shown(key));
			}
			Note(key, "ingest");
		}
		if (principal.arrow_ingest && (target.virtual_only || target.needs_record)) {
			// spec 151: the door prepares a load and checks it by the count it answers - a CREATE with its record
			// is two statements, which do not prepare, and a VIRTUAL ONLY one makes no table at all
			Deny(Reason::DDL_HOME, "an ingest creates a table only where no catalog record is kept for it (a live "
			                       "alias's schema, a session temp): " +
			                           Shown(key) + " needs one - CREATE the table with SQL, then ingest into it");
		}
		RequireReplaceDroppable(info, key, target);
		// the record check guards the TABLE path too: a view record occupies the name with nothing
		// physical behind it, so "the physical CREATE fails natively" is not enough (the review's
		// finding - a plain CREATE TABLE clobbered a view record)
		if (!AdmitRecordConflict(info, target.vcat, target.vname, false)) {
			drop_statement = true; // IF NOT EXISTS: the name is taken - a no-op, not an error
			return;
		}
		auto name = info.GetQualifiedName().Name();
		auto phys = NamePath::ChildKey(target.phys_schema, name.GetIdentifierName());
		if (target.virtual_only) {
			// the role registers what exists; it never materialises. The CREATE itself is dropped
			// from the batch, so nothing physical happens.
			drop_statement = true;
			NotePhysical(phys, target.vname); // spec 177: the record probes it in its home's source
			follow_ups.push_back(
			    AclRecord("acl_register_existing", {Value(target.vcat), Value(target.vname), Value(phys),
			                                        Value(target.origin), Value(AuthorOf(principal))}));
			return;
		}
		info.SetQualifiedName(ParsePhysName(phys));
		if (target.needs_record) {
			// spec 151: IF NOT EXISTS over a physical object with no record must not adopt it - the record would
			// hand the role a table nobody granted it (made after the expansion, or dropped from it on purpose).
			// With no record (AdmitRecordConflict) the name is free only if nothing physical holds it
			if (info.on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT) {
				info.on_conflict = OnCreateConflict::ERROR_ON_CONFLICT;
			}
			// an expansion shows only its own records, so the new object needs one - written after
			// the CREATE, so a failure leaves nothing behind
			follow_ups.push_back(
			    AclRecord("acl_register_created", {Value(target.vcat), Value(target.vname), Value(phys),
			                                       Value(target.origin), Value(AuthorOf(principal))}));
		}
		NoteSourceDdl(target.phys_schema, name.GetIdentifierName()); // spec 214
	}

	//! spec 214: a follow-up that is a source's row (`acl_source_changed`, a principal's `refresh_source`'s
	//! `acl_refresh_source_rows`), not a catalog record
	static bool IsSourceRow(const unique_ptr<SQLStatement> &follow_up) {
		if (follow_up->type != StatementType::PRAGMA_STATEMENT) {
			return false;
		}
		auto &name = follow_up->Cast<PragmaStatement>().info->name.GetIdentifierName();
		return name == "acl_source_changed" || name == "acl_refresh_source_rows";
	}
	//! a follow-up that writes the virtual catalog's record - what EXPLAIN and an implicit PIVOT refuse
	bool HasCatalogRecord() const {
		for (auto &follow_up : follow_ups) {
			if (!IsSourceRow(follow_up)) {
				return true;
			}
		}
		return false;
	}

	//! spec 214: a physical DDL's 'source' row, after the statement - every other node resets the attached catalog's
	//! cache for the table (this node's extension reset as the DDL passed). `phys_schema` is the home's physical key
	void NoteSourceDdl(const string &phys_schema, const string &table, const string &other_table = string()) {
		NamePath path;
		string error;
		if (!NamePath::TryFromKey(phys_schema, path, error) || path.Size() == 0 || path.Size() > 2) {
			return;
		}
		auto parts = path.Parts();
		vector<Value> arguments {Value(parts[0]), Value(parts.size() == 2 ? parts[1] : string("main")), Value(table)};
		if (!other_table.empty()) {
			arguments.emplace_back(other_table); // a rename: both names, one version
		}
		follow_ups.push_back(AclRecord("acl_source_changed", arguments));
	}

	//! spec 114: a name as the session reads it. With no USE in force, as written. Otherwise a short name
	//! is read in the session's catalog (its default schema first for a bare name, as duckdb's own
	//! `USE db.schema`): `orders` -> `<vcat>.<schema>.orders`, `dbt_home.m` -> `<vcat>.dbt_home.m`. A name
	//! whose first part is a catalog the principal holds stays as written - unless that part is also a
	//! schema of the session's catalog, which is refused rather than guessed (spec 113's rule).
	string Key(const QualifiedName &name) {
		auto key = VirtualKey(name);
		if ((use_catalog.empty() && use_schema.empty()) || key.empty() || MetadataSurfaceOf(key) ||
		    TempQualified(name)) {
			return key; // `temp.…` is the session's own temp catalog, never a schema of a virtual one
		}
		auto catalog = UseCatalog();
		if (catalog.empty()) {
			return key;
		}
		auto parts = NameParts(name);
		if (parts.size() >= 2 && HoldsCatalog(NamePath::QuotePart(parts[0]))) {
			// the other reading: the whole path to the object as a schema of the session's catalog
			string vcat, path, schema_path = catalog;
			for (idx_t i = 0; i + 1 < parts.size(); i++) {
				schema_path = NamePath::ChildKey(schema_path, parts[i]);
			}
			if (store.ResolveHeldSchema(principal, schema_path, vcat, path) && StringUtil::CIEquals(vcat, catalog)) {
				Deny(Reason::NO_ACCESS, "" + Shown(key) + " is ambiguous - catalog \"" + parts[0] + "\" or schema \"" +
				                            parts[0] + "\" of the session's catalog " + catalog +
				                            "; write the catalog in front to mean the schema");
			}
			return key;
		}
		if (parts.size() == 1 && !use_schema.empty()) {
			return NamePath::JoinKeys(NamePath::JoinKeys(catalog, use_schema), key);
		}
		return NamePath::JoinKeys(catalog, key);
	}

	//! The role's MAIN catalog, read once per batch (not per name)
	string PrincipalMain() {
		if (!main_loaded) {
			main_catalog = store.PrincipalMainCatalog(principal);
			main_loaded = true;
		}
		return main_catalog;
	}

	//! spec 115: resolve a function call as written - `f`, `c.f`, `c.main.f`, `c.a.b.f` - and, for a short
	//! name under a USE (spec 114), in the session's catalog first. The name the call was resolved by is
	//! returned in `key` (for the audit and messages); false when no virtual function answers, and the
	//! caller then judges the call as an engine function by the gate.
	bool ResolveVirtualFunction(const QualifiedName &name, bool table_kind, TablePolicy &policy, string &key) {
		auto written = VirtualKey(name);
		auto resolve = [&](const string &candidate) {
			return table_kind ? store.ResolveTableFunction(principal, candidate, policy)
			                  : store.ResolveScalarFunction(principal, candidate, policy);
		};
		if (!use_catalog.empty() || !use_schema.empty()) {
			auto in_session = Key(name);
			if (in_session != written && resolve(in_session)) {
				key = in_session;
				if (creating_view) {
					// spec 169: read in the session's catalog - its readers have their own USE
					Deny(Reason::STATEMENT_TYPE, "a view's call to the virtual function " + Shown(written) +
					                                 " names its catalog - write <catalog>." + NameParts(name).back() +
					                                 "(...)");
				}
				return true;
			}
		}
		if (resolve(written)) {
			key = written;
			auto parts = NameParts(name);
			if ((creating_view || !invoker_views.empty()) &&
			    (parts.size() < 2 || !HoldsCatalog(NamePath::QuotePart(parts[0])))) {
				// spec 169: a principal's view is read under its reader's grants, and a call that does not name its
				// catalog would resolve in the reader's MAIN catalog - not necessarily the author's
				Deny(Reason::STATEMENT_TYPE, "a view's call to the virtual function " + Shown(written) +
				                                 " names its catalog - write <catalog>." + parts.back() + "(...)");
			}
			return true;
		}
		return false;
	}

	//! The session's catalog: the one it USEd, else the role's MAIN one
	string UseCatalog() {
		return use_catalog.empty() ? PrincipalMain() : use_catalog;
	}

	bool HoldsCatalog(const string &name) {
		if (!held_loaded) {
			held_catalogs = store.PrincipalCatalogs(principal);
			held_loaded = true;
		}
		for (auto &held : held_catalogs) {
			if (StringUtil::CIEquals(held, name)) {
				return true;
			}
		}
		return false;
	}

	//! spec 114: `USE <vcat>[.<schema>]` (duckdb's `SET schema = '...'`) and `USE SCHEMA <schema>` (the
	//! override's `SET acl_use_schema = '...'`): the session's default catalog / schema. Only on a session
	//! of the client's own, only what the principal holds; it grants nothing. Recorded by the follow-up
	//! `acl_session_use(<ops id>, ...)` - at execution, never at parse - by the session's non-secret id.
	void RewriteUse(SetStatement &stmt) {
		if (metadata_only) {
			MetadataOnly("USE"); // the session's USE is the viewer's own record
		}
		auto use_schema_form = StringUtil::CIEquals(stmt.name.GetIdentifierName(), "acl_use_schema");
		if (!use_schema_form && stmt.set_type == SetType::SET) {
			auto &written = stmt.Cast<SetVariableStatement>();
			if (written.value && written.value->GetExpressionType() == ExpressionType::VALUE_CONSTANT) {
				auto parts =
				    SplitIdentifierPath(written.value->Cast<ConstantExpression>().GetLiteral().ToValue().ToString());
				if (!parts.empty() && IsPlatformCatalog(parts[0])) {
					// spec 117: a session's default catalog is a data catalog - platform is named, never USEd
					Deny(Reason::SETTING_DENIED, "USE: platform is the system catalog of administration, not a "
					                             "session's default catalog - name its objects as platform.<view>");
				}
			}
		}
		if (!principal.session_connection || session_id.empty()) {
			Deny(Reason::SETTING_DENIED, "USE needs a session of the client's own (a door's ACL SESSION): a "
			                             "per-statement prefix runs on a connection the gateway shares, where "
			                             "the choice would be the next principal's");
		}
		if (stmt.set_type != SetType::SET) {
			Deny(Reason::SETTING_DENIED, "RESET of the schema is USE <catalog> under ACL");
		}
		auto &set = stmt.Cast<SetVariableStatement>();
		if (!set.value || set.value->GetExpressionType() != ExpressionType::VALUE_CONSTANT) {
			Deny(Reason::SETTING_DENIED, "USE takes a name");
		}
		auto parts = SplitIdentifierPath(set.value->Cast<ConstantExpression>().GetLiteral().ToValue().ToString());
		for (auto &part : parts) {
			if (part.empty()) {
				Deny(Reason::SETTING_DENIED, "USE: a name has no empty part"); // spec 116 refuses one
			}
		}
		string catalog, schema;
		// (spec 116: each part one identifier, kept as a key - `"Sales Mart"` is one catalog, `"a.b"` one schema; a
		// nested schema is its parts: `USE SCHEMA raw.eu`, `USE sales.raw.eu`)
		if (use_schema_form) {
			if (parts.empty()) {
				Deny(Reason::SETTING_DENIED, "USE SCHEMA takes a schema name");
			}
			catalog = UseCatalog();
			schema = NamePath(parts).ToKey();
		} else {
			if (parts.empty()) {
				Deny(Reason::SETTING_DENIED, "USE takes <catalog> or <catalog>.<schema path>");
			}
			catalog = NamePath::QuotePart(parts[0]);
			schema = parts.size() >= 2 ? NamePath(vector<string>(parts.begin() + 1, parts.end())).ToKey() : string();
		}
		if (catalog.empty() || !HoldsCatalog(catalog)) {
			HoldsCatalog(string());
			Deny(Reason::SETTING_DENIED, "USE: " + Shown(catalog) + " is no catalog of the principal - it holds: " +
			                                 StringUtil::Join(held_catalogs, ", "));
		}
		for (auto &held : held_catalogs) {
			if (StringUtil::CIEquals(held, catalog)) {
				catalog = held; // as the policy spells it
			}
		}
		if (StringUtil::CIEquals(schema, "main")) {
			schema.clear(); // the catalog's root
		}
		if (!schema.empty()) {
			string vcat, path;
			if (!store.ResolveHeldSchema(principal, NamePath::JoinKeys(catalog, schema), vcat, path) ||
			    !StringUtil::CIEquals(vcat, catalog)) {
				Deny(Reason::SETTING_DENIED,
				     "USE: " + Shown(NamePath::JoinKeys(catalog, schema)) + " is no schema the principal holds");
			}
			schema = path;
		}
		Note(NamePath::JoinKeys(catalog, schema), "use");
		if (schema.empty() && StringUtil::CIEquals(catalog, PrincipalMain())) {
			catalog.clear(); // back where the session began
		}
		drop_statement = true;
		follow_ups.push_back(AclRecord("acl_session_use", {Value(session_id), Value(catalog), Value(schema)}));
		// the statements after it in the same batch read under it too
		use_catalog = catalog;
		use_schema = schema;
	}

	//! `a.b` / `"a.b".c` (what duckdb's USE transform renders) into its identifiers
	//! spec 114 / 193: a USE value's parts, read by duckdb's own reader of a dotted name
	//! (`QualifiedName::ParseComponents`: a part a word or a double-quoted name, `""` inside one). A text it refuses,
	//! and a last dot (which it drops), read as an empty part - what USE refuses
	static vector<string> SplitIdentifierPath(const string &text) {
		vector<string> parts;
		try {
			for (auto &part : QualifiedName::ParseComponents(text)) {
				parts.push_back(part.GetIdentifierName());
			}
		} catch (ParserException &) {
			return {string()};
		}
		if (!text.empty() && text.back() == '.') {
			parts.emplace_back();
		}
		return parts;
	}

	//! spec 116: a principal's DDL names a NEW object, so a name that differs only by case from one the
	//! catalog holds is refused HERE - before anything physical is created (the record write after the
	//! CREATE would refuse too, too late: the physical object would stay, and a REFRESH would record it)
	void RequireNoCaseSibling(const DdlTarget &target) {
		try {
			store.SpellName(target.vcat, target.vname, true);
		} catch (BinderException &ex) {
			ErrorData error(ex);
			Deny(Reason::DDL_HOME, error.RawMessage());
		}
	}

	//! spec 113: a client (dbt) makes sure its schema exists before it writes. A virtual schema the
	//! principal holds already does: IF NOT EXISTS is a no-op, without it duckdb's own answer. Creating
	//! a schema stays the operator's - one the principal does not hold is refused as before.
	void RewriteCreateSchema(CreateInfo &info) {
		auto written = VirtualKey(info.GetQualifiedName());
		auto written_parts = NameParts(info.GetQualifiedName());
		if (!use_catalog.empty() && !written.empty() &&
		    (written_parts.size() == 1 || !HoldsCatalog(NamePath::QuotePart(written_parts[0])))) {
			written = NamePath::JoinKeys(use_catalog, written); // spec 114: a schema path is the session catalog's
		}
		string vcat, path;
		if (written.empty() || !store.ResolveHeldSchema(principal, written, vcat, path)) {
			Deny(Reason::STATEMENT_TYPE, "only tables and views can be created through the ACL - a schema is "
			                             "the operator's to declare");
		}
		Note(NamePath::JoinKeys(vcat, path), "schema");
		if (info.on_conflict != OnCreateConflict::IGNORE_ON_CONFLICT) {
			Deny(Reason::DDL_HOME, "schema \"" + written + "\" already exists");
		}
		drop_statement = true; // it exists: nothing to do
	}

	//===------------------------------------------------------------------===//
	// Secrets, in the node's secrets service (spec 082)
	//===------------------------------------------------------------------===//

	//! A secret is the service's to keep, never the node's: the explicit `secrets` capability, and the
	//! one service catalog (PolicyStore::SecretService) - a TEMPORARY secret would sit in this node's
	//! own secret manager, for every principal's statements after it, so it is refused. Spec 118: a
	//! standalone node with NO service attached keeps the secret itself, by duckdb's own rule
	//! (PERSISTENT to its files, otherwise memory) - the capability and the constants still apply.
	bool LocalSecrets(const string &named) {
		// a cluster node (spec 118; NodeTraits::cluster_node - hugr-node's hugr_node always is) keeps secrets only in
		// its service
		return named.empty() && !store.ClusterNode() && !store.SecretServiceAttached();
	}
	void RequireSecrets(const char *verb) {
		if (!store.PrincipalMainCap(principal, "secrets")) {
			Deny(Reason::CAPABILITY, string(verb) + " a secret needs the secrets capability - granted by name on the "
			                                        "principal's MAIN catalog grant, never implied");
		}
	}

	//! A secret's parameters are constants. duckdb evaluates them on the node when it binds - its
	//! ConstantBinder refuses columns and subqueries, not function calls - so `SECRET getenv('...')`
	//! would store what the node knows in the service. Literals, and lists / structs / maps of them.
	void RequireSecretConstant(const ParsedExpression &expr) {
		switch (expr.GetExpressionClass()) {
		case ExpressionClass::CONSTANT:
			return;
		case ExpressionClass::CAST:
			RequireSecretConstant(expr.Cast<CastExpression>().Child());
			return;
		case ExpressionClass::FUNCTION: {
			auto &function = expr.Cast<FunctionExpression>();
			auto &path = function.GetQualifiedName().Path();
			bool builtin = true;
			for (idx_t i = 0; i + 1 < path.size(); i++) {
				auto piece = path[i].GetIdentifierName();
				if (!piece.empty() && !StringUtil::CIEquals(piece, "system") && !StringUtil::CIEquals(piece, "main")) {
					builtin = false;
				}
			}
			auto name = StringUtil::Lower(function.FunctionName().GetIdentifierName());
			bool shape = name == "list_value" || name == "array_value" || name == "struct_pack" || name == "row" ||
			             name == "map" || (name == "-" && function.GetArguments().size() == 1);
			if (builtin && shape && !function.Distinct() && !function.Filter() &&
			    (!function.OrderBy() || function.OrderBy()->orders.empty())) {
				for (auto &argument : function.GetArguments()) {
					RequireSecretConstant(argument.GetExpression());
				}
				return;
			}
			break;
		}
		default:
			break;
		}
		Deny(Reason::STATEMENT_TYPE, "a secret's parameters are constants - literals, or lists of them");
	}

	//! spec 192: a native user's secret is made by CREATE USER, whose authorizer judges its roles - never by a
	//! principal's CREATE / DROP SECRET (ACL NATIVE, the break-glass, is not rewritten)
	void RefuseNativeUserSecret(const string &type, const string &name) {
		if (StringUtil::CIEquals(type, NATIVE_USER_SECRET_TYPE) ||
		    StringUtil::StartsWith(StringUtil::Lower(name), NativeUserSecretName(string()))) {
			Deny(Reason::STATEMENT_TYPE, "a native user's secret is made and dropped by CREATE USER / DROP USER");
		}
	}

	//! spec 270: a credential chain is resolved where CREATE SECRET runs - on the node, so what it finds is the node's.
	//! Refused by name, and as a type's own default
	void RefuseNodeCredentials(const string &type, optional_ptr<ParsedExpression> provider) {
		string name;
		if (provider && provider->GetExpressionClass() == ExpressionClass::CONSTANT) {
			name = provider->Cast<ConstantExpression>().GetLiteral().ToValue().ToString();
		} else if (provider && provider->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			name = provider->Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName();
		} else if (provider) {
			Deny(Reason::STATEMENT_TYPE, "a secret's PROVIDER is a name");
		} else if (client_context && !type.empty()) {
			try {
				name = SecretManager::Get(*client_context).LookupType(type).default_provider;
			} catch (std::exception &) { // no such type: duckdb's own answer as the statement binds
			}
		}
		if (StringUtil::CIEquals(name, "credential_chain")) {
			Deny(Reason::STATEMENT_TYPE, "PROVIDER credential_chain takes the node's own credentials - write the "
			                             "secret's values");
		}
		// spec 273: a client's sign-in, run where the client is - on the node it would send its requests from there
		if (StringUtil::CIEquals(type, "quack") && StringUtil::CIEquals(name, "oidc")) {
			Deny(Reason::STATEMENT_TYPE, "PROVIDER oidc signs in from where it runs, which is the node here - create "
			                             "the secret in your own duckdb, or write its TOKEN");
		}
	}

	void RewriteCreateSecret(CreateSecretInfo &info) {
		RequireSecrets("creating");
		string type;
		if (info.type && info.type->GetExpressionClass() == ExpressionClass::CONSTANT) {
			type = info.type->Cast<ConstantExpression>().GetLiteral().ToValue().ToString();
		} else if (info.type && info.type->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			type = info.type->Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName();
		}
		RefuseNativeUserSecret(type, info.GetSecretName().GetIdentifierName());
		bool local = LocalSecrets(info.storage_type.GetIdentifierName());
		if (!local && (info.persist_type == SecretPersistType::TEMPORARY ||
		               info.persist_type == SecretPersistType::TRANSACTION)) {
			Deny(Reason::STATEMENT_TYPE, "a temporary secret is kept by this node, not by its secrets service - "
			                             "CREATE [PERSISTENT] SECRET keeps it in the service");
		}
		for (auto expr : {info.type.get(), info.provider.get(), info.scope.get()}) {
			if (expr) {
				RequireSecretConstant(*expr);
			}
		}
		RefuseNodeCredentials(type, info.provider.get());
		for (auto &option : info.options) {
			RequireSecretConstant(*option.second);
		}
		if (local) {
			Note(info.GetSecretName().GetIdentifierName(), "secrets");
			return;
		}
		auto service = store.SecretService(info.storage_type.GetIdentifierName());
		info.storage_type = Identifier(service);
		Note(service + "." + info.GetSecretName().GetIdentifierName(), "secrets");
	}

	void RewriteDropSecret(DropInfo &info) {
		RequireSecrets("dropping");
		RefuseNativeUserSecret(string(), info.GetQualifiedName().Name().GetIdentifierName());
		string named;
		auto persist = SecretPersistType::DEFAULT;
		if (info.extra_drop_info) {
			auto &extra = info.extra_drop_info->Cast<ExtraDropSecretInfo>();
			named = extra.secret_storage;
			persist = extra.persist_mode;
		}
		if (LocalSecrets(named)) {
			Note(info.GetQualifiedName().Name().GetIdentifierName(), "secrets");
			return;
		}
		if (persist == SecretPersistType::TEMPORARY || persist == SecretPersistType::TRANSACTION) {
			Deny(Reason::STATEMENT_TYPE, "a temporary secret is this node's, not its secrets service's - "
			                             "DROP [PERSISTENT] SECRET drops from the service");
		}
		auto service = store.SecretService(named);
		auto extra = make_uniq<ExtraDropSecretInfo>();
		extra->persist_mode = persist;
		extra->secret_storage = service;
		info.extra_drop_info = std::move(extra);
		Note(service + "." + info.GetQualifiedName().Name().GetIdentifierName(), "secrets");
	}

	//! `CREATE VIEW v AS <query>` saves the query, in the virtual names it was written in. Nothing
	//! physical is made: the body is a record, and every read rewrites it under the reader's grants (spec 169).
	void RewriteCreateView(CreateStatement &stmt) {
		auto &info = stmt.info->Cast<CreateViewInfo>();
		if (info.temporary) {
			Deny(Reason::DDL_HOME, "temporary objects are not available through the ACL yet");
		}
		if (!info.query) {
			Deny(Reason::STATEMENT_TYPE, "a view needs a query");
		}
		auto key = Key(info.GetQualifiedName());
		DdlTarget target;
		if (!store.ResolveDdlTarget(principal, key, "create", target)) {
			Deny(Reason::DDL_HOME, "no schema of the catalog allows creating " + Shown(key));
		}
		RequireNoCaseSibling(target);
		Note(key, "create");
		// the same rules as a table's (spec 051): REPLACE priced as a drop on the schema that hosts
		// the create, and an existing name never overwritten by omission
		RequireReplaceDroppable(info, key, target);
		if (!AdmitRecordConflict(info, target.vcat, target.vname, true)) {
			drop_statement = true; // IF NOT EXISTS: the name is taken - a no-op, not an error
			return;
		}
		// spec 169: what a reader reads is the query as written, each relation it names qualified to the canonical
		// virtual key the author's reading gives - the session's USE and the author's MAIN catalog are not the
		// reader's - and rewritten under the reader's grants wherever it is read
		vector<string> unwritable;
		auto query = QualifyWrittenNames(
		    info.query->ToString(), [&](const vector<string> &parts) { return ViewNameReading(parts); }, unwritable);
		if (!unwritable.empty()) {
			Deny(Reason::STATEMENT_TYPE,
			     "a view names " + unwritable[0] + " in a form the ACL cannot record - write it as a plain name");
		}
		// The author's resolution is still made: it is the check that the author may read and call everything the
		// query names, and the view's shape - what the write-time probes bind (its columns, types, a grant's RLS and
		// MASK over it). Claims stay markers there, which the probes null.
		keep_claim_markers = true;
		creating_view = true;
		RewriteQueryNode(*info.query->node);
		creating_view = false;
		keep_claim_markers = false;
		auto body = info.query->ToString();
		drop_statement = true;
		follow_ups.push_back(AclRecord("acl_register_view", {Value(target.vcat), Value(target.vname), Value(body),
		                                                     Value(AuthorOf(principal)), Value(query)}));
	}

	//! spec 169: the canonical virtual key of a relation a view's query names, as the author reads it - empty for a
	//! metadata surface or a platform view (read by name wherever the view is read); a name no policy answers is
	//! refused, and so is a session's temp table (it is the author's connection's)
	vector<string> ViewNameReading(const vector<string> &parts) {
		string written;
		for (auto &part : parts) {
			written = NamePath::ChildKey(written, part);
		}
		auto name = NamePath::KeyToQualified(written);
		string leaf;
		if (PlatformObjectName(NameParts(name), leaf)) {
			return {};
		}
		auto key = Key(name);
		if (MetadataSurfaceOf(key)) {
			return {};
		}
		TablePolicy policy;
		if (!store.ResolveTable(principal, key, policy)) {
			if (TempQualified(name) || (TempAllowed() && BareName(name) && TempResolves(parts.back()))) {
				Deny(Reason::DDL_HOME, "a view cannot read the session's temp table " + Shown(written) +
				                           " - it is this connection's, not its readers'");
			}
			// never left bare for its readers to read: a name no policy answers is no object of the view's
			Deny(Reason::NO_ACCESS, "no access to object " + Shown(key));
		}
		return NamePath::FromKey(policy.canonical.empty() ? key : policy.canonical).Parts();
	}

	//! spec 169: a principal's view read as its reader would read its query - parsed (one SELECT), rewritten here
	//! under the reader's grants with each name read as the canonical key it stores; the rewrite's text then stands
	//! for the view's SQL. A view reached again inside itself, or nested past 16, is refused.
	string InvokerRead(const string &view, const string &query) {
		for (auto &open : invoker_views) {
			if (StringUtil::CIEquals(open, view)) {
				invoker_shape_error = true;
				Deny(Reason::POLICY_ERROR, "the view " + Shown(view) + " reads itself");
			}
		}
		if (invoker_views.size() >= 16) {
			invoker_shape_error = true;
			Deny(Reason::POLICY_ERROR, "the view " + Shown(view) + " nests views deeper than 16");
		}
		bool outermost = invoker_views.empty();
		auto saved_scope = std::move(cte_scope);
		auto saved_recurring = std::move(recurring_scope);
		auto saved_catalog = std::move(use_catalog);
		auto saved_schema = std::move(use_schema);
		cte_scope.clear();
		recurring_scope.clear();
		use_catalog.clear();
		use_schema.clear();
		invoker_views.push_back(view);
		auto restore = [&]() {
			invoker_views.pop_back();
			cte_scope = std::move(saved_scope);
			recurring_scope = std::move(saved_recurring);
			use_catalog = std::move(saved_catalog);
			use_schema = std::move(saved_schema);
		};
		string read;
		try {
			auto select = store.InstantiateSelect(query, template_options);
			RewriteQueryNode(*select->node);
			read = select->ToString();
		} catch (BinderException &) {
			restore();
			if (invoker_shape_error || !outermost) {
				throw; // the views' own nesting, or the outermost view's to say
			}
			// what the view reads is its author's query, not the reader's: the refusal names the view the reader
			// wrote, never an object the reader was not shown (spec 155) - the reason noted by the refusal stays
			throw BinderException("acl_rewrite: the view %s reads what this principal may not read", Shown(view));
		} catch (ParserException &) {
			restore();
			NoteDenyReason(Reason::POLICY_ERROR);
			throw BinderException("acl_rewrite: the view %s does not read as a query", Shown(view));
		}
		restore();
		invoker_bytes += read.size();
		if (invoker_bytes > MAX_INVOKER_READ_BYTES) {
			// a view read twice per level doubles per level: bounded here, not by the time it takes
			invoker_shape_error = true;
			Deny(Reason::POLICY_ERROR, "the view " + Shown(view) + " composes a read past " +
			                               std::to_string(MAX_INVOKER_READ_BYTES / (1024 * 1024)) + " MiB");
		}
		return read;
	}

	//! spec 268: a view that stands over an object of its live schema alias is the operator's cover of it (a
	//! principal's view never takes such a name): taken away, the object would be read in its place
	void RequireNothingUncovered(const DdlTarget &target, const string &key) {
		if (store.LiveAliasHolds(target.vcat, target.vname, client_context)) {
			Deny(Reason::DDL_HOME, "" + Shown(key) +
			                           " stands over an object of its live schema alias - it is the "
			                           "operator's to drop or rename");
		}
	}

	void RewriteDropStatement(DropStatement &stmt) {
		if (!stmt.info) {
			Deny(Reason::STATEMENT_TYPE, "unsupported DROP form");
		}
		auto &info = *stmt.info;
		if (info.type == CatalogType::SECRET_ENTRY) {
			RewriteDropSecret(info);
			return;
		}
		if (info.type != CatalogType::TABLE_ENTRY && info.type != CatalogType::VIEW_ENTRY) {
			Deny(Reason::STATEMENT_TYPE, "only tables and views can be dropped through the ACL");
		}
		auto key = Key(info.GetQualifiedName());
		DdlTarget target;
		TablePolicy visible;
		auto *temp_context = TempScanContext();
		if (key != VirtualKey(info.GetQualifiedName()) && temp_context && BareName(info.GetQualifiedName()) &&
		    TempCatalogHas(*temp_context, info.GetQualifiedName().Name().GetIdentifierName()) &&
		    !store.ResolveTable(principal, key, visible) && TryTempDrop(info)) {
			// spec 114: a bare name the session's schema has no object for and the session's temp catalog
			// has is the temp, as a read finds it. Only where that is known (the Flight door's context):
			// elsewhere the drop is the home's, as before
			return;
		}
		if (!store.ResolveDdlTarget(principal, key, "drop", target)) {
			// the session's own temp table drops natively, symmetric with how it resolves (spec 050)
			if (TryTempDrop(info)) {
				return;
			}
			Deny(Reason::DDL_HOME, "no schema of the catalog allows dropping " + Shown(key));
		}
		Note(key, "drop");
		TablePolicy existing;
		if (store.ResolveTable(principal, key, existing) && existing.is_view) {
			// a view has no physical object behind it: the record is the whole of it
			RequireNothingUncovered(target, key);
			drop_statement = true;
			follow_ups.push_back(
			    AclRecord("acl_drop_relation", {Value(target.vcat), Value(target.vname), Value("skip")}));
			return;
		}
		if (target.virtual_only) {
			Deny(Reason::DDL_HOME,
			     "" + Shown(key) + " is granted VIRTUAL ONLY, so its physical object is not this role's to drop");
		}
		auto name = info.GetQualifiedName().Name();
		info.SetQualifiedName(ParsePhysName(NamePath::ChildKey(target.phys_schema, name.GetIdentifierName())));
		// spec 113: the drop stays the one object the capability covers. duckdb's own CASCADE takes no
		// other entry, but a home in another engine (postgres) would drop what depends on it there:
		// the cascade is taken off, and an object with dependents refuses natively
		info.cascade = false;
		if (target.needs_record) {
			// the record goes with the object it described; 'skip' because a name may have none
			follow_ups.push_back(
			    AclRecord("acl_drop_relation", {Value(target.vcat), Value(target.vname), Value("skip")}));
		}
		NoteSourceDdl(target.phys_schema, name.GetIdentifierName()); // spec 214
	}

	//! spec 113: `ALTER TABLE|VIEW <name> RENAME TO <new>` inside a granted schema - how dbt swaps a
	//! model in. A rename drops the old name and creates the new one, so it is priced at both on the one
	//! schema that hosts it; every other ALTER stays refused.
	void RewriteAlterStatement(AlterStatement &stmt) {
		if (!stmt.info) {
			Deny(Reason::STATEMENT_TYPE, "unsupported ALTER form");
		}
		auto &info = *stmt.info;
		Identifier new_name;
		bool view_form = false;
		if (info.type == AlterType::ALTER_TABLE &&
		    info.Cast<AlterTableInfo>().alter_table_type == AlterTableType::RENAME_TABLE) {
			new_name = info.Cast<RenameTableInfo>().new_table_name;
		} else if (info.type == AlterType::ALTER_VIEW &&
		           info.Cast<AlterViewInfo>().alter_view_type == AlterViewType::RENAME_VIEW) {
			new_name = info.Cast<RenameViewInfo>().new_view_name;
			view_form = true;
		} else {
			Deny(Reason::STATEMENT_TYPE,
			     "statement type ALTER is not permitted under ACL - only RENAME TO inside a granted schema");
		}
		auto key = Key(info.GetQualifiedName());
		string home, leaf;
		NamePath::SplitLeaf(key, home, leaf);
		auto new_key = NamePath::ChildKey(home, new_name.GetIdentifierName());
		DdlTarget from, to;
		if (!store.ResolveDdlTarget(principal, key, "drop", from)) {
			Deny(Reason::DDL_HOME, "no schema of the catalog allows renaming " + Shown(key));
		}
		if (!store.ResolveDdlTarget(principal, new_key, "create", to) || to.vcat != from.vcat ||
		    to.schema_path != from.schema_path || !NamePath::KeyEquals(to.phys_schema, from.phys_schema)) {
			Deny(Reason::DDL_HOME, "RENAME drops " + Shown(key) + " and creates \"" + new_key +
			                           "\", so it needs create and drop on the schema that hosts both");
		}
		RequireNoCaseSibling(to);
		Note(key, "drop");
		Note(new_key, "create");
		if (from.virtual_only) {
			Deny(Reason::DDL_HOME,
			     "" + Shown(key) + " is granted VIRTUAL ONLY, so its physical object is not this role's to rename");
		}
		// a live alias resolves any name under it, so "taken" is a record of the catalog; a physical
		// object of that name makes the ALTER itself fail - judged inside the client's own transaction
		// (dbt swaps in one), which a look from the store's connection would not see
		auto new_phys = NamePath::ChildKey(from.phys_schema, new_name.GetIdentifierName());
		if (store.CatalogObjectExists(to.vcat, to.vname, "relation")) {
			Deny(Reason::DDL_HOME, "" + Shown(new_key) + " already exists");
		}
		if (store.CatalogRelationDeclared(from.vcat, from.vname)) {
			Deny(Reason::DDL_HOME, "\"" + key +
			                           "\" carries the operator's declarations (a predicate, columns, keys, references "
			                           "or grants by name), which are tied to its name - it is not renamed");
		}
		if (MetadataSurfaceOf(to.vname)) {
			Deny(Reason::DDL_HOME, "" + Shown(new_key) + " is a metadata surface's name");
		}
		TablePolicy existing;
		bool resolved = store.ResolveTable(principal, key, existing);
		if (resolved && !existing.is_view && !existing.phys.empty() &&
		    !NamePath::KeyEquals(
		        NamePath::FromKey(existing.phys).ToKey(),
		        NamePath::ChildKey(from.phys_schema, info.GetQualifiedName().Name().GetIdentifierName()))) {
			// a record declared over an object elsewhere: renaming the home's object of that name would
			// re-point the record at it (the review's finding) - the record is the operator's
			Deny(Reason::DDL_HOME, "" + Shown(key) + " is declared over " + existing.phys +
			                           ", not over this schema's own object - it is not renamed");
		}
		if (resolved && existing.is_view) {
			// a view record: nothing physical, the record is the whole of it
			if (!view_form) {
				Deny(Reason::DDL_HOME, "" + Shown(key) + " is a view - ALTER VIEW renames it");
			}
			RequireNothingUncovered(from, key);
			if (store.LiveAliasHolds(to.vcat, to.vname, client_context)) {
				// spec 170's rule for a CREATE VIEW: the view would read in the object's place, under its grants
				Deny(Reason::DDL_HOME,
				     "" + Shown(new_key) +
				         " is already an object of its live schema alias - a view takes another name");
			}
			drop_statement = true;
			follow_ups.push_back(
			    AclRecord("acl_rename_relation", {Value(from.vcat), Value(from.vname), Value(to.vname)}));
			return;
		}
		auto name = info.GetQualifiedName().Name();
		info.SetQualifiedName(ParsePhysName(NamePath::ChildKey(from.phys_schema, name.GetIdentifierName())));
		follow_ups.push_back(
		    AclRecord("acl_rename_relation", {Value(from.vcat), Value(from.vname), Value(to.vname), Value(new_phys)}));
		NoteSourceDdl(from.phys_schema, name.GetIdentifierName(), new_name.GetIdentifierName()); // spec 214: both names
	}

	//===------------------------------------------------------------------===//
	// Query nodes
	//===------------------------------------------------------------------===//
	void RewriteQueryNode(QueryNode &node) {
		// CTE names shadow catalog objects within this node and its descendants (scoped) - as duckdb's binder scopes
		// them (spec 169's review, the rule spec 138's ScopedReferences follows): a CTE's definition sees the CTEs
		// written before it and those around it, never itself nor a later sibling; only a recursive CTE's right side
		// sees its own name (RECURSIVE_CTE_NODE below). A name the binder reads in the catalog is resolved here too -
		// a self or forward reference skipped as a CTE read a physical table or a file past the gate
		auto saved_scope = cte_scope;
		auto saved_recurring = recurring_scope;
		for (auto &entry : node.cte_map.map) {
			if (entry.second->query_node) {
				RewriteQueryNode(*entry.second->query_node);
			}
			cte_scope.insert(entry.first.GetIdentifierName());
		}
		ParsedExpressionIterator::EnumerateQueryNodeModifiers(
		    node, [&](unique_ptr<ParsedExpression> &child) { RewriteExpr(child); });

		if ((creating_view || !invoker_views.empty()) &&
		    (node.type == QueryNodeType::INSERT_QUERY_NODE || node.type == QueryNodeType::UPDATE_QUERY_NODE ||
		     node.type == QueryNodeType::DELETE_QUERY_NODE || node.type == QueryNodeType::MERGE_QUERY_NODE)) {
			// spec 169: a view reads - a data-modifying CTE in it would write as each of its readers
			Deny(Reason::STATEMENT_TYPE, "a view only reads: a data-modifying statement in it is not permitted");
		}
		switch (node.type) {
		case QueryNodeType::SELECT_NODE:
			RewriteSelectNode(node.Cast<SelectNode>());
			break;
		case QueryNodeType::SET_OPERATION_NODE:
			for (auto &child : node.Cast<SetOperationNode>().children) {
				RewriteQueryNode(*child);
			}
			break;
		case QueryNodeType::CTE_NODE: {
			auto &cte = node.Cast<CTENode>();
			if (cte.query) {
				RewriteQueryNode(*cte.query);
			}
			if (cte.child) {
				RewriteQueryNode(*cte.child);
			}
			break;
		}
		case QueryNodeType::RECURSIVE_CTE_NODE: {
			auto &rcte = node.Cast<RecursiveCTENode>();
			if (rcte.left) {
				RewriteQueryNode(*rcte.left);
			}
			cte_scope.insert(rcte.ctename.GetIdentifierName()); // its right side reads itself, its left side does not
			// and, under USING KEY, as `recurring.<name>` (duckdb binds it by its last two parts)
			recurring_scope.insert(rcte.ctename.GetIdentifierName());
			if (rcte.right) {
				RewriteQueryNode(*rcte.right);
			}
			// USING KEY's targets are expressions duckdb binds (duckdb's own iterator does not walk them): gated like
			// any other
			for (auto &target : rcte.key_targets) {
				RewriteExpr(target);
			}
			break;
		}
		case QueryNodeType::INSERT_QUERY_NODE:
			RewriteInsertNode(node.Cast<InsertQueryNode>());
			break;
		case QueryNodeType::UPDATE_QUERY_NODE:
			RewriteUpdateNode(node.Cast<UpdateQueryNode>());
			break;
		case QueryNodeType::DELETE_QUERY_NODE:
			RewriteDeleteNode(node.Cast<DeleteQueryNode>());
			break;
		case QueryNodeType::MERGE_QUERY_NODE:
			RewriteMergeNode(node.Cast<MergeQueryNode>());
			break;
		default:
			Deny(Reason::STATEMENT_TYPE, "query node type is not permitted under ACL");
		}
		cte_scope = saved_scope;
		recurring_scope = saved_recurring;
	}

	//! spec 159: a policy read, in place of the object (its alias, column aliases and sample kept), and noted to be
	//! bound as a statement of its own before the statement is optimized (spec 157's guards): a read that binds alone
	//! has no name left to bind to the principal's - a relation before it, a correlated query, a write's target
	unique_ptr<TableRef> ReadRef(unique_ptr<SelectStatement> select_stmt, const string &vname, BaseTableRef &original) {
		Identifier alias = original.alias.empty() ? Identifier(vname) : original.alias;
		return ReadRef(std::move(select_stmt), alias, std::move(original.column_name_alias),
		               std::move(original.sample));
	}

	unique_ptr<TableRef> ReadRef(unique_ptr<SelectStatement> select_stmt, const Identifier &alias,
	                             vector<Identifier> column_aliases, unique_ptr<SampleOptions> sample) {
		Guard(GuardRead::Kind::READ, select_stmt->ToString());
		auto sub = make_uniq<SubqueryRef>(std::move(select_stmt), alias);
		sub->column_name_alias = std::move(column_aliases);
		sub->sample = std::move(sample);
		return std::move(sub);
	}

	//! spec 159: a call whose arguments name nothing of the principal's query (constants: a parameter cannot be bound
	//! alone) - its template
	//! and its grant's wrapper are bound alone first like a relation's read; one that names a column is correlated on
	//! purpose
	bool ClosedArguments(FunctionExpression &function) {
		for (auto &arg : function.GetArgumentsMutable()) {
			if (!Spliceable(*arg.GetExpressionMutable(), false)) {
				return false;
			}
		}
		return true;
	}

	//! spec 144: an item duckdb expands into several columns - one with a star anywhere in it (`* LIKE '…'`, which it
	//! turns into COLUMNS(), `1 + COLUMNS('a|b')`, `min(COLUMNS(*))`) but the argument of COUNT(tbl.*), which it
	//! rewrites into one count (FindStarExpression's own walk). duckdb names each column - and an alias it carries
	//! over onto every one of them
	static bool ExpandsStar(const ParsedExpression &expr) {
		if (expr.GetExpressionClass() == ExpressionClass::STAR) {
			return true;
		}
		// COUNT(tbl.*) [OVER ...]: its star is one count, not columns
		bool count_star = false;
		if (expr.GetExpressionClass() == ExpressionClass::FUNCTION) {
			auto &function = expr.Cast<FunctionExpression>();
			count_star = StringUtil::CIEquals(function.FunctionName().GetIdentifierName(), "count") &&
			             function.GetArguments().size() == 1;
		} else if (expr.GetExpressionClass() == ExpressionClass::WINDOW) {
			count_star =
			    StringUtil::CIEquals(expr.Cast<WindowExpression>().FunctionName().GetIdentifierName(), "count");
		}
		bool found = false;
		ParsedExpressionIterator::EnumerateChildren(expr, [&](const ParsedExpression &child) {
			if (found || (count_star && child.GetExpressionClass() == ExpressionClass::STAR)) {
				return;
			}
			found = ExpandsStar(child);
		});
		return found;
	}

	//! A result column keeps the name duckdb would give it as written. The gate qualifies every
	//! admitted call (spec 072), and a header of `"system".main.lower(x)` where the principal wrote
	//! `lower(x)` is a wrong answer to a client that reads column names - so an item without an alias
	//! is given the name it has now, before the rewrite touches it. What duckdb names a column is the
	//! item's own GetName(), so this reproduces the header exactly.
	void KeepItemNames(vector<unique_ptr<ParsedExpression>> &items) {
		for (auto &item : items) {
			if (!item || !item->GetAlias().empty()) {
				continue;
			}
			auto expression_class = item->GetExpressionClass();
			if (expression_class == ExpressionClass::STAR || expression_class == ExpressionClass::COLUMN_REF ||
			    expression_class == ExpressionClass::CONSTANT || ExpandsStar(*item)) {
				// a star expands, a column or a constant is its own name - and a bare column reference
				// aliased to itself is a self-reference to the binder when it is a keyword it resolves
				// late (`SELECT current_date`)
				continue;
			}
			item->SetAlias(item->GetName());
		}
	}

	void RewriteSelectNode(SelectNode &node) {
		KeepItemNames(node.select_list);
		// spec 119: a metadata surface in this FROM reads its narrowing from this WHERE (as written - the
		// FROM is rewritten before it)
		auto outer_where = listing_where;
		listing_where = node.where_clause.get();
		// spec 224 B: a level statement's page - its FROM is the surface alone, so the next listing built is its own
		ListingPage page;
		if (ListingPageOf(node, page)) {
			listing_page = make_uniq<ListingPage>(std::move(page));
		}
		RewriteTableRef(node.from_table);
		listing_page.reset();
		listing_where = outer_where;
		for (auto &item : node.select_list) {
			RewriteExpr(item);
		}
		RewriteExpr(node.where_clause);
		RewriteExpr(node.having);
		RewriteExpr(node.qualify);
		for (auto &group : node.groups.group_expressions) {
			RewriteExpr(group);
		}
	}

	void RewriteInsertNode(InsertQueryNode &node) {
		auto policy = ResolveDmlTarget(node.table_ref, node.qualified_name, "insert");
		auto vname = dml_target_name;
		// the written column names are the virtual ones: map them back onto the physical table
		for (auto &column : node.columns) {
			column = MapWrittenColumn(policy, column, vname);
		}
		if (node.select_statement && node.select_statement->node) {
			auto caps = dml_target_caps;
			auto temp = dml_target_temp;
			in_insert_source = true;
			try {
				RewriteQueryNode(*node.select_statement->node);
			} catch (...) {
				in_insert_source = false;
				throw;
			}
			in_insert_source = false;
			dml_target_caps = caps;
			dml_target_temp = temp;
		}
		ApplyInsertPolicy(node, policy, vname);
		ApplyComputedInsert(node, policy, vname); // spec 172
		ApplyInsertCheck(node, policy, vname);
		auto conflict_update = ConflictUpdatePolicy(node, policy, vname);
		ApplyConflictPolicy(node, policy, conflict_update, vname);
		bool updates_existing =
		    node.on_conflict_info && (node.on_conflict_info->action_type == OnConflictAction::UPDATE ||
		                              node.on_conflict_info->action_type == OnConflictAction::REPLACE);
		if (!updates_existing) {
			// spec 145: a plain INSERT's RETURNING returns what the principal wrote and the defaults (a generated key)
			// - nothing it did not have; an upsert's returns the row already there: a read
			policy.returning_refused.clear();
		} else if (!conflict_update.returning_refused.empty()) {
			policy.returning_refused = conflict_update.returning_refused;
		}
		for (auto &item : node.returning_list) {
			RewriteExpr(item);
			MapColumnRefs(item, policy, vname); // RETURNING names the target's own columns
			// An INSERT target binds under its table name - DuckDB ignores an alias here, with or
			// without the ACL - so a qualifier the principal wrote is mapped rather than aliased.
			MapTargetQualifier(item, vname, node.qualified_name.Name().GetIdentifierName());
		}
		RequireReadableReturning(node.returning_list, policy, vname, node.qualified_name.Name());
	}

	//! spec 145: what a DML statement's own conditions may read of its target where a role the verb unites may not read
	//! it: only the columns EVERY role holding the verb reads as stored (none masks or narrows them) - the verb's union
	//! would let one role's columns be read on another role's rows (the focused review's oracle). `restricted`: some
	//! such role narrows the columns at all
	TablePolicy VerbReadScope(const string &key, const string &verb, const TablePolicy &verb_policy, bool &restricted) {
		restricted = false;
		// spec 158: what each role reads plainly, as a test on names - listed (ONLY) or every column but some (EXCEPT)
		bool except = false;            // the intersection so far leaves out `allowed` rather than listing it
		case_insensitive_set_t allowed; // ONLY: the names; EXCEPT: the names left out
		for (auto &role : principal.roles) {
			auto one = principal;
			one.roles = {role};
			TablePolicy own;
			if (!store.ResolveTable(one, key, own, verb) || !own.caps.count(verb) ||
			    (!own.ColumnsNarrowed() && !own.exposes_nothing)) {
				continue; // no grant here, no such verb, or every column as stored
			}
			bool mine_except = own.columns_excluded && !own.exposes_nothing;
			// spec 156: a role whose grants leave no column reads none here - never "every column"
			case_insensitive_set_t mine;
			if (mine_except) {
				mine = own.excluded_columns;
				for (auto &mask : own.injections) {
					mine.insert(mask.first);
				}
			} else if (!own.exposes_nothing) {
				mine = own.visible_columns;
				for (auto &mask : own.injections) {
					mine.erase(mask.first);
				}
			}
			if (!restricted) {
				allowed = std::move(mine);
				except = mine_except;
				restricted = true;
				continue;
			}
			case_insensitive_set_t both;
			if (except && mine_except) {
				both = allowed; // both leave out: what either leaves out
				both.insert(mine.begin(), mine.end());
			} else if (!except && !mine_except) {
				for (auto &name : allowed) {
					if (mine.count(name)) {
						both.insert(name);
					}
				}
			} else {
				auto &listed = except ? mine : allowed;
				auto &left_out = except ? allowed : mine;
				for (auto &name : listed) {
					if (!left_out.count(name)) {
						both.insert(name);
					}
				}
				except = false;
			}
			allowed = std::move(both);
		}
		auto scope = verb_policy;
		if (restricted) {
			scope.injections.clear();
			if (except) {
				scope.columns_excluded = true;
				scope.excluded_columns = allowed;
				scope.visible_columns.clear();
			} else {
				// a name no column has: an empty set would read as "every column"
				scope.columns_excluded = false;
				scope.visible_columns = allowed.empty() ? case_insensitive_set_t {"\x01"} : allowed;
			}
		}
		return scope;
	}

	//! spec 145: `ON CONFLICT … DO UPDATE` and `INSERT OR REPLACE` update a row that is already there - the `update`
	//! capability, under ITS policy (the union of the grant rows that hold it), never the insert's: an insert-only
	//! role updated through them, and an insert role beside an update role lifted the update's confinement.
	//! `OR REPLACE` has no SET to confine (duckdb writes every inserted column): refused under a row or column policy
	TablePolicy ConflictUpdatePolicy(InsertQueryNode &node, const TablePolicy &insert, const string &key) {
		if (!node.on_conflict_info || (node.on_conflict_info->action_type != OnConflictAction::UPDATE &&
		                               node.on_conflict_info->action_type != OnConflictAction::REPLACE)) {
			return insert;
		}
		TablePolicy update;
		if (!store.ResolveTable(principal, key, update, "update")) {
			Deny(Reason::NO_ACCESS, "no access to object " + Shown(key));
		}
		Note(update.canonical.empty() ? key : update.canonical, "update");
		if (!update.caps.count("update")) {
			Deny(Reason::CAPABILITY,
			     "update on " + Shown(key) +
			         " is not allowed - an ON CONFLICT DO UPDATE / INSERT OR REPLACE updates the row "
			         "already there");
		}
		RefuseVersionedWrite(key, "update", update); // spec 167
		if (update.exposes_nothing) {
			// spec 156: its column sets are empty, which below reads as "no column policy"
			Deny(Reason::POLICY_ERROR, "update on " + Shown(key) +
			                               " is not allowed: it exposes no column - an ON "
			                               "CONFLICT DO UPDATE / INSERT OR REPLACE updates the row "
			                               "already there");
		}
		if (node.on_conflict_info->action_type == OnConflictAction::REPLACE &&
		    (!update.rls.empty() || !update.injections.empty() || update.WritesNarrowed() ||
		     update.ColumnsNarrowed())) {
			Deny(Reason::WRITE_POLICY, "INSERT OR REPLACE into " + Shown(key) +
			                               " is not allowed under a row or column policy - write ON CONFLICT (…) DO "
			                               "UPDATE SET …, which the policy confines");
		}
		// what its SET and WHERE read and write of the row already there is never mapped column by column (an UPDATE's
		// is: MapReadable, field writes) - under a column policy, the update's or the one it reads under, refused as
		// ApplyInsertPolicy refuses an insert's (the re-review: hidden columns read, a hidden field written)
		auto column_policy = [](const TablePolicy &p) {
			return p.ColumnsNarrowed() || !p.injections.empty() || p.WritesNarrowed();
		};
		bool restricted = column_policy(update);
		if (!restricted && update.caps.count("select") && update.capability_rows_read) {
			TablePolicy read;
			restricted = store.ResolveTable(principal, key, read) && column_policy(read);
		} else if (!restricted) {
			// a role the update unites may not read: any update role's own column policy confines it (VerbReadScope)
			VerbReadScope(key, "update", update, restricted);
		}
		if (node.on_conflict_info->action_type == OnConflictAction::UPDATE && restricted) {
			Deny(Reason::WRITE_POLICY, "insert into " + Shown(key) +
			                               " cannot use ON CONFLICT DO UPDATE under a column policy - write an "
			                               "UPDATE, which the policy confines column by column");
		}
		// RETURNING returns the row already there: a read, as an UPDATE's (ResolveDmlTarget)
		if (!update.caps.count("select")) {
			update.returning_refused = "select on " + Shown(key) + " is not allowed";
		} else if (!update.capability_rows_read) {
			update.returning_refused =
			    "a role that may update " + Shown(key) + " but not read it would widen what RETURNING returns";
		}
		return update;
	}

	//! `ON CONFLICT … DO UPDATE` is an update wearing an insert's clothes, and it was going through
	//! untouched: its SET list decides what an existing row becomes, and the row it lands on may belong
	//! to someone else entirely. It carries the same policy as any other update (specs 011, 024) - spec 145: the
	//! update's own (`update`), the conflict target's condition the insert's
	void ApplyConflictPolicy(InsertQueryNode &node, const TablePolicy &insert, const TablePolicy &policy,
	                         const string &vname) {
		if (!node.on_conflict_info) {
			return;
		}
		auto &conflict = *node.on_conflict_info;
		RewriteExpr(conflict.condition);
		MapColumnRefs(conflict.condition, insert, vname);
		if (!conflict.set_info) {
			return;
		}
		for (auto &column : conflict.set_info->columns) {
			column = MapWrittenColumn(policy, column, vname);
			RequireWritableColumn(policy, column, vname);
		}
		for (auto &expr : conflict.set_info->expressions) {
			RewriteExpr(expr);
			MapColumnRefs(expr, policy, vname);
		}
		ApplySetInjections(*conflict.set_info, policy, vname);
		RewriteExpr(conflict.set_info->condition);
		MapColumnRefs(conflict.set_info->condition, policy, vname);
		// which rows it may update at all, and what they may become
		ConfineCondition(conflict.set_info->condition, WritePredicate(policy));
		ApplyUpdateCheck(*conflict.set_info, policy, vname, Identifier());
		if (auto predicate = WritePredicate(policy)) {
			// spec 277: duckdb computes the SET over every row that conflicts, those its WHERE refuses too
			for (auto &expr : conflict.set_info->expressions) {
				if (!IsGiven(*expr)) {
					expr = WhereAdmitted(std::move(expr), predicate->Copy());
				}
			}
		}
	}

	//! `RETURNING vname.col` -> `RETURNING <physical table>.col`: only for INSERT, where the target is
	//! bound by name. The other verbs keep the virtual name as an alias instead (ResolveDmlTarget).
	void MapTargetQualifier(unique_ptr<ParsedExpression> &expr, const string &vname, const string &phys_table) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &names = expr->Cast<ColumnRefExpression>().ColumnNamesMutable();
			if (names.size() >= 2) {
				auto &qualifier = names[names.size() - 2];
				string parent, last;
				NamePath::SplitLeaf(vname, parent, last);
				if (StringUtil::CIEquals(qualifier.GetIdentifierName(), last)) {
					qualifier = Identifier(phys_table);
				}
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(
		    *expr, [&](unique_ptr<ParsedExpression> &child) { MapTargetQualifier(child, vname, phys_table); });
	}

	void RewriteUpdateNode(UpdateQueryNode &node) {
		auto policy = ResolveDmlTarget(node.table, "update");
		auto vname = dml_target_name;
		auto reads = dml_read_policy; // spec 145: the conditions read under the read policy
		RewriteTableRef(node.from_table);
		if (node.set_info) {
			for (auto &column : node.set_info->columns) {
				column = MapWrittenColumn(policy, column, vname);
				RequireWritableColumn(policy, column, vname);
			}
			bool single = !node.from_table;
			auto target = TargetAliasOf(node.table);
			case_insensitive_set_t others;
			CollectRefNames(node.from_table.get(), others);
			for (auto &expr : node.set_info->expressions) {
				RewriteExpr(expr);
				MapColumnRefs(expr, policy, vname);
				MapReadable(expr, reads, vname, target, single, others);
			}
			// a grant's value column is assigned, not suggested: overriding the SET keeps the row
			// inside the principal's slice, and the predicate keeps the statement there too
			for (idx_t i = 0; i < node.set_info->columns.size() && i < node.set_info->expressions.size(); i++) {
				for (auto &injection : policy.injections) {
					if (StringUtil::CIEquals(injection.first, node.set_info->columns[i].GetIdentifierName())) {
						node.set_info->expressions[i] = InjectedValue(injection, vname);
						break;
					}
				}
			}
			ApplyComputedUpdate(*node.set_info, policy, vname,
			                    node.from_table ? TargetAliasOf(node.table) : Identifier()); // spec 172
			ApplyUpdateCheck(*node.set_info, policy, vname, target, single);
			RewriteExpr(node.set_info->condition);
			MapColumnRefs(node.set_info->condition, policy, vname,
			              node.from_table ? TargetAliasOf(node.table) : Identifier());
			MapReadable(node.set_info->condition, reads, vname, target, single, others);
			ConfineCondition(node.set_info->condition, TargetPredicate(policy, target, vname, others, single), others);
			NoteReadableGuard(vname, policy); // spec 157
		}
		for (auto &item : node.returning_list) {
			RewriteExpr(item);
			MapColumnRefs(item, policy, vname);
		}
		RequireReadableReturning(node.returning_list, policy, vname, TargetAliasOf(node.table));
	}

	//===------------------------------------------------------------------===//
	// spec 173: a door's load by key
	//===------------------------------------------------------------------===//
	static bool IsIngestKeyMarker(const ParsedExpression &expr) {
		if (expr.GetExpressionClass() != ExpressionClass::FUNCTION) {
			return false;
		}
		auto &function = expr.Cast<FunctionExpression>();
		return function.GetArguments().empty() && NameParts(function.GetQualifiedName()).size() == 1 &&
		       StringUtil::CIEquals(function.FunctionName().GetIdentifierName(), "acl_ingest_key");
	}

	//! The declared key of the load's target (spec 048), in its virtual names: none refuses the load
	vector<string> IngestKeyOf(const TablePolicy &policy, const string &vname) {
		auto key = store.DeclaredRelationKey(policy.canonical.empty() ? vname : policy.canonical);
		if (key.empty()) {
			Deny(Reason::POLICY_ERROR, "a load by key into " + Shown(vname) +
			                               " needs its declared key: ALTER VIRTUAL TABLE " + Shown(vname) +
			                               " SET PRIMARY KEY (...)");
		}
		return key;
	}

	//! A load by key compares and writes the key as stored: a key column the role reads masked or not at all (or, for a
	//! merge, writes masked) refuses the load - a mask substituted into the ON would match by the mask's value (a
	//! constant mask: every row), never by the key
	void RequirePlainKey(const vector<string> &key, const TablePolicy &policy, const string &vname) {
		for (auto &column : key) {
			auto physical = MapWrittenColumn(policy, Identifier(column), vname).GetIdentifierName();
			const TablePolicy *scopes[] = {&policy, &dml_read_policy};
			for (auto scope : scopes) {
				bool masked = false;
				for (auto &injection : scope->injections) {
					masked = masked || StringUtil::CIEquals(injection.first, physical);
				}
				if (masked || (scope->ColumnsNarrowed() && !scope->Readable(physical))) {
					Deny(Reason::WRITE_POLICY, "a load by key into " + Shown(vname) +
					                               " compares its key as stored, and \"" + column +
					                               "\" is masked or not readable for this role");
				}
			}
		}
	}

	//! `acl_ingest_key()` as a condition: `__acl_target.k = __acl_ingest.k AND ...`
	static unique_ptr<ParsedExpression> IngestKeyCondition(const vector<string> &key) {
		unique_ptr<ParsedExpression> condition;
		for (auto &column : key) {
			unique_ptr<ParsedExpression> equal = make_uniq<ComparisonExpression>(
			    ExpressionType::COMPARE_EQUAL,
			    make_uniq<ColumnRefExpression>(Identifier(column), Identifier("__acl_target")),
			    make_uniq<ColumnRefExpression>(Identifier(column), Identifier("__acl_ingest")));
			if (condition) {
				condition = make_uniq<ConjunctionExpression>(ExpressionType::CONJUNCTION_AND, std::move(condition),
				                                             std::move(equal));
			} else {
				condition = std::move(equal);
			}
		}
		return condition;
	}

	//! A `PARTITION BY acl_ingest_key()` anywhere in `expr`: the key's columns (the source's own names)
	static void ExpandIngestKeyPartitions(ParsedExpression &expr, const vector<string> &key) {
		if (expr.GetExpressionClass() == ExpressionClass::WINDOW) {
			auto &partitions = expr.Cast<WindowExpression>().PartitionsMutable();
			vector<unique_ptr<ParsedExpression>> expanded;
			for (auto &partition : partitions) {
				if (IsIngestKeyMarker(*partition)) {
					for (auto &column : key) {
						expanded.push_back(make_uniq<ColumnRefExpression>(Identifier(column)));
					}
				} else {
					expanded.push_back(std::move(partition));
				}
			}
			partitions = std::move(expanded);
		}
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](ParsedExpression &child) { ExpandIngestKeyPartitions(child, key); });
	}

	static bool IsKeyColumn(const vector<string> &key, const string &column) {
		for (auto &k : key) {
			if (StringUtil::CIEquals(k, column)) {
				return true;
			}
		}
		return false;
	}

	//! The door's MERGE (spec 173): ON the key, the source's last row per key, the key's columns never SET
	void ExpandIngestKey(MergeQueryNode &node, const TablePolicy &policy, const string &vname) {
		if (!node.join_condition || !IsIngestKeyMarker(*node.join_condition)) {
			return; // a load that appends composes no MERGE; any other marker is refused at bind
		}
		auto key = IngestKeyOf(policy, vname);
		RequirePlainKey(key, policy, vname);
		node.join_condition = IngestKeyCondition(key);
		if (node.source && node.source->type == TableReferenceType::SUBQUERY) {
			auto &subquery = node.source->Cast<SubqueryRef>();
			if (subquery.subquery && subquery.subquery->node &&
			    subquery.subquery->node->type == QueryNodeType::SELECT_NODE) {
				auto &select = subquery.subquery->node->Cast<SelectNode>();
				if (select.qualify) {
					ExpandIngestKeyPartitions(*select.qualify, key);
					// a NULL is no key value: PARTITION BY puts NULLs together, and such a row matches nothing - each
					// one is kept, so the merge inserts them all
					for (auto &column : key) {
						auto is_null = make_uniq<OperatorExpression>(
						    ExpressionType::OPERATOR_IS_NULL, make_uniq<ColumnRefExpression>(Identifier(column)));
						select.qualify = make_uniq<ConjunctionExpression>(
						    ExpressionType::CONJUNCTION_OR, std::move(select.qualify), std::move(is_null));
					}
				}
			}
		}
		for (auto &action_set : node.actions) {
			for (auto &action : action_set.second) {
				if (action->action_type != MergeActionType::MERGE_UPDATE || !action->update_info) {
					continue;
				}
				auto &info = *action->update_info;
				vector<Identifier> columns;
				vector<unique_ptr<ParsedExpression>> expressions;
				for (idx_t i = 0; i < info.columns.size(); i++) {
					if (!IsKeyColumn(key, info.columns[i].GetIdentifierName())) {
						columns.push_back(info.columns[i]);
						expressions.push_back(std::move(info.expressions[i]));
					}
				}
				if (columns.empty()) {
					// every column is the key's: a row that exists is the row the stream carries
					action->action_type = MergeActionType::MERGE_DO_NOTHING;
					action->update_info.reset();
					continue;
				}
				info.columns = std::move(columns);
				info.expressions = std::move(expressions);
			}
		}
	}

	//! The door's DELETE (spec 173): WHERE the key
	void ExpandIngestKey(DeleteQueryNode &node, const TablePolicy &policy, const string &vname) {
		if (node.condition && IsIngestKeyMarker(*node.condition)) {
			auto key = IngestKeyOf(policy, vname);
			RequirePlainKey(key, policy, vname);
			node.condition = IngestKeyCondition(key);
		}
	}

	void RewriteDeleteNode(DeleteQueryNode &node) {
		auto policy = ResolveDmlTarget(node.table, "delete");
		auto vname = dml_target_name;
		if (principal.arrow_ingest) {
			ExpandIngestKey(node, policy, vname);
		}
		auto reads = dml_read_policy; // spec 145: the conditions read under the read policy
		for (auto &using_ref : node.using_clauses) {
			RewriteTableRef(using_ref);
		}
		RewriteExpr(node.condition);
		MapColumnRefs(node.condition, policy, vname,
		              node.using_clauses.empty() ? Identifier() : TargetAliasOf(node.table));
		case_insensitive_set_t others;
		for (auto &using_ref : node.using_clauses) {
			CollectRefNames(using_ref.get(), others);
		}
		MapReadable(node.condition, reads, vname, TargetAliasOf(node.table), node.using_clauses.empty(), others);
		ConfineCondition(node.condition,
		                 TargetPredicate(policy, TargetAliasOf(node.table), vname, others, node.using_clauses.empty()),
		                 others);
		NoteReadableGuard(vname, policy); // spec 157
		for (auto &item : node.returning_list) {
			RewriteExpr(item);
			MapColumnRefs(item, policy, vname);
		}
		RequireReadableReturning(node.returning_list, policy, vname, TargetAliasOf(node.table));
	}

	//! A constant, a parameter, DEFAULT
	static bool IsGiven(const ParsedExpression &expr) {
		auto kind = expr.GetExpressionClass();
		return kind == ExpressionClass::CONSTANT || kind == ExpressionClass::PARAMETER ||
		       kind == ExpressionClass::DEFAULT;
	}

	//! An expression of a merge's branch, computed only over a target row the grant admits
	void Admit(unique_ptr<ParsedExpression> &expr, const TablePolicy &policy, const Identifier &alias,
	           const string &vname, const case_insensitive_set_t &others) {
		if (policy.rls.empty() || !expr || IsGiven(*expr)) {
			return; // a value of the statement's own: it reads no row
		}
		expr = WhereAdmitted(std::move(expr), TargetPredicate(policy, alias, vname, others));
	}

	//! spec 265: a merge that deletes needs what a DELETE needs - the capability, and the slice of the grants that hold
	//! it
	void ConfineMergeDelete(MergeIntoAction &action, const Identifier &alias, const string &vname,
	                        const case_insensitive_set_t &others) {
		if (dml_target_temp) {
			return;
		}
		TablePolicy removes;
		if (!store.ResolveTable(principal, vname, removes, "delete") || !removes.caps.count("delete")) {
			Deny(Reason::CAPABILITY, "delete on " + Shown(vname) + " is not allowed - this merge deletes rows");
		}
		RefuseVersionedWrite(vname, "delete", removes);
		if (removes.exposes_nothing) {
			Deny(Reason::POLICY_ERROR, "delete on " + Shown(vname) + " is not allowed: it exposes no column");
		}
		auto predicate = TargetPredicate(removes, alias, vname, others);
		if (predicate && action.condition) {
			action.condition = WhereAdmitted(std::move(action.condition), std::move(predicate));
		} else {
			AndInto(action.condition, std::move(predicate));
		}
	}

	//! spec 265: `USING (k)` of a merge as the condition it is, so the columns it names are mapped and judged as any -
	//! and a row filter is added to it (duckdb takes a condition or the list, never both)
	void JoinConditionOfUsing(MergeQueryNode &node, const Identifier &target, const string &vname) {
		if (node.using_columns.empty() || !node.source) {
			return;
		}
		Identifier source = node.source->alias;
		if (source.empty() && node.source->type == TableReferenceType::BASE_TABLE) {
			source = node.source->Cast<BaseTableRef>().Table();
		}
		if (source.empty()) {
			Deny(Reason::WRITE_POLICY, "a merge into " + Shown(vname) +
			                               " USING (…) needs its source to have an alias - or write its condition: ON");
		}
		for (auto &column : node.using_columns) {
			AndInto(node.join_condition,
			        make_uniq<ComparisonExpression>(ExpressionType::COMPARE_EQUAL,
			                                        make_uniq<ColumnRefExpression>(column, target),
			                                        make_uniq<ColumnRefExpression>(column, source)));
		}
		node.using_columns.clear();
	}

	void RewriteMergeNode(MergeQueryNode &node) {
		auto policy = ResolveDmlTarget(node.target, "merge");
		auto vname = dml_target_name;
		if (principal.arrow_ingest) {
			ExpandIngestKey(node, policy, vname);
		}
		auto reads = dml_read_policy; // spec 145: the conditions read under the read policy
		auto alias = TargetAliasOf(node.target);
		JoinConditionOfUsing(node, alias, vname);
		RewriteTableRef(node.source);
		RewriteExpr(node.join_condition);
		MapColumnRefs(node.join_condition, policy, vname, alias);
		case_insensitive_set_t others;
		CollectRefNames(node.source.get(), others);
		MapReadable(node.join_condition, reads, vname, alias, false, others);
		// The predicate joins the target rather than filters the result: a row outside the grant is
		// never matched, so no WHEN MATCHED branch can reach it.
		// spec 265: with a branch for the rows the source does not match, duckdb computes the condition and every
		// branch's expressions over those rows too - the ones the grant hides among them, where a plain comparison's
		// implicit cast may fail
		bool every_row = node.actions.count(MergeActionCondition::WHEN_NOT_MATCHED_BY_SOURCE) > 0;
		ConfineCondition(node.join_condition, TargetPredicate(policy, alias, vname, others), others, every_row);
		NoteReadableGuard(vname, policy); // spec 157
		for (auto &action_set : node.actions) {
			for (auto &action : action_set.second) {
				RewriteExpr(action->condition);
				MapColumnRefs(action->condition, policy, vname, alias);
				MapReadable(action->condition, reads, vname, alias, false, others);
				if (action->action_type == MergeActionType::MERGE_UPDATE &&
				    (HasWritePolicy(policy) || !policy.on_update.empty() || !policy.on_insert.empty()) &&
				    (!action->update_info || action->update_info->columns.empty())) {
					// `UPDATE SET *` / `UPDATE BY NAME` writes every column the source carries - the
					// grant's columns, values and fields are judged per named column, so name them
					Deny(Reason::WRITE_POLICY,
					     "the update branch of a merge into " + Shown(vname) + " must name its columns");
				}
				if (action_set.first == MergeActionCondition::WHEN_NOT_MATCHED_BY_SOURCE) {
					// ... but "not matched" now includes every row the predicate excluded, and this
					// branch acts on exactly those, so it needs the predicate of its own.
					if (action->condition && !IsGiven(*action->condition)) {
						Admit(action->condition, policy, alias, vname, others);
					} else {
						AndInto(action->condition, TargetPredicate(policy, alias, vname, others));
					}
				} else if (every_row && action_set.first == MergeActionCondition::WHEN_MATCHED) {
					Admit(action->condition, policy, alias, vname, others);
				}
				if (action->action_type == MergeActionType::MERGE_DELETE) {
					ConfineMergeDelete(*action, alias, vname, others);
				}
				if (action->update_info) {
					for (auto &column : action->update_info->columns) {
						column = MapWrittenColumn(policy, column, vname);
						RequireWritableColumn(policy, column, vname);
					}
					for (auto &expr : action->update_info->expressions) {
						RewriteExpr(expr);
						MapColumnRefs(expr, policy, vname, alias);
						MapReadable(expr, reads, vname, alias, false, others);
					}
					ApplySetInjections(*action->update_info, policy, vname);
					ApplyComputedUpdate(*action->update_info, policy, vname, alias); // spec 172
					ApplyUpdateCheck(*action->update_info, policy, vname, alias);
					RewriteExpr(action->update_info->condition);
					MapColumnRefs(action->update_info->condition, policy, vname, alias);
					MapReadable(action->update_info->condition, reads, vname, alias, false, others);
				}
				bool sees_target = action_set.first != MergeActionCondition::WHEN_NOT_MATCHED_BY_TARGET;
				for (auto &expr : action->expressions) {
					RewriteExpr(expr);
					MapColumnRefs(expr, policy, vname, alias);
					if (sees_target) {
						MapReadable(expr, reads, vname, alias, false, others);
					}
				}
				if (action->action_type == MergeActionType::MERGE_INSERT) {
					ApplyMergeInsertPolicy(*action, policy, vname);
					ApplyComputedMergeInsert(*action, policy, vname); // spec 172
					ApplyMergeInsertCheck(*action, policy, vname);
				}
				if (every_row && sees_target) {
					if (action->update_info) {
						for (auto &expr : action->update_info->expressions) {
							Admit(expr, policy, alias, vname, others);
						}
						Admit(action->update_info->condition, policy, alias, vname, others);
					}
					for (auto &expr : action->expressions) {
						Admit(expr, policy, alias, vname, others);
					}
				}
			}
		}
		for (auto &item : node.returning_list) {
			RewriteExpr(item);
			MapColumnRefs(item, policy, vname, alias);
		}
		RequireReadableReturning(node.returning_list, policy, vname, TargetAliasOf(node.target));
	}

	//===------------------------------------------------------------------===//
	// spec 172: values an object computes on a write
	//===------------------------------------------------------------------===//
	using ValueOf = std::function<unique_ptr<ParsedExpression>(const string &)>;

	//! One pass over a stored value: `new.<c>` becomes `value_of(c)` (never walked again - a client's expression is
	//! the client's), a SQL value keyword (`current_timestamp`) the call duckdb would make, any other bare column the
	//! target's (`target`, when another relation is in scope) - so a target aliased `new` reads its row, not the write
	static void SubstituteNew(unique_ptr<ParsedExpression> &expr, const ValueOf &value_of, const Identifier &target,
	                          const case_insensitive_set_t &params) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::LAMBDA) {
			auto &lambda = expr->Cast<LambdaExpression>();
			auto inner = params;
			if (lambda.Left().GetExpressionClass() == ExpressionClass::COLUMN_REF) {
				inner.insert(lambda.Left().Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName());
			}
			ParsedExpressionIterator::EnumerateChildren(lambda.Left(), [&](const ParsedExpression &child) {
				if (child.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
					inner.insert(child.Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName());
				}
			});
			SubstituteNew(lambda.RightMutable(), value_of, target, inner);
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &names = expr->Cast<ColumnRefExpression>().ColumnNamesMutable();
			if (params.count(names[0].GetIdentifierName())) {
				return;
			}
			if (names.size() == 2 && StringUtil::CIEquals(names[0].GetIdentifierName(), "new")) {
				expr = value_of(names[1].GetIdentifierName());
				return;
			}
			if (names.size() == 1 && IsValueKeyword(names[0].GetIdentifierName())) {
				expr = make_uniq<FunctionExpression>(
				    QualifiedName::FromPath({Identifier("system"), Identifier("main"),
				                             Identifier(ValueFunctionOf(names[0].GetIdentifierName()))}),
				    vector<unique_ptr<ParsedExpression>>());
				return;
			}
			if (names.size() == 1 && !target.empty()) {
				names.insert(names.begin(), target);
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(
		    *expr, [&](unique_ptr<ParsedExpression> &child) { SubstituteNew(child, value_of, target, params); });
	}

	//! One computed value as the write writes it: markers baked (the writer's), the system's calls written whole, then
	//! the one pass above
	unique_ptr<ParsedExpression> ComputedValue(const std::pair<string, string> &item, const Identifier &target,
	                                           const ValueOf &value_of) {
		auto value = store.InstantiateExpr(item.second, template_options);
		BakeMarkers(value, nullptr);
		QualifyTemplateCalls(value);
		SubstituteNew(value, value_of, target, case_insensitive_set_t());
		return value;
	}

	static bool Computes(const vector<std::pair<string, string>> &items, const string &column) {
		for (auto &item : items) {
			if (StringUtil::CIEquals(item.first, column)) {
				return true;
			}
		}
		return false;
	}

	//! An INSERT into an object that computes values: each one set (the client's value of that column dropped - the
	//! object's wins, as a grant's injection does), `new.<c>` the value the insert gives c (NULL when it writes none).
	//! Named columns are read by name; a drained stream (spec 042) is replaced in place by position
	void ApplyComputedInsert(InsertQueryNode &node, const TablePolicy &policy, const string &vname) {
		if (policy.on_insert.empty() && policy.on_update.empty()) {
			return;
		}
		if (node.on_conflict_info && (node.on_conflict_info->action_type == OnConflictAction::UPDATE ||
		                              node.on_conflict_info->action_type == OnConflictAction::REPLACE)) {
			Deny(Reason::WRITE_POLICY, "insert into " + Shown(vname) +
			                               " cannot use ON CONFLICT DO UPDATE / INSERT OR REPLACE: the object computes "
			                               "values on a write - write a MERGE");
		}
		if (policy.on_insert.empty()) {
			return; // an ON UPDATE alone: only the upsert above is the INSERT's to refuse
		}
		if (node.columns.empty() && !node.default_values && node.column_order != InsertColumnOrder::INSERT_BY_NAME) {
			for (auto &column : policy.write_order) {
				node.columns.emplace_back(MapWrittenColumn(policy, Identifier(column), vname));
			}
		}
		if (node.columns.empty() || node.default_values || node.column_order == InsertColumnOrder::INSERT_BY_NAME ||
		    !node.select_statement) {
			Deny(Reason::WRITE_POLICY,
			     "insert into " + Shown(vname) + " must name its columns: the object computes values on an INSERT");
		}
		auto position_of = [&](const string &column) {
			for (idx_t i = 0; i < node.columns.size(); i++) {
				if (StringUtil::CIEquals(node.columns[i].GetIdentifierName(), column)) {
					return optional_idx(i);
				}
			}
			return optional_idx();
		};
		auto null_value = []() {
			return ConstantExpression::FromValue(Value());
		};
		if (SourceIsOwnDrain(node)) {
			// spec 042's stream: by position, its width kept (a narrower stream fails the REPLACE, a wider the width)
			auto star = make_uniq<StarExpression>();
			auto &replacements = star->ReplaceListMutable();
			for (auto &item : policy.on_insert) {
				auto position = position_of(item.first);
				if (!position.IsValid()) {
					Deny(Reason::WRITE_POLICY, "insert into " + Shown(vname) + " cannot set \"" + item.first +
					                               "\", which it computes: the streamed shape does not carry it");
				}
				replacements[Identifier("__acl_w" + to_string(position.GetIndex()))] =
				    ComputedValue(item, Identifier(), [&](const string &column) -> unique_ptr<ParsedExpression> {
					    auto at = position_of(column);
					    return at.IsValid()
					               ? make_uniq<ColumnRefExpression>(Identifier("__acl_w" + to_string(at.GetIndex())))
					               : null_value();
				    });
			}
			auto source = make_uniq<SubqueryRef>(std::move(node.select_statement), Identifier("__acl_written"));
			for (idx_t i = 0; i < node.columns.size(); i++) {
				source->column_name_alias.emplace_back("__acl_w" + to_string(i));
			}
			auto select = make_uniq<SelectNode>();
			select->from_table = std::move(source);
			select->select_list.push_back(std::move(star));
			auto statement = make_uniq<SelectStatement>();
			statement->node = std::move(select);
			node.select_statement = std::move(statement);
			return;
		}
		// the source's width kept (`*`): one too wide still fails the insert's own width check (review), a column the
		// client wrote is replaced in place, one it did not write is appended
		auto star = make_uniq<StarExpression>();
		auto &replacements = star->ReplaceListMutable();
		vector<unique_ptr<ParsedExpression>> items;
		auto columns = node.columns;
		vector<std::pair<string, unique_ptr<ParsedExpression>>> appended;
		for (auto &item : policy.on_insert) {
			auto value = ComputedValue(item, Identifier(), [&](const string &column) -> unique_ptr<ParsedExpression> {
				auto at = position_of(column);
				return at.IsValid() ? make_uniq<ColumnRefExpression>(node.columns[at.GetIndex()]) : null_value();
			});
			auto at = position_of(item.first);
			if (at.IsValid()) {
				replacements[node.columns[at.GetIndex()]] = std::move(value);
			} else {
				columns.emplace_back(item.first);
				appended.emplace_back(item.first, std::move(value));
			}
		}
		items.push_back(std::move(star));
		for (auto &value : appended) {
			value.second->SetAlias(Identifier(value.first));
			items.push_back(std::move(value.second));
		}
		auto source = make_uniq<SubqueryRef>(std::move(node.select_statement), Identifier("__acl_written"));
		source->column_name_alias = node.columns;
		auto select = make_uniq<SelectNode>();
		select->from_table = std::move(source);
		select->select_list = std::move(items);
		auto statement = make_uniq<SelectStatement>();
		statement->node = std::move(select);
		node.select_statement = std::move(statement);
		node.columns = std::move(columns);
	}

	//! An UPDATE (or a MERGE's update branch) of an object that computes values: each one set on every row it updates,
	//! `new.<c>` the value this SET gives c (else c as it stands), a bare column the row's current value
	void ApplyComputedUpdate(UpdateSetInfo &set_info, const TablePolicy &policy, const string &vname,
	                         const Identifier &target) {
		// a column the object computes on an INSERT is never the client's to write: unless ON UPDATE computes it too,
		// an UPDATE that sets it leaves the row's value (the owner's rule - the client's value is overwritten)
		for (idx_t i = 0; i < set_info.columns.size() && i < set_info.expressions.size(); i++) {
			auto column = set_info.columns[i].GetIdentifierName();
			if (Computes(policy.on_insert, column) && !Computes(policy.on_update, column)) {
				set_info.expressions[i] = target.empty() ? make_uniq<ColumnRefExpression>(Identifier(column))
				                                         : make_uniq<ColumnRefExpression>(Identifier(column), target);
			}
		}
		if (policy.on_update.empty()) {
			return;
		}
		vector<std::pair<string, unique_ptr<ParsedExpression>>> values;
		for (auto &item : policy.on_update) {
			values.emplace_back(item.first,
			                    ComputedValue(item, target, [&](const string &column) -> unique_ptr<ParsedExpression> {
				                    for (idx_t i = 0; i < set_info.columns.size(); i++) {
					                    if (StringUtil::CIEquals(set_info.columns[i].GetIdentifierName(), column)) {
						                    return set_info.expressions[i]->Copy();
					                    }
				                    }
				                    if (target.empty()) {
					                    return make_uniq<ColumnRefExpression>(Identifier(column));
				                    }
				                    return make_uniq<ColumnRefExpression>(Identifier(column), target);
			                    }));
		}
		for (auto &value : values) {
			bool set = false;
			for (idx_t i = 0; i < set_info.columns.size(); i++) {
				if (StringUtil::CIEquals(set_info.columns[i].GetIdentifierName(), value.first)) {
					set_info.expressions[i] = std::move(value.second);
					set = true;
					break;
				}
			}
			if (!set) {
				set_info.columns.emplace_back(value.first);
				set_info.expressions.push_back(std::move(value.second));
			}
		}
	}

	//! A MERGE's insert branch writes a new row: the ON INSERT values as a plain INSERT has them
	void ApplyComputedMergeInsert(MergeIntoAction &action, const TablePolicy &policy, const string &vname) {
		if (policy.on_insert.empty()) {
			return;
		}
		if (action.default_values || action.insert_columns.empty() ||
		    action.column_order == InsertColumnOrder::INSERT_BY_NAME) {
			Deny(Reason::WRITE_POLICY, "the insert branch of a merge into " + Shown(vname) +
			                               " must name its columns: the object computes values on an INSERT");
		}
		vector<Identifier> columns;
		vector<unique_ptr<ParsedExpression>> items;
		vector<std::pair<string, unique_ptr<ParsedExpression>>> computed;
		for (auto &item : policy.on_insert) {
			computed.emplace_back(
			    item.first,
			    ComputedValue(item, Identifier(), [&](const string &column) -> unique_ptr<ParsedExpression> {
				    for (idx_t i = 0; i < action.insert_columns.size(); i++) {
					    if (StringUtil::CIEquals(action.insert_columns[i].GetIdentifierName(), column) &&
					        i < action.expressions.size()) {
						    return action.expressions[i]->Copy();
					    }
				    }
				    return ConstantExpression::FromValue(Value());
			    }));
		}
		for (idx_t i = 0; i < action.insert_columns.size() && i < action.expressions.size(); i++) {
			if (!Computes(policy.on_insert, action.insert_columns[i].GetIdentifierName())) {
				columns.push_back(action.insert_columns[i]);
				items.push_back(std::move(action.expressions[i]));
			}
		}
		for (auto &value : computed) {
			columns.emplace_back(value.first);
			items.push_back(std::move(value.second));
		}
		action.insert_columns = std::move(columns);
		action.expressions = std::move(items);
	}

	//! A grant's value column is assigned, not suggested - the same rule the UPDATE path applies
	void ApplySetInjections(UpdateSetInfo &set_info, const TablePolicy &policy, const string &vname) {
		for (idx_t i = 0; i < set_info.columns.size() && i < set_info.expressions.size(); i++) {
			for (auto &injection : policy.injections) {
				if (StringUtil::CIEquals(injection.first, set_info.columns[i].GetIdentifierName())) {
					set_info.expressions[i] = InjectedValue(injection, vname);
					break;
				}
			}
		}
	}

	//! A merge's INSERT branch writes a new row, so it carries the grant's column policy exactly as a
	//! plain INSERT does: only granted columns, and every injected value assigned rather than supplied.
	void ApplyMergeInsertPolicy(MergeIntoAction &action, const TablePolicy &policy, const string &vname) {
		if (!policy.WritesNarrowed() && policy.injections.empty()) {
			return;
		}
		if (action.default_values || action.insert_columns.empty() ||
		    action.column_order == InsertColumnOrder::INSERT_BY_NAME) {
			// without an explicit column list we do not know which physical columns are written
			Deny(Reason::WRITE_POLICY, "the insert branch of a merge into " + Shown(vname) + " must name its columns");
		}
		for (auto &column : action.insert_columns) {
			column = MapWrittenColumn(policy, column, vname);
			RequireWritableColumn(policy, column, vname);
		}
		if (policy.injections.empty()) {
			return;
		}
		vector<Identifier> columns;
		vector<unique_ptr<ParsedExpression>> items;
		for (idx_t i = 0; i < action.insert_columns.size() && i < action.expressions.size(); i++) {
			bool injected = false;
			for (auto &injection : policy.injections) {
				if (StringUtil::CIEquals(injection.first, action.insert_columns[i].GetIdentifierName())) {
					injected = true; // the supplied value is dropped: the grant assigns this column
					break;
				}
			}
			if (!injected) {
				columns.push_back(action.insert_columns[i]);
				items.push_back(std::move(action.expressions[i]));
			}
		}
		for (auto &injection : policy.injections) {
			columns.push_back(Identifier(injection.first));
			items.push_back(InjectedValue(injection, vname));
		}
		action.insert_columns = std::move(columns);
		action.expressions = std::move(items);
	}

	//===------------------------------------------------------------------===//
	// Table refs
	//===------------------------------------------------------------------===//
	void RewriteTableRef(unique_ptr<TableRef> &ref) {
		if (!ref) {
			return;
		}
		switch (ref->type) {
		case TableReferenceType::BASE_TABLE: {
			auto &base = ref->Cast<BaseTableRef>();
			// spec 139: an AT (time travel) clause is an expression duckdb evaluates while it binds the reference -
			// before it learns the catalog takes no time travel - so it is gated like any other: an admin function
			// there ran as the principal
			if (base.at_clause && base.at_clause->ExpressionMutable()) {
				RewriteExpr(base.at_clause->ExpressionMutable());
			}
			if (IsCteName(base)) {
				return; // a CTE reference, not a catalog object
			}
			{
				// spec 117: `platform.<view>` / `platform.main.<view>` - the system catalog, before any
				// virtual resolution (its name is reserved, so no virtual catalog can take it)
				string leaf;
				if (PlatformObjectName(NameParts(base.GetQualifiedName()), leaf)) {
					auto written = VirtualKey(base.GetQualifiedName());
					auto alias = base.alias.empty() ? base.Table() : base.alias;
					ref = BuildPlatformView(leaf, written, alias, std::move(base.column_name_alias));
					return;
				}
			}
			auto key = Key(base.GetQualifiedName());
			if (auto surface = MetadataSurfaceOf(key)) {
				// `FROM information_schema.tables` / `FROM duckdb_tables` - the view forms
				Note(key, "select");
				auto alias = base.alias.empty() ? base.Table() : base.alias;
				ref = BuildMetadataSubquery(surface, alias, std::move(base.column_name_alias));
				return;
			}
			if (metadata_only && describing == 0) {
				MetadataOnly("a read of " + Shown(key)); // DESCRIBE describes it; a read reads its rows
			}
			TablePolicy policy;
			if (!store.ResolveTable(principal, key, policy)) {
				// not virtual - the session's own temp table still answers (spec 050). Virtual wins
				// bare-name resolution, so this is reached only when no grant claims the name.
				if (TempAllowed() && TempQualified(base.GetQualifiedName())) {
					base.SetQualifiedName(TempWritten(base.GetQualifiedName()));
					return;
				}
				if (TempAllowed() && BareName(base.GetQualifiedName()) &&
				    TempResolves(base.Table().GetIdentifierName())) {
					auto virtual_name = base.Table();
					base.SetQualifiedName(TempName(virtual_name));
					if (base.alias.empty()) {
						base.alias = virtual_name;
					}
					return;
				}
				// spec 207: a name no virtual object answers may be a file duckdb reads by its name (`FROM
				// 's3://…/x.parquet'`): read as duckdb's binder reads it, it is the call it stands for, judged as
				// written
				if (auto replaced = ReplacementScanOf(base)) {
					ref = std::move(replaced);
					RewriteTableFunction(ref);
					return;
				}
				Deny(Reason::NO_ACCESS, "no access to object " + Shown(key));
			}
			// the read path needs the 'select' capability, just like DML paths need theirs (spec 003):
			// a write-only grant (e.g. an audit/ingest table) must not leak reads through either form
			// spec 116: one object, one name in the audit - the policy's own, however it was written
			Note(policy.canonical.empty() ? key : policy.canonical, "select");
			if (!policy.caps.count("select")) {
				Deny(Reason::CAPABILITY, "select on " + Shown(key) + " is not allowed");
			}
			// spec 167: the version the read names, under the grants' VERSIONS - carried to the source below
			if (!invoker_views.empty() &&
			    !StringUtil::CIEquals(policy.canonical, VirtualKey(base.GetQualifiedName()))) {
				// spec 169: a principal's view names its relations by their canonical keys; another reading here (a
				// catalog the reader holds no grant on, read as a schema path of the reader's own) is not its object
				Deny(Reason::NO_ACCESS, "the view reads " + Shown(VirtualKey(base.GetQualifiedName())) +
				                            ", which this principal cannot read");
			}
			if (policy.is_view) {
				if (base.at_clause) {
					Deny(Reason::STATEMENT_TYPE, "AT (...) names a version of a table - " + Shown(key) + " is a view");
				}
				if (!policy.invoker_query.empty()) {
					// spec 169: a principal's view is read under the reader's grants - its query, rewritten here, in
					// place of its shape inside what the reader's grants on the view wrapped it in
					auto read = InvokerRead(policy.canonical.empty() ? key : policy.canonical, policy.invoker_query);
					// spec 196: between the halves the grants wrapped the shape in - never looked for in the text
					policy.query = policy.invoker_before + read + policy.invoker_after;
				}
			} else {
				base.at_clause = VersionedAt(key, policy, std::move(base.at_clause));
			}
			if (policy.subquery_form) {
				ref = BuildTableSubquery(base.Table().GetIdentifierName(), policy, base);
			} else if (!policy.renames.empty() || !policy.casts.empty()) {
				// Renamed (or read through a cast, spec 099) but still writable: reads go through `SELECT * RENAME
				// (...)`, which renames BY NAME - a column added to the physical table can never shift an alias onto
				// another column. Writes keep the real table and map the names back (ResolveDmlTarget).
				ref = BuildRenamedSubquery(base.Table().GetIdentifierName(), policy, base);
			} else {
				// RENAME: swap the name for its physical target in place; it stays a real (writable) table.
				// Keep the virtual name as an alias so qualified references (vname.col) still resolve.
				auto virtual_name = base.Table();
				base.SetQualifiedName(ParsePhysName(policy.phys));
				NotePhysical(policy.phys, NamePath::ChildKey("", virtual_name.GetIdentifierName()), policy.canonical);
				if (base.alias.empty()) {
					base.alias = virtual_name;
				}
			}
			break;
		}
		case TableReferenceType::SUBQUERY: {
			auto &sub = ref->Cast<SubqueryRef>();
			if (sub.subquery && sub.subquery->node) {
				RewriteQueryNode(*sub.subquery->node);
			}
			break;
		}
		case TableReferenceType::JOIN: {
			auto &join = ref->Cast<JoinRef>();
			RewriteTableRef(join.left);
			RewriteTableRef(join.right);
			RewriteExpr(join.condition);
			// spec 139: NEAREST's ranking expression (the 2.0 grammar; duckdb's own iterator does not walk it either) -
			// a subquery there read an ungranted source and a call there skipped the function gate
			RewriteExpr(join.ranking_expression);
			if (!join.duplicate_eliminated_columns.empty()) {
				// the planner's own field: the parser never writes it, so a statement carrying it is no client's
				Deny(Reason::STATEMENT_TYPE, "table reference form is not permitted under ACL");
			}
			break;
		}
		case TableReferenceType::TABLE_FUNCTION:
			RewriteTableFunction(ref);
			break;
		case TableReferenceType::SHOW_REF:
			RewriteShowRef(ref);
			break;
		case TableReferenceType::PIVOT: {
			// PIVOT / UNPIVOT (spec 075): the source is a relation like any other - resolved, confined,
			// masked - and everything the pivot computes over it is an expression like any other: the
			// USING aggregates, the ON expressions, an IN list's entries and an IN (SELECT ...) subquery
			// all go through the gate. The names (groups, unpivot names) bind against the rewritten
			// source, so a column the grant hides is not there to pivot on.
			auto &pivot = ref->Cast<PivotRef>();
			RewriteTableRef(pivot.source);
			for (auto &aggregate : pivot.aggregates) {
				RewriteExpr(aggregate);
			}
			for (auto &column : pivot.pivots) {
				for (auto &expr : column.pivot_expressions) {
					RewriteExpr(expr);
				}
				for (auto &entry : column.entries) {
					RewriteExpr(entry.expr);
				}
				if (!column.pivot_enum.empty() && !pivot_enums.count(column.pivot_enum.GetIdentifierName())) {
					// spec 267: `FOR x IN <type>` names a user type of the node's - the parser's own is this
					// statement's (RewriteMultiStatement), and only that
					Deny(Reason::TYPE_DENIED, "PIVOT … IN " + Shown(column.pivot_enum.GetIdentifierName()) +
					                              " is not allowed: a pivot's values are written out, or read by "
					                              "IN (SELECT …)");
				}
				if (column.subquery) {
					RewriteQueryNode(*column.subquery);
				}
			}
			break;
		}
		case TableReferenceType::EMPTY_FROM:
			break;
		case TableReferenceType::EXPRESSION_LIST: {
			// A VALUES row is expressions like a select list: a function, a subquery over a physical
			// table, the identity keyword all sit there as they would anywhere else - and the walker
			// stepped over the whole list, so getvariable() and a scalar subquery over an ungranted
			// table both came through `VALUES (...)`, in FROM and in INSERT (spec 052 addendum 2026-09-17)
			auto &list = ref->Cast<ExpressionListRef>();
			for (auto &row : list.values) {
				for (auto &value : row) {
					RewriteExpr(value);
				}
			}
			break;
		}
		default:
			Deny(Reason::STATEMENT_TYPE, "table reference form is not permitted under ACL");
		}
	}

	//! A FROM-position table function. If it is a virtual table function for this role, expand it
	//! (RENAME-alias or SUBQUERY-macro with argument substitution); otherwise route it through the
	//! resolver seam (default-deny readers). Arguments are rewritten first so nested virtual names resolve.
	void RewriteTableFunction(unique_ptr<TableRef> &ref) {
		auto &tf = ref->Cast<TableFunctionRef>();
		if (!tf.function || tf.function->GetExpressionClass() != ExpressionClass::FUNCTION) {
			Deny(Reason::STATEMENT_TYPE, "unsupported table function form");
		}
		auto &function = tf.function->Cast<FunctionExpression>();
		auto vname = function.FunctionName().GetIdentifierName();
		auto leaf = vname;
		{
			// spec 117: `FROM platform.check_catalog(…)` / `platform.console_info()` - the read functions of the
			// system catalog; a management function in FROM is refused (it is called at the top level only)
			string platform_leaf;
			if (PlatformObjectName(NameParts(function.GetQualifiedName()), platform_leaf)) {
				RewritePlatformTableFunction(ref, function, platform_leaf, tf);
				return;
			}
		}

		TablePolicy policy;
		string resolved_name;
		if (ResolveVirtualFunction(function.GetQualifiedName(), true, policy, resolved_name)) {
			if (metadata_only && describing == 0) {
				MetadataOnly("the table function " + resolved_name); // a virtual function returns rows, whatever
				                                                     // it is named
			}
			vname = resolved_name; // the name the call resolved by: the audit's and the messages'; the alias
			                       // stays the written leaf
			// a call returns rows, so it is a read like any relation (spec 012). The check comes
			// before the template is expanded: a denied call never reaches bind.
			Note(vname, "select");
			if (!policy.caps.count("select")) {
				Deny(Reason::CAPABILITY, "select on table function " + Shown(vname) + " is not allowed");
			}
			// spec 166: named as the client wrote them - a rewritten argument's text names physical objects
			auto carrier_names = CarrierNames(function);
			RewriteFunctionArgs(function); // resolve virtual names inside the call arguments first
			Identifier alias = tf.alias.empty() ? Identifier(leaf) : tf.alias;
			bool closed = ClosedArguments(function);
			// spec 163: `f(…) AS a(c1, …)` renames what the caller reads - the outermost reference, around the grant's
			// wrapper, never the call inside it (there the wrapper's own names would read the caller's)
			auto column_aliases = std::move(tf.column_name_alias);
			bool system_target = !policy.subquery_form && SystemTableCall(ParsePhysName(policy.phys));
			if (!closed && !system_target) {
				// spec 164: the call as the caller's arguments leave it - each of those a NULL - bound alone first like
				// a closed call (spec 159): a name of the template's or the grant's that its source lost refuses
				// instead of binding to the caller's columns. A system table function's columns are fixed: nothing to
				// lose there
				Guard(GuardRead::Kind::NAMES_ONLY, ProbeCall(ref, leaf, policy, alias)->ToString());
			}

			if (policy.subquery_form) {
				ref = BuildFunctionSubquery(leaf, policy, function, tf, carrier_names);
			} else {
				// RENAME-alias: retarget the call to a physical/system function, keep the arguments
				function.SetQualifiedName(ParsePhysName(policy.phys));
				if (SystemTableCall(function.GetQualifiedName())) {
					QualifySystemCall(function); // spec 163: the system's, never a default-database macro's
				} else {
					// spec 163: a table macro binds its arguments inside its body - they are read beside the call
					vector<unique_ptr<ParsedExpression>> args;
					for (auto &arg : function.GetArgumentsMutable()) {
						args.push_back(arg.GetExpression().Copy());
					}
					if (NamesCallerColumns(args)) {
						idx_t i = 0;
						for (auto &arg : function.GetArgumentsMutable()) {
							arg.GetExpressionMutable() =
							    make_uniq<ColumnRefExpression>(carrier_names[i++], Identifier("__acl_args"));
						}
						ref = CallWithArguments(std::move(ref), args, alias, {}, carrier_names);
					}
				}
			}
			// a grant narrows what the function returns, whichever form it took (spec 011)
			WrapWithGrantPolicy(ref, policy, alias);
			if (closed && ref->type == TableReferenceType::SUBQUERY) {
				auto &sub = ref->Cast<SubqueryRef>();
				Guard(GuardRead::Kind::READ, sub.subquery->ToString()); // spec 159: bound alone first
			}
			if (!column_aliases.empty()) {
				ref->column_name_alias = std::move(column_aliases);
			}
			return;
		}
		if (auto surface = MetadataSurfaceOf(vname)) {
			// `FROM duckdb_tables()` - the function form of the same catalog. None of these take
			// arguments, and quietly dropping one would answer a question nobody asked.
			if (!function.GetArguments().empty()) {
				Deny(Reason::STATEMENT_TYPE, "" + Shown(vname) + " takes no arguments");
			}
			ref = BuildMetadataSubquery(surface, tf.alias.empty() ? Identifier(vname) : tf.alias,
			                            std::move(tf.column_name_alias));
			return;
		}
		if (StringUtil::CIEquals(vname, "acl_keys")) {
			// spec 048: the principal's declared keys, substituted before the gate exactly as the
			// references are - so it needs no hole in the gate either
			ref = BuildKeysSubquery(function, tf.alias.empty() ? Identifier(vname) : tf.alias);
			return;
		}
		if (StringUtil::CIEquals(vname, "acl_function_columns")) {
			// spec 115: parameters and result columns of the functions the principal can call - substituted
			// before the gate like acl_keys, so no hole in it either
			ref = BuildFunctionColumnsSubquery(function, tf.alias.empty() ? Identifier(vname) : tf.alias);
			return;
		}
		if (StringUtil::CIEquals(vname, "acl_lineage_definitions")) {
			// spec 129: the definition lineage of what the principal reads, where it holds `lineage` - substituted
			// before the gate like acl_references, so no hole in it either
			ref = BuildLineageDefinitionsSubquery(function, tf.alias.empty() ? Identifier(vname) : tf.alias);
			return;
		}
		if (StringUtil::CIEquals(vname, "acl_references")) {
			// spec 022: the principal's own view of the declared join paths. Substituted here, before
			// the function gate, exactly as the metadata surfaces are - so it needs no hole in the gate.
			ref = BuildReferencesSubquery(function, tf.alias.empty() ? Identifier(vname) : tf.alias);
			return;
		}
		if (metadata_only && describing == 0) {
			MetadataOnly("the table function " + vname); // past the metadata surfaces, a function returns rows
		}
		// A principal may drain the stream its own connection is filling, and no other (spec 042). The
		// function stays denied by the gate - this is not a hole in it but a statement the server
		// generated for this principal, recognised by the exact stream id the override recovered the
		// principal from. An id that is not that one is refused by the gate below, as it should be.
		// The drain function is acl_quack_scan_data for the embedded door (spec 063), or the legacy
		// scan_data_from_quack_client for a co-loaded stock quack - the gate must exempt either when it
		// is this principal's own stream. (acl_quack_scan_data also trips the acl_-prefix denial in the
		// gate, so without this exemption the door's own drain refuses itself.)
		if (!principal.ingest_stream.empty() &&
		    (StringUtil::CIEquals(vname, "acl_quack_scan_data") ||
		     StringUtil::CIEquals(vname, "scan_data_from_quack_client")) &&
		    !function.GetArguments().empty()) {
			// the id is the first argument; the client's call (quack f4328c5) adds the types and
			// `ordered :=` after it
			auto &arg = function.GetArguments()[0].GetExpression();
			if (arg.GetExpressionType() == ExpressionType::VALUE_CONSTANT) {
				auto value = arg.Cast<ConstantExpression>().GetLiteral().ToValue();
				if (!value.IsNull() && value.type().id() == LogicalTypeId::VARCHAR &&
				    value.GetValue<string>() == principal.ingest_stream) {
					// the principal's own stream: nothing to gate. The call is retargeted to the
					// embedded door's own function (spec 063, strategy B): the client composes the stock
					// name, and a stock quack co-loaded beside us owns that one. This - the AST, not the
					// text - is what makes the statement a drain for the audit (spec 069): its event says
					// so, and the session remembers the stream so the door's completion hook can tell
					// the load's outcome from any other statement's.
					function.SetQualifiedName(ParsePhysName("acl_quack_scan_data"));
					RequireDrainArguments(function);
					// spec 173: a drain into a table is a bulk load - the ingest capability on top of insert. The
					// client's drain is `INSERT INTO t SELECT * FROM <drain>`: a stream read anywhere else (an INSERT's
					// own WITH, a MERGE's source, a CTAS) has no target judged here, so it drains nothing
					if (!in_insert_source) {
						Deny(Reason::STATEMENT_TYPE, "a client's stream drains only into the source of an INSERT");
					}
					if (dml_target_temp ? !store.PrincipalMainCap(principal, "ingest")
					                    : !dml_target_caps.count("ingest")) {
						Deny(Reason::CAPABILITY, "ingest into " + Shown(dml_target_name) +
						                             " is not allowed: a bulk load needs the ingest capability");
					}
					Note(dml_target_name, "ingest");
					if (trail) {
						trail->detail = "drain"; // spec 196: the override notes it on the session with its text
					}
					return;
				}
			}
		}
		// spec 049: the Flight door's ingest INSERT reads the client's batches through arrow_scan.
		// The function stays denied by the gate - this statement is the server's own, marked by a
		// prefix only the door composes, and its source is the door's own bind input.
		if (principal.arrow_ingest && StringUtil::CIEquals(vname, "arrow_scan")) {
			// duckdb #25726: the stream is process-local bind input on the ref, never SQL text. The
			// door set it on this thread for this Prepare; without one duckdb's own bind refuses
			// ("requires an ArrowScanFactory bind input") - the same closed gate.
			auto factory = TakeArrowIngestFactory();
			if (factory) {
				tf.bind_info = std::move(factory);
			}
			// the door's factory hands its stream whole: read through duckdb's scan that pushes no projection or filter
			// into it (`arrow_scan` would read a projected column at the stream's position - a write that reads one
			// of the stream's columns but not the one before it read the wrong buffer, spec 172's e2e)
			function.SetQualifiedName(
			    QualifiedName::FromPath({Identifier("system"), Identifier("main"), Identifier("arrow_scan_dumb")}));
			return;
		}
		// not a virtual table function: the gate decides by its key (spec 072), and the call is emitted
		// qualified to the key that admitted it; then the arguments and any subquery argument
		bool as_user = false;
		GateFunction(function.GetQualifiedNameMutable(), FunctionKind::TABLE, "table function " + Shown(vname), false,
		             &as_user);
		RewriteFunctionArgs(function);
		if (tf.subquery && tf.subquery->node) {
			RewriteQueryNode(*tf.subquery->node);
		}
		if (as_user) {
			RouteToUserCall(ref, tf, function); // spec 207: a grant AS USER
		}
	}

	void RewritePlatformTableFunction(unique_ptr<TableRef> &ref, FunctionExpression &function, const string &leaf,
	                                  TableFunctionRef &tf) {
		auto shown = "platform." + leaf;
		auto platform_function = FindPlatformFunction(leaf);
		if (platform_function && !platform_function->table) {
			Deny(Reason::STATEMENT_TYPE, shown +
			                                 " is a management function - call it at the top level of a "
			                                 "statement: SELECT " +
			                                 shown + "(…) or CALL " + shown + "(…)");
		}
		if (!platform_function || PlatformHidden()) {
			Deny(Reason::NO_ACCESS, "no access to table function \"" + shown + "\"");
		}
		vector<Value> arguments;
		for (auto &argument : function.GetArguments()) {
			if (argument.HasName() || argument.GetExpression().GetExpressionClass() != ExpressionClass::CONSTANT) {
				// the arguments are judged (a catalog) or spliced into generated SQL before the call runs
				Deny(Reason::STATEMENT_TYPE, shown + " takes constant arguments");
			}
			arguments.push_back(argument.GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue());
		}
		string sql;
		try {
			if (!PlatformReadFunctionSql(store, principal, AdminRights(), leaf, arguments, sql)) {
				Deny(Reason::NO_ACCESS, "no access to table function \"" + shown + "\"");
			}
		} catch (BinderException &) {
			NoteDenyReason(Reason::MGMT_UNAUTHORIZED); // the authorizer's refusal, as the grammar's
			throw;
		}
		Note("platform.main." + StringUtil::Lower(leaf), "select");
		auto select_stmt = store.InstantiateSelect(sql, template_options, false);
		auto sub = make_uniq<SubqueryRef>(std::move(select_stmt), tf.alias.empty() ? Identifier(leaf) : tf.alias);
		sub->column_name_alias = std::move(tf.column_name_alias);
		ref = std::move(sub);
	}

	//! `DESCRIBE` / `SUMMARIZE` / `SHOW TABLES` (spec 025). These are what a client sends before it
	//! sends anything else, so refusing them left every ordinary tool talking to a wall.
	void RewriteShowRef(unique_ptr<TableRef> &ref) {
		auto &show = ref->Cast<ShowRef>();
		if (metadata_only && show.show_type == ShowType::SUMMARY) {
			MetadataOnly("SUMMARIZE"); // it reads every row
		}
		// spec 120.3: what DESCRIBE binds is described, never read - the one place a view-as session names an object
		struct Describing {
			idx_t &depth;
			explicit Describing(idx_t &depth_p) : depth(depth_p) {
				depth++;
			}
			~Describing() {
				depth--;
			}
		} describing_scope(describing);
		if (show.query) {
			// DESCRIBE (SELECT …) - the query is the principal's, and it is rewritten like any other
			RewriteQueryNode(*show.query);
			return;
		}
		if (show.show_type == ShowType::DESCRIBE || show.show_type == ShowType::SUMMARY) {
			// `DESCRIBE <name>` becomes `DESCRIBE (SELECT * FROM <name>)`: the same shape to the caller,
			// and the answer comes from the read path, so it describes what the principal can read
			// rather than what the physical table has.
			auto select = make_uniq<SelectNode>();
			select->select_list.push_back(make_uniq<StarExpression>());
			auto base = make_uniq<BaseTableRef>();
			base->SetQualifiedName(show.qualified_name);
			select->from_table = std::move(base);
			show.query = std::move(select);
			show.qualified_name = QualifiedName();
			RewriteQueryNode(*show.query);
			return;
		}
		// SHOW_UNQUALIFIED carries *what* to show in the name duckdb's transform put there - "tables",
		// "databases", "schemas", "variables", or __show_tables_expanded for SHOW ALL TABLES. Every one
		// of them used to be answered with the table listing, in the shape SHOW TABLES has: a client
		// asking which databases it had got back a list of tables (spec 031).
		auto asked = ShowTarget(show);
		if (asked == "variables") {
			// Session variables are not the principal's: only `ACL NATIVE` sets one, and `getvariable`
			// is denied for the same reason. Answering empty would claim the principal has none, when
			// the truth is that the ones which exist are none of its business (spec 031).
			Deny(Reason::STATEMENT_TYPE,
			     "SHOW VARIABLES is not available under ACL: session variables are not part of a "
			     "principal's catalog");
		}
		// spec 114: under a USE a bare SHOW TABLES is the session's schema - the filtered listing below
		auto bare_under_use =
		    asked == "tables" && show.show_type != ShowType::SHOW_FROM && (!use_catalog.empty() || !use_schema.empty());
		if (asked == "databases" || asked == "schemas" || asked == "__show_tables_expanded" ||
		    (asked == "tables" && show.show_type != ShowType::SHOW_FROM && !bare_under_use)) {
			auto surface = asked == "databases"                ? "show_databases"
			               : asked == "schemas"                ? "show_schemas"
			               : asked == "__show_tables_expanded" ? "show_tables_expanded"
			                                                   : "show_tables";
			string listing;
			if (!store.MetadataListing(principal, surface, listing)) {
				Deny(Reason::UNAVAILABLE, "metadata is not available: this policy source cannot enumerate " + asked);
			}
			AppendTempListing(surface, listing);
			ref = SubqueryOf(listing);
			return;
		}
		// SHOW TABLES [FROM <schema>] - the principal's own catalog in the shape SHOW TABLES has
		string sql;
		if (!store.MetadataListing(principal, "tables", sql)) {
			Deny(Reason::UNAVAILABLE, "metadata is not available: this policy source cannot enumerate tables");
		}
		string filter;
		if (show.show_type == ShowType::SHOW_FROM) {
			auto path = show.qualified_name.Path();
			vector<string> parts;
			for (auto &part : path) {
				if (!part.empty()) {
					parts.push_back(part.GetIdentifierName());
				}
			}
			auto name = show.qualified_name.Name().GetIdentifierName();
			if (!name.empty()) {
				parts.push_back(name);
			}
			if (parts.empty()) {
				Deny(Reason::STATEMENT_TYPE, "SHOW TABLES FROM needs a schema");
			}
			// (spec 116: a listing shows a schema unquoted, unless the part holds a `.`)
			filter =
			    " WHERE " + KeyEqSql("table_schema", SqlLiteral(NamePath::Display(NamePath::QuotePart(parts.back()))));
			if (parts.size() > 1) {
				filter += " AND " + KeyEqSql("table_catalog", SqlLiteral(parts[parts.size() - 2]));
			} else if (!use_catalog.empty() || !use_schema.empty()) {
				filter += " AND table_catalog = " +
				          SqlLiteral(NamePath::Unquote(UseCatalog())); // spec 114: the session's catalog
			}
		} else if (!use_catalog.empty() || !use_schema.empty()) {
			// spec 114: bare SHOW TABLES is the schema the session USEd, in its catalog
			filter = " WHERE table_catalog = " + SqlLiteral(NamePath::Unquote(UseCatalog())) + " AND table_schema = " +
			         SqlLiteral(use_schema.empty() ? string("main") : NamePath::Display(use_schema));
		} else {
			// bare SHOW TABLES is the current schema, which for a principal is the default one
			filter = " WHERE table_schema = 'main'";
		}
		sql = "SELECT table_name AS name FROM (" + sql + ")" + filter + " ORDER BY 1";
		if (show.show_type != ShowType::SHOW_FROM) {
			AppendTempListing("show_tables", sql); // spec 050: the session's own temps, under a USE too
		}
		ref = SubqueryOf(sql);
	}

	//! What a SHOW_UNQUALIFIED asks for. duckdb's transform stores the word quoted ("\"databases\"")
	//! for the four it knows, and the bare marker __show_tables_expanded for SHOW ALL TABLES.
	static string ShowTarget(const ShowRef &show) {
		auto name = StringUtil::Lower(show.qualified_name.Name().GetIdentifierName());
		if (name.size() >= 2 && name.front() == '"' && name.back() == '"') {
			name = name.substr(1, name.size() - 2);
		}
		return name;
	}

	//! Wrap generated listing SQL as the subquery that replaces a metadata table reference
	unique_ptr<TableRef> SubqueryOf(const string &sql) {
		auto select_stmt = store.InstantiateSelect(sql, template_options);
		return make_uniq<SubqueryRef>(std::move(select_stmt), Identifier("__acl_show"));
	}

	//! A single-quoted SQL literal of a name we splice into generated SQL
	static string SqlLiteral(const string &text) {
		return "'" + StringUtil::Replace(text, "'", "''") + "'";
	}

	//! spec 267: what the quack client writes after the stream's id, and no more: `NULL::STRUCT(…)` and `ordered := b`.
	//! The drain skips the gate, so its arguments hold no call and no query; the types are the principal's to name
	void RequireDrainArguments(FunctionExpression &function) {
		auto constant = [](const ParsedExpression &expr) {
			return expr.GetExpressionType() == ExpressionType::VALUE_CONSTANT;
		};
		auto &arguments = function.GetArgumentsMutable();
		bool plain = !arguments[0].HasName() && !IsAggregateCall(function);
		for (idx_t i = 1; i < arguments.size() && plain; i++) {
			auto &arg = *arguments[i].GetExpressionMutable();
			if (arguments[i].HasName()) {
				plain = StringUtil::CIEquals(arguments[i].GetName().GetIdentifierName(), "ordered") && constant(arg);
			} else if (arg.GetExpressionClass() == ExpressionClass::CAST &&
			           constant(arg.Cast<CastExpression>().Child())) {
				GateTypeExpression(arg.Cast<CastExpression>().TargetTypeMutable());
			} else {
				plain = constant(arg);
			}
		}
		if (!plain) {
			Deny(Reason::FUNCTION_DENIED, "a client's stream is read by the call its client writes: the stream, the "
			                              "types, ordered");
		}
	}

	//! Rewrite each argument expression of a function call (without re-gating the function itself)
	void RewriteFunctionArgs(FunctionExpression &function) {
		for (auto &arg : function.GetArgumentsMutable()) {
			RewriteExpr(arg.GetExpressionMutable());
		}
	}

	//! Expand a virtual table function `vfunc(args)` into `(SELECT ... ) AS vfunc`: the template's
	//! acl_arg(n) markers are replaced by the call arguments' AST, claims are baked, result is read-only.
	unique_ptr<TableRef> BuildFunctionSubquery(const string &vname, const TablePolicy &policy,
	                                           FunctionExpression &function, TableFunctionRef &tf,
	                                           const vector<Identifier> &carrier_names) {
		if (policy.query.empty()) {
			Deny(Reason::POLICY_ERROR, "virtual table function " + Shown(vname) + " has no template");
		}
		auto select_stmt = store.InstantiateSelect(policy.query, template_options);
		vector<unique_ptr<ParsedExpression>> args;
		for (auto &arg : function.GetArgumentsMutable()) {
			args.push_back(std::move(arg.GetExpressionMutable()));
		}
		Identifier alias = tf.alias.empty() ? Identifier(vname) : tf.alias;
		if (!NamesCallerColumns(args)) {
			BakeMarkersInNode(*select_stmt->node, &args);
			auto sub = make_uniq<SubqueryRef>(std::move(select_stmt), alias);
			sub->column_name_alias = std::move(tf.column_name_alias);
			return std::move(sub);
		}
		// spec 163: an argument naming the caller's columns is evaluated beside the call, in the caller's scope - the
		// template reads its value, never its names (spliced in, they bound to the template's own source first)
		vector<unique_ptr<ParsedExpression>> refs;
		for (auto &name : carrier_names) {
			refs.push_back(make_uniq<ColumnRefExpression>(name, Identifier("__acl_args")));
		}
		BakeMarkersInNode(*select_stmt->node, &refs);
		return CallWithArguments(make_uniq<SubqueryRef>(std::move(select_stmt)), args, alias,
		                         std::move(tf.column_name_alias), carrier_names);
	}

	//! spec 164: the read a non-closed call stands for, its non-spliceable arguments NULL, as text to bind alone
	unique_ptr<SelectStatement> ProbeCall(const unique_ptr<TableRef> &call, const string &leaf,
	                                      const TablePolicy &policy, const Identifier &alias) {
		auto probe = call->Copy();
		auto &probe_tf = probe->Cast<TableFunctionRef>();
		auto &probe_function = probe_tf.function->Cast<FunctionExpression>();
		for (auto &arg : probe_function.GetArgumentsMutable()) {
			if (!Spliceable(*arg.GetExpressionMutable(), false)) {
				arg.GetExpressionMutable() = ConstantExpression::Null();
			}
		}
		unique_ptr<TableRef> read;
		if (policy.subquery_form) {
			// every argument of the probe is spliceable: it builds no carrier
			read = BuildFunctionSubquery(leaf, policy, probe_function, probe_tf, CarrierNames(probe_function));
		} else {
			probe_function.SetQualifiedName(ParsePhysName(policy.phys));
			if (SystemTableCall(probe_function.GetQualifiedName())) {
				QualifySystemCall(probe_function);
			}
			read = std::move(probe);
		}
		WrapWithGrantPolicy(read, policy, alias);
		if (read->type == TableReferenceType::SUBQUERY) {
			return std::move(read->Cast<SubqueryRef>().subquery);
		}
		auto node = make_uniq<SelectNode>();
		node->select_list.push_back(make_uniq<StarExpression>());
		node->from_table = std::move(read);
		auto stmt = make_uniq<SelectStatement>();
		stmt->node = std::move(node);
		return stmt;
	}

	//! spec 163: an argument spliced into a template as written - constants, casts, operators and the system's plain
	//! scalar functions over them, and (for a call evaluated where it stands) parameters. Anything else (a column, a
	//! positional reference, an aggregate or a window, a subquery, a lambda, a star) is the caller's, read beside the
	//! call
	bool Spliceable(const ParsedExpression &expr, bool parameters) {
		switch (expr.GetExpressionClass()) {
		case ExpressionClass::CONSTANT:
			return true;
		case ExpressionClass::PARAMETER:
			return parameters;
		case ExpressionClass::CAST:
		case ExpressionClass::OPERATOR:
		case ExpressionClass::COMPARISON:
		case ExpressionClass::CONJUNCTION:
		case ExpressionClass::CASE:
		case ExpressionClass::BETWEEN:
			break;
		case ExpressionClass::FUNCTION: {
			auto &function = expr.Cast<FunctionExpression>();
			if (!SystemCall(function.GetQualifiedName()) || function.Filter() || function.OrderBy() ||
			    function.Distinct()) {
				return false;
			}
			break;
		}
		default:
			return false;
		}
		bool spliceable = true;
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { spliceable = spliceable && Spliceable(child, parameters); });
		return spliceable;
	}

	bool NamesCallerColumns(const vector<unique_ptr<ParsedExpression>> &args) {
		for (auto &arg : args) {
			if (!Spliceable(*arg, true)) {
				return true;
			}
		}
		return false;
	}

	//! spec 166: the column each argument is carried in - the name duckdb gives the argument as the client wrote it (a
	//! column's own name, an expression's text), so a template's or a macro's item that reads it is named as if it were
	//! spliced in; a repeated name takes duckdb's `_<k>`. Taken BEFORE the arguments are rewritten: a rewritten
	//! argument's text names physical objects and policy. Derived from the arguments alone: equal calls stay equal
	static vector<Identifier> CarrierNames(const FunctionExpression &function) {
		vector<Identifier> names;
		case_insensitive_set_t taken;
		auto &args = function.GetArguments();
		for (idx_t i = 0; i < args.size(); i++) {
			string name = args[i].GetExpression().GetName().GetIdentifierName();
			if (name.empty()) {
				name = "__acl_arg_" + std::to_string(i + 1);
			}
			if (taken.count(name)) {
				// duckdb's own rule for a result's repeated name
				idx_t suffix = 1;
				while (taken.count(name + "_" + std::to_string(suffix))) {
					suffix++;
				}
				name += "_" + std::to_string(suffix);
			}
			taken.insert(name);
			names.emplace_back(name);
		}
		return names;
	}

	//! spec 163: `(VALUES (<arg 1>, …)) AS __acl_args(<name 1>, …)` - the arguments in the caller's scope (VALUES:
	//! an aggregate or a window there refuses rather than being evaluated over no row) - and, in `refs`, the column of
	//! each, which the template's acl_arg(n) becomes (named by spec 166's CarrierNames)
	static unique_ptr<TableRef> ArgumentsRef(vector<unique_ptr<ParsedExpression>> &args,
	                                         vector<unique_ptr<ParsedExpression>> &refs,
	                                         const vector<Identifier> &names) {
		if (names.size() != args.size()) {
			throw BinderException("acl: a call's carrier names do not match its arguments"); // fails the statement only
		}
		Identifier alias("__acl_args");
		auto values = make_uniq<ExpressionListRef>();
		vector<unique_ptr<ParsedExpression>> row;
		for (idx_t i = 0; i < args.size(); i++) {
			auto &name = names[i];
			row.push_back(std::move(args[i]));
			values->expected_names.push_back(name);
			values->column_name_alias.push_back(name);
			refs.push_back(make_uniq<ColumnRefExpression>(name, alias));
		}
		values->values.push_back(std::move(row));
		values->alias = alias;
		return std::move(values);
	}

	//! spec 163: a template that may bind an argument's names to a table of its own - a subquery, or a call of a
	//! function that is not the system catalog's (a macro: duckdb binds its arguments inside its body)
	bool TemplateCaptures(const ParsedExpression &expr) {
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY ||
		    expr.GetExpressionClass() == ExpressionClass::LAMBDA) {
			return true; // a lambda's parameter is a name of the template's too
		}
		if (expr.GetExpressionClass() == ExpressionClass::FUNCTION) {
			auto &function = expr.Cast<FunctionExpression>();
			auto name = StringUtil::Lower(function.FunctionName().GetIdentifierName());
			if (name != "acl_arg" && name != "acl_claim" && name != "acl_has_role" &&
			    !SystemCall(function.GetQualifiedName())) {
				return true;
			}
		}
		bool captures = false;
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { captures = captures || TemplateCaptures(child); });
		return captures;
	}

	//! spec 163: a template evaluated over one row when wrapped: an aggregate or a window in it would change meaning
	bool TemplateAggregates(const ParsedExpression &expr) {
		if (expr.GetExpressionClass() == ExpressionClass::WINDOW) {
			return true;
		}
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			return false; // its own query
		}
		if (expr.GetExpressionClass() == ExpressionClass::FUNCTION) {
			auto &function = expr.Cast<FunctionExpression>();
			auto parts = NameParts(function.GetQualifiedName());
			if (!parts.empty() && store.SystemFunctionExists(parts.back()) &&
			    !store.SystemScalarFunction(parts.back())) {
				return true;
			}
		}
		bool aggregates = false;
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { aggregates = aggregates || TemplateAggregates(child); });
		return aggregates;
	}

	//! spec 163: a call of the system's plain function (no macro: a system macro's body may read a table too) - written
	//! `system.…`, or bare / `main.<name>`, which `QualifySystemCall` then writes whole, so a macro of that name in the
	//! default database never stands in for it
	bool SystemCall(const QualifiedName &name, bool or_aggregate = false) {
		auto parts = NameParts(name);
		if (parts.empty()) {
			return false;
		}
		bool system_written = parts.size() >= 2 && StringUtil::CIEquals(parts.front(), "system");
		bool bare = parts.size() == 1 || (parts.size() == 2 && StringUtil::CIEquals(parts.front(), "main"));
		if (!system_written && !bare) {
			return false;
		}
		return store.SystemScalarFunction(parts.back()) ||
		       (or_aggregate && store.SystemFunctionExists(parts.back()) && !store.SystemMacroFunction(parts.back()));
	}

	//! spec 163: a call of the system's table function (no table macro)
	bool SystemTableCall(const QualifiedName &name) {
		auto parts = NameParts(name);
		if (parts.empty()) {
			return false;
		}
		bool system_written = parts.size() >= 2 && StringUtil::CIEquals(parts.front(), "system");
		bool bare = parts.size() == 1 || (parts.size() == 2 && StringUtil::CIEquals(parts.front(), "main"));
		return (system_written || bare) && store.SystemFunctionExists(parts.back()) &&
		       !store.SystemMacroFunction(parts.back());
	}

	//! spec 163: a bare / `main.` call of the system's plain function written `system.main.<name>`
	static void QualifySystemCall(FunctionExpression &function) {
		auto parts = NameParts(function.GetQualifiedName());
		if (parts.empty() || (parts.size() >= 2 && StringUtil::CIEquals(parts.front(), "system"))) {
			return;
		}
		function.SetQualifiedName(
		    QualifiedName::FromPath({Identifier("system"), Identifier("main"), Identifier(parts.back())}));
	}

	//! spec 163: every call a template makes of the system's plain functions written whole (see QualifySystemCall)
	void QualifyTemplateCalls(unique_ptr<ParsedExpression> &expr) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::FUNCTION) {
			auto &function = expr->Cast<FunctionExpression>();
			auto name = StringUtil::Lower(function.FunctionName().GetIdentifierName());
			if (name != "acl_arg" && name != "acl_claim" && name != "acl_has_role" &&
			    SystemCall(function.GetQualifiedName())) {
				QualifySystemCall(function);
			}
		}
		ParsedExpressionIterator::EnumerateChildren(
		    *expr, [&](unique_ptr<ParsedExpression> &child) { QualifyTemplateCalls(child); });
	}

	//! spec 163: `(SELECT __acl_call.* FROM (VALUES …) AS __acl_args(…), <call> AS __acl_call) AS <alias>` - a table
	//! call reading its arguments' values from beside it
	unique_ptr<TableRef> CallWithArguments(unique_ptr<TableRef> call, vector<unique_ptr<ParsedExpression>> &args,
	                                       const Identifier &alias, vector<Identifier> column_aliases,
	                                       const vector<Identifier> &carrier_names) {
		vector<unique_ptr<ParsedExpression>> unused;
		auto join = make_uniq<JoinRef>(JoinRefType::CROSS);
		join->left = ArgumentsRef(args, unused, carrier_names);
		// the user's alias inside too: duckdb names a one-column table function's column after it
		call->alias = alias;
		join->right = std::move(call);
		auto shell = store.InstantiateSelect(
		    "SELECT " + KeywordHelper::WriteOptionallyQuoted(alias.GetIdentifierName()) + ".* FROM \"__acl_inner\"",
		    template_options, false);
		unique_ptr<TableRef> joined = std::move(join);
		PlaceInner(shell->node->Cast<SelectNode>().from_table, joined);
		auto sub = make_uniq<SubqueryRef>(std::move(shell), alias);
		sub->column_name_alias = std::move(column_aliases);
		return std::move(sub);
	}

	//! `(SELECT <columns> FROM (<what the function expanded to>) [WHERE <predicate>]) AS <alias>` -
	//! the grant's policy over a table function's result. The shape is parsed as a template over a
	//! placeholder relation, so the column items and the predicate go through the normal parser (and
	//! the normal claim baking); the placeholder is then swapped for the real reference.
	//! The call the grant's wrapper is written around appears in it as `"__acl_inner"`. A narrowing
	//! wrapper nests (spec 038), so the placeholder is not always the outer FROM - find it wherever it
	//! is and put the real call there.
	static bool PlaceInner(unique_ptr<TableRef> &node, unique_ptr<TableRef> &call) {
		if (!node) {
			return false;
		}
		if (node->type == TableReferenceType::BASE_TABLE &&
		    StringUtil::CIEquals(node->Cast<BaseTableRef>().Table().GetIdentifierName(), "__acl_inner")) {
			node = std::move(call);
			return true;
		}
		if (node->type == TableReferenceType::SUBQUERY) {
			auto &sub = node->Cast<SubqueryRef>();
			if (sub.subquery && sub.subquery->node && sub.subquery->node->type == QueryNodeType::SELECT_NODE) {
				return PlaceInner(sub.subquery->node->Cast<SelectNode>().from_table, call);
			}
		}
		return false;
	}

	void WrapWithGrantPolicy(unique_ptr<TableRef> &ref, const TablePolicy &policy, const Identifier &alias) {
		if (policy.rls.empty() && policy.projection.empty() && policy.wrap_sql.empty()) {
			return;
		}
		string sql = policy.wrap_sql;
		if (sql.empty()) {
			string items = policy.projection.empty() ? "*" : policy.ProjectionSql();
			sql = "SELECT " + items + " FROM \"__acl_inner\"" + (policy.rls.empty() ? "" : " WHERE " + policy.rls);
		}
		auto select_stmt = store.InstantiateSelect(sql, template_options);
		BakeMarkersInNode(*select_stmt->node, nullptr); // acl_arg belongs to the call, not to the policy
		auto &select = select_stmt->node->Cast<SelectNode>();
		ref->alias = Identifier();
		if (!PlaceInner(select.from_table, ref)) {
			Deny(Reason::POLICY_ERROR,
			     "the grant's projection could not be applied to \"" + alias.GetIdentifierName() + "\"");
		}
		ref = make_uniq<SubqueryRef>(std::move(select_stmt), alias);
	}

	bool IsCteName(BaseTableRef &base) {
		auto parts = NameParts(base.GetQualifiedName());
		if (parts.size() >= 2 && StringUtil::CIEquals(parts[parts.size() - 2], "recurring") &&
		    recurring_scope.count(parts.back()) > 0) {
			return true; // a recursive CTE's right side reads `recurring.<name>` (duckdb binds it by schema + table)
		}
		auto &name = base.GetQualifiedName();
		if (!name.Catalog().empty() || !name.Schema().empty()) {
			return false; // a qualified name never refers to a CTE
		}
		return cte_scope.count(base.Table().GetIdentifierName()) > 0;
	}

	//! Replace a virtual relation with a subquery: a view uses its full `query`, a table is assembled
	//! as `(SELECT <projection> FROM <phys> [WHERE <rls>]) AS <alias>`. Claim values are baked in.
	unique_ptr<TableRef> BuildTableSubquery(const string &vname, const TablePolicy &policy, BaseTableRef &original) {
		auto sql = TableReadSql(vname, policy);
		NotePhysical(policy.phys, vname, policy.canonical);
		auto select_stmt = store.InstantiateSelect(sql, template_options);
		BakeMarkersInNode(*select_stmt->node, nullptr);
		auto at = original.at_clause ? original.at_clause->Copy() : nullptr;
		SourceAt(*select_stmt->node, std::move(original.at_clause), vname);
		if (!policy.distinct_guard.empty()) {
			// spec 158 stage 2: a list with a star reads no name twice, judged where it binds - at the version read (an
			// older version may hold a column of a name the list makes; re-review)
			auto guard = store.InstantiateSelect(policy.distinct_guard, template_options);
			BakeMarkersInNode(*guard->node, nullptr);
			if (at && guard->node->type == QueryNodeType::SET_OPERATION_NODE) {
				auto &setop = guard->node->Cast<SetOperationNode>();
				if (!setop.children.empty()) {
					SourceAt(*setop.children[0], std::move(at), vname);
				}
			}
			Guard(GuardRead::Kind::DISTINCT, guard->ToString(), Shown(vname));
		}
		return ReadRef(std::move(select_stmt), vname, original);
	}

	//! The SELECT a principal reads a relation through - a view's SQL, or the projection over the source
	string TableReadSql(const string &vname, const TablePolicy &policy) {
		string sql;
		if (policy.exposes_nothing) {
			// spec 156: the grants narrowed the object's columns to none (an empty projection beside an RLS is a
			// row-only grant - every column - and an empty intersection of two lists no column at all)
			Deny(Reason::POLICY_ERROR, "object " + Shown(vname) + " exposes no readable columns");
		}
		if (!policy.query.empty()) {
			sql = policy.query; // a view: its SQL is the definition
		} else {
			if (policy.projection.empty() && policy.rls.empty()) {
				Deny(Reason::POLICY_ERROR, "object " + Shown(vname) + " exposes no readable columns");
			}
			// no projection means the grant narrowed only the rows (spec 011): every column is read,
			// renamed by name if the object renames any
			string items = "*";
			if (!policy.projection.empty()) {
				items = policy.ProjectionSql();
			} else if (!policy.renames.empty()) {
				items = "* RENAME (" + StringUtil::Join(RenameItems(policy), ", ") + ")";
			}
			sql = "SELECT " + items + policy.ReadFrom();
		}
		return sql;
	}

	//! spec 157: a DELETE / UPDATE / MERGE binds the role's read of its target before it is optimized - noted on the
	//! statement's text, bound as a statement of its own (no outer scope a lost name could bind to), never added to
	//! the write (a scanner pushing the write down whole refuses what it cannot write). Nothing when the read is the
	//! source's every column.
	void NoteReadableGuard(const string &vname, const TablePolicy &policy) {
		string read;
		if (!policy.query.empty() || !policy.projection.empty()) {
			read = TableReadSql(vname, policy);
		} else if (!policy.renames.empty() || !policy.casts.empty()) {
			read = "SELECT " +
			       (policy.renames.empty() ? string("*")
			                               : "* RENAME (" + StringUtil::Join(RenameItems(policy), ", ") + ")") +
			       policy.ReadFrom();
		} else {
			return;
		}
		auto select_stmt = store.InstantiateSelect(read, template_options);
		BakeMarkersInNode(*select_stmt->node, nullptr);
		Guard(GuardRead::Kind::READ, select_stmt->ToString());
	}

	//! `(SELECT * RENAME (phys AS virt, …) FROM <source>) AS <alias>` - the read shape of a renamed (or
	//! type-cast, spec 099) but writable relation
	unique_ptr<TableRef> BuildRenamedSubquery(const string &vname, const TablePolicy &policy, BaseTableRef &original) {
		auto items =
		    policy.renames.empty() ? string("*") : "* RENAME (" + StringUtil::Join(RenameItems(policy), ", ") + ")";
		auto sql = "SELECT " + items + policy.ReadFrom();
		NotePhysical(policy.phys, vname, policy.canonical);
		auto select_stmt = store.InstantiateSelect(sql, template_options);
		SourceAt(*select_stmt->node, std::move(original.at_clause), vname);
		return ReadRef(std::move(select_stmt), vname, original);
	}

	//! spec 167: the AT a read of `key` carries to its source under the grants' VERSIONS (`written` the client's, its
	//! expression rewritten): every version - the client's AT as it is; CURRENT - none, an AT refused; AT - the
	//! grant's, a client's refused; BETWEEN - the client's TIMESTAMP (a constant or a parameter) checked against the
	//! window where duckdb evaluates it (`CASE … ELSE error(…)`), none = the window's latest (`least(now, end)`)
	unique_ptr<AtClause> VersionedAt(const string &key, const TablePolicy &policy, unique_ptr<AtClause> written) {
		if (policy.versions_differ) {
			Deny(Reason::CAPABILITY, "the roles' grants on " + Shown(key) +
			                             " admit different versions (VERSIONS) - which one this read takes is not "
			                             "decided; read under one role");
		}
		auto limit = ReadVersions(policy.versions);
		switch (limit.kind) {
		case VersionLimit::Kind::ANY:
			return written;
		case VersionLimit::Kind::CURRENT:
			if (written) {
				Deny(Reason::CAPABILITY, Shown(key) + " is read at its current version only - AT (...) is not allowed");
			}
			return nullptr;
		case VersionLimit::Kind::AT:
			if (written) {
				Deny(Reason::CAPABILITY, Shown(key) + " is read at the version its grant names only - AT (...) is not "
				                                      "allowed");
			}
			return std::move(limit.at);
		case VersionLimit::Kind::BETWEEN:
			break;
		}
		unique_ptr<ParsedExpression> value;
		if (written) {
			if (!StringUtil::CIEquals(written->Unit().GetIdentifierName(), "TIMESTAMP")) {
				Deny(Reason::CAPABILITY, Shown(key) +
				                             " is read inside a window of time - AT (TIMESTAMP => ...) names a "
				                             "version of it, AT (VERSION => ...) does not");
			}
			// evaluated twice below (the test and the value), and where the statement binds - a parameter has no value
			// there: a constant
			if (!ConstantOnly(*written->ExpressionMutable())) {
				Deny(Reason::CAPABILITY, Shown(key) + " is read inside a window of time - the AT (TIMESTAMP => ...) "
				                                      "it is read at is a constant");
			}
			value = make_uniq<CastExpression>(LogicalType::TIMESTAMP_TZ, std::move(written->ExpressionMutable()));
		} else {
			auto now = make_uniq<FunctionExpression>(Identifier("get_current_timestamp"),
			                                         vector<unique_ptr<ParsedExpression>>());
			QualifySystemCall(*now);
			vector<unique_ptr<ParsedExpression>> pair;
			pair.push_back(std::move(now));
			pair.push_back(limit.hi->Copy());
			value = make_uniq<FunctionExpression>(Identifier("least"), std::move(pair));
			QualifySystemCall(value->Cast<FunctionExpression>());
		}
		vector<unique_ptr<ParsedExpression>> message;
		message.push_back(ConstantExpression::String("acl_rewrite: " + Shown(key) +
		                                             " is read inside the window of time its grant names - the "
		                                             "version asked for is outside it"));
		auto raise = make_uniq<FunctionExpression>(Identifier("error"), std::move(message));
		QualifySystemCall(*raise);
		auto checked = make_uniq<CaseExpression>();
		CaseCheck check;
		check.when_expr = make_uniq<BetweenExpression>(value->Copy(), std::move(limit.lo), std::move(limit.hi));
		check.then_expr = std::move(value);
		checked->CaseChecksMutable().push_back(std::move(check));
		checked->ElseMutable() = std::move(raise);
		return make_uniq<AtClause>(Identifier("TIMESTAMP"), std::move(checked));
	}

	//! spec 167: `at` onto the source a read of `vname` built from the policy reads - the base table at the end of its
	//! FROM chain (` FROM phys`, or the cast's / the grant's subqueries over it)
	void SourceAt(QueryNode &node, unique_ptr<AtClause> at, const string &vname) {
		if (!at) {
			return;
		}
		if (HasParameter(*at->ExpressionMutable())) {
			// the read is bound alone too (spec 159) - with no value for the parameter, never against the version
			Deny(Reason::STATEMENT_TYPE, "AT (...) over " + Shown(vname) +
			                                 " is read through its grant's policy - write the version as a constant, "
			                                 "not a parameter");
		}
		reference<QueryNode> current = node;
		while (current.get().type == QueryNodeType::SELECT_NODE) {
			auto &from = current.get().Cast<SelectNode>().from_table;
			if (!from) {
				break;
			}
			if (from->type == TableReferenceType::BASE_TABLE) {
				auto &source = from->Cast<BaseTableRef>();
				if (source.at_clause) {
					break;
				}
				source.at_clause = std::move(at);
				return;
			}
			if (from->type != TableReferenceType::SUBQUERY) {
				break;
			}
			auto &sub = from->Cast<SubqueryRef>();
			if (!sub.subquery || !sub.subquery->node) {
				break;
			}
			current = *sub.subquery->node;
		}
		Deny(Reason::STATEMENT_TYPE, "AT (...) cannot be carried to the source of " + Shown(vname));
	}

	//! Replace a metadata surface with the principal's own catalog in the same shape
	//! spec 119: the WHERE of the SELECT whose FROM is being rewritten (nullptr outside one)
	optional_ptr<ParsedExpression> listing_where;

	//! The constant conjuncts of `listing_where` on a surface's catalog / schema / name columns - unqualified
	//! or qualified by the surface's alias - as a ListingScope. Only `=`, `IN (…)` and a LIKE whose pattern
	//! has no wildcard count; anything else narrows nothing (an OR, a function of a column, a parameter).
	ListingScope ScopeOf(const char *surface, const Identifier &alias, const vector<Identifier> &column_alias) {
		ListingScope scope;
		// review 119: written column aliases rename the surface's columns - the WHERE's names are not its own
		if (!listing_where || !column_alias.empty()) {
			return scope;
		}
		// only the surface's OWN columns narrow (an unqualified name the surface lacks belongs to another FROM
		// item or a select alias): per surface, its catalog / schema / name columns
		string kind = surface;
		bool info = kind == "tables" || kind == "columns";
		bool duck = kind == "duckdb_tables" || kind == "duckdb_columns" || kind == "duckdb_views";
		// spec 224 A2: duckdb_functions() narrows by its database, schema (a path, as displayed) and name too
		bool functions = kind == "duckdb_functions";
		const char *catalog_column = info                 ? "table_catalog"
		                             : kind == "schemata" ? "catalog_name"
		                             : duck || functions || kind == "duckdb_schemas" || kind == "databases"
		                                 ? "database_name"
		                                 : nullptr;
		// duckdb_schemas names a nested schema by its leaf (`eu` of `raw.eu`), no path: its schema_name narrows nothing
		const char *schema_column = info                                      ? "table_schema"
		                            : kind == "schemata" || duck || functions ? "schema_name"
		                                                                      : nullptr;
		const char *name_column = info || kind == "duckdb_tables" || kind == "duckdb_columns" ? "table_name"
		                          : kind == "duckdb_views"                                    ? "view_name"
		                          : functions                                                 ? "function_name"
		                                                                                      : nullptr;
		// spec 121: acl_keys() / acl_references() name a catalog and objects by key
		bool keyed = kind == "keys" || kind == "references";
		if (keyed) {
			catalog_column = "vcat";
		}
		auto column_of = [&](const ParsedExpression &expr) -> vector<string> * {
			if (expr.GetExpressionClass() != ExpressionClass::COLUMN_REF) {
				return nullptr;
			}
			auto &names = expr.Cast<ColumnRefExpression>().ColumnNames();
			if (names.size() > 2 ||
			    (names.size() == 2 && !StringUtil::CIEquals(names[0].GetIdentifierName(), alias.GetIdentifierName()))) {
				return nullptr;
			}
			auto column = names.back().GetIdentifierName();
			if (catalog_column && StringUtil::CIEquals(column, catalog_column)) {
				return &scope.catalogs;
			}
			if (schema_column && StringUtil::CIEquals(column, schema_column)) {
				return &scope.schemas;
			}
			if (name_column && StringUtil::CIEquals(column, name_column)) {
				return &scope.tables;
			}
			if ((kind == "keys" && StringUtil::CIEquals(column, "object")) ||
			    (kind == "references" &&
			     (StringUtil::CIEquals(column, "from_object") || StringUtil::CIEquals(column, "to_object")))) {
				return &scope.objects;
			}
			return nullptr;
		};
		auto constant = [](const ParsedExpression &expr, string &out) {
			if (expr.GetExpressionClass() != ExpressionClass::CONSTANT) {
				return false;
			}
			auto value = expr.Cast<ConstantExpression>().GetLiteral().ToValue();
			if (value.IsNull()) {
				return false;
			}
			out = value.ToString();
			return true;
		};
		// a LIKE pattern that matches one name only: no unescaped wildcard; the escapes taken off
		auto exact = [](const string &pattern, char escape, string &out) {
			out.clear();
			for (idx_t i = 0; i < pattern.size(); i++) {
				auto c = pattern[i];
				if (escape && c == escape && i + 1 < pattern.size()) {
					out += pattern[++i];
				} else if (c == '%' || c == '_') {
					return false;
				} else {
					out += c;
				}
			}
			return true;
		};
		std::function<void(const ParsedExpression &)> visit = [&](const ParsedExpression &expr) {
			if (expr.GetExpressionType() == ExpressionType::CONJUNCTION_AND) {
				for (auto &child : expr.Cast<ConjunctionExpression>().GetChildren()) {
					visit(*child);
				}
				return;
			}
			auto take = [&](vector<string> *target, vector<string> values) {
				if (target && target->empty() && !values.empty()) {
					for (auto &value : values) {
						target->push_back(StringUtil::Lower(value)); // the first constraint narrows; WHERE has the rest
					}
				}
			};
			if (expr.GetExpressionType() == ExpressionType::COMPARE_EQUAL) {
				auto &comparison = expr.Cast<ComparisonExpression>();
				string value;
				if (constant(comparison.Right(), value)) {
					take(column_of(comparison.Left()), {value});
				} else if (constant(comparison.Left(), value)) {
					take(column_of(comparison.Right()), {value});
				}
				return;
			}
			if (expr.GetExpressionType() == ExpressionType::COMPARE_IN) {
				auto &children = expr.Cast<OperatorExpression>().GetChildren();
				vector<string> values;
				for (idx_t i = 1; i < children.size(); i++) {
					string value;
					if (!constant(*children[i], value)) {
						return; // one non-constant item: the list says nothing for sure
					}
					values.push_back(value);
				}
				if (!children.empty()) {
					take(column_of(*children[0]), values);
				}
				return;
			}
			if (expr.GetExpressionClass() == ExpressionClass::FUNCTION) {
				auto &function = expr.Cast<FunctionExpression>();
				auto name = function.FunctionName().GetIdentifierName();
				auto &arguments = function.GetArguments();
				string pattern, escape, value;
				if ((name == "~~" && arguments.size() == 2) || (name == "like_escape" && arguments.size() == 3)) {
					if (!constant(arguments[1].GetExpression(), pattern) ||
					    (arguments.size() == 3 &&
					     (!constant(arguments[2].GetExpression(), escape) || escape.size() != 1))) {
						return;
					}
					if (exact(pattern, escape.empty() ? '\0' : escape[0], value)) {
						take(column_of(arguments[0].GetExpression()), {value});
					}
				}
			}
		};
		visit(*listing_where);
		return scope;
	}

	//! spec 224 B: the page of the SELECT whose FROM is being rewritten, when it is a level statement (ListingPageOf)
	unique_ptr<ListingPage> listing_page;

	//! spec 224 B: whether `node` is a level statement over `information_schema.tables`, and its page: the surface
	//! alone in FROM (no column aliases, no AT, no sample); a WHERE of only what the walk understands - one
	//! `table_catalog = '<c>'` (a virtual catalog), at most one `table_schema = '<s>'`, one `table_name > / >= '<x>'`
	//! and one `table_name LIKE '<p>%'`, constants as written; a select list of the surface's columns (or a plain
	//! star); no GROUP BY, HAVING, QUALIFY, DISTINCT, sample or CTE; an ORDER BY of the surface's order over the
	//! columns the WHERE leaves open, ascending; a constant LIMIT [OFFSET]; no default collation. Any other statement
	//! is answered from the whole listing, as before
	bool ListingPageOf(SelectNode &node, ListingPage &page) {
		if (!client_context || !node.from_table || node.from_table->type != TableReferenceType::BASE_TABLE ||
		    !node.where_clause) {
			return false;
		}
		auto &base = node.from_table->Cast<BaseTableRef>();
		// the surface as RewriteTableRef finds it: Key() keeps a surface's written name, so that decides (no policy
		// read)
		auto surface = MetadataSurfaceOf(VirtualKey(base.GetQualifiedName()));
		string leaf;
		if (!surface || string(surface) != "tables" || !base.column_name_alias.empty() || base.at_clause ||
		    base.sample || IsCteName(base) || PlatformObjectName(NameParts(base.GetQualifiedName()), leaf)) {
			return false;
		}
		if (!node.cte_map.map.empty() || !node.groups.group_expressions.empty() || !node.groups.grouping_sets.empty() ||
		    node.having || node.qualify || node.sample ||
		    node.aggregate_handling != AggregateHandling::STANDARD_HANDLING) {
			return false;
		}
		// the walk's order is bytes: a collation orders (and compares) otherwise
		if (!Settings::Get<DefaultCollationSetting>(*client_context).empty()) {
			return false;
		}
		auto alias = base.alias.empty() ? base.Table() : base.alias;
		enum class Column : uint8_t { OTHER, CATALOG, SCHEMA, NAME };
		// a column of the surface: unqualified, or qualified by its alias; OTHER for any other column
		auto column_of = [&](const ParsedExpression &expr, Column &out) {
			if (expr.GetExpressionClass() != ExpressionClass::COLUMN_REF) {
				return false;
			}
			auto &names = expr.Cast<ColumnRefExpression>().ColumnNames();
			if (names.empty() || names.size() > 2 ||
			    (names.size() == 2 && !StringUtil::CIEquals(names[0].GetIdentifierName(), alias.GetIdentifierName()))) {
				return false;
			}
			auto &column = names.back().GetIdentifierName();
			out = StringUtil::CIEquals(column, "table_catalog")  ? Column::CATALOG
			      : StringUtil::CIEquals(column, "table_schema") ? Column::SCHEMA
			      : StringUtil::CIEquals(column, "table_name")   ? Column::NAME
			                                                     : Column::OTHER;
			return true;
		};
		auto text_of = [](const ParsedExpression &expr, string &out) {
			if (expr.GetExpressionClass() != ExpressionClass::CONSTANT) {
				return false;
			}
			auto &literal = expr.Cast<ConstantExpression>().GetLiteral();
			if (literal.kind != LiteralKind::STRING) {
				return false;
			}
			out = literal.text;
			return true;
		};
		auto count_of = [](const ParsedExpression &expr, int64_t &out) {
			if (expr.GetExpressionClass() != ExpressionClass::CONSTANT) {
				return false;
			}
			auto &literal = expr.Cast<ConstantExpression>().GetLiteral();
			return literal.kind == LiteralKind::INTEGER && literal.TryGetInt64(out) && out >= 0;
		};
		// the WHERE: every conjunct understood, each kind once
		bool has_catalog = false;
		std::function<bool(const ParsedExpression &)> conjunct = [&](const ParsedExpression &expr) -> bool {
			auto type = expr.GetExpressionType();
			if (type == ExpressionType::CONJUNCTION_AND) {
				for (auto &child : expr.Cast<ConjunctionExpression>().GetChildren()) {
					if (!conjunct(*child)) {
						return false;
					}
				}
				return true;
			}
			Column column;
			string value;
			if (expr.GetExpressionClass() == ExpressionClass::COMPARISON) {
				auto &comparison = expr.Cast<ComparisonExpression>();
				// the column on the left, the constant on the right - or the mirror, its comparison flipped
				bool flipped = false;
				if (!column_of(comparison.Left(), column) || !text_of(comparison.Right(), value)) {
					if (!column_of(comparison.Right(), column) || !text_of(comparison.Left(), value)) {
						return false;
					}
					flipped = true;
				}
				if (type == ExpressionType::COMPARE_EQUAL && column == Column::CATALOG && !has_catalog) {
					has_catalog = true;
					page.catalog = value;
					return true;
				}
				if (type == ExpressionType::COMPARE_EQUAL && column == Column::SCHEMA && !page.has_schema) {
					page.has_schema = true;
					page.schema = value;
					return true;
				}
				if (column != Column::NAME || page.has_bound) {
					return false;
				}
				auto greater = flipped ? ExpressionType::COMPARE_LESSTHAN : ExpressionType::COMPARE_GREATERTHAN;
				auto at_least =
				    flipped ? ExpressionType::COMPARE_LESSTHANOREQUALTO : ExpressionType::COMPARE_GREATERTHANOREQUALTO;
				if (type != greater && type != at_least) {
					return false;
				}
				page.has_bound = true;
				page.inclusive = type == at_least;
				page.bound = value;
				return true;
			}
			if (expr.GetExpressionClass() != ExpressionClass::FUNCTION || page.has_prefix) {
				return false;
			}
			auto &function = expr.Cast<FunctionExpression>();
			auto &arguments = function.GetArguments();
			auto &name = function.GetQualifiedName();
			if (!name.Catalog().empty() || !name.Schema().empty() || arguments.size() != 2 || function.Distinct() ||
			    function.Filter() || (function.OrderBy() && !function.OrderBy()->orders.empty()) ||
			    arguments[0].HasName() || arguments[1].HasName() || !column_of(arguments[0].GetExpression(), column) ||
			    column != Column::NAME || !text_of(arguments[1].GetExpression(), value)) {
				return false;
			}
			// LIKE '<p>%': a prefix - no other wildcard (duckdb's LIKE has no escape unless one is written). Never a
			// function by its name: a virtual one of the session's catalog takes a bare call first (`starts_with`)
			if (function.FunctionName().GetIdentifierName() != "~~" || value.empty() || value.back() != '%') {
				return false;
			}
			value.pop_back();
			if (value.find_first_of("%_") != string::npos) {
				return false;
			}
			page.has_prefix = true;
			page.prefix = value;
			return true;
		};
		if (!conjunct(*node.where_clause) || !has_catalog || page.catalog.empty()) {
			return false;
		}
		// one virtual catalog: the system's, the session's temps and the platform's list otherwise
		auto catalog_fold = StringUtil::Lower(page.catalog);
		if (catalog_fold == "system" || catalog_fold == "temp" || catalog_fold == "platform") {
			return false;
		}
		// the select list: the surface's columns, each under its own name (an ORDER BY reads a select alias first)
		for (auto &item : node.select_list) {
			if (item->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
				Column column;
				if (!column_of(*item, column) ||
				    (!item->GetAlias().empty() &&
				     !StringUtil::CIEquals(item->GetAlias().GetIdentifierName(),
				                           item->Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName()))) {
					return false;
				}
				continue;
			}
			if (item->GetExpressionClass() != ExpressionClass::STAR || !item->GetAlias().empty()) {
				return false;
			}
			auto &star = item->Cast<StarExpression>();
			if ((!star.RelationName().empty() &&
			     !StringUtil::CIEquals(star.RelationName().GetIdentifierName(), alias.GetIdentifierName())) ||
			    !star.ReplaceList().empty() || !star.RenameList().empty() || star.Expression() || star.IsColumns()) {
				return false;
			}
		}
		// the modifiers: ORDER BY then LIMIT [OFFSET], nothing else
		optional_ptr<const OrderModifier> order;
		optional_ptr<const LimitModifier> limit;
		for (auto &modifier : node.modifiers) {
			if (modifier->type == ResultModifierType::ORDER_MODIFIER && !order && !limit) {
				order = &modifier->Cast<OrderModifier>();
			} else if (modifier->type == ResultModifierType::LIMIT_MODIFIER && !limit) {
				limit = &modifier->Cast<LimitModifier>();
			} else {
				return false;
			}
		}
		int64_t rows = 0, offset = 0;
		if (!limit || limit->limit_type != LimitValueType::ROW_COUNT || !limit->limit ||
		    !count_of(*limit->limit, rows) || (limit->offset && !count_of(*limit->offset, offset))) {
			return false;
		}
		if (!order) {
			return false; // no order: any rows answer it, and the whole listing's natural order stays the answer
		}
		// the surface's order over the columns the WHERE leaves open: a fixed column orders nothing
		vector<Column> open;
		std::set<Column> seen;
		for (auto &by : order->orders) {
			Column column;
			if (!by.expression || !column_of(*by.expression, column) || column == Column::OTHER ||
			    !seen.insert(column).second) {
				return false;
			}
			auto type =
			    by.type == OrderType::ORDER_DEFAULT ? Settings::Get<DefaultOrderSetting>(*client_context) : by.type;
			if (type != OrderType::ASCENDING || by.null_order != OrderByNullType::ORDER_DEFAULT) {
				return false;
			}
			if (column == Column::CATALOG || (column == Column::SCHEMA && page.has_schema)) {
				continue;
			}
			open.push_back(column);
		}
		auto wanted = page.has_schema ? vector<Column> {Column::NAME} : vector<Column> {Column::SCHEMA, Column::NAME};
		if (open != wanted) {
			return false;
		}
		// LIMIT + OFFSET rows (a page past what the walk takes is the whole listing's)
		static constexpr int64_t COUNT_MAX = 1000000000;
		if (rows > COUNT_MAX || offset > COUNT_MAX) {
			return false;
		}
		page.count = NumericCast<idx_t>(rows + offset);
		return true;
	}

	//! spec 249: `acl_listing(…)` for the principal's roles and what is asked about
	string ListingCall(const char *surface, const ListingScope &scope) {
		auto list = [](const vector<string> &values) {
			vector<string> items;
			for (auto &value : values) {
				items.push_back(Value(value).ToSQLString());
			}
			return "[" + StringUtil::Join(items, ", ") + "]::VARCHAR[]";
		};
		return "SELECT * FROM system.main.acl_listing(" + Value(surface).ToSQLString() + ", " + list(principal.roles) +
		       ", " + list(scope.catalogs) + ", " + list(scope.schemas) + ", " + list(scope.tables) + ")";
	}

	unique_ptr<TableRef> BuildMetadataSubquery(const char *surface, const Identifier &alias,
	                                           vector<Identifier> column_alias = {}) {
		string sql;
		ListingScope scope;
		bool paged = false;
		if (listing_page && string(surface) == "tables" && column_alias.empty()) {
			// spec 224 B: a level statement's page - the catalog and schema narrow the listing as the WHERE would, and
			// the page goes to the producers that narrow by tables: the first to run walks it (once an execution, in
			// its transaction - a prepared statement's each execution too) and each narrows by its names; the
			// statement's own WHERE, ORDER BY and LIMIT cut the page above
			auto page = std::move(listing_page);
			scope.catalogs.push_back(StringUtil::Lower(page->catalog));
			if (page->has_schema) {
				scope.schemas.push_back(StringUtil::Lower(page->schema));
			}
			scope.page = make_shared_ptr<ListingPage>(*page);
			paged = true;
		}
		if (!paged) {
			scope = ScopeOf(surface, alias, column_alias);
		}
		// spec 249: a listing kept prepared answers it, on a connection of its own - but a client in a transaction
		// reads what it wrote there, so its listing is planned in its statement
		bool shared = client_context && client_context->transaction.IsAutoCommit() &&
		              store.ListingShared(principal, surface, scope);
		if (shared) {
			sql = ListingCall(surface, scope);
		} else if (!store.MetadataListing(principal, surface, sql, scope)) {
			Deny(Reason::UNAVAILABLE,
			     string("metadata is not available: this policy source cannot enumerate ") + surface);
		}
		AppendTempListing(surface, sql);
		// spec 098: the functions listing carries the principal's admitted keys as constants - tens of
		// KB that differ per role set; parsed outside the template cache, never filling it
		// spec 119 §4: at most acl_metadata_max_rows rows - the node's bound stops the listing (a constant
		// LIMIT: one more row is produced), and the session's own lower value is judged where the statement
		// runs; above it the statement is refused, never answered short. A tool narrows by catalog, schema or name
		auto node_bound = store.MetadataMaxRows();
		// the bound in force: the session's value never above the node's (a RESET writes the default back)
		auto session = string("nullif(current_setting('acl_metadata_max_rows')::BIGINT, 0)");
		auto SESSION_BOUND = node_bound > 0 ? "least(coalesce(" + session + ", " + std::to_string(node_bound) + "), " +
		                                          std::to_string(node_bound) + ")"
		                                    : session;
		sql = "SELECT * EXCLUDE (__acl_rows) FROM (SELECT *, count(*) OVER () AS __acl_rows FROM (SELECT * FROM (" +
		      sql + ") __acl_listing" + (node_bound > 0 ? " LIMIT " + std::to_string(node_bound + 1) : string()) +
		      ")) __acl_bounded WHERE CASE WHEN __acl_rows > " + SESSION_BOUND + " THEN error('acl: more than ' || " +
		      SESSION_BOUND + " || ' rows of " + surface +
		      " - narrow by catalog, schema or name (acl_metadata_max_rows)') ELSE true END";
		// a narrowed listing differs per value asked about: parsed outside the template cache too (spec 119)
		auto select_stmt = string(surface) == "duckdb_functions" || !scope.Empty()
		                       ? store.InstantiateSelect(sql, template_options, false)
		                       : store.InstantiateSelect(sql, template_options);
		auto sub = make_uniq<SubqueryRef>(std::move(select_stmt), alias);
		// `FROM duckdb_tables() AS t(a, b)`: the written column aliases name the listing's columns
		sub->column_name_alias = std::move(column_alias);
		return std::move(sub);
	}

	//! `FROM acl_references()` / `acl_references('orders')`: the references whose both ends this
	//! principal can see, optionally narrowed to the ones touching one object.
	unique_ptr<TableRef> BuildReferencesSubquery(FunctionExpression &function, const Identifier &alias) {
		auto &arguments = function.GetArguments();
		if (arguments.size() > 1) {
			Deny(Reason::STATEMENT_TYPE,
			     "acl_references takes at most one argument: the object to list references for");
		}
		string object;
		if (arguments.size() == 1) {
			auto &argument = arguments[0].GetExpression();
			if (argument.GetExpressionClass() != ExpressionClass::CONSTANT) {
				// the filter is spliced into generated SQL, so it has to be known now - and the golden
				// rule forbids adding a parameter of our own to carry it
				Deny(Reason::STATEMENT_TYPE, "acl_references needs a constant object name");
			}
			object = argument.Cast<ConstantExpression>().GetLiteral().ToValue().ToString();
		}
		string sql;
		auto scope = ScopeOf("references", alias, {});
		if (!object.empty() && scope.objects.empty()) {
			scope.objects.push_back(StringUtil::Lower(ObjectKey(object)));
		}
		if (!store.MetadataListing(principal, "references", sql, scope)) {
			Deny(Reason::UNAVAILABLE, "references are not available: this policy source cannot enumerate them");
		}
		if (!object.empty()) {
			// spec 116: the object as a key, compared as names compare (case-insensitively)
			auto quoted = "'" + StringUtil::Replace(ObjectKey(object), "'", "''") + "'";
			sql = "SELECT * FROM (" + sql + ") WHERE " + KeyEqSql("from_object", quoted) + " OR " +
			      KeyEqSql("to_object", quoted);
		}
		// spec 121: a narrowed listing differs per object asked about - parsed outside the template cache
		auto select_stmt = scope.Empty() ? store.InstantiateSelect(sql, template_options)
		                                 : store.InstantiateSelect(sql, template_options, false);
		return make_uniq<SubqueryRef>(std::move(select_stmt), alias);
	}

	//! spec 129: `FROM acl_lineage_definitions()` / `acl_lineage_definitions('c')`: the operator's function over the
	//! catalogs on whose grant the principal holds the explicit `lineage` capability (a definition's edges name the
	//! physical objects it is made of, as a plan does - spec 052), filtered by the principal's own tables and columns
	//! listings: an object it cannot select, or a column it does not see, has no row.
	unique_ptr<TableRef> BuildLineageDefinitionsSubquery(FunctionExpression &function, const Identifier &alias) {
		auto &arguments = function.GetArguments();
		if (arguments.size() > 1) {
			Deny(Reason::STATEMENT_TYPE, "acl_lineage_definitions takes at most one argument: the catalog");
		}
		string asked;
		if (arguments.size() == 1) {
			auto &argument = arguments[0].GetExpression();
			if (argument.GetExpressionClass() != ExpressionClass::CONSTANT) {
				Deny(Reason::STATEMENT_TYPE, "acl_lineage_definitions needs a constant catalog name");
			}
			auto value = argument.Cast<ConstantExpression>().GetLiteral().ToValue();
			if (value.IsNull() || value.type().id() != LogicalTypeId::VARCHAR) {
				Deny(Reason::STATEMENT_TYPE, "acl_lineage_definitions takes one catalog's name");
			}
			asked = value.ToString();
		}
		vector<string> catalogs;
		for (auto &vcat : store.PrincipalCatalogsWithCap(principal, "lineage")) {
			if (asked.empty() || StringUtil::CIEquals(vcat, asked) ||
			    StringUtil::CIEquals(NamePath::Unquote(vcat), asked)) {
				catalogs.push_back(vcat);
			}
		}
		if (catalogs.empty()) {
			Deny(Reason::CAPABILITY,
			     asked.empty()
			         ? string("acl_lineage_definitions needs the lineage capability on a catalog grant: a "
			                  "definition's lineage names the physical objects it is made of")
			         : "acl_lineage_definitions: the lineage capability on catalog \"" + asked + "\" is not granted");
		}
		string tables, columns;
		if (!store.MetadataListing(principal, "tables", tables) ||
		    !store.MetadataListing(principal, "columns", columns)) {
			Deny(Reason::UNAVAILABLE,
			     "lineage definitions are not available: this policy source cannot enumerate them");
		}
		vector<string> literals;
		for (auto &vcat : catalogs) {
			literals.push_back("'" + StringUtil::Replace(vcat, "'", "''") + "'");
		}
		// qualified to the system catalog (spec 072's rule for an emitted call): a macro of that name in the
		// connection's default catalog never takes it
		auto sql = "SELECT d.* FROM system.main.acl_lineage_definitions([" + StringUtil::Join(literals, ", ") +
		           "]::VARCHAR[]) d WHERE (d.\"catalog\", d.\"schema\", d.\"object\") IN (SELECT table_catalog, "
		           "table_schema, table_name FROM (" +
		           tables +
		           ")) AND (d.\"field\" IS NULL OR d.\"field\" = '' OR (d.\"catalog\", d.\"schema\", d.\"object\", "
		           "d.\"field\") IN (SELECT table_catalog, table_schema, table_name, column_name FROM (" +
		           columns + ")))";
		// the catalogs differ per principal: parsed outside the template cache
		return make_uniq<SubqueryRef>(store.InstantiateSelect(sql, template_options, false), alias);
	}

	//! An object named by a listing argument, as its key (`'Raw Data."a.b"'`); text that is no key, as it is
	static string ObjectKey(const string &text) {
		NamePath path;
		string error;
		return NamePath::TryFromKey(text, path, error) ? path.ToKey() : text;
	}

	//! `FROM acl_keys()` / `acl_keys('orders')`: the declared keys of the objects this principal can
	//! see, optionally narrowed to one object (spec 048).
	unique_ptr<TableRef> BuildKeysSubquery(FunctionExpression &function, const Identifier &alias) {
		auto &arguments = function.GetArguments();
		if (arguments.size() > 1) {
			Deny(Reason::STATEMENT_TYPE, "acl_keys takes at most one argument: the object to list the key of");
		}
		string object;
		if (arguments.size() == 1) {
			auto &argument = arguments[0].GetExpression();
			if (argument.GetExpressionClass() != ExpressionClass::CONSTANT) {
				Deny(Reason::STATEMENT_TYPE, "acl_keys needs a constant object name");
			}
			object = argument.Cast<ConstantExpression>().GetLiteral().ToValue().ToString();
		}
		string sql;
		auto scope = ScopeOf("keys", alias, {});
		if (!object.empty() && scope.objects.empty()) {
			scope.objects.push_back(StringUtil::Lower(ObjectKey(object)));
		}
		if (!store.MetadataListing(principal, "keys", sql, scope)) {
			Deny(Reason::UNAVAILABLE, "keys are not available: this policy source cannot enumerate them");
		}
		if (!object.empty()) {
			auto quoted = "'" + StringUtil::Replace(ObjectKey(object), "'", "''") + "'";
			sql = "SELECT * FROM (" + sql + ") WHERE " + KeyEqSql("object", quoted);
		}
		// spec 121: a narrowed listing differs per object asked about - parsed outside the template cache
		auto select_stmt = scope.Empty() ? store.InstantiateSelect(sql, template_options)
		                                 : store.InstantiateSelect(sql, template_options, false);
		return make_uniq<SubqueryRef>(std::move(select_stmt), alias);
	}

	//! `FROM acl_function_columns([catalog[, schema[, function]]])` (spec 115): the principal's own
	//! functions' parameters and result columns, narrowed by constant arguments
	unique_ptr<TableRef> BuildFunctionColumnsSubquery(FunctionExpression &function, const Identifier &alias) {
		auto &arguments = function.GetArguments();
		if (arguments.size() > 3) {
			Deny(Reason::STATEMENT_TYPE,
			     "acl_function_columns takes at most three arguments: catalog, schema, function");
		}
		static const char *const COLUMNS[] = {"database_name", "schema_name", "function_name"};
		auto sql = store.PrincipalFunctionColumnsSql(principal);
		vector<string> filters;
		for (idx_t i = 0; i < arguments.size(); i++) {
			auto &argument = arguments[i].GetExpression();
			if (argument.GetExpressionClass() != ExpressionClass::CONSTANT) {
				Deny(Reason::STATEMENT_TYPE, "acl_function_columns needs constant arguments");
			}
			auto value = argument.Cast<ConstantExpression>().GetLiteral().ToValue();
			if (!value.IsNull()) {
				// spec 116: a name compares case-insensitively (the shown, unquoted form)
				filters.push_back(KeyEqSql(COLUMNS[i], SqlLiteral(value.ToString())));
			}
		}
		if (!filters.empty()) {
			sql = "SELECT * FROM (" + sql + ") WHERE " + StringUtil::Join(filters, " AND ");
		}
		auto select_stmt = store.InstantiateSelect(sql, template_options, false);
		return make_uniq<SubqueryRef>(std::move(select_stmt), alias);
	}

	//! `phys AS virt` items of a relation's rename list
	static vector<string> RenameItems(const TablePolicy &policy) {
		vector<string> items;
		for (auto &rename : policy.renames) {
			// the virtual name quoted: a declared name may hold `,`, `=` or a space (spec 150 4f)
			items.push_back(rename.second + " AS \"" + StringUtil::Replace(rename.first, "\"", "\"\"") + "\"");
		}
		return items;
	}

	//! Map a written column name onto the physical one. A physical name that the policy renamed away
	//! is refused: the virtual relation does not have that column any more.
	Identifier MapWrittenColumn(const TablePolicy &policy, const Identifier &written, const string &vname) {
		const auto &name = written.GetIdentifierName();
		for (auto &rename : policy.renames) {
			if (StringUtil::CIEquals(rename.first, name)) {
				return Identifier(rename.second);
			}
		}
		for (auto &rename : policy.renames) {
			if (StringUtil::CIEquals(rename.second, name)) {
				Deny(Reason::WRITE_POLICY, "" + Shown(vname) + " has no column \"" + name + "\"");
			}
		}
		return written;
	}

	//! Rewrite column references of the DML target's own scope (SET values, WHERE, RETURNING)
	void MapColumnRefs(unique_ptr<ParsedExpression> &expr, const TablePolicy &policy, const string &vname,
	                   const Identifier &target_alias = Identifier()) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &column_ref = expr->Cast<ColumnRefExpression>();
			auto &names = column_ref.ColumnNamesMutable();
			if (names.empty()) {
				return;
			}
			if (!target_alias.empty() && names.size() >= 2 &&
			    !StringUtil::CIEquals(names[names.size() - 2].GetIdentifierName(), target_alias.GetIdentifierName())) {
				return; // qualified by another relation in scope: not the target's column
			}
			names.back() = MapWrittenColumn(policy, names.back(), vname);
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(
		    *expr, [&](unique_ptr<ParsedExpression> &child) { MapColumnRefs(child, policy, vname, target_alias); });
	}

	//! Where MapReadable stands: the target and its readable shape, the other relations of the statement
	//! (`others`, by the names they answer to) and of the subqueries it is inside (`inner`), and whether
	//! one of those subqueries has a FROM of its own - where an unqualified name may be its column or,
	//! correlated, the target's, and the parser cannot tell which.
	struct ReadScope {
		const TablePolicy &policy;
		string vname;
		Identifier alias;
		bool single;
		case_insensitive_set_t others;
		case_insensitive_set_t inner;
		bool in_from_subquery = false;
		case_insensitive_set_t lambda_params;
	};

	//! The names a FROM's relations answer to (an alias, the table's or the function's name)
	static void NoteRefName(const TableRef &ref, case_insensitive_set_t &out) {
		if (!ref.alias.empty()) {
			out.insert(ref.alias.GetIdentifierName());
		}
		if (ref.type == TableReferenceType::BASE_TABLE) {
			out.insert(ref.Cast<BaseTableRef>().Table().GetIdentifierName());
		} else if (ref.type == TableReferenceType::TABLE_FUNCTION) {
			auto &function = ref.Cast<TableFunctionRef>().function;
			if (function && function->GetExpressionClass() == ExpressionClass::FUNCTION) {
				out.insert(function->Cast<FunctionExpression>().FunctionName().GetIdentifierName());
			}
		}
	}
	static void CollectRefNames(const TableRef *ref, case_insensitive_set_t &out) {
		if (!ref) {
			return;
		}
		NoteRefName(*ref, out);
		if (ref->type == TableReferenceType::JOIN) {
			CollectRefNames(ref->Cast<JoinRef>().left.get(), out);
			CollectRefNames(ref->Cast<JoinRef>().right.get(), out);
		}
	}

	static optional_ptr<const std::pair<string, string>> MaskOf(const TablePolicy &policy, const string &column) {
		for (auto &injection : policy.injections) {
			if (StringUtil::CIEquals(injection.first, column)) {
				return injection;
			}
		}
		return nullptr;
	}

	//! `SELECT "__acl_target"."<name>" FROM <the target>`, bound alone before the write runs (BindGuardReads)
	void GuardTargetColumn(GuardRead::Kind kind, const TablePolicy &policy, const string &name, string refusal) {
		auto reference = make_uniq<ColumnRefExpression>(Identifier(name), Identifier("__acl_target"));
		for (auto &guard : guards) {
			if (guard.kind == kind && guard.object == refusal) {
				return;
			}
		}
		Guard(kind,
		      "SELECT " + reference->ToString() + " FROM " + NamePath::KeyToSql(policy.phys) + " AS \"__acl_target\"",
		      std::move(refusal));
	}

	//! spec 265: `<name>.x`, the name another relation's or the target's own alias: duckdb reads it as a field of the
	//! target's column `<name>` where that relation has no column x - so the target has none the role does not read
	void RequireNoHiddenColumn(const TablePolicy &policy, const string &name, const string &vname,
	                           bool parameter = false) {
		auto why = "\"" + name + "\" in a write to \"" + vname + "\" is a " +
		           (parameter ? "lambda parameter's" : "relation's") +
		           " name and a column's the role does not read as stored - give the " +
		           (parameter ? "parameter another name" : "relation another alias");
		if (MaskOf(policy, name) || (policy.columns_excluded && policy.excluded_columns.count(name))) {
			Deny(Reason::WRITE_POLICY, why);
		}
		if (!policy.columns_excluded && !policy.visible_columns.count(name)) {
			// the columns a list leaves out are not known here
			GuardTargetColumn(GuardRead::Kind::NO_COLUMN, policy, name, why);
		}
	}

	//! A DML statement's own expressions see the target as the principal reads it (spec 102 review): a
	//! narrowed column through its tree, a masked one as its mask, a column the projection does not
	//! list refused. Without this a SET or a WHERE reads the physical row - a hidden field copied into a
	//! visible one, a hidden column used as an oracle - and so does a correlated subquery inside them.
	//! A name is the target's when qualified by its alias, or unqualified where nothing else can own it;
	//! where something else might (another relation of the statement, or a subquery's own FROM), a name
	//! that is not one of the target's plainly readable columns must be qualified - the binder would
	//! give it to the target whenever the other relation lacks it.
	void MapReadable(unique_ptr<ParsedExpression> &expr, const TablePolicy &policy, const string &vname,
	                 const Identifier &alias, bool single, const case_insensitive_set_t &others = {}) {
		if (!expr || !policy.ColumnsNarrowed()) {
			return;
		}
		ReadScope scope {policy, vname, alias, single, others};
		MapReadable(expr, scope);
	}

	void MapReadable(unique_ptr<ParsedExpression> &expr, const ReadScope &scope) {
		if (!expr) {
			return;
		}
		switch (expr->GetExpressionClass()) {
		case ExpressionClass::SUBQUERY: {
			auto &subquery = expr->Cast<SubqueryExpression>();
			MapReadable(subquery.GetChildMutable(), scope);
			if (subquery.SubqueryMutable() && subquery.SubqueryMutable()->node) {
				MapReadableNode(*subquery.SubqueryMutable()->node, scope);
			}
			return;
		}
		case ExpressionClass::LAMBDA: {
			auto &lambda = expr->Cast<LambdaExpression>();
			if (lambda.GetLambdaSyntaxType() != LambdaSyntaxType::LAMBDA_KEYWORD) {
				// spec 265: `a -> b` is JSON's operator, both sides expressions (as a lambda duckdb no longer takes it)
				MapReadable(lambda.LeftMutable(), scope);
				MapReadable(lambda.RightMutable(), scope);
				return;
			}
			vector<string> names;
			CollectColumnNames(lambda.Left(), names);
			auto inner = scope;
			for (auto &name : names) {
				// spec 277: duckdb reads `p.x` as a relation's column, or a column's field, before the parameter's
				if (StringUtil::CIEquals(name, scope.alias.GetIdentifierName()) || scope.others.count(name) ||
				    scope.inner.count(name)) {
					Deny(Reason::WRITE_POLICY,
					     "the lambda's parameter \"" + name + "\" in a write to \"" + scope.vname +
					         "\" has the name of a relation of the statement - give it another one");
				}
				RequireNoHiddenColumn(scope.policy, name, scope.vname, true);
				inner.lambda_params.insert(name);
			}
			MapReadable(lambda.RightMutable(), inner);
			return;
		}
		case ExpressionClass::COLUMN_REF:
			break;
		case ExpressionClass::STAR: {
			// in a subquery it is that FROM's; the target's is every physical column
			auto relation = expr->Cast<StarExpression>().RelationName().GetIdentifierName();
			if (!scope.in_from_subquery || StringUtil::CIEquals(relation, scope.alias.GetIdentifierName())) {
				Deny(Reason::WRITE_POLICY, "a star in a write to " + Shown(scope.vname) +
				                               " reads every column of it, which the grant narrows - name the columns");
			}
			ParsedExpressionIterator::EnumerateChildren(
			    *expr, [&](unique_ptr<ParsedExpression> &child) { MapReadable(child, scope); });
			return;
		}
		case ExpressionClass::CASE:
		case ExpressionClass::CAST:
		case ExpressionClass::COMPARISON:
		case ExpressionClass::CONJUNCTION:
		case ExpressionClass::CONSTANT:
		case ExpressionClass::DEFAULT:
		case ExpressionClass::FUNCTION:
		case ExpressionClass::OPERATOR:
		case ExpressionClass::WINDOW:
		case ExpressionClass::PARAMETER:
		case ExpressionClass::COLLATE:
		case ExpressionClass::BETWEEN:
		case ExpressionClass::TYPE:
			ParsedExpressionIterator::EnumerateChildren(
			    *expr, [&](unique_ptr<ParsedExpression> &child) { MapReadable(child, scope); });
			return;
		default:
			// a reference by position, and whatever a later duckdb adds: which column it reads is not known here
			Deny(Reason::WRITE_POLICY,
			     "an expression in a write to " + Shown(scope.vname) +
			         " does not name the columns it reads, which the grant narrows: " + expr->ToString());
		}
		auto &policy = scope.policy;
		auto &vname = scope.vname;
		auto &names = expr->Cast<ColumnRefExpression>().ColumnNames();
		if (names.empty()) {
			return;
		}
		auto head = names[0].GetIdentifierName();
		bool qualified = names.size() >= 2 && StringUtil::CIEquals(head, scope.alias.GetIdentifierName());
		if (scope.lambda_params.count(head)) {
			return; // no relation's name and no hidden column's (the lambda was asked)
		}
		if (!qualified && names.size() >= 2 && (scope.others.count(head) || scope.inner.count(head))) {
			RequireNoHiddenColumn(policy, head, vname);
			return; // `other.x`: qualified by another relation in scope - not the target's
		}
		if (qualified && policy.columns_excluded) {
			RequireNoHiddenColumn(policy, head, vname); // a listed column is there: `alias.x` is x
		}
		if (names.size() == 1 && StringUtil::CIEquals(head, scope.alias.GetIdentifierName()) &&
		    policy.columns_excluded && policy.Readable(head) && !MaskOf(policy, head)) {
			// the alias alone is the whole physical row, unless a column has that name
			GuardTargetColumn(GuardRead::Kind::HAS_COLUMN, policy, head,
			                  "\"" + head + "\" in a write to \"" + vname +
			                      "\" is its whole row, which the grant narrows - name the columns");
		}
		if (!qualified && names.size() == 1 && IsValueKeyword(head) && !MaskOf(policy, head)) {
			// duckdb binds `user` / `current_date` to a column of that name before the value: where the role does not
			// read such a column, the value is written as the call duckdb would make, so a hidden one is never read
			// (spec 171's review; the column the role reads keeps its name)
			auto mapped = MapWrittenColumn(policy, names[0], vname).GetIdentifierName();
			if (!policy.ColumnsNarrowed() || policy.Readable(mapped)) {
				return;
			}
			expr = make_uniq<FunctionExpression>(
			    QualifiedName::FromPath({Identifier("system"), Identifier("main"), Identifier(ValueFunctionOf(head))}),
			    vector<unique_ptr<ParsedExpression>>());
			return;
		}
		idx_t at = qualified ? 1 : 0;
		auto column = names[at].GetIdentifierName();
		auto mask = MaskOf(policy, column);
		bool plain = policy.Readable(column) && !mask;
		if (!qualified && (scope.in_from_subquery || !scope.single) && !plain) {
			// another relation may own the name - or, unqualified, the binder may give it to the target
			Deny(Reason::WRITE_POLICY, "\"" + names[0].GetIdentifierName() + "\" in a write to \"" + vname +
			                               "\" must be qualified - by the relation it belongs to, or by \"" +
			                               scope.alias.GetIdentifierName() + "\" for a column of \"" + vname +
			                               "\" the role may read");
		}
		if (!policy.Readable(column)) {
			Deny(Reason::WRITE_POLICY,
			     "column \"" + VirtualColumn(policy, column) + "\" of " + Shown(vname) + " is not readable");
		}
		if (plain) {
			return; // read as stored
		}
		// what the principal reads of the column (its mask), then any field steps after it
		auto read = store.InstantiateExpr(mask->second, template_options);
		BakeMarkers(read, nullptr); // a read of the mask, not an assignment: it may read the row
		// spec 265: what the mask reads is the target's row, wherever it is put
		auto shadowed = scope.inner.count(scope.alias.GetIdentifierName()) > 0;
		if (shadowed || (scope.in_from_subquery && ContainsSubquery(*read))) {
			Deny(Reason::WRITE_POLICY,
			     "column \"" + VirtualColumn(policy, column) + "\" of " + Shown(vname) +
			         " is masked, and its mask cannot be read inside this subquery" +
			         (shadowed ? ": a relation there has the target's name - give one of them another alias" : ""));
		}
		QualifyWithTarget(read, scope.alias, policy, scope.single && !scope.in_from_subquery);
		for (idx_t i = at + 1; i < names.size(); i++) {
			vector<unique_ptr<ParsedExpression>> args;
			args.push_back(std::move(read));
			args.push_back(ConstantExpression::String(names[i].GetIdentifierName()));
			read = make_uniq<FunctionExpression>(Identifier("struct_extract"), std::move(args));
		}
		read->SetAlias(expr->GetAlias());
		expr = std::move(read);
	}

	//! A subquery inside a write statement's expression: its own FROM names are its own, and a name it
	//! does not own may be the target's (correlated) - judged with the scope above
	void MapReadableNode(QueryNode &node, const ReadScope &scope) {
		auto inner = scope;
		BodyVisitor names;
		names.expr = [](unique_ptr<ParsedExpression> &) {
		};
		names.ref = [&](TableRef &ref) {
			if (ref.type != TableReferenceType::EMPTY_FROM) {
				inner.in_from_subquery = true;
				NoteRefName(ref, inner.inner);
			}
		};
		VisitBodyNode(node, names);
		// every place of the node (spec 264's walk): a NEAREST join's ranking expression, a PIVOT's, a derived table's
		BodyVisitor visitor;
		visitor.expr = [&](unique_ptr<ParsedExpression> &child) {
			MapReadable(child, inner);
		};
		VisitBodyNode(node, visitor);
	}

	//! A grant's value column is an assignment, so it may only be built from claims and constants: an
	//! expression that reads the row is a mask, and a mask cannot be written through (spec 011).
	void RequireValueExpression(const ParsedExpression &expr, const string &column, const string &vname) {
		if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			Deny(Reason::WRITE_POLICY,
			     "column \"" + column + "\" of " + Shown(vname) + " is computed from the row, so it cannot be written");
		}
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { RequireValueExpression(child, column, vname); });
	}

	//! The baked value a grant assigns to one column
	unique_ptr<ParsedExpression> InjectedValue(const std::pair<string, string> &injection, const string &vname) {
		auto value = store.InstantiateExpr(injection.second, template_options);
		BakeMarkers(value, nullptr);
		RequireValueExpression(*value, injection.first, vname);
		return value;
	}

	static void SubstitutePlaceholder(unique_ptr<ParsedExpression> &expr, const string &name,
	                                  const ParsedExpression &value) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &names = expr->Cast<ColumnRefExpression>().ColumnNames();
			if (names.size() == 1 && names[0].GetIdentifierName() == name) {
				expr = value.Copy();
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(
		    *expr, [&](unique_ptr<ParsedExpression> &child) { SubstitutePlaceholder(child, name, value); });
	}

	//! The name the principal knows a physical column by - a refusal speaks the virtual catalog
	static string VirtualColumn(const TablePolicy &policy, const string &physical) {
		for (auto &rename : policy.renames) {
			if (StringUtil::CIEquals(rename.second, physical)) {
				return rename.first;
			}
		}
		return physical;
	}

	//! Refuse a write to a column the grant does not list: silently dropping it would write a row the
	//! principal did not ask for.
	void RequireWritableColumn(const TablePolicy &policy, const Identifier &column, const string &vname) {
		if (policy.Writable(column.GetIdentifierName())) {
			return;
		}
		Deny(Reason::WRITE_POLICY,
		     "column \"" + column.GetIdentifierName() + "\" of " + Shown(vname) + " is not writable");
	}

	//! Whether a condition is only plain comparisons of columns and constants: nothing in it answers (or fails) by a
	//! value but the comparison itself
	static bool PlainCondition(const ParsedExpression &expr) {
		switch (expr.GetExpressionClass()) {
		case ExpressionClass::COLUMN_REF:
		case ExpressionClass::CONSTANT:
		case ExpressionClass::PARAMETER:
			return true;
		case ExpressionClass::COMPARISON:
		case ExpressionClass::CONJUNCTION:
		case ExpressionClass::BETWEEN:
			break;
		case ExpressionClass::OPERATOR:
			switch (expr.GetExpressionType()) {
			case ExpressionType::COMPARE_IN:
			case ExpressionType::COMPARE_NOT_IN:
			case ExpressionType::OPERATOR_NOT:
			case ExpressionType::OPERATOR_IS_NULL:
			case ExpressionType::OPERATOR_IS_NOT_NULL:
				break;
			default:
				return false;
			}
			break;
		default:
			return false;
		}
		bool plain = true;
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { plain = plain && PlainCondition(child); });
		return plain;
	}

	//! Every column reference of an expression is qualified by one of `relations`
	static bool ReadsOnly(const ParsedExpression &expr, const case_insensitive_set_t &relations) {
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			return false;
		}
		if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &names = expr.Cast<ColumnRefExpression>().ColumnNames();
			return names.size() >= 2 && relations.count(names[0].GetIdentifierName());
		}
		bool only = true;
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { only = only && ReadsOnly(child, relations); });
		return only;
	}

	static unique_ptr<ParsedExpression> WhereAdmitted(unique_ptr<ParsedExpression> value,
	                                                  unique_ptr<ParsedExpression> predicate,
	                                                  unique_ptr<ParsedExpression> otherwise = nullptr) {
		auto guard = make_uniq<CaseExpression>();
		CaseCheck check;
		check.when_expr = std::move(predicate);
		check.then_expr = std::move(value);
		guard->CaseChecksMutable().push_back(std::move(check));
		guard->ElseMutable() = otherwise ? std::move(otherwise) : ConstantExpression::FromValue(Value());
		return std::move(guard);
	}

	//! A condition no row can make fail: a column beside a quoted constant (the constant is what is cast, once), or
	//! asked whether it is NULL
	static bool NeverFails(const ParsedExpression &expr) {
		auto column = [](const ParsedExpression &side) {
			return side.GetExpressionClass() == ExpressionClass::COLUMN_REF;
		};
		auto quoted = [](const ParsedExpression &side) {
			return side.GetExpressionClass() == ExpressionClass::CONSTANT &&
			       side.Cast<ConstantExpression>().GetLiteral().ToValue().type().id() == LogicalTypeId::VARCHAR;
		};
		if (expr.GetExpressionClass() == ExpressionClass::COMPARISON) {
			auto &comparison = expr.Cast<ComparisonExpression>();
			return (column(comparison.Left()) && quoted(comparison.Right())) ||
			       (quoted(comparison.Left()) && column(comparison.Right()));
		}
		if (expr.GetExpressionType() == ExpressionType::OPERATOR_IS_NULL ||
		    expr.GetExpressionType() == ExpressionType::OPERATOR_IS_NOT_NULL) {
			auto &children = expr.Cast<OperatorExpression>().GetChildren();
			return children.size() == 1 && column(*children[0]);
		}
		return false;
	}

	//! spec 265: the row filter decides before anything of the client's looks at a row - its own conditions behind
	//! duckdb's barrier (evaluated after the filters beside them), so an error they raise is of a row it may reach.
	//! A plain comparison stands as it is, after the filter: a source takes it, a join finds its keys. `others`: the
	//! statement's other relations - a computed side of a comparison stays a join key, the target's side read as
	//! NULL where the filter refuses the row. `every_row`: the filter does not stop the row from being computed (an
	//! outer join's side), so no comparison is plain. spec 277: a filter with a subquery is a join, and what stands
	//! beside it is computed below that join, the barrier too - there the client's part is computed only where the
	//! filter holds
	void ConfineCondition(unique_ptr<ParsedExpression> &condition, unique_ptr<ParsedExpression> predicate,
	                      const case_insensitive_set_t &others = {}, bool every_row = false) {
		if (!predicate) {
			return;
		}
		if (!condition) {
			condition = std::move(predicate);
			return;
		}
		vector<unique_ptr<ParsedExpression>> parts;
		SplitAnd(std::move(condition), parts);
		vector<unique_ptr<ParsedExpression>> all;
		all.push_back(predicate->Copy());
		bool subquery = ContainsSubquery(*predicate);
		for (auto &part : parts) {
			bool any_row = every_row || (subquery && !NeverFails(*part));
			if (any_row || (!subquery && !PlainCondition(*part))) {
				if (!others.empty() && part->GetExpressionType() == ExpressionType::COMPARE_EQUAL &&
				    !ContainsSubquery(*part)) {
					auto &comparison = part->Cast<ComparisonExpression>();
					for (auto side : {&comparison.LeftMutable(), &comparison.RightMutable()}) {
						if ((any_row ? !IsGiven(**side) : !PlainCondition(**side)) && !ReadsOnly(**side, others)) {
							*side = WhereAdmitted(std::move(*side), predicate->Copy());
						}
					}
				} else if (subquery) {
					part =
					    WhereAdmitted(std::move(part), predicate->Copy(), ConstantExpression::FromValue(Value(false)));
				} else {
					vector<unique_ptr<ParsedExpression>> arguments;
					arguments.push_back(std::move(part));
					part =
					    make_uniq<FunctionExpression>(QualifiedName::FromPath({Identifier("system"), Identifier("main"),
					                                                           Identifier("__internal_barrier")}),
					                                  std::move(arguments));
				}
			}
			all.push_back(std::move(part));
		}
		condition = make_uniq<ConjunctionExpression>(ExpressionType::CONJUNCTION_AND, std::move(all));
	}

	static void SplitAnd(unique_ptr<ParsedExpression> expr, vector<unique_ptr<ParsedExpression>> &parts) {
		if (expr->GetExpressionType() != ExpressionType::CONJUNCTION_AND) {
			parts.push_back(std::move(expr));
			return;
		}
		for (auto &child : expr->Cast<ConjunctionExpression>().GetChildrenMutable()) {
			SplitAnd(std::move(child), parts);
		}
	}

	//! Whether a grant narrows what may be written at all
	static bool HasWritePolicy(const TablePolicy &policy) {
		return !policy.injections.empty() || policy.WritesNarrowed() || !policy.rls.empty();
	}

	//! spec 024: a grant's predicate confines what is written, not only what may be reached. Without
	//! this an INSERT lands a row outside the principal's own slice - one it cannot read back - and an
	//! UPDATE moves its own row out of it.
	void ApplyInsertCheck(InsertQueryNode &node, const TablePolicy &policy, const string &vname) {
		auto predicate = WritePredicate(policy);
		if (!predicate) {
			return;
		}
		if (node.columns.empty() || node.default_values || !node.select_statement) {
			Deny(Reason::WRITE_POLICY, "insert into \"" + vname +
			                               "\" must name its columns: the grant's predicate decides which rows "
			                               "may be written, and an unnamed column has no value to judge");
		}
		// a predicate reading a column the row does not carry cannot be evaluated at all
		vector<string> read;
		CollectReadColumns(*predicate, policy, read);
		for (auto &name : read) {
			bool written = false;
			for (auto &column : node.columns) {
				if (StringUtil::CIEquals(column.GetIdentifierName(), name)) {
					written = true;
					break;
				}
			}
			if (!written) {
				Deny(Reason::WRITE_POLICY, "insert into " + Shown(vname) + " must supply \"" + name +
				                               "\": the grant's predicate reads it "
				                               "to decide whether the row may be "
				                               "written");
			}
		}
		// spec 277: what is judged is what is stored - the value already of its column's type. The source's width stays
		// its own (`*`), so duckdb refuses a value no column is named for
		vector<string> judged;
		CollectAllNames(*predicate, judged);
		identifier_map_t<unique_ptr<ParsedExpression>> typed;
		for (auto &column : node.columns) {
			for (auto &name : judged) {
				if (StringUtil::CIEquals(column.GetIdentifierName(), name)) {
					typed[column] = AsStored(make_uniq<ColumnRefExpression>(column), column, policy, nullptr);
				}
			}
		}
		auto source = make_uniq<SubqueryRef>(std::move(node.select_statement), Identifier("__acl_check"));
		source->column_name_alias = node.columns;
		if (!typed.empty()) {
			source =
			    make_uniq<SubqueryRef>(EveryColumnOf(std::move(source), std::move(typed)), Identifier("__acl_check"));
		}
		// the guard rides the first column: one CASE per row, judged before anything is written
		QualifyWithTarget(predicate, Identifier("__acl_check"), policy, true);
		BindBodyNames(*predicate, policy, Identifier("__acl_check"), {}, vname);
		identifier_map_t<unique_ptr<ParsedExpression>> guarded;
		guarded[node.columns[0]] =
		    GuardedValue(make_uniq<ColumnRefExpression>(node.columns[0]), std::move(predicate), vname);
		node.select_statement = EveryColumnOf(std::move(source), std::move(guarded));
	}

	//! `SELECT * REPLACE (…) FROM <source>`
	static unique_ptr<SelectStatement> EveryColumnOf(unique_ptr<TableRef> source,
	                                                 identifier_map_t<unique_ptr<ParsedExpression>> replaced) {
		auto star = make_uniq<StarExpression>();
		star->ReplaceListMutable() = std::move(replaced);
		auto select = make_uniq<SelectNode>();
		select->from_table = std::move(source);
		select->select_list.push_back(std::move(star));
		auto statement = make_uniq<SelectStatement>();
		statement->node = std::move(select);
		return statement;
	}

	//! spec 277: a value as the target's column stores it. `row`: the name the target has where the value stands
	//! (empty: its columns stand bare); none where the target is not in scope - its column is asked for no row then
	static unique_ptr<ParsedExpression> AsStored(unique_ptr<ParsedExpression> value, const Identifier &column,
	                                             const TablePolicy &policy, optional_ptr<const Identifier> row) {
		if (value->GetExpressionClass() == ExpressionClass::DEFAULT) {
			return value;
		}
		unique_ptr<ParsedExpression> like;
		if (row) {
			like = row->empty() ? make_uniq<ColumnRefExpression>(column) : make_uniq<ColumnRefExpression>(column, *row);
		} else {
			auto table = make_uniq<BaseTableRef>();
			table->SetQualifiedName(NamePath::KeyToQualified(policy.phys));
			auto select = make_uniq<SelectNode>();
			select->from_table = std::move(table);
			select->select_list.push_back(make_uniq<ColumnRefExpression>(column));
			auto none = make_uniq<LimitModifier>();
			none->limit = ConstantExpression::Integer(0);
			select->modifiers.push_back(std::move(none));
			auto statement = make_uniq<SelectStatement>();
			statement->node = std::move(select);
			auto subquery = make_uniq<SubqueryExpression>();
			subquery->GetSubqueryTypeMutable() = SubqueryType::SCALAR;
			subquery->SubqueryMutable() = std::move(statement);
			like = std::move(subquery);
		}
		vector<unique_ptr<ParsedExpression>> arguments;
		arguments.push_back(std::move(value));
		arguments.push_back(std::move(like));
		return make_uniq<FunctionExpression>(
		    QualifiedName::FromPath({Identifier("system"), Identifier("main"), Identifier("cast_to_type")}),
		    std::move(arguments));
	}

	//! spec 024: the insert branch of a merge writes a new row, so the grant's predicate judges it like
	//! any other insert
	void ApplyMergeInsertCheck(MergeIntoAction &action, const TablePolicy &policy, const string &vname) {
		auto predicate = WritePredicate(policy);
		if (!predicate) {
			return;
		}
		if (action.default_values || action.insert_columns.empty() || action.expressions.empty()) {
			Deny(Reason::WRITE_POLICY, "the insert branch of a merge into \"" + vname +
			                               "\" must name its columns: the grant's predicate "
			                               "decides which rows may be written");
		}
		vector<string> read;
		CollectReadColumns(*predicate, policy, read);
		for (auto &name : read) {
			bool written = false;
			for (auto &column : action.insert_columns) {
				if (StringUtil::CIEquals(column.GetIdentifierName(), name)) {
					written = true;
					break;
				}
			}
			if (!written) {
				Deny(Reason::WRITE_POLICY,
				     "the insert branch of a merge into " + Shown(vname) + " must supply \"" + name +
				         "\": the grant's predicate reads it to decide whether the row may be written");
			}
		}
		// the predicate names the row's columns; here they are the values about to be inserted
		UpdateSetInfo as_row;
		for (idx_t i = 0; i < action.insert_columns.size() && i < action.expressions.size(); i++) {
			as_row.columns.push_back(action.insert_columns[i]);
			as_row.expressions.push_back(action.expressions[i]->Copy());
		}
		if (ContainsSubquery(*predicate)) {
			// a name of its subquery that is no column of the new row may be the target's, and there would read the
			// source's
			vector<string> inner;
			CollectSubqueryNames(*predicate, policy, inner);
			for (auto &name : inner) {
				bool written = false;
				for (auto &column : action.insert_columns) {
					written = written || StringUtil::CIEquals(column.GetIdentifierName(), name);
				}
				if (!written) {
					GuardTargetColumn(
					    GuardRead::Kind::NO_COLUMN, policy, name,
					    "the insert branch of a merge into " + Shown(vname) + " must supply \"" + name +
					        "\": the grant's predicate reads it to decide whether the row may be written");
				}
			}
		}
		JudgeNewRow(predicate, as_row, policy, Identifier(), vname, false);
		action.expressions[0] = GuardedValue(std::move(action.expressions[0]), std::move(predicate), vname);
	}

	//! The names in the subqueries of a predicate that may be the target's: unqualified, or its table's
	static void CollectSubqueryNames(ParsedExpression &expr, const TablePolicy &policy, vector<string> &names,
	                                 bool inside = false) {
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			auto &subquery = expr.Cast<SubqueryExpression>();
			if (subquery.GetChildMutable()) {
				CollectSubqueryNames(*subquery.GetChildMutable(), policy, names, inside);
			}
			if (subquery.SubqueryMutable() && subquery.SubqueryMutable()->node) {
				BodyVisitor visitor;
				visitor.expr = [&](unique_ptr<ParsedExpression> &child) {
					CollectSubqueryNames(*child, policy, names, true);
				};
				VisitBodyNode(*subquery.SubqueryMutable()->node, visitor);
			}
			return;
		}
		if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &parts = expr.Cast<ColumnRefExpression>().ColumnNames();
			if (inside && parts.size() == 1) {
				names.push_back(parts[0].GetIdentifierName());
			} else if (inside && StringUtil::CIEquals(parts[0].GetIdentifierName(), PhysicalLeaf(policy))) {
				names.push_back(parts[1].GetIdentifierName());
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](ParsedExpression &child) { CollectSubqueryNames(child, policy, names, inside); });
	}

	//! spec 265: the grant's predicate over the row a write leaves: a column it writes is the value written - read
	//! once more, so that value is one that answers the same twice - every other column the target's own
	//! `in_scope`: the row it starts from is there to read (none of an insert's)
	void JudgeNewRow(unique_ptr<ParsedExpression> &predicate, const UpdateSetInfo &written, const TablePolicy &policy,
	                 const Identifier &target, const string &vname, bool in_scope = true) {
		UpdateSetInfo row;
		row.columns = written.columns;
		for (idx_t i = 0; i < written.columns.size() && i < written.expressions.size(); i++) {
			row.expressions.push_back(written.expressions[i]->Copy());
		}
		vector<string> read;
		CollectAllNames(*predicate, read);
		vector<unique_ptr<ParsedExpression>> items;
		for (idx_t i = 0; i < row.columns.size() && i < row.expressions.size(); i++) {
			auto name = row.columns[i].GetIdentifierName();
			bool reads = false;
			for (auto &known : read) {
				reads = reads || StringUtil::CIEquals(known, name);
			}
			if (!reads) {
				continue;
			}
			RequireStableValue(*row.expressions[i], name, vname);
			row.expressions[i] = AsStored(std::move(row.expressions[i]), row.columns[i], policy,
			                              in_scope ? optional_ptr<const Identifier>(target) : nullptr);
			items.push_back(row.expressions[i]->Copy());
			items.back()->SetAlias(row.columns[i]);
		}
		if (!ContainsSubquery(*predicate)) {
			SubstituteSetValues(predicate, row, policy, target);
			return;
		}
		// a subquery's names find the new row by its scope: its own FROM, then the values written, then the target
		if (!target.empty()) {
			QualifyWithTarget(predicate, target, policy, false, row);
		}
		BindBodyNames(*predicate, policy, target, {}, vname, row);
		if (items.empty()) {
			return;
		}
		auto values = make_uniq<SelectNode>();
		values->select_list = std::move(items);
		values->from_table = make_uniq<EmptyTableRef>();
		auto values_statement = make_uniq<SelectStatement>();
		values_statement->node = std::move(values);
		auto judged = make_uniq<SelectNode>();
		judged->select_list.push_back(std::move(predicate));
		judged->from_table = make_uniq<SubqueryRef>(std::move(values_statement), Identifier("__acl_new"));
		auto statement = make_uniq<SelectStatement>();
		statement->node = std::move(judged);
		auto subquery = make_uniq<SubqueryExpression>();
		subquery->GetSubqueryTypeMutable() = SubqueryType::SCALAR;
		subquery->SubqueryMutable() = std::move(statement);
		predicate = std::move(subquery);
	}

	//! A value the grant's predicate judges is evaluated by the judgement and by the write: one that may answer
	//! otherwise the second time is refused
	void RequireStableValue(const ParsedExpression &expr, const string &column, const string &vname) {
		bool stable = expr.GetExpressionClass() != ExpressionClass::SUBQUERY;
		if (expr.GetExpressionClass() == ExpressionClass::FUNCTION) {
			auto parts = NameParts(expr.Cast<FunctionExpression>().GetQualifiedName());
			stable = (parts.size() == 1 || StringUtil::CIEquals(parts[0], "system")) &&
			         store.SystemFunctionStable(parts.back());
		}
		if (!stable) {
			Deny(Reason::WRITE_POLICY, "the value of \"" + column + "\" in a write to " + Shown(vname) +
			                               " decides whether the grant admits the row, so it may hold no subquery and "
			                               "no function whose answer may differ between two calls");
		}
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { RequireStableValue(child, column, vname); });
	}

	//! Every part of every column reference of an expression, its subqueries' too: a column that is none of them is
	//! not read
	static void CollectAllNames(ParsedExpression &expr, vector<string> &names) {
		if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			for (auto &part : expr.Cast<ColumnRefExpression>().ColumnNames()) {
				names.push_back(part.GetIdentifierName());
			}
			return;
		}
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			auto &subquery = expr.Cast<SubqueryExpression>();
			if (subquery.SubqueryMutable() && subquery.SubqueryMutable()->node) {
				BodyVisitor visitor;
				visitor.expr = [&](unique_ptr<ParsedExpression> &child) {
					CollectAllNames(*child, names);
				};
				VisitBodyNode(*subquery.SubqueryMutable()->node, visitor);
			}
		}
		ParsedExpressionIterator::EnumerateChildren(expr,
		                                            [&](ParsedExpression &child) { CollectAllNames(child, names); });
	}

	//! The physical table's own name, which a stored predicate may qualify its columns by
	static string PhysicalLeaf(const TablePolicy &policy) {
		return policy.phys.empty() ? string() : NamePath::FromKey(policy.phys).Parts().back();
	}

	//! Where a stored expression's reference names its column: after the physical table's name, else first (`meta.x` is
	//! the field x of the column meta)
	static idx_t ColumnPart(const vector<Identifier> &names, const TablePolicy &policy, const Identifier &target) {
		if (names.size() < 2) {
			return 0;
		}
		auto head = names[0].GetIdentifierName();
		return StringUtil::CIEquals(head, PhysicalLeaf(policy)) ||
		               (!target.empty() && StringUtil::CIEquals(head, target.GetIdentifierName()))
		           ? 1
		           : 0;
	}

	//! The columns a stored predicate reads itself, its subqueries' names left out
	static void CollectReadColumns(const ParsedExpression &expr, const TablePolicy &policy, vector<string> &names) {
		if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &parts = expr.Cast<ColumnRefExpression>().ColumnNames();
			names.push_back(parts[ColumnPart(parts, policy, Identifier())].GetIdentifierName());
			return;
		}
		if (expr.GetExpressionClass() == ExpressionClass::LAMBDA &&
		    expr.Cast<LambdaExpression>().GetLambdaSyntaxType() == LambdaSyntaxType::LAMBDA_KEYWORD) {
			auto &lambda = expr.Cast<LambdaExpression>();
			vector<string> params, body;
			CollectColumnNames(lambda.Left(), params);
			CollectReadColumns(lambda.Right(), policy, body);
			for (auto &name : body) {
				if (std::find(params.begin(), params.end(), name) == params.end()) {
					names.push_back(name);
				}
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { CollectReadColumns(child, policy, names); });
	}

	//! The row an UPDATE leaves behind: a column it sets takes the new value, every other keeps its own.
	//! Substituting the SET list into the grant's predicate is what turns "which rows may be touched"
	//! into "what they may become" (spec 024).
	static void SubstituteSetValues(unique_ptr<ParsedExpression> &expr, const UpdateSetInfo &set_info,
	                                const TablePolicy &policy, const Identifier &target) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &parts = expr->Cast<ColumnRefExpression>().ColumnNames();
			auto at = ColumnPart(parts, policy, target);
			auto name = parts[at].GetIdentifierName();
			for (idx_t i = 0; i < set_info.columns.size() && i < set_info.expressions.size(); i++) {
				if (StringUtil::CIEquals(set_info.columns[i].GetIdentifierName(), name)) {
					auto value = set_info.expressions[i]->Copy();
					for (idx_t field = at + 1; field < parts.size(); field++) {
						vector<unique_ptr<ParsedExpression>> args;
						args.push_back(std::move(value));
						args.push_back(ConstantExpression::String(parts[field].GetIdentifierName()));
						value = make_uniq<FunctionExpression>(Identifier("struct_extract"), std::move(args));
					}
					expr = std::move(value);
					return;
				}
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(
		    *expr, [&](unique_ptr<ParsedExpression> &child) { SubstituteSetValues(child, set_info, policy, target); });
	}

	//! spec 024: the row an UPDATE writes must satisfy the grant, not merely the row it started from
	void ApplyUpdateCheck(UpdateSetInfo &set_info, const TablePolicy &policy, const string &vname,
	                      const Identifier &target_alias, bool alone = false) {
		auto predicate = WritePredicate(policy);
		if (!predicate || set_info.columns.empty() || set_info.expressions.empty()) {
			return;
		}
		// A SET that touches nothing the predicate reads leaves the answer where it was: the new row
		// satisfies the grant exactly when the old one did, and the predicate on the WHERE (or the ON)
		// already guaranteed that. Skipping the guard there is not only cheaper - a merge with a
		// WHEN NOT MATCHED BY SOURCE branch evaluates this expression for rows the branch never
		// touches, and a guard would fire on them.
		vector<string> read;
		CollectAllNames(*predicate, read); // a subquery's names too, and a field's struct (spec 265)
		bool touches = false;
		for (auto &name : read) {
			for (auto &column : set_info.columns) {
				if (StringUtil::CIEquals(column.GetIdentifierName(), name)) {
					touches = true;
					break;
				}
			}
		}
		if (!touches) {
			return;
		}
		// the predicate's own names are the target's, so they are bound to it before the SET list is
		// folded in - otherwise a same-named column on the other relation captures them (spec 020)
		if (!target_alias.empty() && !ContainsSubquery(*predicate)) {
			QualifyWithTarget(predicate, target_alias, policy, alone);
		}
		JudgeNewRow(predicate, set_info, policy, target_alias, vname);
		set_info.expressions[0] = GuardedValue(std::move(set_info.expressions[0]), std::move(predicate), vname);
	}

	//! Every column name an expression reads, whatever it is qualified by. Used to decide whether a row
	//! about to be written can be judged by the grant's predicate at all (spec 024).
	static void CollectColumnNames(const ParsedExpression &expr, vector<string> &names) {
		if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &parts = expr.Cast<ColumnRefExpression>().ColumnNames();
			if (!parts.empty()) {
				names.push_back(parts.back().GetIdentifierName());
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { CollectColumnNames(child, names); });
	}

	//! `CASE WHEN <predicate> THEN <value> ELSE error('…') END` - the row that does not satisfy the
	//! grant is refused where it would be written, rather than landing outside the principal's slice.
	//! DuckDB evaluates a CASE per row, so the error fires only for the rows that violate it.
	unique_ptr<ParsedExpression> GuardedValue(unique_ptr<ParsedExpression> value,
	                                          unique_ptr<ParsedExpression> predicate, const string &vname) {
		vector<unique_ptr<ParsedExpression>> message;
		message.push_back(ConstantExpression::String("acl_rewrite: the row does not satisfy the grant on \"" + vname +
		                                             "\", so it cannot be written"));
		auto raise = make_uniq<FunctionExpression>(Identifier("error"), std::move(message));
		auto guard = make_uniq<CaseExpression>();
		CaseCheck check;
		check.when_expr = std::move(predicate);
		check.then_expr = std::move(value);
		guard->CaseChecksMutable().push_back(std::move(check));
		guard->ElseMutable() = std::move(raise);
		return std::move(guard);
	}

	//! The grant's predicate, baked, or nullptr when the grant has none
	unique_ptr<ParsedExpression> WritePredicate(const TablePolicy &policy) {
		if (policy.rls.empty()) {
			return nullptr;
		}
		auto predicate = store.InstantiateExpr(policy.rls, template_options);
		BakeMarkers(predicate, nullptr);
		return predicate;
	}

	//! Assign the grant's injected values - and fold its narrowed columns (spec 102) - into a *drained
	//! stream* (spec 042). The source is quack's
	//! scan, whose columns are named `col0, col1, …` by position and carry none of the client's own
	//! names - so the value is substituted by position, through `SELECT * REPLACE (<expr> AS col<i>)`.
	//!
	//! The `*` is what makes this safe where a named projection would not be. It keeps the source's
	//! width, so a stream wider than the list this insert names is caught by duckdb's own width check;
	//! and REPLACE refuses a column that is not there, so a stream too narrow to hold the position
	//! being replaced is caught too. Both directions are errors, and neither is a shifted row.
	void ApplyStreamInjections(InsertQueryNode &node, const TablePolicy &policy, const string &vname) {
		auto star = make_uniq<StarExpression>();
		auto &replacements = star->ReplaceListMutable();
		for (auto &injection : policy.injections) {
			idx_t position = 0;
			bool found = false;
			for (idx_t i = 0; i < node.columns.size(); i++) {
				if (StringUtil::CIEquals(node.columns[i].GetIdentifierName(), injection.first)) {
					position = i;
					found = true;
					break;
				}
			}
			if (!found) {
				// the grant assigns a column this insert does not write: nothing to replace, and
				// appending it would shift every position after it
				Deny(Reason::WRITE_POLICY, "insert into " + Shown(vname) + " cannot assign \"" + injection.first +
				                               "\", which the streamed shape does not carry");
			}
			replacements[Identifier("__acl_c" + to_string(position))] = InjectedValue(injection, vname);
		}
		// The source's columns are aliased BY POSITION here, never trusted by name: since quack f4328c5
		// the client names them (its NULL::STRUCT(...) prototype), and a client that named its second
		// column `col2` and its third `col1` would have put the grant's value where it chose and its own
		// value where the grant's belonged (the 2026-09-08 review). With the aliases the replacement
		// lands on the position this insert's column list assigns, whatever the source called it; a
		// source narrower than that position is still a REPLACE of a column that is not there, and one
		// wider still fails the insert's own width check.
		auto source = make_uniq<SubqueryRef>(std::move(node.select_statement), Identifier("__acl_stream"));
		for (idx_t i = 0; i < node.columns.size(); i++) {
			source->column_name_alias.emplace_back("__acl_c" + to_string(i));
		}
		auto select = make_uniq<SelectNode>();
		select->from_table = std::move(source);
		select->select_list.push_back(std::move(star));
		auto statement = make_uniq<SelectStatement>();
		statement->node = std::move(select);
		node.select_statement = std::move(statement);
	}

	//! Whether this INSERT's source is exactly the drain of the principal's own stream (spec 042): a
	//! bare `SELECT *` over the drain function called with the very id the prefix carried. Judged on
	//! the AST, never on the statement's text: the text scan in the override only names the candidate
	//! id, and a statement that merely mentions the function in a literal or an alias is not a drain
	//! (the 2026-09-08 review). Anything else - a projection, a WHERE, another source - takes the
	//! ordinary insert path, where a client writing by hand names its columns.
	bool SourceIsOwnDrain(const InsertQueryNode &node) {
		return !principal.ingest_stream.empty() && DrainSourceId(node) == principal.ingest_stream;
	}

	//! Apply the grant's write policy to an INSERT: the written columns must be granted, and every
	//! injected value is assigned - added when absent, overriding what the user supplied - by
	//! projecting the source through a subquery. The row therefore belongs to the principal by
	//! construction, without a separate WITH CHECK.
	void ApplyInsertPolicy(InsertQueryNode &node, const TablePolicy &policy, const string &vname) {
		// only a column policy has something to check an INSERT against: a predicate alone does not
		// confine what is written (that is what a value column is for), so it does not restrict here
		if (!policy.WritesNarrowed()) {
			return;
		}
		if (node.columns.empty() && !node.default_values && node.column_order != InsertColumnOrder::INSERT_BY_NAME &&
		    !policy.write_order.empty() && (policy.injections.empty() || SourceIsOwnDrain(node))) {
			// duckdb matches a listless INSERT by position against the *table's* full width, while the
			// client is counting the columns we published (spec 035). Supplying the list closes that
			// gap: an insert of the shape we advertised writes the columns we advertised, and a value
			// too many is duckdb's own width error rather than a row nobody asked for.
			//
			// Where the grant assigns values, a client writing by hand must still name its columns: the
			// general injection path aliases the source positionally and a source one column too wide
			// loses that column silently, which is the failure mode this layer refuses elsewhere.
			//
			// A drained stream is the exception, because there is nobody to tell: the statement is the
			// server's own (spec 042). It is safe there because the injection below takes the `* REPLACE`
			// form for it, which keeps the source's width intact so a mismatch is an error either way -
			// too narrow and REPLACE names a column that does not exist, too wide and the width no
			// longer matches this list.
			for (auto &column : policy.write_order) {
				// the published names, mapped onto the physical table as a client's own list is (spec 171)
				node.columns.emplace_back(MapWrittenColumn(policy, Identifier(column), vname));
			}
		}
		if (node.columns.empty() || node.default_values || node.column_order == InsertColumnOrder::INSERT_BY_NAME) {
			// without an explicit column list we do not know which physical columns are written, so
			// there is nothing to check the grant against
			Deny(Reason::WRITE_POLICY, "insert into " + Shown(vname) + " must name its columns");
		}
		if (node.on_conflict_info) {
			Deny(Reason::WRITE_POLICY, "insert into " + Shown(vname) + " cannot use ON CONFLICT under a column policy");
		}
		if (!node.select_statement) {
			Deny(Reason::WRITE_POLICY, "insert into " + Shown(vname) + " has no source to apply the grant policy to");
		}
		for (auto &column : node.columns) {
			RequireWritableColumn(policy, column, vname);
		}
		if (policy.injections.empty()) {
			return;
		}
		if (SourceIsOwnDrain(node)) {
			ApplyStreamInjections(node, policy, vname);
			return;
		}
		vector<Identifier> columns;
		vector<unique_ptr<ParsedExpression>> items;
		for (auto &column : node.columns) {
			bool injected = false;
			for (auto &injection : policy.injections) {
				if (StringUtil::CIEquals(injection.first, column.GetIdentifierName())) {
					injected = true; // the supplied value is dropped: the grant assigns this column
					break;
				}
			}
			if (!injected) {
				columns.push_back(column);
				items.push_back(make_uniq<ColumnRefExpression>(column));
			}
		}
		for (auto &injection : policy.injections) {
			columns.push_back(Identifier(injection.first));
			items.push_back(InjectedValue(injection, vname));
		}
		auto source = make_uniq<SubqueryRef>(std::move(node.select_statement), Identifier("__acl_insert"));
		source->column_name_alias = node.columns;
		auto select = make_uniq<SelectNode>();
		select->from_table = std::move(source);
		select->select_list = std::move(items);
		auto statement = make_uniq<SelectStatement>();
		statement->node = std::move(select);
		node.select_statement = std::move(statement);
		node.columns = std::move(columns);
	}

	//! RETURNING reads the physical table, so under a column policy it must not become a way back to
	//! what the grant hid or masked: only columns the grant exposes as-is may be named, and a star -
	//! which expands to every physical column - never is.
	void RequireReadableReturning(const vector<unique_ptr<ParsedExpression>> &returning, const TablePolicy &policy,
	                              const string &vname, const Identifier &target) {
		if (!returning.empty() && !policy.returning_refused.empty()) {
			Deny(Reason::CAPABILITY, "RETURNING: " + policy.returning_refused); // spec 145: RETURNING is a read
		}
		if (!policy.WritesNarrowed() && policy.injections.empty()) {
			return; // no column policy: the relation is the table, and RETURNING reads the table
		}
		for (auto &item : returning) {
			RequireReadableExpr(*item, policy, vname, target);
		}
	}

	void RequireReadableExpr(const ParsedExpression &expr, const TablePolicy &policy, const string &vname,
	                         const Identifier &target) {
		if (expr.GetExpressionClass() == ExpressionClass::STAR) {
			Deny(Reason::WRITE_POLICY, "RETURNING * on " + Shown(vname) + " is not allowed under a column policy");
		}
		if (expr.GetExpressionClass() == ExpressionClass::POSITIONAL_REFERENCE ||
		    expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			Deny(Reason::WRITE_POLICY, "RETURNING on " + Shown(vname) +
			                               " names the columns it returns under a column policy: " + expr.ToString());
		}
		if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &names = expr.Cast<ColumnRefExpression>().ColumnNames();
			if (names.empty()) {
				return;
			}
			// spec 158 review: the column is the first part, or the second after a qualifier (`t.s.f`) - never a field
			// (`s.f` names column s); both are judged, so a qualifier named like a hidden column refuses (fail closed).
			// Each candidate must be readable (spec 171's review: `s.id` with `s` hidden and `id` shown read s's field)
			// - unless it is the target's own name, the qualifier
			vector<string> candidates {names[0].GetIdentifierName()};
			if (names.size() >= 2) {
				candidates.push_back(names[1].GetIdentifierName());
			}
			string parent, leaf;
			NamePath::SplitLeaf(vname, parent, leaf);
			auto head = candidates[0];
			bool relation = StringUtil::CIEquals(head, target.GetIdentifierName()) || StringUtil::CIEquals(head, leaf);
			if (relation && candidates.size() == 2) {
				candidates.erase(candidates.begin());
				if (policy.columns_excluded) {
					RequireNoHiddenColumn(policy, head, vname); // spec 265: else `alias.x` may be a field of it
				}
			} else if (policy.columns_excluded &&
			           (StringUtil::CIEquals(names.back().GetIdentifierName(), PhysicalLeaf(policy)) ||
			            StringUtil::CIEquals(names.back().GetIdentifierName(), leaf) ||
			            StringUtil::CIEquals(names.back().GetIdentifierName(), target.GetIdentifierName())) &&
			           names.size() >= 2) {
				// spec 277: `schema.table`, the whole row by its path
				Deny(Reason::WRITE_POLICY, "RETURNING " + expr.ToString() + " on \"" + vname +
				                               "\" is its whole row, which the grant narrows - name the columns");
			} else if (names.size() > 2) {
				// `schema.table.column`: which part is the column is not known, so none may be hidden
				for (idx_t part = 2; part < names.size() && policy.columns_excluded; part++) {
					candidates.push_back(names[part].GetIdentifierName());
				}
			} else if (relation && policy.columns_excluded) {
				GuardTargetColumn(GuardRead::Kind::HAS_COLUMN, policy, head,
				                  "RETURNING \"" + head + "\" on \"" + vname +
				                      "\" is its whole row, which the grant narrows - name the columns");
			}
			auto masked = [&](const string &name) {
				for (auto &injection : policy.injections) {
					if (StringUtil::CIEquals(injection.first, name)) {
						return true; // the grant computes this column, so the stored value is not readable
					}
				}
				return policy.columns_excluded && policy.excluded_columns.count(name) > 0;
			};
			for (auto &name : candidates) {
				if (masked(name)) {
					Deny(Reason::WRITE_POLICY, "column \"" + name + "\" of " + Shown(vname) + " is not readable");
				}
				if (!policy.columns_excluded && !policy.write_columns.count(name)) {
					Deny(Reason::WRITE_POLICY, "column \"" + name + "\" of " + Shown(vname) + " is not readable");
				}
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { RequireReadableExpr(child, policy, vname, target); });
	}

	//! Qualify every bare column reference with the target's alias. Without this, a column of the same
	//! name on the other relation in scope captures the grant's predicate and it filters the wrong rows.
	//! `meta.x` is a field of the target's column meta (spec 265), a name under the physical table's a column;
	//! `written`: the columns a write gives a value - those are read from it (`__acl_new`). `alone`: the target is the
	//! only relation in scope, so `current_date` stays as written - a column of that name, else the value, as in a read
	static void QualifyWithTarget(unique_ptr<ParsedExpression> &expr, const Identifier &alias,
	                              const TablePolicy &policy, bool alone = false,
	                              optional_ptr<const UpdateSetInfo> written = nullptr,
	                              const case_insensitive_set_t &params = {}) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::SUBQUERY) {
			// The operand of `x IN (SELECT …)` is in the outer scope and needs the target's name; the
			// subquery's own body does not - a bare name in there belongs to its own scope, and the
			// grant is known to bind against its target (spec 021), so leaving it alone keeps its meaning.
			QualifyWithTarget(expr->Cast<SubqueryExpression>().GetChildMutable(), alias, policy, alone, written,
			                  params);
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::LAMBDA &&
		    expr->Cast<LambdaExpression>().GetLambdaSyntaxType() == LambdaSyntaxType::LAMBDA_KEYWORD) {
			auto &lambda = expr->Cast<LambdaExpression>();
			vector<string> names;
			CollectColumnNames(lambda.Left(), names);
			auto inner = params;
			inner.insert(names.begin(), names.end());
			QualifyWithTarget(lambda.RightMutable(), alias, policy, alone, written, inner);
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &names = expr->Cast<ColumnRefExpression>().ColumnNamesMutable();
			if (params.count(names[0].GetIdentifierName())) {
				return;
			}
			if (alone && names.size() == 1 && IsValueKeyword(names[0].GetIdentifierName())) {
				return;
			}
			auto at = ColumnPart(names, policy, Identifier());
			auto relation = alias;
			if (written) {
				for (auto &column : written->columns) {
					if (StringUtil::CIEquals(column.GetIdentifierName(), names[at].GetIdentifierName())) {
						relation = Identifier("__acl_new");
					}
				}
			}
			if (at == 1) {
				names[0] = relation;
			} else {
				names.insert(names.begin(), relation);
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(*expr, [&](unique_ptr<ParsedExpression> &child) {
			QualifyWithTarget(child, alias, policy, alone, written, params);
		});
	}

	//! The name the target answers to after ResolveDmlTarget: its alias, which is the virtual name
	//! unless the principal wrote one of their own (spec 019).
	static Identifier TargetAliasOf(const unique_ptr<TableRef> &target) {
		if (target && target->type == TableReferenceType::BASE_TABLE) {
			auto &base = target->Cast<BaseTableRef>();
			return base.alias.empty() ? base.Table() : base.alias;
		}
		return Identifier();
	}

	//! Whether an expression contains a subquery anywhere - the one part QualifyWithTarget leaves in
	//! its own scope, and therefore the one part whose meaning depends on the predicate having been
	//! bound against its target.
	static bool ContainsSubquery(const ParsedExpression &expr) {
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			return true;
		}
		bool found = false;
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](const ParsedExpression &child) { found = found || ContainsSubquery(child); });
		return found;
	}

	//! The grant's predicate, baked and bound to the target by name; nullptr when the grant has none
	//! `others`: the names of the statement's other relations; `alone`: it has none
	unique_ptr<ParsedExpression> TargetPredicate(const TablePolicy &policy, const Identifier &alias,
	                                             const string &vname, const case_insensitive_set_t &others,
	                                             bool alone = false) {
		if (policy.rls.empty()) {
			return nullptr;
		}
		auto predicate = store.InstantiateExpr(policy.rls, template_options);
		BakeMarkers(predicate, nullptr);
		// Here a second relation is in scope, and a subquery's body keeps its own scope (see
		// QualifyWithTarget) - which is safe exactly because the predicate was bound against its target
		// when it was written (spec 021). Without that verdict a bare name in there could resolve
		// against the source instead, and quietly filter the wrong rows (spec 027).
		if (!alone && policy.rls_unchecked && ContainsSubquery(*predicate)) {
			NoteDenyReason(Reason::UNCHECKED_PREDICATE);
			throw BinderException("acl: the predicate of \"%s\" contains a subquery and was never checked against "
			                      "the object, so it cannot be used where a second relation is in scope - run "
			                      "acl_refresh_schema() with the object reachable, or rewrite the grant",
			                      vname);
		}
		BindBodyNames(*predicate, policy, alias, others, vname);
		QualifyWithTarget(predicate, alias, policy, alone);
		return predicate;
	}

	//! spec 265: the names in the subqueries of a grant's predicate that are the target's. `g.x`, g the physical table,
	//! is bound to `relation` (empty: the target answers to its own name there), or to the row a write leaves
	//! (`written`, `__acl_new`). `meta.x` is a field of the target's column meta - and, where a relation of the
	//! statement is named meta, that relation's column: such a name is refused
	void BindBodyNames(ParsedExpression &expr, const TablePolicy &policy, const Identifier &relation,
	                   const case_insensitive_set_t &others, const string &vname,
	                   optional_ptr<const UpdateSetInfo> written = nullptr,
	                   optional_ptr<const case_insensitive_set_t> own = nullptr) {
		if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &parts = expr.Cast<ColumnRefExpression>().ColumnNamesMutable();
			if (!own || parts.size() < 2) {
				return;
			}
			auto head = parts[0].GetIdentifierName();
			if (own->count(head)) {
				return;
			}
			if (StringUtil::CIEquals(head, PhysicalLeaf(policy))) {
				auto to = relation;
				if (written) {
					for (auto &column : written->columns) {
						if (StringUtil::CIEquals(column.GetIdentifierName(), parts[1].GetIdentifierName())) {
							to = Identifier("__acl_new");
						}
					}
				}
				if (to.empty()) {
					return;
				}
				if (own->count(to.GetIdentifierName())) {
					Deny(Reason::WRITE_POLICY, "the grant on " + Shown(vname) +
					                               " reads a relation of its own named \"" + to.GetIdentifierName() +
					                               "\" - give the target another alias");
				}
				parts[0] = to;
				return;
			}
			if (others.count(head) || (!relation.empty() && StringUtil::CIEquals(head, relation.GetIdentifierName()))) {
				Deny(Reason::WRITE_POLICY, "the grant on " + Shown(vname) + " reads \"" + head +
				                               "\", which is a relation's name in this statement - give that relation "
				                               "another alias");
			}
			return;
		}
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			auto &subquery = expr.Cast<SubqueryExpression>();
			if (subquery.SubqueryMutable() && subquery.SubqueryMutable()->node) {
				case_insensitive_set_t names;
				if (own) {
					names = *own;
				}
				BodyVisitor visitor;
				visitor.expr = [](unique_ptr<ParsedExpression> &) {
				};
				visitor.ref = [&](TableRef &ref) {
					NoteRefName(ref, names);
				};
				VisitBodyNode(*subquery.SubqueryMutable()->node, visitor);
				BodyVisitor bind;
				bind.expr = [&](unique_ptr<ParsedExpression> &child) {
					BindBodyNames(*child, policy, relation, others, vname, written, names);
				};
				VisitBodyNode(*subquery.SubqueryMutable()->node, bind);
			}
		}
		ParsedExpressionIterator::EnumerateChildren(expr, [&](ParsedExpression &child) {
			BindBodyNames(child, policy, relation, others, vname, written, own);
		});
	}

	static void AndInto(unique_ptr<ParsedExpression> &condition, unique_ptr<ParsedExpression> predicate) {
		if (!predicate) {
			return;
		}
		if (!condition) {
			condition = std::move(predicate);
			return;
		}
		condition = make_uniq<ConjunctionExpression>(ExpressionType::CONJUNCTION_AND, std::move(condition),
		                                             std::move(predicate));
	}

	//! Resolve a DML target in place (name -> physical), enforcing the required capability
	//! spec 167: a grant that reads a snapshot or a window of a table (VERSIONS AT / BETWEEN) writes none of it
	void RefuseVersionedWrite(const string &key, const string &capability, const TablePolicy &policy) {
		if (policy.versions_differ || !ReadVersions(policy.versions).AdmitsWrites()) {
			Deny(Reason::CAPABILITY, capability + " on " + Shown(key) +
			                             " is not allowed: its grant reads it at a version it names (VERSIONS)");
		}
	}

	TablePolicy ResolveDmlTarget(unique_ptr<TableRef> &target, const string &capability) {
		if (!target || target->type != TableReferenceType::BASE_TABLE) {
			return TablePolicy();
		}
		auto &base = target->Cast<BaseTableRef>();
		return ResolveDmlTarget(target, base.GetQualifiedNameMutable(), capability);
	}

	TablePolicy ResolveDmlTarget(unique_ptr<TableRef> &target_ref, QualifiedName &target_name,
	                             const string &capability) {
		string key;
		if (target_ref && target_ref->type == TableReferenceType::BASE_TABLE) {
			key = Key(target_ref->Cast<BaseTableRef>().GetQualifiedName());
		} else {
			key = Key(target_name);
		}
		TablePolicy policy;
		// spec 145: the verb's policy - the union of the grant rows that hold it
		if (!store.ResolveTable(principal, key, policy, capability)) {
			// the session's own temp table is written natively, with nothing to enforce: no grant
			// narrows an object only this connection can see (spec 050). Virtual wins - this is
			// reached only when no grant claims the name.
			if (TryTempDmlTarget(target_ref, target_name, key)) {
				dml_target_caps.clear();
				dml_target_temp = true;
				if (principal.arrow_ingest) {
					RequireIngestOnMain(key);
				}
				return TablePolicy();
			}
			// a name the principal *does* have, of a kind that is called rather than written: say which
			// rather than leave an administrator reading "no access" about an object they can see
			TablePolicy called;
			if (store.ResolveTableFunction(principal, key, called) ||
			    store.ResolveScalarFunction(principal, key, called)) {
				Deny(Reason::STATEMENT_TYPE, "" + Shown(key) + " is a function, which is called rather than written");
			}
			Deny(Reason::NO_ACCESS, "no access to object " + Shown(key));
		}
		// a view / masked / computed relation is read-only; a grant that only narrows a real table
		// keeps it writable - the narrowing moves onto the written values and the WHERE (spec 011)
		Note(policy.canonical.empty() ? key : policy.canonical, capability);
		if (!policy.writable) {
			Deny(Reason::READ_ONLY, capability + " into read-only relation " + Shown(key) + " is not allowed");
		}
		if (!policy.caps.count(capability)) {
			Deny(Reason::CAPABILITY, capability + " on " + Shown(key) + " is not allowed");
		}
		// spec 173: a door's bulk load (Flight's ingest) is the ingest capability on top of the verb's
		if (principal.arrow_ingest) {
			RequireIngestCap(policy, key);
		}
		dml_target_caps = policy.caps;
		dml_target_temp = false;
		// spec 167: a write reads and writes the current rows - a grant that reads a snapshot or a window writes
		// nothing
		RefuseVersionedWrite(key, capability, policy);
		// spec 156: the grants leave none of the object's columns - every column set below would be empty, which
		// reads as "no column policy" (the whole physical row written, read in WHERE, returned): no write at all
		if (policy.exposes_nothing) {
			Deny(Reason::POLICY_ERROR, capability + " on " + Shown(key) + " is not allowed: it exposes no column");
		}
		// spec 145: what the statement's own conditions read of the target, and what its RETURNING returns, is a read -
		// under the read policy where the principal reads the object (the verb's RLS stays AND-ed in), the verb's
		// where it only writes; a read that does not resolve refuses RETURNING alone, never the write
		dml_read_policy = policy;
		// spec 167: the read's versions - judged outside the read's own try, so a stored clause that does not read
		// back refuses the write too
		bool read_resolved = false;
		TablePolicy read_scope;
		if (!policy.caps.count("select")) {
			policy.returning_refused = "select on " + Shown(key) + " is not allowed";
		} else {
			try {
				TablePolicy read;
				// only where every role the verb unites reads: the verb's slice then lies inside the read's - else a
				// condition would read the read's columns on rows only the verb reaches (the re-review's oracle)
				if (store.ResolveTable(principal, key, read)) {
					read_resolved = true;
					read_scope.versions = read.versions;
					read_scope.versions_differ = read.versions_differ;
					if (policy.capability_rows_read) {
						dml_read_policy = read;
					}
				}
			} catch (std::exception &ex) {
				TakeDenyReason();
				policy.returning_refused = ErrorData(ex).RawMessage();
			}
			if (policy.returning_refused.empty() && !policy.capability_rows_read) {
				// a role the verb's policy unites may not read: that policy may be wider than the read's
				policy.returning_refused = "a role that may " + capability + " " + Shown(key) +
				                           " but not read it would widen what RETURNING returns";
			}
		}
		if (read_resolved) {
			// what the write's own conditions read is the current rows, which the role does not read
			RefuseVersionedWrite(key, capability, read_scope);
		}
		if (!policy.capability_rows_read) {
			bool restricted = false;
			dml_read_policy = VerbReadScope(key, capability, policy, restricted);
		}
		auto phys = ParsePhysName(policy.phys);
		NotePhysical(policy.phys, key, policy.canonical);
		if (target_ref && target_ref->type == TableReferenceType::BASE_TABLE) {
			// Keep the virtual name as an alias, exactly as the read path does: a statement that
			// qualifies its own columns still resolves after the swap, and MERGE's ON clause has no
			// other way to name the target.
			auto &base = target_ref->Cast<BaseTableRef>();
			auto virtual_name = base.Table();
			base.SetQualifiedName(phys);
			if (base.alias.empty()) {
				base.alias = virtual_name;
			}
		}
		target_name = phys;
		dml_target_name = key;
		return policy;
	}

	//===------------------------------------------------------------------===//
	// Expressions + claim baking
	//===------------------------------------------------------------------===//
	//! spec 099: a type the principal wrote. Only the `system` catalog's types may be named - the
	//! built-ins and every loaded extension's; a user type (`CREATE TYPE` in an attached database) is
	//! the operator's schema and its definition can be data (an ENUM's labels). Every named leaf is
	//! emitted as `system.main.<name>`, so nothing else can resolve it and nothing else can be probed;
	//! the constructors (`STRUCT`, `LIST`, `MAP`, `UNION`, `ARRAY`) are syntax, walked, not qualified.
	void GateTypeExpression(ParsedExpression &expr) {
		if (expr.GetExpressionClass() != ExpressionClass::TYPE) {
			// a constant modifier, or the field of a STRUCT / UNION carrying its type
			for (auto &child : expr.ChildrenMutable()) {
				if (child) {
					GateTypeExpression(*child);
				}
			}
			return;
		}
		auto &type = expr.Cast<TypeExpression>();
		auto catalog = type.GetCatalog().GetIdentifierName();
		auto schema = type.GetSchema().GetIdentifierName();
		auto name = type.GetTypeName().GetIdentifierName();
		if ((!catalog.empty() && !StringUtil::CIEquals(catalog, "system")) ||
		    (!schema.empty() && !StringUtil::CIEquals(schema, "main"))) {
			Deny(Reason::TYPE_DENIED, "type \"" + type.GetQualifiedName().ToString() +
			                              "\" is not available: only the system catalog's types can be named");
		}
		static const case_insensitive_set_t CONSTRUCTORS = {"struct", "list", "map", "union", "array", "tuple", "row"};
		if (!CONSTRUCTORS.count(name)) {
			// a name the system catalog does not have is refused here, in the same words: left to the
			// binder, its "Did you mean" would name a database whose type has that name
			if (!store.SystemTypeExists(name)) {
				Deny(Reason::TYPE_DENIED, "type \"" + type.GetQualifiedName().ToString() +
				                              "\" is not available: only the system catalog's types can be named");
			}
			type.SetQualifiedName(Identifier("system"), Identifier("main"), type.GetTypeName());
		}
		for (auto &child : type.GetChildren()) {
			if (child) {
				GateTypeExpression(*child);
			}
		}
	}

	//! spec 099: one type written as text (a JSON structure's leaf) - parsed as a cast's target, gated
	//! like a written one, and spelled back qualified. Anything but exactly one type is refused.
	string GateTypeText(const string &text, const string &function) {
		vector<unique_ptr<ParsedExpression>> parsed;
		try {
			parsed = Parser(template_options).ParseExpressionList("CAST(NULL AS " + text + ")");
		} catch (std::exception &) {
			parsed.clear();
		}
		if (parsed.size() != 1 || parsed[0]->GetExpressionClass() != ExpressionClass::CAST ||
		    parsed[0]->Cast<CastExpression>().Child().GetExpressionClass() != ExpressionClass::CONSTANT) {
			Deny(Reason::TYPE_DENIED, "the structure of " + function + " names something that is not a type");
		}
		auto &target = parsed[0]->Cast<CastExpression>().TargetTypeMutable();
		GateTypeExpression(target);
		return target.ToString();
	}

	//! A JSON structure, rebuilt with every type text gated: objects and arrays as they are, a string
	//! leaf through GateTypeText, nothing else
	string GateJsonStructure(duckdb_yyjson::yyjson_val *value, const string &function, idx_t depth = 0) {
		using namespace duckdb_yyjson; // NOLINT
		if (depth > template_options.max_expression_depth) {
			// spec 267: duckdb's own bind goes down the structure as this does, with no limit
			Deny(Reason::TYPE_DENIED, "the structure of " + function + " nests deeper than max_expression_depth");
		}
		auto quote = [](const string &text) {
			string out = "\"";
			for (auto ch : text) {
				if (ch == '"' || ch == '\\') {
					out += '\\';
				}
				out += ch;
			}
			return out + "\"";
		};
		if (yyjson_is_str(value)) {
			return quote(GateTypeText(string(yyjson_get_str(value), yyjson_get_len(value)), function));
		}
		vector<string> items;
		if (yyjson_is_arr(value)) {
			size_t index, count;
			yyjson_val *item;
			yyjson_arr_foreach(value, index, count, item) {
				items.push_back(GateJsonStructure(item, function, depth + 1));
			}
			return "[" + StringUtil::Join(items, ", ") + "]";
		}
		if (yyjson_is_obj(value)) {
			size_t index, count;
			yyjson_val *key, *item;
			yyjson_obj_foreach(value, index, count, key, item) {
				items.push_back(quote(string(yyjson_get_str(key), yyjson_get_len(key))) + ": " +
				                GateJsonStructure(item, function, depth + 1));
			}
			return "{" + StringUtil::Join(items, ", ") + "}";
		}
		Deny(Reason::TYPE_DENIED, "the structure of " + function + " names something that is not a type");
		return string();
	}

	//! The text an argument is written as: what is judged here must be what duckdb binds
	string ConstantText(const ParsedExpression &expr, const string &what) {
		Value text;
		if (expr.GetExpressionClass() == ExpressionClass::CONSTANT) {
			text = expr.Cast<ConstantExpression>().GetLiteral().ToValue();
		}
		if (text.IsNull() || text.type().id() != LogicalTypeId::VARCHAR) {
			Deny(Reason::TYPE_DENIED, what + " must be a constant string under the ACL");
		}
		return text.ToString();
	}

	//! spec 267: a named argument is bound where its name says, not where it stands
	void RefuseNamedArguments(const FunctionExpression &function, const string &name) {
		for (auto &argument : function.GetArguments()) {
			if (argument.HasName()) {
				Deny(Reason::FUNCTION_DENIED,
				     "function \"" + name + "\" takes its arguments by position under the ACL");
			}
		}
	}

	//! spec 267: the aggregate a list function is told by name - `list_aggregate(l, 'string_agg')` - passes the gate as
	//! if it were called
	void GateNamedAggregate(FunctionExpression &function) {
		static const case_insensitive_set_t BY_NAME = {"list_aggregate", "list_aggr", "array_aggregate", "array_aggr",
		                                               "aggregate"};
		auto name = function.FunctionName().GetIdentifierName();
		if (!BY_NAME.count(name)) {
			return;
		}
		RefuseNamedArguments(function, name);
		auto &arguments = function.GetArguments();
		if (arguments.size() < 2) {
			return;
		}
		auto aggregate = ConstantText(arguments[1].GetExpression(), "the aggregate " + name + " takes");
		QualifiedName called {Identifier(aggregate)};
		GateFunction(called, FunctionKind::SCALAR, "function \"" + aggregate + "\"");
	}

	//! spec 099: the JSON functions that take their result type as text - `from_json(j, '{"a":
	//! "my_db.main.secret_enum"}')` resolves the name as a cast would, so it passes the same gate: the
	//! structure must be a constant, and every type in it is checked and emitted qualified
	void GateTypeTextArguments(FunctionExpression &function) {
		static const case_insensitive_set_t TYPED = {"from_json", "from_json_strict", "json_transform",
		                                             "json_transform_strict"};
		auto name = function.FunctionName().GetIdentifierName();
		auto &arguments = function.GetArgumentsMutable();
		// spec 267: one type's name - make_type('T'), variant_to_parquet_variant(v, 'T')
		if (StringUtil::CIEquals(name, "make_type") && !arguments.empty()) {
			// the name alone; what follows are its modifiers, a STRUCT's fields by their names
			auto &type = arguments[0].GetExpressionMutable();
			auto text = ConstantText(*type, "the type make_type takes");
			QualifiedName named;
			string error;
			if (arguments[0].HasName() || !QualifiedName::TryParse(text, named, error)) {
				Deny(Reason::TYPE_DENIED, "make_type takes the type's name first");
			}
			TypeExpression gated(std::move(named), {});
			GateTypeExpression(gated);
			type = ConstantExpression::FromValue(Value(gated.GetQualifiedName().ToString()));
			return;
		}
		if (StringUtil::CIEquals(name, "variant_to_parquet_variant") && arguments.size() > 1) {
			RefuseNamedArguments(function, name);
			auto &type = arguments[1].GetExpressionMutable();
			type = ConstantExpression::FromValue(
			    Value(GateTypeText(ConstantText(*type, "the type " + name + " takes"), name)));
			return;
		}
		if (!TYPED.count(name)) {
			return;
		}
		RefuseNamedArguments(function, name);
		if (arguments.size() < 2) {
			return;
		}
		auto &structure = arguments[1].GetExpressionMutable();
		auto json = ConstantText(*structure, "the structure of " + name);
		auto doc = duckdb_yyjson::yyjson_read(json.c_str(), json.size(), 0);
		if (!doc) {
			Deny(Reason::TYPE_DENIED, "the structure of " + name + " is not JSON");
		}
		string gated;
		try {
			gated = GateJsonStructure(duckdb_yyjson::yyjson_doc_get_root(doc), name);
		} catch (...) {
			duckdb_yyjson::yyjson_doc_free(doc);
			throw;
		}
		duckdb_yyjson::yyjson_doc_free(doc);
		structure = ConstantExpression::FromValue(Value(gated));
	}

	void GateLogicalType(LogicalType &type) {
		if (type.IsUnbound()) {
			GateTypeExpression(*UnboundType::GetTypeExpression(type));
		}
	}

	//! spec 099: a table the principal creates - its column types, DEFAULT and generated expressions and
	//! CHECK constraints are written by the principal, so they pass the type gate and the walker (a
	//! function in a DEFAULT is a function call like any other)
	void RewriteColumnDefinitions(CreateTableInfo &info) {
		if (!info.options.empty()) {
			// spec 265: a lakehouse's options say where the table's files lie: the source's owner's to say
			Deny(Reason::STATEMENT_TYPE, "CREATE TABLE … WITH (…) is not allowed: a table's storage options are the "
			                             "source's");
		}
		// a DEFAULT, a generated column, a CHECK is stored and runs for whoever writes the table later: no call acl
		// emits in a principal's place (a call in the user's context, a source refresh) may be stored there
		in_column_definition = true;
		for (idx_t i = 0; i < info.columns.LogicalColumnCount(); i++) {
			auto &column = info.columns.GetColumnMutable(LogicalIndex(i));
			GateLogicalType(column.TypeMutable());
			if (column.HasDefaultValue()) {
				auto value = column.DefaultValue().Copy();
				RewriteExpr(value);
				column.SetDefaultValue(std::move(value));
			}
			if (column.Generated()) {
				auto generated = column.GeneratedExpression().Copy();
				RewriteExpr(generated);
				column.SetGeneratedExpression(std::move(generated));
			}
		}
		for (auto &constraint : info.constraints) {
			if (constraint && constraint->type == ConstraintType::CHECK) {
				RewriteExpr(constraint->Cast<CheckConstraint>().expression);
			}
		}
		for (auto &key : info.partition_keys) {
			RewriteExpr(key);
		}
		for (auto &key : info.sort_keys) {
			RewriteExpr(key);
		}
		in_column_definition = false;
	}

	void RewriteExpr(unique_ptr<ParsedExpression> &expr) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::PARAMETER && (creating_view || !invoker_views.empty())) {
			// spec 169: a view's query is read inside its readers' statements, where its parameter would be theirs
			// (the rewriter adds no parameters)
			Deny(Reason::STATEMENT_TYPE, "a view takes no parameters");
		}
		if (expr->GetExpressionClass() == ExpressionClass::CAST) {
			GateTypeExpression(expr->Cast<CastExpression>().TargetTypeMutable()); // spec 099
		}
		if (expr->GetExpressionClass() == ExpressionClass::TYPE) {
			GateTypeExpression(*expr);
		}
		if (expr->GetExpressionClass() == ExpressionClass::SUBQUERY) {
			auto &subquery = expr->Cast<SubqueryExpression>();
			if (subquery.SubqueryMutable() && subquery.SubqueryMutable()->node) {
				RewriteQueryNode(*subquery.SubqueryMutable()->node);
			}
		}
		if (expr->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			// The keyword spelling of the session identity: `current_catalog` / `current_schema` without
			// parentheses is a column reference to the parser, and the binder turns it into the call
			// only when no column of that name binds (Binder::GetSQLValueFunction) - after the rewrite,
			// so the call it made was the physical one: under a principal the keyword answered the
			// server's default database where the call answered the virtual catalog (spec 052 addendum
			// 2026-09-17). A bare single-part name is the keyword, as SQL reads it; a column that
			// carries the name is reached qualified, and that is left to the binder.
			auto &column_ref = expr->Cast<ColumnRefExpression>();
			if (IsSessionIdentityKeyword(column_ref)) {
				auto name = column_ref.ColumnNames()[0].GetIdentifierName();
				SubstituteSessionIdentity(expr, name);
				return;
			}
			auto &names = column_ref.ColumnNamesMutable();
			if (names.size() >= 4 && names[0] == Identifier("temp") && names[1] == Identifier(DEFAULT_SCHEMA) &&
			    TempAllowed()) {
				// spec 252: `temp.main.t.col`, beside the FROM that wrote its table so
				names[1] = TempName(names[2]).Path()[1];
			}
		}
		if (expr->GetExpressionClass() == ExpressionClass::FUNCTION) {
			auto &function = expr->Cast<FunctionExpression>();
			auto name = function.FunctionName().GetIdentifierName();
			string platform_leaf;
			if (PlatformObjectName(NameParts(function.GetQualifiedName()), platform_leaf) &&
			    !FindPlatformFunction(platform_leaf)) {
				// the reserved catalog's name: `platform.<x>` is never a method call nor another catalog's
				Deny(Reason::NO_ACCESS, "the platform catalog has no function \"" + platform_leaf + "\"");
			}
			if (IsPlatformFunctionName(NameParts(function.GetQualifiedName()))) {
				// spec 117: a management call is one statement, one change, one audit event - never per row
				// of another selection, in a subquery or a FROM: the override compiled the top-level form
				// already, so whatever reaches here is somewhere else
				Deny(Reason::STATEMENT_TYPE, "platform." + name +
				                                 " is a management function - call it at the top level of a "
				                                 "statement: SELECT platform." +
				                                 name + "(…) or CALL platform." + name + "(…)");
			}
			// a virtual scalar function for this role: expand it (expr-macro) or retarget it (alias)
			TablePolicy spolicy;
			string resolved_name;
			if (ResolveVirtualFunction(function.GetQualifiedName(), false, spolicy, resolved_name)) {
				if (metadata_only && describing == 0) {
					MetadataOnly("a call of " + resolved_name); // its template may read a table
				}
				// its template is admin-authored SQL that may read a physical table, so calling it is
				// a read too: the same capability gates it (spec 012)
				Note(resolved_name, "select");
				if (!spolicy.caps.count("select")) {
					Deny(Reason::CAPABILITY, "select on scalar function \"" + resolved_name + "\" is not allowed");
				}
				auto carrier_names = CarrierNames(function); // spec 166: as the client wrote them
				if (spolicy.subquery_form && IsAggregateCall(function)) {
					// spec 267: an expression takes its arguments alone
					Deny(Reason::STATEMENT_TYPE,
					     "scalar function \"" + resolved_name + "\" takes no DISTINCT, ORDER BY or FILTER");
				}
				// resolve virtual names inside the call first: its arguments, and a FILTER's or an ORDER BY's (spec
				// 267)
				ParsedExpressionIterator::EnumerateChildren(
				    function, [&](unique_ptr<ParsedExpression> &child) { RewriteExpr(child); });
				if (spolicy.subquery_form) {
					// the caller's alias names the select item, not the call: `tenant_tag(x) AS tag` is
					// still the column `tag` after the macro expands (the harness demo lost it)
					auto alias = function.GetAlias();
					expr = BuildScalarExpr(name, spolicy, function, carrier_names);
					if (in_column_definition && HoldsUserCall(*expr)) {
						RefuseStoredUserCall("function \"" + name + "\" makes a call in the user's context, which");
					}
					expr->SetAlias(std::move(alias));
				} else {
					function.SetQualifiedName(ParsePhysName(spolicy.phys));
					vector<unique_ptr<ParsedExpression>> args;
					for (auto &arg : function.GetArgumentsMutable()) {
						args.push_back(arg.GetExpression().Copy());
					}
					if (SystemCall(function.GetQualifiedName(), true)) {
						// spec 163: the system's, never a default-database macro's - an aggregate stays the query's own
						// (spec 267): read beside the call, it would aggregate each row alone
						QualifySystemCall(function);
					} else if (NamesCallerColumns(args)) {
						// spec 163: a macro binds its arguments inside its body - they are read beside the call
						auto alias = function.GetAlias();
						vector<unique_ptr<ParsedExpression>> refs;
						auto args_ref = ArgumentsRef(args, refs, carrier_names);
						idx_t i = 0;
						for (auto &arg : function.GetArgumentsMutable()) {
							arg.GetExpressionMutable() = std::move(refs[i++]);
						}
						function.SetAlias(Identifier());
						expr = ScalarWithArguments(std::move(expr), std::move(args_ref));
						expr->SetAlias(std::move(alias));
					}
				}
				return; // handled: do not re-gate or re-recurse
			}
			// The session-identity functions answer as the *principal*, not as the process. A served
			// client asks `current_database()` to learn where its bare names resolve - and the honest
			// answer under the ACL is the principal's MAIN catalog, not the physical default the
			// server process happens to sit in (which is also a name a principal must never see).
			// quack's catalog load made this load-bearing: it folds the remote catalog whose name
			// equals current_database() into the client's top level, so the physical answer un-folds
			// the virtual catalog and every remote name grows a spurious level.
			if (IsSessionIdentityCall(function)) {
				SubstituteSessionIdentity(expr, name);
				return;
			}
			// otherwise the gate decides by its key (spec 072). A qualified name that is no member is
			// duckdb's method-call spelling - `x.lower()` parses as `lower` in schema `x` - and becomes
			// the call over the column before it is judged as a bare name.
			bool scalar_as_user = false;
			if (!GateFunction(function.GetQualifiedNameMutable(), FunctionKind::SCALAR, "function \"" + name + "\"",
			                  true, &scalar_as_user)) {
				auto &path = function.GetQualifiedName().Path();
				vector<Identifier> column;
				for (idx_t i = 0; i + 1 < path.size(); i++) {
					column.push_back(path[i]);
				}
				auto &arguments = function.GetArgumentsMutable();
				arguments.insert(arguments.begin(),
				                 FunctionArgument(make_uniq<ColumnRefExpression>(std::move(column))));
				function.SetQualifiedName(QualifiedName(function.FunctionName()));
				GateFunction(function.GetQualifiedNameMutable(), FunctionKind::SCALAR, "function \"" + name + "\"",
				             false, &scalar_as_user);
			}
			GateTypeTextArguments(function);
			GateNamedAggregate(function);
			if (scalar_as_user) {
				if (in_column_definition) {
					RefuseStoredUserCall("function \"" + name + "\" is granted AS USER - a call in the user's context");
				}
				// spec 207: a grant AS USER - its arguments rewritten first, then the call routed (the routing is acl's
				// own call, never judged again)
				ParsedExpressionIterator::EnumerateChildren(
				    *expr, [&](unique_ptr<ParsedExpression> &child) { RewriteExpr(child); });
				expr = RouteScalarToUserCall(std::move(expr), name);
				return;
			}
			if (StringUtil::CIEquals(function.FunctionName().GetIdentifierName(), "attach_lazy_sources")) {
				expr = AttachLazySourcesNow(function, expr->GetAlias());
				return;
			}
			if (StringUtil::CIEquals(function.FunctionName().GetIdentifierName(), "refresh_source")) {
				expr = RefreshSourceNow(function, expr->GetAlias());
				return;
			}
			if (client_text && function.GetArguments().empty() &&
			    StringUtil::CIEquals(function.FunctionName().GetIdentifierName(), "current_query")) {
				// spec 200 stage 4b: the statement as the client wrote it - never the prefix in front of it (a token,
				// a session handle)
				auto alias = expr->GetAlias();
				expr = ConstantExpression::FromValue(Value(*client_text));
				expr->SetAlias(alias.GetIdentifierName().empty() ? Identifier("current_query()") : std::move(alias));
				return;
			}
		}
		if (expr->GetExpressionClass() == ExpressionClass::WINDOW) {
			// `sum(x) OVER (...)` is a WINDOW node, not a FUNCTION one; its function goes through the
			// same gate (spec 072 - the first time a window function is gated at all)
			auto &window = expr->Cast<WindowExpression>();
			auto name = window.FunctionName().GetIdentifierName();
			GateFunction(window.GetQualifiedNameMutable(), FunctionKind::SCALAR, "function \"" + name + "\"");
		}
		ParsedExpressionIterator::EnumerateChildren(*expr,
		                                            [&](unique_ptr<ParsedExpression> &child) { RewriteExpr(child); });
	}

	//! The function gate (spec 072): resolves the name as written to its key and the principal's
	//! verdict, refuses on anything but an admission, and rewrites the name to the key that admitted
	//! it - `lower(x)` goes to the binder as `system.main.lower(x)`, so a macro of that name in a
	//! physical catalog cannot take the call. `method_call_probe`: a qualified name that is no member
	//! is reported (false) instead of refused, for the caller to retry as a method call.
	bool GateFunction(QualifiedName &qualified, FunctionKind kind, const string &shown, bool method_call_probe = false,
	                  optional_ptr<bool> user_context = nullptr) {
		auto decision = store.ResolveFunction(principal, qualified, kind);
		if (decision.verdict == FunctionVerdict::UNKNOWN_QUALIFIED && method_call_probe &&
		    qualified.Path().size() >= 2) {
			return false;
		}
		if (decision.verdict != FunctionVerdict::ADMITTED) {
			Deny(Reason::FUNCTION_DENIED, decision.Why(shown));
		}
		if (metadata_only && describing == 0 && !StringUtil::CIEquals(decision.key.database, "system")) {
			// spec 120.3: a function of an attached catalog is a macro or a service's - its body may read rows
			MetadataOnly("the " + shown);
		}
		qualified = QualifiedName(Identifier(decision.key.database), Identifier(decision.key.schema),
		                          Identifier(decision.key.name));
		if (decision.user_context && in_user_call) {
			// spec 270: AS USER is remote files only, routed or written by an administrator: the call's file system
			// refuses the node's from here on
			AclBinding::Get(*client_context)->remote_files_only = true;
		}
		if (user_context) {
			*user_context = decision.user_context && !in_user_call;
		}
		return true;
	}

	//! Whether a call is written as only an aggregate's may be
	static bool IsAggregateCall(const FunctionExpression &function) {
		return function.Filter() || (function.OrderBy() && !function.OrderBy()->orders.empty()) ||
		       function.Distinct() || function.ExportState();
	}

	//! spec 207: a scalar call a grant admits AS USER runs as acl_user_call_scalar - per chunk on a connection in the
	//! user's context, its text the call with `$n` in place of its arguments, the arguments its per-row values. A plain
	//! call only: an aggregate's FILTER / ORDER BY / DISTINCT is no scalar's
	unique_ptr<ParsedExpression> RouteScalarToUserCall(unique_ptr<ParsedExpression> expr, const string &name) {
		auto &function = expr->Cast<FunctionExpression>();
		if (IsAggregateCall(function)) {
			Deny(Reason::FUNCTION_DENIED,
			     "function \"" + name + "\" is called in the user's context as a plain scalar");
		}
		vector<FunctionArgument> placeholders;
		vector<FunctionArgument> call_args;
		call_args.emplace_back(ConstantExpression::FromValue(Value()));
		idx_t position = 0;
		for (auto &arg : function.GetArgumentsMutable()) {
			auto parameter = make_uniq<ParameterExpression>();
			parameter->IdentifierMutable() = Identifier(std::to_string(++position));
			if (arg.HasName()) {
				placeholders.emplace_back(arg.GetName(), std::move(parameter));
			} else {
				placeholders.emplace_back(std::move(parameter));
			}
			call_args.emplace_back(std::move(arg.GetExpressionMutable()));
		}
		FunctionExpression inner(function.GetQualifiedName(), std::move(placeholders));
		call_args[0] = FunctionArgument(ConstantExpression::FromValue(Value("SELECT " + inner.ToString())));
		auto alias = expr->GetAlias();
		auto routed = make_uniq<FunctionExpression>(
		    QualifiedName::FromPath({Identifier("system"), Identifier("main"), Identifier("acl_user_call_scalar")}),
		    std::move(call_args));
		routed->SetAlias(alias.GetIdentifierName().empty() ? Identifier(name) : std::move(alias));
		return std::move(routed);
	}

	//! spec 207: the call duckdb's binder would read a name as (`Binder::BindWithReplacementScan`: the connection's
	//! replacement scans, then the database's - a reader by the file's extension), with the alias it would set; null
	//! when none takes it, or it stands for anything but a table function call
	unique_ptr<TableRef> ReplacementScanOf(BaseTableRef &base) {
		if (!client_context || !client_context->config.use_replacement_scans) {
			return nullptr;
		}
		auto &context = *client_context;
		ReplacementScanInput input(base.GetQualifiedName());
		unique_ptr<TableRef> replaced;
		for (auto &scan : context.config.replacement_scans) {
			if ((replaced = scan->function(context, input, scan->data.get()))) {
				break;
			}
		}
		if (!replaced) {
			for (auto &scan : DBConfig::GetConfig(context).replacement_scans.Snapshot()) {
				if ((replaced = scan->function(context, input, scan->data.get()))) {
					break;
				}
			}
		}
		if (!replaced || replaced->type != TableReferenceType::TABLE_FUNCTION) {
			return nullptr;
		}
		if (!base.alias.empty()) {
			replaced->alias = base.alias;
		} else if (replaced->alias.empty()) {
			replaced->alias = base.Table();
		}
		replaced->Cast<TableFunctionRef>().column_name_alias = std::move(base.column_name_alias);
		return replaced;
	}

	//! spec 207: a table call a grant admits AS USER runs as acl_user_call_routed - its text the call with `$n` in
	//! place of its arguments (named ones keep their names), the arguments the call's values, its first value a remote
	//! path. The caller's alias and column aliases stay on the call
	void RouteToUserCall(unique_ptr<TableRef> &ref, TableFunctionRef &tf, FunctionExpression &function) {
		if (tf.subquery) {
			Deny(Reason::FUNCTION_DENIED, "a table function given a query is not called in the user's context");
		}
		vector<FunctionArgument> placeholders;
		vector<FunctionArgument> call_args;
		call_args.emplace_back(ConstantExpression::FromValue(Value()));
		idx_t position = 0;
		for (auto &arg : function.GetArgumentsMutable()) {
			auto parameter = make_uniq<ParameterExpression>();
			parameter->IdentifierMutable() = Identifier(std::to_string(++position));
			// a named parameter as duckdb's table function binder reads one (Binder::BindTableFunctionParameters): a
			// named argument, `name = value` (an unqualified column on the left) or `name => value` (the value's
			// alias). It stays named in the call's text and its value goes alone - else the routed call would be
			// handed the name itself and refuse it ("Invalid named parameter")
			Identifier name;
			auto value = std::move(arg.GetExpressionMutable());
			if (arg.HasName()) {
				name = arg.GetName();
			} else if (value->GetExpressionType() == ExpressionType::COMPARE_EQUAL) {
				auto &comparison = value->Cast<ComparisonExpression>();
				if (comparison.Left().GetExpressionType() == ExpressionType::COLUMN_REF &&
				    !comparison.Left().Cast<ColumnRefExpression>().IsQualified()) {
					name = comparison.Left().Cast<ColumnRefExpression>().GetColumnName();
					value = std::move(comparison.RightMutable());
				}
			} else if (!value->GetAlias().empty()) {
				name = value->GetAlias();
			}
			if (!name.empty()) {
				// the value goes as a value: `=>` leaves the name on it as its alias too
				value->ClearAlias();
				placeholders.emplace_back(name, std::move(parameter));
			} else {
				placeholders.emplace_back(std::move(parameter));
			}
			call_args.emplace_back(std::move(value));
		}
		FunctionExpression inner(function.GetQualifiedName(), std::move(placeholders));
		call_args[0] = FunctionArgument(ConstantExpression::FromValue(Value("SELECT * FROM " + inner.ToString())));
		auto routed = make_uniq<TableFunctionRef>();
		routed->function = make_uniq<FunctionExpression>(
		    QualifiedName::FromPath({Identifier("system"), Identifier("main"), Identifier("acl_user_call_routed")}),
		    std::move(call_args));
		routed->alias = tf.alias.empty() ? function.GetQualifiedName().Name() : tf.alias;
		routed->column_name_alias = std::move(tf.column_name_alias);
		ref = std::move(routed);
	}

	//! `current_database()` / `current_catalog()` / `current_schema()` / `current_schemas(...)`,
	//! spelled bare or through the qualifiers duckdb itself accepts for them. Only the zero-argument
	//! forms are taken (current_schemas keeps its one argument, which the substitution ignores the
	//! way duckdb's own `include_implicit` is a hint) - a miswritten call falls through to the binder,
	//! whose error is better than ours.
	bool IsSessionIdentityCall(const FunctionExpression &function) {
		const auto &qualified = function.GetQualifiedName();
		const auto &name = qualified.Name().GetIdentifierName();
		bool database = StringUtil::CIEquals(name, "current_database") || StringUtil::CIEquals(name, "current_catalog");
		bool schema = StringUtil::CIEquals(name, "current_schema") || StringUtil::CIEquals(name, "current_schemas");
		if (!database && !schema) {
			return false;
		}
		if (!StringUtil::CIEquals(name, "current_schemas") && !function.GetArguments().empty()) {
			return false;
		}
		auto &path = qualified.Path();
		for (idx_t i = 0; i + 1 < path.size(); i++) { // every component but the name itself
			auto piece = path[i].GetIdentifierName();
			if (!piece.empty() && !StringUtil::CIEquals(piece, "main") && !StringUtil::CIEquals(piece, "system") &&
			    !StringUtil::CIEquals(piece, "pg_catalog")) {
				return false; // someone else's current_database is not this one
			}
		}
		return true;
	}

	//! The keyword spellings of the same identity: a bare `current_catalog` / `current_schema` is a
	//! single-part column reference to the parser. The other SQL value keywords (`current_user`,
	//! `session_user`, `current_role`, `user`, the date/time ones) expand to duckdb's own constants
	//! or clocks, never to a physical name, and are left alone.
	bool IsSessionIdentityKeyword(const ColumnRefExpression &column_ref) {
		auto &names = column_ref.ColumnNames();
		if (names.size() != 1) {
			return false;
		}
		auto &name = names[0].GetIdentifierName();
		return StringUtil::CIEquals(name, "current_catalog") || StringUtil::CIEquals(name, "current_schema");
	}

	//! What both spellings become: `main` for the schema (where an unqualified name lands inside the
	//! catalog, by construction), the principal's MAIN catalog for the database. The select item keeps
	//! the name it had - the caller's alias, or the name duckdb gives the expression as written
	//! (`current_database()`, `current_catalog`) - so a client sees the same column header it would see
	//! unprefixed. Without that the header was the substitution's own text: the whole listing query,
	//! policy tables and all, rendered into a column name (spec 052 addendum 2026-09-17).
	void SubstituteSessionIdentity(unique_ptr<ParsedExpression> &expr, const string &name) {
		auto alias = expr->GetName();
		// spec 114: what the session USEd, else the role's MAIN catalog and its root
		// (spec 116: the names as a listing shows them)
		auto schema = use_schema.empty() ? string("main") : NamePath::Display(use_schema);
		if (StringUtil::CIEquals(name, "current_schema")) {
			expr = ConstantExpression::String(schema);
		} else if (StringUtil::CIEquals(name, "current_schemas")) {
			vector<unique_ptr<ParsedExpression>> parts;
			parts.push_back(ConstantExpression::String(schema));
			expr = make_uniq<FunctionExpression>(Identifier("list_value"), std::move(parts));
		} else if (!use_catalog.empty() && HoldsCatalog(use_catalog)) {
			expr = ConstantExpression::String(NamePath::Unquote(use_catalog)); // a catalog since revoked: not claimed
		} else {
			expr = BuildCurrentDatabaseExpr();
		}
		expr->SetAlias(std::move(alias));
	}

	//! The catalog a bare name resolves in: the principal's MAIN catalog - and NULL when it is not
	//! unique, which is exactly when bare-name resolution refuses too. Built over the same listing
	//! `SHOW SCHEMAS` answers with, so a policy source that cannot enumerate refuses here as well.
	unique_ptr<ParsedExpression> BuildCurrentDatabaseExpr() {
		string sql;
		if (!store.MetadataListing(principal, "show_schemas", sql)) {
			Deny(Reason::UNAVAILABLE,
			     "metadata is not available: this policy source cannot enumerate the current catalog");
		}
		auto wrapped = "SELECT CASE WHEN count(DISTINCT database_name) = 1 THEN min(database_name) END FROM (" + sql +
		               ") WHERE \"current\"";
		auto statement = store.InstantiateSelect(wrapped, template_options);
		auto subquery = make_uniq<SubqueryExpression>();
		subquery->SubqueryMutable() = std::move(statement);
		subquery->GetSubqueryTypeMutable() = SubqueryType::SCALAR;
		return subquery;
	}

	//! Expand a virtual scalar function `vfunc(args)` into its template expression, substituting the
	//! call arguments via acl_arg(n) markers and baking claims via acl_claim.
	unique_ptr<ParsedExpression> BuildScalarExpr(const string &vname, const TablePolicy &policy,
	                                             FunctionExpression &function,
	                                             const vector<Identifier> &carrier_names) {
		if (policy.query.empty()) {
			Deny(Reason::POLICY_ERROR, "virtual scalar function " + Shown(vname) + " has no template");
		}
		auto replacement = store.InstantiateExpr(policy.query, template_options);
		vector<unique_ptr<ParsedExpression>> args;
		for (auto &arg : function.GetArgumentsMutable()) {
			args.push_back(std::move(arg.GetExpressionMutable()));
		}
		if (!NamesCallerColumns(args) || !TemplateCaptures(*replacement)) {
			// nothing of the template's own for an argument's names to bind to - its builtins written whole, so a macro
			// of the same name in the default database is not what it calls
			QualifyTemplateCalls(replacement);
			BakeMarkers(replacement, &args);
			return replacement;
		}
		// spec 163: `(SELECT <template> FROM (VALUES (<arg>, …)) AS __acl_args(…))` - the arguments in the caller's
		// scope, the template reading their values
		if (TemplateAggregates(*replacement)) {
			Deny(Reason::STATEMENT_TYPE, "virtual scalar function " + Shown(vname) +
			                                 " aggregates over its argument, so it takes constants only here");
		}
		vector<unique_ptr<ParsedExpression>> refs;
		auto args_ref = ArgumentsRef(args, refs, carrier_names);
		QualifyTemplateCalls(replacement);
		BakeMarkers(replacement, &refs);
		return ScalarWithArguments(std::move(replacement), std::move(args_ref));
	}

	//! spec 207 / 270: stored, it would run in the session and the user's context of whoever writes the table later
	[[noreturn]] void RefuseStoredUserCall(const string &what) {
		Deny(Reason::FUNCTION_DENIED, what + " is no part of a column's definition");
	}

	//! Whether an expanded template calls in the user's context, at any depth
	bool HoldsUserCall(ParsedExpression &expr) {
		bool holds = false;
		std::function<void(unique_ptr<ParsedExpression> &)> walk = [&](unique_ptr<ParsedExpression> &child) {
			holds = holds || HoldsUserCall(*child);
		};
		if (expr.GetExpressionClass() == ExpressionClass::FUNCTION &&
		    StringUtil::StartsWith(
		        StringUtil::Lower(expr.Cast<FunctionExpression>().FunctionName().GetIdentifierName()),
		        "acl_user_call")) {
			return true;
		}
		if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
			BodyVisitor visitor;
			visitor.expr = walk;
			VisitBodyNode(*expr.Cast<SubqueryExpression>().SubqueryMutable()->node, visitor);
		}
		ParsedExpressionIterator::EnumerateChildren(expr, walk);
		return holds;
	}

	unique_ptr<ParsedExpression> ScalarWithArguments(unique_ptr<ParsedExpression> value,
	                                                 unique_ptr<TableRef> args_ref) {
		auto shell = store.InstantiateExpr("(SELECT 1 FROM \"__acl_inner\")", template_options);
		auto &node = shell->Cast<SubqueryExpression>().SubqueryMutable()->node->Cast<SelectNode>();
		node.select_list[0] = std::move(value);
		PlaceInner(node.from_table, args_ref);
		return shell;
	}

	//! Replace template markers in a node's expressions: acl_claim('<name>') -> baked constant, and (for
	//! a table-function macro) acl_arg(<n>) -> the n-th call argument's AST. `args` is null for relations.
	//! Every expression of the node is visited - including the ones inside its FROM clause and its set
	//! operations - because a marker left behind fails closed at bind, which would make a perfectly
	//! reasonable template (a predicate over a subquery, a UNION of two tenant slices) unusable.
	void BakeMarkersInNode(QueryNode &node, const vector<unique_ptr<ParsedExpression>> *args) {
		BodyVisitor visitor;
		visitor.expr = [&](unique_ptr<ParsedExpression> &child) {
			BakeMarkers(child, args);
		};
		VisitBodyNode(node, visitor);
	}

	void BakeMarkers(unique_ptr<ParsedExpression> &expr, const vector<unique_ptr<ParsedExpression>> *args) {
		if (!expr) {
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::SUBQUERY) {
			// the expression iterator stops at a subquery's boundary, so its own node is walked here
			auto &subquery = expr->Cast<SubqueryExpression>();
			if (subquery.SubqueryMutable() && subquery.SubqueryMutable()->node) {
				BakeMarkersInNode(*subquery.SubqueryMutable()->node, args);
			}
		}
		if (expr->GetExpressionClass() == ExpressionClass::FUNCTION) {
			auto &function = expr->Cast<FunctionExpression>();
			auto marker = StringUtil::Lower(function.FunctionName().GetIdentifierName());
			// spec 158: a marker is the reader's - in a principal's stored body it is resolved by whoever reads it
			if ((marker == "acl_claim" || marker == "acl_has_role") && keep_claim_markers) {
				return; // stored body: this claim is resolved by whoever reads it, not by its author
			}
			if (marker == "acl_claim" || marker == "acl_arg" || marker == "acl_has_role") {
				// the marker may be the whole select item (`acl_claim('tenant') AS tenant`), so its
				// alias has to survive the replacement - otherwise the column loses its name
				auto alias = expr->GetAlias();
				expr = marker == "acl_claim"      ? ConstantExpression::FromValue(ClaimValue(function))
				       : marker == "acl_has_role" ? ConstantExpression::FromValue(HasRoleValue(function))
				                                  : ArgExpression(function, args);
				if (!alias.GetIdentifierName().empty()) {
					expr->SetAlias(alias);
				}
				return; // replaced whole node; nothing below to recurse into
			}
		}
		ParsedExpressionIterator::EnumerateChildren(
		    *expr, [&](unique_ptr<ParsedExpression> &child) { BakeMarkers(child, args); });
	}

	//! Resolve acl_arg(<n>) to a copy of the n-th (1-based) table-function call argument
	unique_ptr<ParsedExpression> ArgExpression(FunctionExpression &function,
	                                           const vector<unique_ptr<ParsedExpression>> *args) {
		if (!args) {
			Deny(Reason::POLICY_ERROR, "acl_arg() is only valid inside a table-function template");
		}
		auto &call_args = function.GetArguments();
		if (call_args.size() != 1 || call_args[0].GetExpression().GetExpressionClass() != ExpressionClass::CONSTANT) {
			Deny(Reason::POLICY_ERROR, "acl_arg() expects a single constant position");
		}
		int64_t position =
		    call_args[0].GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue().GetValue<int64_t>();
		if (position < 1 || static_cast<idx_t>(position) > args->size() || !(*args)[position - 1]) {
			Deny(Reason::POLICY_ERROR, "acl_arg(" + std::to_string(position) + ") has no matching call argument");
		}
		// spec 267: a template that uses an argument twice doubles it, and a call inside a call doubles that again
		auto &argument = *(*args)[position - 1];
		if (copied_limit == 0) {
			copied_limit = NumericCast<idx_t>(
			    MaxValue<int64_t>(1, store.InstanceInt64("acl_max_template_nodes", MAX_TEMPLATE_NODES)));
		}
		copied_nodes += CountNodes(argument, copied_limit);
		if (copied_nodes > copied_limit) {
			Deny(Reason::STATEMENT_TYPE, "the arguments of this statement's virtual functions grow past "
			                             "acl_max_template_nodes (" +
			                                 std::to_string(copied_limit) + ") as the templates use them");
		}
		return argument.Copy();
	}

	//! spec 158: acl_has_role('r') - whether the principal holds role r (as roles compare, exactly)
	Value HasRoleValue(FunctionExpression &function) {
		auto &args = function.GetArguments();
		if (args.size() != 1 || args[0].GetExpression().GetExpressionClass() != ExpressionClass::CONSTANT) {
			Deny(Reason::POLICY_ERROR, "acl_has_role() expects a single constant role name");
		}
		auto role = args[0].GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue().ToString();
		return Value::BOOLEAN(std::find(principal.roles.begin(), principal.roles.end(), role) != principal.roles.end());
	}

	Value ClaimValue(FunctionExpression &function) {
		auto &args = function.GetArguments();
		if (args.size() != 1 || args[0].GetExpression().GetExpressionClass() != ExpressionClass::CONSTANT) {
			Deny(Reason::POLICY_ERROR, "acl_claim() expects a single constant claim name");
		}
		auto claim_name = args[0].GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue().ToString();
		auto entry = principal.claims.find(claim_name);
		if (entry == principal.claims.end()) {
			return Value(LogicalType::VARCHAR); // absent claim -> NULL (fail closed)
		}
		return Value(entry->second);
	}

private:
	const Principal &principal;
	//! spec 114: the session's USE (empty = the role's MAIN catalog / the catalog's root), its ops id
	string use_catalog;

	//! spec 120.3: the session is viewed as a role - listings answer, any read of rows / write / DDL is refused
	bool metadata_only = false;
	//! spec 267: the nodes of the call arguments the statement's templates were given, and their limit (0: not read)
	idx_t copied_nodes = 0;
	idx_t copied_limit = 0;
	//! spec 267: the enum types the parser made for this statement's PIVOTs
	case_insensitive_set_t pivot_enums;
	//! spec 207: the statement runs on acl's call connection (bound to the reader, marked the user's context)
	bool in_user_call = false;
	optional_ptr<ClientContext> client_context;
	//! inside a DESCRIBE: the query is bound and described, never run
	idx_t describing = 0;

	[[noreturn]] void MetadataOnly(const string &what) {
		Deny(Reason::STATEMENT_TYPE,
		     "a view-as session reads metadata only - " + what + " is refused (RESET SESSION VIEW AS leaves it)");
	}
	string use_schema;
	string session_id;
	vector<string> held_catalogs;
	bool held_loaded = false;
	string main_catalog;
	bool main_loaded = false;
	//! spec 117: the principal's administration, read once per batch, for the platform catalog
	PolicyStore::AdminRights admin_rights;
	bool rights_loaded = false;
	int platform_hidden = -1;
	PolicyStore &store;
	//! the virtual name of the DML target currently being rewritten (for diagnostics and mapping)
	string dml_target_name;
	//! spec 173: the last DML target's caps (empty for a session temp - `dml_target_temp`) and whether the INSERT's
	//! source is being rewritten - a quack drain there is a bulk load into that target
	case_insensitive_set_t dml_target_caps;
	bool dml_target_temp = false;
	bool in_insert_source = false;
	//! spec 145: what the DML target's own conditions read it under (ResolveDmlTarget) - copied by each node at once,
	//! before a nested statement resolves its own
	TablePolicy dml_read_policy;
	//! While rewriting a body that will be *stored* (a role's CREATE VIEW, spec 018): names and policy
	//! resolve now, with the creator's rights, but `acl_claim` stays a marker so every later reader is
	//! filtered by their own claims. `acl_arg` is still substituted - it belongs to a call that is
	//! happening now and would mean nothing in a stored body.
	bool keep_claim_markers = false;
	//! spec 169: while a principal's view is created (its author's resolution) - its virtual function calls name
	//! their catalog
	bool creating_view = false;
	//! a principal's column definitions (DEFAULT, generated, CHECK) are being rewritten: stored, they run for whoever
	//! writes the table later - no call acl emits in a principal's place is stored there
	bool in_column_definition = false;
	//! spec 169: the principal's views whose query is being rewritten under the reader's grants, outermost first
	vector<string> invoker_views;
	//! spec 169: the refusal is of the views' own nesting (a cycle, too deep, too large) - said as it is
	bool invoker_shape_error = false;
	//! spec 169: the text the statement's principal views composed - bounded
	idx_t invoker_bytes = 0;
	static constexpr idx_t MAX_INVOKER_READ_BYTES = 4 * 1024 * 1024;
	ParserOptions template_options = ParserOptions::Builtin();

public:
	//! The audit's entry for the statement being rewritten (spec 069), or null when nobody listens
	AuditTrail::Statement *trail = nullptr;
	//! spec 157 / 159: the reads this statement binds alone first - its writes' targets (NoteReadableGuard), every
	//! policy read (ReadRef)
	vector<GuardRead> guards;
	void Guard(GuardRead::Kind kind, string sql, string object = string()) {
		GuardRead read;
		read.kind = kind;
		read.object = std::move(object);
		read.sql = std::move(sql);
		guards.push_back(std::move(read));
	}

	//! Record an object the statement touches and the capability its decision needed. Noted where
	//! the object resolved and before the capability is judged, so a refusal's event names what it
	//! refused; the same pair twice (a self-join) is one entry.
	void Note(const string &name, const string &capability) {
		if (!trail) {
			return;
		}
		for (auto &object : trail->objects) {
			if (object.name == name && object.capability == capability) {
				return;
			}
		}
		trail->objects.push_back(AuditObject {name, capability});
	}
	//! spec 074: the physical name a relation resolved to, for the profile's attribution of scans; spec 155: with the
	//! virtual name it stands for, when their leaves differ - a principal's error says the virtual one
	//! spec 222: `canonical` - the virtual object as the audit names it (`vcat.vname`), what a traced plan names its
	//! scan by
	void NotePhysical(const string &phys, const string &vname, const string &canonical = string()) {
		if (phys.empty()) {
			return;
		}
		string database, rest;
		if (!lazy.empty() && NamePath::SplitHeadKey(phys, database, rest)) {
			// spec 177: where the resolution put a physical name - a statement dropped for its record (a principal's
			// CREATE VIEW) reads its source through its record and guards, never the statement the walk sees
			NoteDatabase(NamePath::FromKey(database).Parts().front());
		}
		if (!trail) {
			return;
		}
		string parent, phys_leaf, virtual_leaf;
		NamePath::SplitLeaf(phys, parent, phys_leaf);
		NamePath::SplitLeaf(vname, parent, virtual_leaf);
		auto unquote = [](const string &part) {
			return part.size() >= 2 && part.front() == '"' && part.back() == '"'
			           ? StringUtil::Replace(part.substr(1, part.size() - 2), "\"\"", "\"")
			           : part;
		};
		phys_leaf = unquote(phys_leaf);
		virtual_leaf = unquote(virtual_leaf);
		if (!phys_leaf.empty() && !virtual_leaf.empty() && !StringUtil::CIEquals(phys_leaf, virtual_leaf)) {
			auto pair = std::make_pair(phys_leaf, virtual_leaf);
			if (std::find(trail->renamed.begin(), trail->renamed.end(), pair) == trail->renamed.end()) {
				trail->renamed.push_back(std::move(pair));
			}
		}
		if (!vname.empty() || !canonical.empty()) {
			auto pair = std::make_pair(phys, canonical.empty() ? vname : canonical);
			if (std::find(trail->physical_virtual.begin(), trail->physical_virtual.end(), pair) ==
			    trail->physical_virtual.end()) {
				trail->physical_virtual.push_back(std::move(pair));
			}
		}
		for (auto &known : trail->physical) {
			if (known == phys) {
				return;
			}
		}
		trail->physical.push_back(phys);
	}
	//! spec 177: the sources the node attaches on demand (NodeTraits::lazy_sources), read once per batch, and those
	//! this statement reads - attached once each
	case_insensitive_set_t lazy;
	//! spec 200 stage 4b: what `current_query()` answers under a prefix (AuditTrail::client_text)
	optional_ptr<const string> client_text;
	vector<string> woken;
	//! spec 210: `attach_lazy_sources('<catalog>')`, a call the gate admitted (a grant on the function) - the lazy
	//! sources the catalog's objects are over are attached now, as a statement reading them would attach them, when the
	//! principal holds a grant on the catalog; the call answers how many lazy sources the catalog has attached, never
	//! their names (a principal reads virtual names)
	unique_ptr<ParsedExpression> AttachLazySourcesNow(FunctionExpression &function, Identifier alias) {
		auto &arguments = function.GetArguments();
		if (arguments.size() != 1 || arguments[0].HasName() ||
		    arguments[0].GetExpression().GetExpressionClass() != ExpressionClass::CONSTANT) {
			Deny(Reason::FUNCTION_DENIED, "attach_lazy_sources takes one catalog's name, written as a constant");
		}
		auto value = arguments[0].GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue();
		if (value.IsNull() || value.type().id() != LogicalTypeId::VARCHAR) {
			Deny(Reason::FUNCTION_DENIED, "attach_lazy_sources takes one catalog's name, written as a constant");
		}
		idx_t attached = 0;
		for (auto &database : store.CatalogSourceDatabases(&principal, NamePath::ChildKey("", value.ToString()))) {
			if (lazy.count(database)) {
				NoteDatabase(database);
				attached++;
			}
		}
		auto answer = ConstantExpression::FromValue(Value(to_string(attached) + " lazy source(s) attached"));
		answer->SetAlias(alias.GetIdentifierName().empty() ? Identifier("attach_lazy_sources") : std::move(alias));
		return std::move(answer);
	}

	//! spec 214: refresh_source('<catalog>[.<schema>[.<table>]]') under a principal - what the name stands on
	//! physically, only what it may read, gets a 'source' row: every node resets that cache, this one too. The answer
	//! counts them, never names one
	unique_ptr<ParsedExpression> RefreshSourceNow(FunctionExpression &function, Identifier alias) {
		auto &arguments = function.GetArguments();
		if (arguments.size() != 1 || arguments[0].HasName() ||
		    arguments[0].GetExpression().GetExpressionClass() != ExpressionClass::CONSTANT) {
			Deny(Reason::FUNCTION_DENIED, "refresh_source takes one name, written as a constant");
		}
		auto value = arguments[0].GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue();
		if (value.IsNull() || value.type().id() != LogicalTypeId::VARCHAR) {
			Deny(Reason::FUNCTION_DENIED, "refresh_source takes one name, written as a constant");
		}
		if (creating_view || !invoker_views.empty() || in_column_definition) {
			// a view's body is rewritten at create and at every read, a column's definition runs on every write: its
			// call would refresh at each one
			Deny(Reason::FUNCTION_DENIED, "refresh_source is no part of a view or a column's definition - call it in "
			                              "a statement of its own");
		}
		// resolved now, under the principal; written ONCE per execution, after the statement, as its record
		// (acl_refresh_source_rows rides on the decision's note) - never by an EXPLAIN, a statement refused later in
		// its rewrite, nor once per row
		auto targets = store.SourceTargets(&principal, value.ToString());
		if (!targets.empty()) {
			// the targets flat, three VARCHARs each: a record's arguments are literals (a LIST is none)
			vector<Value> parts;
			for (auto &target : targets) {
				parts.emplace_back(target.database);
				parts.emplace_back(target.schema);
				parts.emplace_back(target.table);
			}
			follow_ups.push_back(AclRecord("acl_refresh_source_rows", parts));
		}
		auto answer = ConstantExpression::FromValue(Value(to_string(targets.size()) + " source(s) refreshed"));
		answer->SetAlias(alias.GetIdentifierName().empty() ? Identifier("refresh_source") : std::move(alias));
		return std::move(answer);
	}

	//! spec 177: a database the statement reads - attached now when it is one the node keeps lazy. The policy named it
	//! (a principal's own names are virtual), so a statement never wakes a source its policy does not reach
	void NoteDatabase(const string &database) {
		if (!lazy.count(database)) {
			return;
		}
		for (auto &known : woken) {
			if (StringUtil::CIEquals(known, database)) {
				return;
			}
		}
		try {
			store.node_traits.attach_on_demand(database);
		} catch (...) {
			NoteDenyReason(Reason::SOURCE_ERROR);
			throw;
		}
		woken.push_back(database);
		if (trail) {
			trail->lazy_sources.push_back(database);
		}
	}
	case_insensitive_set_t cte_scope;
	//! the recursive CTEs whose right side is being rewritten: `recurring.<name>` reads one
	case_insensitive_set_t recurring_scope;
};

} // namespace

namespace {

void BakeNullMarkersInNode(QueryNode &node, const vector<string> &param_types, const ParserOptions &options);

//! Replace acl_claim('…') / acl_arg(n) with NULL constants so the template binds without a
//! principal. An acl_arg NULL is TYPED from the declared signature when there is one: an untyped
//! NULL binds to the wrong type whenever the result depends on the argument.
void BakeNullMarkers(unique_ptr<ParsedExpression> &expr, const vector<string> &param_types,
                     const ParserOptions &options) {
	if (!expr) {
		return;
	}
	if (expr->GetExpressionClass() == ExpressionClass::FUNCTION) {
		auto &function = expr->Cast<FunctionExpression>();
		auto marker = StringUtil::Lower(function.FunctionName().GetIdentifierName());
		if (marker == "acl_claim" || marker == "acl_arg" || marker == "acl_has_role") {
			string type;
			// a claim is a string by construction (the principal carries them as such), so a mask over
			// one is VARCHAR and the probe can say so; only an argument's type has to be declared
			if (marker == "acl_claim") {
				type = "VARCHAR";
			}
			if (marker == "acl_has_role") {
				type = "BOOLEAN"; // spec 158
			}
			if (marker == "acl_arg") {
				auto &args = function.GetArguments();
				if (args.size() == 1 && args[0].GetExpression().GetExpressionClass() == ExpressionClass::CONSTANT) {
					auto position =
					    args[0].GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue().GetValue<int64_t>();
					if (position >= 1 && static_cast<idx_t>(position) <= param_types.size()) {
						type = param_types[NumericCast<idx_t>(position - 1)];
					}
				}
			}
			// The replacement is a different node, so the alias the marker carried has to be carried
			// over: a probe reads the column *names* a projection produces, and dropping it stored a
			// column with no name (spec 026's projection rows) - which then appeared in every listing, sharing an
			// ordinal with the column it was supposed to be (spec 042).
			//
			// The *type* is deliberately untyped where the signature does not give one: the baked
			// template is serialised back to text, and a bare `NULL` binds against anything, which is
			// what lets a predicate like `amount >= acl_arg(1)` be probed at all. That word is doing
			// real work: `Value()` is the untyped SQLNULL, while `Value(LogicalType::VARCHAR)` - what
			// stood here - is a *typed* NULL that merely used to serialise as bare `NULL` because
			// duckdb lost the type in ToSQLString. duckdb#25002 fixed that, typed NULLs now render as
			// `NULL::VARCHAR`, and the probe of that very predicate started refusing to bind - found
			// by the distribution build tracking duckdb main, two days ahead of our pin.
			auto alias = expr->GetAlias();
			if (type.empty()) {
				expr = ConstantExpression::Null();
			} else {
				// parse the cast rather than resolving the type name by hand (no context needed here)
				auto casted = Parser(options).ParseExpressionList("CAST(NULL AS " + type + ")");
				expr = std::move(casted[0]);
			}
			if (!alias.GetIdentifierName().empty()) {
				expr->SetAlias(alias);
			}
			return;
		}
	}
	if (expr->GetExpressionClass() == ExpressionClass::SUBQUERY) {
		auto &subquery = expr->Cast<SubqueryExpression>().SubqueryMutable();
		if (subquery) {
			BakeNullMarkersInNode(*subquery->node, param_types, options);
		}
	}
	ParsedExpressionIterator::EnumerateChildren(
	    *expr, [&](unique_ptr<ParsedExpression> &child) { BakeNullMarkers(child, param_types, options); });
}

//! Every expression the node owns, at any depth: a marker left standing anywhere makes the probe
//! unbindable, and a resolved body puts the author's policy in a FROM subquery rather than on top.
void BakeNullMarkersInNode(QueryNode &node, const vector<string> &param_types, const ParserOptions &options) {
	BodyVisitor visitor;
	visitor.expr = [&](unique_ptr<ParsedExpression> &child) {
		BakeNullMarkers(child, param_types, options);
	};
	VisitBodyNode(node, visitor);
}

} // namespace

vector<std::pair<string, string>> QualifiedColumnRefs(const string &expression, const ParserOptions &options) {
	ParserOptions inner = options;
	inner.parser_override_setting = AllowParserOverride::DEFAULT_OVERRIDE;
	auto parsed = Parser(inner).ParseExpressionList(expression);
	if (parsed.size() != 1) {
		throw BinderException("acl: a join expression must be a single expression");
	}
	vector<std::pair<string, string>> refs;
	std::function<void(const ParsedExpression &)> walk = [&](const ParsedExpression &expr) {
		if (expr.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &names = expr.Cast<ColumnRefExpression>().ColumnNames();
			if (names.size() < 2) {
				throw BinderException("acl: \"%s\" is not qualified - a join expression must name the side of "
				                      "every column, so the reference can be checked against what a role sees",
				                      names.empty() ? string("?") : names.back().GetIdentifierName());
			}
			refs.emplace_back(names[names.size() - 2].GetIdentifierName(), names.back().GetIdentifierName());
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(expr, [&](const ParsedExpression &child) { walk(child); });
	};
	walk(*parsed[0]);
	return refs;
}

string BakeTemplateForProbe(const string &sql, const ParserOptions &options, bool expression,
                            const vector<string> &param_types) {
	ParserOptions inner = options;
	inner.parser_override_setting = AllowParserOverride::DEFAULT_OVERRIDE;
	if (expression) {
		auto expressions = Parser(inner).ParseExpressionList(sql);
		if (expressions.size() != 1) {
			throw BinderException("acl_rewrite: scalar template must be a single expression");
		}
		BakeNullMarkers(expressions[0], param_types, inner);
		return expressions[0]->ToString();
	}
	Parser parser(inner);
	parser.ParseQuery(sql);
	if (parser.statements.size() != 1 || parser.statements[0]->type != StatementType::SELECT_STATEMENT) {
		throw BinderException("acl_rewrite: rewrite template is not a single SELECT");
	}
	auto &statement = parser.statements[0]->Cast<SelectStatement>();
	BakeNullMarkersInNode(*statement.node, param_types, inner);
	return statement.node->ToString();
}

void RewriteStatements(vector<unique_ptr<SQLStatement>> &statements, const Principal &principal,
                       const ParserOptions &options, PolicyStore &store, AuditTrail *trail, bool metadata_only) {
	AclRewriter rewriter(principal, options, store, metadata_only);
	rewriter.client_text = trail ? trail->client_text : nullptr;
	for (auto &alias : store.LazySources()) {
		rewriter.lazy.insert(alias);
	}
	vector<unique_ptr<SQLStatement>> rewritten;
	for (auto &stmt : statements) {
		rewriter.woken.clear();
		rewriter.StartStatement();
		rewriter.follow_ups.clear();
		rewriter.drop_statement = false;
		rewriter.replacement = nullptr;
		rewriter.guards.clear();
		if (trail) {
			trail->statements.emplace_back();
			trail->statements.back().statement = StringUtil::Lower(StatementTypeToString(stmt->type));
			trail->statements.back().params = NumericCast<int64_t>(stmt->named_param_map.size()); // spec 222
			rewriter.trail = &trail->statements.back();
			rewriter.NoteUseInForce(trail->statements.back());
		}
		// spec 143: a Flight session's result columns are read off the statement as written - a copy, since the
		// rewrite replaces the relations they name - once the rewrite has decided it
		unique_ptr<SQLStatement> as_written;
		if (trail && trail->origins && stmt->type == StatementType::SELECT_STATEMENT) {
			as_written = stmt->Copy();
		}
		auto started = std::chrono::steady_clock::now();
		auto reads = PolicyReadClock();
		auto record_cost = [&]() {
			auto elapsed =
			    std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started)
			        .count();
			if (trail) {
				trail->statements.back().rewrite_us = elapsed;
			}
			auto now = PolicyReadClock();
			store.CountCheck(elapsed, now.reads - reads.reads, now.us - reads.us);
		};
		try {
			rewriter.RewriteStatement(*stmt);
		} catch (...) {
			record_cost();
			throw;
		}
		record_cost();
		if (!rewriter.lazy.empty()) {
			// spec 177: what the policy's texts read (a view's SQL, an RLS's subquery, a template) is in the rewritten
			// statement only - its databases are woken before it binds
			case_insensitive_set_t databases;
			if (!rewriter.drop_statement) {
				StatementDatabases(rewriter.replacement ? *rewriter.replacement : *stmt, databases);
			}
			for (auto &guard : rewriter.guards) {
				// spec 157 / 159: each read bound alone before the statement is optimized - its own texts' databases
				try {
					Parser parser(ParserOptions::Builtin());
					parser.ParseQuery(guard.sql);
					for (auto &read : parser.statements) {
						StatementDatabases(*read, databases);
					}
				} catch (std::exception &) { // NOLINT: a guard that does not parse is refused where it is bound
				}
			}
			for (auto &database : databases) {
				rewriter.NoteDatabase(database);
			}
		}
		if (as_written) {
			try {
				trail->statements.back().origins = rewriter.ResultOrigins(as_written->Cast<SelectStatement>());
			} catch (std::exception &) { // NOLINT: no origin is the answer - but a policy source that failed refuses
				if (TakeDenyReason() == ReasonCode(Reason::SOURCE_ERROR)) {
					NoteDenyReason(Reason::SOURCE_ERROR);
					throw;
				}
			}
		}
		// spec 169: a statement dropped for its record (a principal's CREATE VIEW: its author's resolution is the
		// view's shape) has its reads bound alone before the record runs - a policy name the author's source lost
		// refuses the create rather than giving the shape a binding to the body's own relations
		optional_ptr<SQLStatement> guarded;
		if (!rewriter.drop_statement) {
			guarded = rewriter.replacement ? rewriter.replacement.get() : stmt.get();
		} else if (!rewriter.follow_ups.empty()) {
			guarded = rewriter.follow_ups.front().get();
		}
		if (rewriter.after_options) {
			guarded = rewriter.after_options; // spec 250: it runs by itself
		}
		if (!rewriter.guards.empty() && guarded) {
			// spec 157 / 159: each read by the hash of its text, the keys at the end of the statement's text - every
			// execution of it carries them; the same read is one entry whoever reads it
			auto &written = *guarded;
			vector<string> keys;
			for (auto &guard : rewriter.guards) {
				// a record's guards are its author's resolution with the claims left as markers (the view's shape):
				// bound with each marker a NULL, as the shape's own probes bind it
				auto read = guard;
				if (guarded.get() != stmt.get() && guarded.get() != rewriter.replacement.get() &&
				    guarded.get() != rewriter.after_options.get()) {
					read.sql = BakeTemplateForProbe(guard.sql, ParserOptions::Builtin(), false, {});
				}
				auto key = WriteGuardKey(read);
				if (std::find(keys.begin(), keys.end(), key) == keys.end()) {
					store.write_guards.Note(key, read);
					keys.push_back(key);
				}
			}
			// spec 200: the keys ride in the statement itself - a marker its plan carries to every execution, or, for
			// a record (a view's), an argument the record checks before it writes
			auto joined = StringUtil::Join(keys, ",");
			if (written.type == StatementType::PRAGMA_STATEMENT) {
				written.Cast<PragmaStatement>().info->named_parameters["guards"] =
				    ConstantExpression::FromValue(Value(joined));
			} else if (!AttachGuardMarker(written, joined)) {
				throw BinderException("acl: the policy's reads have no place to be checked in a %s statement",
				                      StatementTypeToString(written.type));
			}
		}
		if (trail) {
			// spec 074: the execution profile matches its note by the text the statement carries
			auto &entry = trail->statements.back();
			if (rewriter.replacement) {
				entry.text_hash = StatementTextHash(rewriter.replacement->query);
			} else if (!rewriter.drop_statement) {
				entry.text_hash = StatementTextHash(stmt->query);
			} else if (guarded && !rewriter.guards.empty()) {
				// spec 169: the record runs the statement's guards - its error is the principal's (spec 155)
				entry.text_hash = StatementTextHash(guarded->query);
			} else {
				entry.executes = false;
			}
		}
		if (rewriter.replacement) {
			rewritten.push_back(std::move(rewriter.replacement));
		} else if (!rewriter.drop_statement) {
			rewritten.push_back(std::move(stmt));
		}
		if (rewriter.drop_statement || !trail) {
			// the record is the statement (a principal's view, a VIRTUAL ONLY registration)
			for (auto &follow_up : rewriter.follow_ups) {
				rewritten.push_back(std::move(follow_up));
			}
		} else {
			// spec 200 stage 3: a DDL's catalog record runs at the statement's end, in C++ - its decision's note
			// carries it there; the statement stays one
			auto &entry = trail->statements.back();
			for (auto &follow_up : rewriter.follow_ups) {
				auto &info = *follow_up->Cast<PragmaStatement>().info;
				RecordCall record;
				record.function = info.name.GetIdentifierName();
				for (auto &parameter : info.parameters) {
					record.args.push_back(parameter->Cast<ConstantExpression>().GetLiteral().ToValue());
				}
				entry.records.push_back(std::move(record));
			}
		}
	}
	if (rewritten.empty() && !statements.empty()) {
		// spec 113: every statement was a no-op (CREATE SCHEMA IF NOT EXISTS on a held schema, CREATE …
		// IF NOT EXISTS on a taken name). A client still gets an answer - a door's protocol (quack) refuses
		// a statement list with nothing to answer - one empty result, executed like any read
		Parser parser(ParserOptions::Builtin());
		parser.ParseQuery("SELECT true AS \"Success\" WHERE false");
		rewritten.push_back(std::move(parser.statements[0]));
	}
	statements = std::move(rewritten);
}

} // namespace acl
} // namespace duckdb
