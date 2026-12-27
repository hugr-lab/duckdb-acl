// spec 239: the thing a policy file's statement speaks of, read from the acl_* call the statement compiles to.

#include "acl_policy_things.hpp"

#include "acl_admin_sql.hpp"
#include "acl_function_categories.hpp"
#include "acl_name_path.hpp"
#include "acl_policy_catalog.hpp"

#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/extension_helper.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/select_statement.hpp"

#include <functional>
#include <unordered_map>

namespace duckdb {
namespace acl {

namespace {

//! The arguments of the call, as constants
class CallArgs {
public:
	explicit CallArgs(FunctionExpression &call_p) : call(call_p) {
	}

	string Text(idx_t index) const {
		auto &arguments = call.GetArguments();
		if (index >= arguments.size() ||
		    arguments[index].GetExpression().GetExpressionClass() != ExpressionClass::CONSTANT) {
			return string();
		}
		auto value = arguments[index].GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue();
		return value.IsNull() ? string() : value.ToString();
	}
	void Set(idx_t index, const string &value) {
		auto &arguments = call.GetArgumentsMutable();
		if (index < arguments.size()) {
			arguments[index] = FunctionArgument(ConstantExpression::FromValue(Value(value)));
		}
	}
	//! `<catalog>.<name>`, the catalog at `index`
	string Object(idx_t index) const {
		return NamePath::JoinKeys(Text(index), Text(index + 1));
	}

private:
	FunctionExpression &call;
};

using Describe = std::function<PolicyThing(CallArgs &)>;

const char *SpaceOf(PolicyStep step) {
	switch (step) {
	case PolicyStep::CATEGORY:
		return "function_category";
	case PolicyStep::GROUP:
		return "resource_group";
	case PolicyStep::ROLE:
		return "role";
	case PolicyStep::EXTENSION:
		return "extension";
	case PolicyStep::SOURCE:
		return "source";
	case PolicyStep::NODE_SETTING:
		return "node_setting";
	case PolicyStep::NODE_SCRIPT:
		return "node_script";
	case PolicyStep::SOURCE_SET:
		return "source_set";
	case PolicyStep::CATALOG:
		return "catalog";
	case PolicyStep::SCHEMA:
		return "schema";
	case PolicyStep::TABLE:
	case PolicyStep::VIEW:
		return "relation";
	case PolicyStep::TABLE_FUNCTION:
		return "table_function";
	case PolicyStep::SCALAR_FUNCTION:
		return "scalar_function";
	case PolicyStep::REFERENCE:
		return "reference";
	case PolicyStep::GRANT_CATALOG:
		return "catalog_grant";
	case PolicyStep::GRANT_SCHEMA:
		return "schema_grant";
	case PolicyStep::GRANT_OBJECT:
		return "object_grant";
	case PolicyStep::LINK:
	case PolicyStep::SCRIPT:
		break; // these say their own (Link, ScriptThing)
	}
	return "";
}

PolicyThing Thing(PolicyStep step, const char *kind, string name, string facet = string(), string role = string()) {
	PolicyThing thing;
	thing.step = step;
	thing.kind = kind;
	thing.name = std::move(name);
	thing.facet = std::move(facet);
	thing.role = std::move(role);
	thing.space = SpaceOf(step);
	// a catalog's names compare folded (spec 116); a role, a group and a category are named exactly
	bool folds = step >= PolicyStep::CATALOG && step <= PolicyStep::GRANT_OBJECT;
	thing.id = folds ? KeyFold(thing.name) : thing.name;
	return thing;
}

//! What a role is bound to: `name` says it in a refusal
PolicyThing Link(const char *space, string id, const string &name, const string &role, string facet = string()) {
	auto thing = Thing(PolicyStep::LINK, role.empty() ? "everyone" : "role", name, std::move(facet), role);
	thing.space = space;
	thing.id = std::move(id);
	return thing;
}

//! hugr-node spec 074: an item of the cluster profile - the whole cluster's, or a resource group's. A file states an
//! item with the verb that writes it (`install`, `set`, `add`) alone
PolicyThing ProfileItem(CallArgs &args, PolicyStep step, const string &name, idx_t scope, const char *verb) {
	if (verb && !StringUtil::CIEquals(args.Text(0), verb)) {
		throw BinderException(
		    "a policy file says what the nodes have, never what changes or goes - write the item with "
		    "CLUSTER INSTALL EXTENSION, ATTACH, SET or ADD SCRIPT, or take it out of the files");
	}
	auto kind = SpaceOf(step);
	auto group = args.Text(scope);
	auto thing = Thing(step, kind, group.empty() ? name : name + " in group " + group);
	thing.id = KeyFold(name) + (group.empty() ? "" : " in group " + group);
	return thing;
}

//! A CREATE whose mode is argument `mode`
Describe Creates(PolicyStep step, const char *kind, idx_t mode) {
	return [step, kind, mode](CallArgs &args) {
		args.Set(mode, "replace");
		return Thing(step, kind, args.Object(0));
	};
}

//! A function's or a relation's part by its object kind: `scalar`, `table` (a table function), `schema`, or a relation
PolicyThing PartOf(CallArgs &args, const string &kind, string facet) {
	auto name = args.Object(0);
	if (kind == "scalar") {
		return Thing(PolicyStep::SCALAR_FUNCTION, "scalar_function", name, std::move(facet));
	}
	if (kind == "table") {
		return Thing(PolicyStep::TABLE_FUNCTION, "table_function", name, std::move(facet));
	}
	if (kind == "schema") {
		return Thing(PolicyStep::SCHEMA, "schema", name, std::move(facet));
	}
	return Thing(PolicyStep::VIEW, "object", name, std::move(facet)); // after both a table's and a view's CREATE
}

const std::unordered_map<string, Describe> &Statements() {
	using S = PolicyStep;
	static const std::unordered_map<string, Describe> STATEMENTS = {
	    {"acl_create_function_category",
	     [](CallArgs &a) {
		     return Thing(S::CATEGORY, "function_category", a.Text(0));
	     }},
	    {"acl_comment_function_category",
	     [](CallArgs &a) {
		     return Thing(S::CATEGORY, "function_category", a.Text(0), "comment");
	     }},
	    {"acl_function_category_add",
	     [](CallArgs &a) {
		     return Thing(S::CATEGORY, "function_category", a.Text(0), "members");
	     }},
	    {"acl_create_resource_group",
	     [](CallArgs &a) {
		     return Thing(S::GROUP, "resource_group", a.Text(0));
	     }},
	    {"acl_alter_resource_group",
	     [](CallArgs &a) {
		     return Thing(S::GROUP, "resource_group", a.Text(0), a.Text(1));
	     }},
	    {"acl_cluster_extension",
	     [](CallArgs &a) {
		     // `postgres` is the item `postgres_scanner`, as its writer keeps it
		     return ProfileItem(a, S::EXTENSION, ExtensionHelper::ApplyExtensionAlias(a.Text(2)), 1, "install");
	     }},
	    {"acl_cluster_attach",
	     [](CallArgs &a) {
		     return ProfileItem(a, S::SOURCE, a.Text(1), 0, nullptr);
	     }},
	    {"acl_cluster_setting",
	     [](CallArgs &a) {
		     return ProfileItem(a, S::NODE_SETTING, a.Text(2), 1, "set");
	     }},
	    {"acl_cluster_script",
	     [](CallArgs &a) {
		     return ProfileItem(a, S::NODE_SCRIPT, a.Text(2), 1, "add");
	     }},
	    {"acl_cluster_sources",
	     [](CallArgs &a) {
		     return ProfileItem(a, S::SOURCE_SET, "sources", 1, "set");
	     }},
	    {"acl_define_role",
	     [](CallArgs &a) {
		     a.Set(2, "replace");
		     return Thing(S::ROLE, "role", a.Text(0));
	     }},
	    {"acl_comment_role",
	     [](CallArgs &a) {
		     return Thing(S::ROLE, "role", a.Text(0), "comment");
	     }},
	    {"acl_alter_role",
	     [](CallArgs &a) {
		     return Thing(S::ROLE, "role", a.Text(0), "claims");
	     }},
	    {"acl_set_session_script",
	     [](CallArgs &a) {
		     return ScriptThing(a.Text(4) == "call", a.Text(0), a.Text(1));
	     }},
	    {"acl_create_catalog",
	     [](CallArgs &a) {
		     a.Set(2, "skip"); // a catalog is not replaced: its objects are its own entries
		     return Thing(S::CATALOG, "catalog", a.Text(0));
	     }},
	    {"acl_alter_catalog",
	     [](CallArgs &a) {
		     return Thing(S::CATALOG, "catalog", a.Text(0), "comment");
	     }},
	    {"acl_add_schema_alias", Creates(S::SCHEMA, "schema", 4)},
	    {"acl_alter_schema_alias",
	     [](CallArgs &a) {
		     return Thing(S::SCHEMA, "schema", a.Object(0), "phys");
	     }},
	    {"acl_add_relation", Creates(S::TABLE, "table", 6)},
	    {"acl_add_view", Creates(S::VIEW, "view", 5)},
	    {"acl_alter_relation",
	     [](CallArgs &a) {
		     return PartOf(a, "relation", a.Text(2));
	     }},
	    {"acl_set_key",
	     [](CallArgs &a) {
		     return PartOf(a, a.Text(2), "key");
	     }},
	    {"acl_comment",
	     [](CallArgs &a) {
		     auto column = a.Text(3);
		     return PartOf(a, a.Text(2), column.empty() ? "comment" : "comment of " + KeyFold(column));
	     }},
	    {"acl_add_table_function", Creates(S::TABLE_FUNCTION, "table_function", 6)},
	    {"acl_add_table_function_alias", Creates(S::TABLE_FUNCTION, "table_function", 6)},
	    {"acl_add_scalar", Creates(S::SCALAR_FUNCTION, "scalar_function", 6)},
	    {"acl_add_scalar_alias", Creates(S::SCALAR_FUNCTION, "scalar_function", 6)},
	    {"acl_alter_function",
	     [](CallArgs &a) {
		     return PartOf(a, a.Text(2), "body");
	     }},
	    {"acl_add_reference", Creates(S::REFERENCE, "reference", 12)},
	    {"acl_alter_reference",
	     [](CallArgs &a) {
		     return Thing(S::REFERENCE, "reference", a.Object(0), a.Text(2));
	     }},
	    {"acl_grant_catalog",
	     [](CallArgs &a) {
		     return Thing(S::GRANT_CATALOG, "grant", a.Text(1), string(), a.Text(0));
	     }},
	    {"acl_alter_grant",
	     [](CallArgs &a) {
		     return Thing(S::GRANT_CATALOG, "grant", a.Text(1), a.Text(2), a.Text(0));
	     }},
	    {"acl_grant_schema",
	     [](CallArgs &a) {
		     return Thing(S::GRANT_SCHEMA, "grant", a.Object(1), string(), a.Text(0));
	     }},
	    {"acl_grant_object",
	     [](CallArgs &a) {
		     return Thing(S::GRANT_OBJECT, "grant", a.Object(1), string(), a.Text(0));
	     }},
	    {"acl_grant_resource_group",
	     [](CallArgs &a) {
		     return Link("group_grant", a.Text(1), "resource group " + a.Text(1), a.Text(0));
	     }},
	    {"acl_grant_function_category",
	     [](CallArgs &a) {
		     return Link("category_grant", a.Text(1), "function category " + a.Text(1), a.Text(0));
	     }},
	    {"acl_grant_function",
	     [](CallArgs &a) {
		     auto key = FunctionKeyOf(a.Text(1), "a policy file");
		     return Link("function_grant", key.ToString() + " " + FunctionKindName(key.kind), "function " + a.Text(1),
		                 a.Text(0));
	     }},
	    {"acl_grant_source",
	     [](CallArgs &a) {
		     return Link("source_grant", KeyFold(a.Text(1)), "source " + a.Text(1), a.Text(0));
	     }},
	    {"acl_set_act_for",
	     [](CallArgs &a) {
		     return Link("act_for", string(), "act for", a.Text(0));
	     }},
	    {"acl_set_doors",
	     [](CallArgs &a) {
		     return Link("doors", string(), "doors", a.Text(0));
	     }},
	    {"acl_map_role",
	     [](CallArgs &a) {
		     auto source = StringUtil::Lower(a.Text(2));
		     auto scope = StringUtil::Lower(a.Text(0));
		     return Link("mapping",
		                 source + " " + acl_detail::Lit(a.Text(3)) + " from " + scope + " " + KeyFold(a.Text(1)),
		                 "mapping of " + StringUtil::Upper(a.Text(2)) + " '" + a.Text(3) + "' FROM " +
		                     StringUtil::Upper(a.Text(0)) + " " + a.Text(1),
		                 a.Text(4));
	     }},
	};
	return STATEMENTS;
}

//! The call a management statement compiles to (MakeAdminCall), or nullptr (a table call)
optional_ptr<FunctionExpression> CallOf(SQLStatement &statement) {
	if (statement.type != StatementType::SELECT_STATEMENT) {
		return nullptr;
	}
	auto &node = *statement.Cast<SelectStatement>().node;
	if (node.type != QueryNodeType::SELECT_NODE) {
		return nullptr;
	}
	auto &list = node.Cast<SelectNode>().select_list;
	if (list.size() != 1 || list[0]->GetExpressionClass() != ExpressionClass::FUNCTION) {
		return nullptr;
	}
	return list[0]->Cast<FunctionExpression>();
}

} // namespace

PolicyThing NamedThing(PolicyStep step, const string &name, const string &role) {
	const string group = "resource group ";
	if (step != PolicyStep::LINK) {
		return Thing(step, "", name, string(), role);
	}
	if (name == "doors") {
		return Link("doors", string(), name, role);
	}
	return StringUtil::StartsWith(name, group) ? Link("group_grant", name.substr(group.size()), name, role)
	                                           : Link("act_for", string(), name, role);
}

PolicyThing ScriptThing(bool call, const string &group, const string &role) {
	auto kind = call ? "user_context_script" : "session_script";
	auto thing = Thing(PolicyStep::SCRIPT, kind, group, string(), role);
	thing.space = kind;
	return thing;
}

PolicyThing DescribeFileStatement(SQLStatement &statement) {
	auto call = CallOf(statement);
	auto function = call ? StringUtil::Lower(call->FunctionName().GetIdentifierName()) : string();
	auto known = Statements().find(function);
	if (known != Statements().end()) {
		CallArgs args(*call);
		return known->second(args);
	}
	for (auto removes : {"acl_drop_", "acl_revoke_", "acl_function_category_remove", "acl_cluster_detach"}) {
		if (StringUtil::StartsWith(function, removes)) {
			throw BinderException(
			    "a policy file says what there is, never what goes - take the thing out of the files");
		}
	}
	if (function == "acl_expand_schema") {
		throw BinderException("an expansion of a schema is a moment's copy of its source, not a file's: write the live "
		                      "schema (AS <schema>), or its tables");
	}
	throw BinderException("a policy file holds roles, objects, grants and the cluster's profile - administration, "
	                      "users, identity and what one node does are not a file's");
}

string StatedComment(SQLStatement &statement) {
	static const std::unordered_map<string, idx_t> COMMENTS = {{"acl_create_function_category", 1},
	                                                           {"acl_create_resource_group", 2},
	                                                           {"acl_create_catalog", 1},
	                                                           {"acl_add_schema_alias", 3},
	                                                           {"acl_add_relation", 5},
	                                                           {"acl_add_view", 4},
	                                                           {"acl_add_table_function", 5},
	                                                           {"acl_add_table_function_alias", 5},
	                                                           {"acl_add_scalar", 5},
	                                                           {"acl_add_scalar_alias", 5},
	                                                           {"acl_add_reference", 11}};
	auto call = CallOf(statement);
	auto at = call ? COMMENTS.find(StringUtil::Lower(call->FunctionName().GetIdentifierName())) : COMMENTS.end();
	return at == COMMENTS.end() ? string() : CallArgs(*call).Text(at->second);
}

} // namespace acl
} // namespace duckdb
