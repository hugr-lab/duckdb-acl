// spec 239: the sets of files a policy is kept in - what a set may hold, its writers, and what the policy's rows say of
// each thing.

#include "acl_policy_sets.hpp"

#include "acl_name_path.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_policy_things.hpp"
#include "acl_result_rows.hpp"

#include "duckdb/common/string_util.hpp"
#include "yyjson.hpp"

#include <algorithm>

namespace duckdb {
namespace acl {

using acl_detail::CatalogBackend;
using acl_detail::Ident;
using acl_detail::Lit;
using ReadFn = std::function<unique_ptr<QueryResult>(const string &)>;
using namespace duckdb_yyjson; // NOLINT

namespace {

void RequireCatalog(const unique_ptr<CatalogBackend> &catalog, const char *what) {
	if (!catalog || catalog->FunctionMode()) {
		throw BinderException("%s: policy sets need a policy catalog - run acl_use_db() first", what);
	}
}

vector<string> ReadTexts(const string &json) {
	vector<string> out;
	if (json.empty()) {
		return out;
	}
	auto doc = yyjson_read(json.c_str(), json.size(), 0);
	auto root = doc ? yyjson_doc_get_root(doc) : nullptr;
	bool good = root && yyjson_is_arr(root);
	if (good) {
		yyjson_arr_iter iter;
		yyjson_arr_iter_init(root, &iter);
		while (auto item = yyjson_arr_iter_next(&iter)) {
			good = good && yyjson_is_str(item);
			if (good) {
				out.emplace_back(yyjson_get_str(item), yyjson_get_len(item));
			}
		}
	}
	yyjson_doc_free(doc);
	if (!good) {
		throw InvalidInputException("acl admin: %s is not a JSON list of texts", json);
	}
	return out;
}

//! `all` is these; `scripts` run as the node, so it is named
const char *const PARTS[] = {"resource_groups", "functions", "roles", "objects", "grants"};
const char *const SCRIPTS = "scripts";
//! ... and what every node runs at its start is the cluster's (hugr-node spec 074)
const char *const BOOTSTRAP = "bootstrap";

//! The part of the policy a thing is of
const char *PartOf(const string &space, const string &role) {
	if (space == "resource_group") {
		return "resource_groups";
	}
	if (space == "function_category") {
		return "functions";
	}
	if (space == "session_script" || space == "user_context_script") {
		return SCRIPTS;
	}
	if (IsProfileSpace(space)) {
		return BOOTSTRAP;
	}
	if (space == "category_grant" || space == "function_grant") {
		return role.empty() ? "functions" : "roles"; // what every role may call, or a role's own
	}
	if (space == "catalog_grant" || space == "schema_grant" || space == "object_grant") {
		return "grants";
	}
	if (space == "role" || space == "group_grant" || space == "source_grant" || space == "act_for" ||
	    space == "doors" || space == "mapping") {
		return "roles";
	}
	return "objects";
}

bool Lies(const string &id, const string &place) {
	return id == place || StringUtil::StartsWith(id, place + ".");
}

} // namespace

bool IsProfileSpace(const string &space) {
	return space == "extension" || space == "source" || space == "node_setting" || space == "node_script" ||
	       space == "source_set";
}

std::set<string> ReadSetParts(const string &json) {
	std::set<string> parts;
	for (auto &part : ReadTexts(json)) {
		if (part == "all") {
			parts.insert(std::begin(PARTS), std::end(PARTS));
		} else if (part == SCRIPTS || part == BOOTSTRAP ||
		           std::find_if(std::begin(PARTS), std::end(PARTS), [&](const char *known) { return part == known; }) !=
		               std::end(PARTS)) {
			parts.insert(part);
		} else {
			throw InvalidInputException(
			    "acl admin: a policy set contains resource_groups, functions, roles, scripts, bootstrap, "
			    "objects, grants or all, not \"%s\"",
			    part);
		}
	}
	if (parts.empty()) {
		throw InvalidInputException("acl admin: CONTAINS (...) names what the set's files may hold");
	}
	return parts;
}

vector<string> ReadSetPlaces(const string &json) {
	vector<string> places;
	for (auto &place : ReadTexts(json)) {
		places.push_back(KeyFold(place));
	}
	return places;
}

bool PolicySet::Holds(const string &space, const string &id, const string &role, string &why) const {
	string part = PartOf(space, role);
	if (!parts.count(part)) {
		why = "the set does not contain " + part;
		return false;
	}
	if (within.empty() || (part != "objects" && part != "grants")) {
		return true;
	}
	for (auto &place : within) {
		if (Lies(id, place)) {
			return true;
		}
	}
	why = "the set lies in " + StringUtil::Join(within, ", ") + " alone";
	return false;
}

//===--------------------------------------------------------------------===//
// Facts
//===--------------------------------------------------------------------===//

namespace {

//! How one table's rows speak of things
struct FactTable {
	const char *table;
	string space; // SQL, as the rest
	string id;
	string vcat;
	string vname;
	string role;
	//! what the row says beside its columns: '' - it is the thing itself
	string label;
	//! the columns that name the thing or the label, or are ours: no fact of their own
	std::set<string> named;
	//! ... and those a probe of the source fills in
	std::set<string> probed;
	string where;
	string pieces;
	//! the column that is the value of `label` itself (a claim's value)
	string valued = string();
};

//! Capabilities are kept as they were written, and one set of them is written in many ways: the order, the spaces, a
//! `false` that says nothing. As a fact they are one text
string SameCaps(const string &caps) {
	return "CASE WHEN trim(" + caps +
	       ") LIKE '{%' THEN '{' || array_to_string(list_transform(list_sort(list_distinct("
	       "regexp_extract_all(" +
	       KeyFoldSql(caps) +
	       ", '\"([a-z0-9_]+)\"\\s*:\\s*true', 1))), lambda c: '\"' || c || '\": "
	       "true'), ', ') || '}' ELSE " +
	       caps + " END";
}

string Quoted(const string &column) {
	return "'''' || replace(" + column + ", '''', '''''') || ''''";
}

const vector<FactTable> &FactTables() {
	static const vector<FactTable> TABLES = [] {
		const string OBJECT = KeyFoldSql("\"vcat\" || '.' || \"vname\"");
		const string CATALOG = KeyFoldSql("\"vcat\"");
		const std::set<string> OWN {"vcat", "vname", "created_by", "created_roles", "origin", "rls_checked"};
		auto with = [&](std::set<string> more) {
			more.insert(OWN.begin(), OWN.end());
			return more;
		};
		const string KIND = "CASE \"kind\" WHEN 'relation' THEN 'relation' WHEN 'table' THEN 'table_function' ELSE "
		                    "'scalar_function' END";
		const string AT = "lpad(CAST(\"pos\" + 1 AS VARCHAR), 4, '0')";
		const string FUNCTION = "\"database\" || '.' || \"schema\" || '.' || \"name\" || ' ' || \"kind\"";
		vector<FactTable> tables {
		    {"catalogs", "'catalog'", CATALOG, "\"vcat\"", "''", "''", "''", OWN, {}, "", ""},
		    {"schemas",
		     "'schema'",
		     KeyFoldSql("\"vcat\" || '.' || \"path\""),
		     "\"vcat\"",
		     "\"path\"",
		     "''",
		     "''",
		     with({"path"}),
		     {},
		     "",
		     ""},
		    {"relations", "'relation'", OBJECT, "\"vcat\"", "\"vname\"", "''", "''", OWN, {"enum_types"}, "", ""},
		    {"relation_columns",
		     "'relation'",
		     OBJECT,
		     "\"vcat\"",
		     "\"vname\"",
		     "''",
		     "'column ' || " + AT + " || ' ' || \"name\"",
		     with({"pos", "name"}),
		     {},
		     "",
		     "",
		     "expr"},
		    {"relation_write_values",
		     "'relation'",
		     OBJECT,
		     "\"vcat\"",
		     "\"vname\"",
		     "''",
		     "'on ' || \"verb\" || ' ' || " + AT + " || ' ' || \"column\"",
		     with({"pos", "verb", "column"}),
		     {},
		     "",
		     "",
		     "expr"},
		    {"column_comments",
		     "'relation'",
		     OBJECT,
		     "\"vcat\"",
		     "\"vname\"",
		     "''",
		     "'column ' || \"column_name\"",
		     with({"column_name"}),
		     {},
		     "",
		     "",
		     "comment"},
		    {"object_columns",
		     KIND,
		     OBJECT,
		     "\"vcat\"",
		     "\"vname\"",
		     "''",
		     "'result ' || " + AT + " || ' ' || \"name\"",
		     with({"kind", "pos", "name", "derived"}),
		     {"type", "nullable"},
		     "",
		     "",
		     "type"},
		    {"keys",
		     KIND,
		     OBJECT,
		     "\"vcat\"",
		     "\"vname\"",
		     "''",
		     "'primary key ' || " + AT + " || ' ' || \"column\"",
		     with({"kind", "pos", "column"}),
		     {},
		     "",
		     ""},
		    {"functions", KIND, OBJECT, "\"vcat\"", "\"vname\"", "''", "''", with({"kind"}), {}, "", ""},
		    {"references",
		     "'reference'",
		     KeyFoldSql("\"vcat\" || '.' || \"name\""),
		     "\"vcat\"",
		     "\"name\"",
		     "''",
		     "''",
		     with({"name"}),
		     {},
		     "",
		     ""},
		    {"reference_columns",
		     "'reference'",
		     KeyFoldSql("\"vcat\" || '.' || \"name\""),
		     "\"vcat\"",
		     "\"name\"",
		     "''",
		     "'on ' || " + AT + " || ' ' || \"side\"",
		     with({"name", "pos", "side"}),
		     {},
		     "",
		     "",
		     "column"},
		    {"roles",
		     "'role'",
		     "\"role\"",
		     "''",
		     "\"role\"",
		     "''",
		     "''",
		     {"role", "session_script", "session_on_error", "call_script", "call_on_error"},
		     {},
		     "",
		     ""},
		    {"role_claims",
		     "'role'",
		     "\"role\"",
		     "''",
		     "\"role\"",
		     "''",
		     "'claim ' || \"claim\"",
		     {"role", "claim"},
		     {},
		     "",
		     "",
		     "value"},
		    {"role_catalogs",
		     "'catalog_grant'",
		     CATALOG,
		     "\"vcat\"",
		     "''",
		     "\"role\"",
		     "''",
		     with({"role"}),
		     {},
		     "",
		     ""},
		    {"role_schemas",
		     "'schema_grant'",
		     KeyFoldSql("\"vcat\" || '.' || \"schema_path\""),
		     "\"vcat\"",
		     "\"schema_path\"",
		     "\"role\"",
		     "''",
		     with({"role", "schema_path", "inherited"}),
		     {},
		     "NOT coalesce(\"inherited\", false)", // a row a parent schema's grant spread is that grant's
		     ""},
		    {"role_object_caps",
		     "'object_grant'",
		     OBJECT,
		     "\"vcat\"",
		     "\"vname\"",
		     "\"role\"",
		     "''",
		     with({"role"}),
		     {},
		     "",
		     ""},
		    {"function_categories",
		     "'function_category'",
		     "\"category\"",
		     "''",
		     "\"category\"",
		     "''",
		     "''",
		     {"category", "builtin"},
		     {},
		     "",
		     ""},
		    {"function_category_members",
		     "'function_category'",
		     "\"category\"",
		     "''",
		     "\"category\"",
		     "''",
		     "'member ' || " + FUNCTION,
		     {"category", "database", "schema", "name", "kind"},
		     {},
		     "",
		     ""},
		    {"function_grants",
		     "CASE \"category\" WHEN '' THEN 'function_grant' ELSE 'category_grant' END",
		     "CASE \"category\" WHEN '' THEN " + FUNCTION + " ELSE \"category\" END",
		     "''",
		     "CASE \"category\" WHEN '' THEN " + FUNCTION + " ELSE \"category\" END",
		     "\"role\"",
		     "''",
		     {"role", "category", "database", "schema", "name", "kind"},
		     {},
		     "",
		     "concat_ws(chr(31), \"database\", \"schema\", \"name\", \"kind\")"},
		    {"resource_groups",
		     "'resource_group'",
		     "\"group\"",
		     "''",
		     "\"group\"",
		     "''",
		     "''",
		     {"group", "session_script", "session_on_error", "call_script", "call_on_error"},
		     {},
		     "",
		     ""},
		    {"role_resource_groups",
		     "'group_grant'",
		     "\"group\"",
		     "''",
		     "\"group\"",
		     "\"role\"",
		     "''",
		     {"role", "group", "session_script", "session_on_error", "call_script", "call_on_error"},
		     {},
		     "",
		     ""},
		    {"role_act_for",
		     "'act_for'",
		     "''",
		     "''",
		     "''",
		     "\"role\"",
		     "'role ' || \"target\"",
		     {"role", "target"},
		     {},
		     "",
		     ""},
		    {"role_doors", // spec 251
		     "'doors'",
		     "''",
		     "''",
		     "''",
		     "\"role\"",
		     "CASE \"door\" WHEN '' THEN 'no door' ELSE 'door ' || \"door\" END",
		     {"role", "door"},
		     {},
		     "",
		     ""},
		    {"platform_grants",
		     "'source_grant'",
		     KeyFoldSql("\"object\""),
		     "''",
		     "\"object\"",
		     "\"role\"",
		     "''",
		     {"role", "object", "kind"},
		     {},
		     "\"kind\" = 'source'",
		     ""},
		    {"role_mappings",
		     "'mapping'",
		     "\"source\" || ' ' || " + Quoted("\"external_value\"") + " || ' from ' || \"scope_kind\" || ' ' || " +
		         KeyFoldSql("\"scope_name\""),
		     "''",
		     "\"source\" || ' ' || " + Quoted("\"external_value\"") +
		         " || ' from ' || \"scope_kind\" || ' ' || \"scope_name\"",
		     "\"role\"",
		     "''",
		     {"role", "source", "external_value", "scope_kind", "scope_name"},
		     {},
		     "",
		     "concat_ws(chr(31), \"source\", \"external_value\", \"scope_kind\", \"scope_name\")"},
		};
		// hugr-node spec 074: the cluster profile's items; `pieces` is the statement that takes one away
		const string GROUP = "CASE \"scope\" WHEN '' THEN '' ELSE ' in group ' || \"scope\" END";
		const string IN_GROUP = "CASE \"scope\" WHEN '' THEN '' ELSE ' IN GROUP \"' || replace(\"scope\", '\"', "
		                        "'\"\"') || '\"' END";
		const string NAMED = "'\"' || replace(\"name\", '\"', '\"\"') || '\"'";
		tables.push_back({"cluster_items",
		                  "CASE \"kind\" WHEN 'setting' THEN 'node_setting' WHEN 'script' THEN 'node_script' WHEN "
		                  "'sources' THEN 'source_set' ELSE \"kind\" END",
		                  KeyFoldSql("\"name\"") + " || " + GROUP,
		                  "''",
		                  "\"name\" || " + GROUP,
		                  "''",
		                  "''",
		                  {"scope", "kind", "name", "class", "version", "pos"},
		                  {},
		                  "",
		                  "CASE \"kind\" WHEN 'setting' THEN 'CLUSTER RESET ' || \"name\" WHEN 'script' THEN 'CLUSTER "
		                  "DROP SCRIPT ' || " +
		                      NAMED +
		                      " WHEN 'sources' THEN 'CLUSTER RESET SOURCES' WHEN 'source' THEN 'CLUSTER DETACH ' || " +
		                      NAMED + " ELSE 'CLUSTER REMOVE EXTENSION ' || " + NAMED + " END || " + IN_GROUP});
		tables.push_back({"cluster_deps",
		                  "'source'",
		                  KeyFoldSql("\"name\"") + " || " + GROUP,
		                  "''",
		                  "\"name\" || " + GROUP,
		                  "''",
		                  "'depends on ' || \"depends_on\"",
		                  {"scope", "name", "depends_on"},
		                  {},
		                  "",
		                  "'CLUSTER DETACH ' || " + NAMED + " || " + IN_GROUP});
		// spec 239 stage 2: a script is a thing apart from what it is of
		for (auto owner : {"roles", "resource_groups", "role_resource_groups"}) {
			for (bool call : {false, true}) {
				bool of_group = owner != string("roles"), of_role = owner != string("resource_groups");
				string script = call ? "call_script" : "session_script";
				std::set<string> named {"role",           "group",       "comment",      "window_start",
				                        "window_max",     "batch_bytes", "max_sessions", "max_result_rows",
				                        "queue_priority", "is_default"};
				named.insert(call ? "session_script" : "call_script");
				named.insert(call ? "session_on_error" : "call_on_error");
				string group = of_group ? "\"group\"" : "''";
				tables.push_back({owner,
				                  call ? "'user_context_script'" : "'session_script'",
				                  group,
				                  "''",
				                  group,
				                  of_role ? "\"role\"" : "''",
				                  "''",
				                  named,
				                  {},
				                  "\"" + script + "\" IS NOT NULL",
				                  ""});
			}
		}
		return tables;
	}();
	return TABLES;
}

} // namespace

string PolicyFactsSql(const std::function<vector<string>(const string &)> &columns,
                      const std::function<string(const string &)> &at) {
	vector<string> selects;
	for (auto &table : FactTables()) {
		auto from = " FROM " + at(table.table) + (table.where.empty() ? "" : " WHERE " + table.where);
		auto thing = "SELECT " + table.space + " AS \"space\", " + table.id + " AS \"id\", " + table.vcat +
		             " AS \"vcat\", " + table.vname + " AS \"vname\", " + table.role + " AS \"role\", " +
		             (table.pieces.empty() ? "''" : table.pieces) + " AS \"pieces\", ";
		// the row is there, whatever its columns say
		auto said = table.valued.empty() ? string("''") : "coalesce(CAST(" + Ident(table.valued) + " AS VARCHAR), '')";
		selects.push_back(thing + table.label + " AS \"label\", " + said + " AS \"value\", 0 AS \"ord\", " +
		                  (table.probed.count(table.valued) ? "true" : "false") + " AS \"probed\"" + from);
		idx_t ord = 0;
		for (auto &column : columns(table.table)) {
			ord++;
			if (table.named.count(column) || column == table.valued) {
				continue;
			}
			auto value = "CAST(" + Ident(column) + " AS VARCHAR)";
			if (column == "caps") {
				value = SameCaps(value);
			}
			auto label = table.label == "''" ? Lit(column) : table.label + " || ' " + column + "'";
			selects.push_back(thing + label + ", " + value + ", " + std::to_string(ord) + ", " +
			                  (table.probed.count(column) ? "true" : "false") + from +
			                  (table.where.empty() ? " WHERE " : " AND ") + "nullif(" + value + ", '') IS NOT NULL");
		}
	}
	return "SELECT \"space\" || chr(31) || \"id\" || chr(31) || \"role\" AS \"key\", * FROM (" +
	       StringUtil::Join(selects, " UNION ALL ") + ")";
}

//===--------------------------------------------------------------------===//
// Removals
//===--------------------------------------------------------------------===//

namespace {

//! Every kind, a thing before what needs it
const char *const SPACES[] = {
    "function_category", "resource_group",     "role",          "extension",    "source",       "node_setting",
    "node_script",       "source_set",         "catalog",       "schema",       "relation",     "table_function",
    "scalar_function",   "reference",          "catalog_grant", "schema_grant", "object_grant", "group_grant",
    "category_grant",    "function_grant",     "source_grant",  "act_for",      "doors",        "mapping",
    "session_script",    "user_context_script"};

} // namespace

idx_t SpaceOrder(const string &space) {
	idx_t order = 0;
	for (auto known : SPACES) {
		if (space == known) {
			break;
		}
		order++;
	}
	return order;
}

string RemovalOf(const HeldThing &thing) {
	auto name = [&](const string &key) {
		return NamePath::FromKey(key, "a name").ToSql();
	};
	auto object = [&]() {
		return name(NamePath::JoinKeys(thing.vcat, thing.vname));
	};
	auto from = " FROM " + (thing.role.empty() ? string("ALL ROLES") : "ROLE " + Ident(thing.role));
	auto &space = thing.space;
	if (IsProfileSpace(space)) {
		return thing.pieces;
	}
	if (space == "function_category") {
		return "DROP FUNCTION CATEGORY " + Ident(thing.vname);
	}
	if (space == "resource_group") {
		return "DROP RESOURCE GROUP " + Ident(thing.vname);
	}
	if (space == "role") {
		return "DROP ROLE " + Ident(thing.vname);
	}
	if (space == "catalog") {
		return "DROP VIRTUAL CATALOG " + name(thing.vcat) + " CASCADE";
	}
	if (space == "schema") {
		return "DROP VIRTUAL SCHEMA " + object() + " CASCADE";
	}
	if (space == "relation") {
		return "DROP RELATION " + object();
	}
	if (space == "table_function") {
		return "DROP VIRTUAL TABLE FUNCTION " + object();
	}
	if (space == "scalar_function") {
		return "DROP VIRTUAL SCALAR " + object();
	}
	if (space == "reference") {
		return "DROP VIRTUAL REFERENCE " + object();
	}
	if (space == "catalog_grant") {
		return "REVOKE CATALOG " + name(thing.vcat) + from;
	}
	if (space == "schema_grant") {
		return "REVOKE SCHEMA " + object() + from;
	}
	if (space == "object_grant") {
		return "REVOKE OBJECT " + object() + from;
	}
	if (space == "group_grant") {
		return "REVOKE RESOURCE GROUP " + Ident(thing.vname) + from;
	}
	if (space == "category_grant") {
		return "REVOKE FUNCTION CATEGORY " + Ident(thing.vname) + from;
	}
	if (space == "source_grant") {
		return "REVOKE SOURCE " + name(thing.vname) + from;
	}
	if (space == "act_for") {
		return "ALTER ROLE " + Ident(thing.role) + " DROP ACT FOR";
	}
	if (space == "doors") {
		return "ALTER ROLE " + Ident(thing.role) + " DROP DOORS";
	}
	if (space == "session_script" || space == "user_context_script") {
		return "ALTER " +
		       (thing.vname.empty() ? "ROLE " + Ident(thing.role)
		                            : "RESOURCE GROUP " + Ident(thing.vname) +
		                                  (thing.role.empty() ? string() : " FOR ROLE " + Ident(thing.role))) +
		       (space == "session_script" ? " DROP SESSION SCRIPT" : " DROP USER CONTEXT SCRIPT");
	}
	auto pieces = StringUtil::Split(thing.pieces, '\x1f');
	if (space == "function_grant" && pieces.size() == 4) {
		return "REVOKE FUNCTION " + Ident(pieces[0]) + "." + Ident(pieces[1]) + "." + Ident(pieces[2]) +
		       (pieces[3] == "table" ? " TABLE" : " SCALAR") + from;
	}
	if (space == "mapping" && pieces.size() == 4) {
		return "DROP MAP " + StringUtil::Upper(pieces[0]) + " " + Lit(pieces[1]) + " FROM " +
		       StringUtil::Upper(pieces[2]) + " " + Ident(pieces[3]) + " TO ROLE " + Ident(thing.role);
	}
	throw InternalException("acl: a policy set holds a \"%s\"", space);
}

//===--------------------------------------------------------------------===//
// The sets' writers
//===--------------------------------------------------------------------===//

string SetNamedSql(const string &name) {
	return KeyFoldSql("\"set\"") + " = " + KeyFoldSql(Lit(name));
}

namespace {

//! What a set is and wrote shapes no right: a kind no cache asks for, without a name - the nodes adopt the version and
//! drop nothing
vector<CatalogBackend::PolicyChange> SetChanges() {
	return {{string(), string(), "set"}};
}

bool SetStands(CatalogBackend &catalog, const ReadFn &read, const string &name) {
	return read("SELECT 1 FROM " + catalog.Tbl("policy_sets") + " WHERE " + SetNamedSql(name))->RowCount() > 0;
}

void RequireSet(CatalogBackend &catalog, const ReadFn &read, const string &name) {
	if (!SetStands(catalog, read, name)) {
		throw BinderException("acl admin: policy set \"%s\" does not exist", name);
	}
}

string PlacesOrNull(const string &json) {
	return ReadTexts(json).empty() ? string("NULL") : Lit(json);
}

} // namespace

void PolicyStore::CatalogCreatePolicySet(const string &name, const string &parts, const string &within,
                                         const string &comment, bool if_not_exists) {
	RequireCatalog(catalog, "acl_create_policy_set");
	ReadSetParts(parts);
	auto changes = SetChanges();
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		if (SetStands(*catalog, read, name)) {
			if (if_not_exists) {
				return;
			}
			throw BinderException("acl admin: policy set \"%s\" already exists - ALTER POLICY SET changes it", name);
		}
		statements.push_back("INSERT INTO " + catalog->Tbl("policy_sets") +
		                     " (\"set\", \"parts\", \"within\", \"comment\") VALUES (" + Lit(name) + ", " + Lit(parts) +
		                     ", " + PlacesOrNull(within) + ", " + (comment.empty() ? "NULL" : Lit(comment)) + ")");
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogAlterPolicySet(const string &name, const string &property, const string &value,
                                        const string &within) {
	RequireCatalog(catalog, "acl_alter_policy_set");
	string set;
	if (property == "contains") {
		ReadSetParts(value);
		set = "\"parts\" = " + Lit(value) + ", \"within\" = " + PlacesOrNull(within);
	} else if (property == "repository" || property == "comment") {
		set = Ident(property) + " = " + (value.empty() ? "NULL" : Lit(value));
	} else {
		throw BinderException("acl_alter_policy_set: the property is contains, repository or comment, not \"%s\"",
		                      property);
	}
	auto changes = SetChanges();
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		RequireSet(*catalog, read, name);
		statements.push_back("UPDATE " + catalog->Tbl("policy_sets") + " SET " + set + " WHERE " + SetNamedSql(name));
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogDropPolicySet(const string &name, bool if_exists) {
	RequireCatalog(catalog, "acl_drop_policy_set");
	auto changes = SetChanges();
	auto write = [&](const ReadFn &read, vector<string> &statements) {
		if (if_exists && !SetStands(*catalog, read, name)) {
			return;
		}
		RequireSet(*catalog, read, name);
		// what it wrote stays, nobody's
		statements.push_back("DELETE FROM " + catalog->Tbl("policy_set_items") + " WHERE " + SetNamedSql(name));
		statements.push_back("DELETE FROM " + catalog->Tbl("policy_sets") + " WHERE " + SetNamedSql(name));
		// the rights to it go too: a set made later under the name is another one
		auto rights = " FROM " + catalog->Tbl("platform_grants") + " WHERE \"object\" = " + Lit(KeyFold(name)) +
		              " AND \"kind\" IN (" + Lit(PLAN_SET_KIND) + ", " + Lit(SYNC_SET_KIND) + ")";
		auto held = read("SELECT DISTINCT \"role\"" + rights);
		ResultRows roles(*held);
		for (idx_t row = 0; row < roles.Count(); row++) {
			changes.push_back({string(), roles.GetValue(0, row).ToString(), "role"});
		}
		statements.push_back("DELETE" + rights);
	};
	catalog->WriteWithReads(write, nullptr, &changes);
}

void PolicyStore::CatalogPolicySetRight(const string &role, const string &right, const string &name, bool remove) {
	RequireCatalog(catalog, remove ? "acl_revoke_policy_set" : "acl_grant_policy_set");
	if (right != "plan" && right != "sync") {
		throw BinderException("acl admin: the right to a policy set is PLAN or SYNC, not \"%s\"", right);
	}
	ReadFn read = [&](const string &sql) {
		return catalog->Query(sql);
	};
	if (!remove) {
		RequireSet(*catalog, read, name);
	}
	CatalogWritePlatformGrant(role, right == "sync" ? SYNC_SET_KIND : PLAN_SET_KIND, KeyFold(name), true, remove);
}

} // namespace acl
} // namespace duckdb
