//===----------------------------------------------------------------------===//
// acl_platform.cpp — the `platform` catalog (spec 117)
//
// The registry of its views and functions, the one authorizer of administration, the compilation of
// a top-level `platform.<op>(…)` call into the acl_* call it is, the SQL of each view (rows scoped to
// the caller), its share of the principal's listings, and the node-state table functions and typed
// conversions the views read through.
//===----------------------------------------------------------------------===//

#include "acl_platform.hpp"

#include "acl_connection.hpp"
#include "acl_door_common.hpp"
#include "acl_name_path.hpp"
#include "acl_node_load.hpp"
#include "acl_body_walk.hpp"
#include "acl_probe.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_rewriter.hpp"
#include "acl_session_scripts.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/expression/cast_expression.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/expression/function_expression.hpp"
#include "duckdb/parser/expression/parameter_expression.hpp"
#include "duckdb/parser/expression/star_expression.hpp"
#include "duckdb/parser/expression/type_expression.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/call_statement.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/emptytableref.hpp"
#include "duckdb/parser/tableref/table_function_ref.hpp"
#include "yyjson.hpp"
#include "duckdb/parser/expression/window_expression.hpp"
#include "duckdb/parser/expression/subquery_expression.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/parser/tableref/at_clause.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/parser/tableref/joinref.hpp"
#include "duckdb/parser/tableref/pivotref.hpp"
#include "duckdb/common/error_data.hpp"
#include "acl_identity.hpp"
#include "acl_statement_depth.hpp"

#include <cstdlib>
#include <set>
#include <unordered_map>

namespace duckdb {
namespace acl {

using acl_detail::Lit;

bool IsPlatformCatalog(const string &name) {
	auto trimmed = name;
	StringUtil::Trim(trimmed);
	if (trimmed.empty()) {
		return false;
	}
	if (StringUtil::CIEquals(trimmed, PLATFORM_CATALOG)) {
		return true;
	}
	// a key that quotes its one part (`"platform"`, `"platform "`) names the same catalog - whitespace around
	// the name is no other name (spec 117 review D4)
	NamePath path;
	string error;
	if (!NamePath::TryFromKey(trimmed, path, error) || path.Size() != 1) {
		return false;
	}
	auto part = path.Parts()[0];
	StringUtil::Trim(part);
	return StringUtil::CIEquals(part, PLATFORM_CATALOG);
}

namespace {

//===--------------------------------------------------------------------===//
// The registry
//===--------------------------------------------------------------------===//

// the column types the views carry, by short name
constexpr const char *V = "VARCHAR";
constexpr const char *B = "BOOLEAN";
constexpr const char *I = "BIGINT";
constexpr const char *TS = "TIMESTAMP";
constexpr const char *TSZ = "TIMESTAMPTZ";
constexpr const char *LV = "VARCHAR[]";
constexpr const char *CAPS = "CAPS";
constexpr const char *MAPV = "MAP";
constexpr const char *MAPI = "MAPI";
constexpr const char *CONDITIONS = "CONDITIONS";
constexpr const char *ATTRIBUTES = "ATTRIBUTES";
constexpr const char *GROUPS = "GROUPS";
//! an audit event's objects (spec 069): name + the capability judged
constexpr const char *OBJECTS = "OBJECTS";

const char *const CAPABILITIES[] = {"select", "insert",  "update",  "delete",  "merge",  "create", "drop",
                                    "temp",   "explain", "secrets", "lineage", "ingest", "trace",  "manage"};

LogicalType CapsType() {
	child_list_t<LogicalType> children;
	for (auto capability : CAPABILITIES) {
		children.emplace_back(capability, LogicalType::BOOLEAN);
	}
	return LogicalType::STRUCT(std::move(children));
}

LogicalType ConditionsType() {
	child_list_t<LogicalType> children {{"path", LogicalType::VARCHAR},
	                                    {"op", LogicalType::VARCHAR},
	                                    {"values", LogicalType::LIST(LogicalType::VARCHAR)}};
	return LogicalType::LIST(LogicalType::STRUCT(std::move(children)));
}

LogicalType AttributesType() {
	child_list_t<LogicalType> children {{"name", LogicalType::VARCHAR},
	                                    {"paths", LogicalType::LIST(LogicalType::VARCHAR)},
	                                    {"constant", LogicalType::VARCHAR}};
	return LogicalType::LIST(LogicalType::STRUCT(std::move(children)));
}

LogicalType GroupsType() {
	child_list_t<LogicalType> children {{"live", LogicalType::BIGINT}, {"max", LogicalType::BIGINT}};
	return LogicalType::MAP(LogicalType::VARCHAR, LogicalType::STRUCT(std::move(children)));
}

//! spec 158: an object grant's COLUMNS as an editor reads it - `all`, `only` (the names) or `except` (all but them)
constexpr const char *GRANT_COLUMNS = "GRANT_COLUMNS";
LogicalType GrantColumnsType() {
	child_list_t<LogicalType> children {{"mode", LogicalType::VARCHAR},
	                                    {"names", LogicalType::LIST(LogicalType::VARCHAR)}};
	return LogicalType::STRUCT(std::move(children));
}

//! spec 158: an object grant's MASK as LIST(STRUCT(column, mask))
constexpr const char *GRANT_MASKS = "GRANT_MASKS";
LogicalType GrantMasksType() {
	child_list_t<LogicalType> children {{"column", LogicalType::VARCHAR}, {"mask", LogicalType::VARCHAR}};
	return LogicalType::LIST(LogicalType::STRUCT(std::move(children)));
}

LogicalType TypeOf(const string &code) {
	if (code == V) {
		return LogicalType::VARCHAR;
	}
	if (code == B) {
		return LogicalType::BOOLEAN;
	}
	if (code == I) {
		return LogicalType::BIGINT;
	}
	if (code == TS) {
		return LogicalType::TIMESTAMP;
	}
	if (code == TSZ) {
		return LogicalType::TIMESTAMP_TZ;
	}
	if (code == OBJECTS) {
		return LogicalType::LIST(
		    LogicalType::STRUCT({{"name", LogicalType::VARCHAR}, {"capability", LogicalType::VARCHAR}}));
	}
	if (code == LV) {
		return LogicalType::LIST(LogicalType::VARCHAR);
	}
	if (code == CAPS) {
		return CapsType();
	}
	if (code == MAPV) {
		return LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR);
	}
	if (code == MAPI) {
		return LogicalType::MAP(LogicalType::VARCHAR, LogicalType::BIGINT);
	}
	if (code == CONDITIONS) {
		return ConditionsType();
	}
	if (code == ATTRIBUTES) {
		return AttributesType();
	}
	if (code == GROUPS) {
		return GroupsType();
	}
	if (code == GRANT_COLUMNS) {
		return GrantColumnsType();
	}
	if (code == GRANT_MASKS) {
		return GrantMasksType();
	}
	throw InternalException("acl platform: unknown column type %s", code);
}

//! the type as SQL spells it (what a cast and a listing write)
string TypeText(const string &code) {
	return TypeOf(code).ToString();
}

using PV = PlatformViewClass;

vector<PlatformView> BuildViews() {
	return {
	    // the policy - a catalog admin reads its catalogs' rows
	    {"catalogs", PV::CATALOG, {{"catalog", V}, {"comment", V}}, "the virtual catalogs"},
	    {"relations",
	     PV::CATALOG,
	     {{"catalog", V},
	      {"name", V},
	      {"form", V},
	      {"phys", V},
	      {"view_sql", V},
	      {"rls", V},
	      {"rls_checked", B},
	      {"origin", V},
	      {"comment", V},
	      {"alias_types", V},
	      {"enum_types", V},
	      {"created_by", V},
	      {"schema", V}},
	     "the virtual tables and views of each catalog"},
	    {"relation_columns",
	     PV::CATALOG,
	     {{"catalog", V}, {"relation", V}, {"pos", I}, {"name", V}, {"expr", V}, {"nullable", B}},
	     "the declared column lists of the relations"},
	    {"write_values",
	     PV::CATALOG,
	     {{"catalog", V}, {"relation", V}, {"verb", V}, {"pos", I}, {"column", V}, {"expr", V}},
	     "what an INSERT or an UPDATE of a relation sets by itself (spec 172)"},
	    {"schemas",
	     PV::CATALOG,
	     {{"catalog", V}, {"path", V}, {"phys_path", V}, {"origin", V}, {"comment", V}, {"created_by", V}},
	     "the virtual schemas (aliases and expansions)"},
	    {"functions",
	     PV::CATALOG,
	     {{"catalog", V},
	      {"name", V},
	      {"kind", V},
	      {"form", V},
	      {"target", V},
	      {"template", V},
	      {"params", LV},
	      {"comment", V},
	      {"created_by", V},
	      {"schema", V}},
	     "the virtual table and scalar functions"},
	    {"function_columns",
	     PV::CATALOG,
	     {{"catalog", V},
	      {"function", V},
	      {"kind", V},
	      {"pos", I},
	      {"name", V},
	      {"type", V},
	      {"comment", V},
	      {"nullable", B}},
	     "the result columns of the virtual functions"},
	    {"references",
	     PV::CATALOG,
	     {{"catalog", V},
	      {"name", V},
	      {"from_object", V},
	      {"to_object", V},
	      {"to_kind", V},
	      {"expression", V},
	      {"cardinality", V},
	      {"optional", B},
	      {"join_method", V},
	      {"comment", V},
	      {"created_by", V},
	      {"schema", V}},
	     "the declared join paths (spec 022); schema is the from side's"},
	    {"reference_columns",
	     PV::CATALOG,
	     {{"catalog", V}, {"reference", V}, {"pos", I}, {"side", V}, {"column", V}, {"param", V}},
	     "the columns each reference pairs"},
	    {"keys",
	     PV::CATALOG,
	     {{"catalog", V}, {"object", V}, {"kind", V}, {"pos", I}, {"column", V}},
	     "the declared keys (spec 048)"},
	    {"roles",
	     PV::ROLES,
	     {{"role", V},
	      {"comment", V},
	      {"session_script", V},
	      {"session_on_error", V},
	      {"call_script", V},
	      {"call_on_error", V},
	      {"act_for", LV},
	      {"doors", LV}},
	     "the roles"},
	    {"role_claims", PV::POLICY, {{"role", V}, {"claim", V}, {"value", V}}, "the default claims of each role"},
	    {"grants",
	     PV::CATALOG,
	     {{"role", V},
	      {"catalog", V},
	      {"is_main", B},
	      {"caps", CAPS},
	      {"rls", V},
	      {"rls_checked", B},
	      {"columns", LV},
	      {"versions", V},
	      {"comment", V}},
	     "the catalog grants; caps NULL = unstated (every data capability), versions NULL = the current version (spec "
	     "168)"},
	    {"schema_grants",
	     PV::CATALOG,
	     {{"role", V},
	      {"catalog", V},
	      {"schema_path", V},
	      {"caps", CAPS},
	      {"inherited", B},
	      {"into", V},
	      {"virtual_only", B},
	      {"comment", V}},
	     "the schema grants (spec 015)"},
	    {"object_grants",
	     PV::CATALOG,
	     {{"role", V},
	      {"catalog", V},
	      {"object", V},
	      {"caps", CAPS},
	      {"rls", V},
	      {"rls_checked", B},
	      {"columns", GRANT_COLUMNS},
	      {"versions", V},
	      {"masks", GRANT_MASKS},
	      {"comment", V}},
	     "the object grants; caps / versions NULL = the catalog grant's; columns: mode all | only | except and the "
	     "names (spec 158)"},
	    {"admins", PV::POLICY, {{"role", V}, {"scope", V}, {"catalog", V}}, "the administration bundles of each role"},
	    {"platform_grants",
	     PV::POLICY,
	     {{"role", V}, {"object", V}, {"kind", V}, {"allowed", B}},
	     "the point grants on the platform catalog's objects"},
	    {"issuers",
	     PV::POLICY,
	     {{"name", V}, {"url", V}, {"secret_service", V}, {"secret", V}, {"kubernetes", B}},
	     "the token issuers (a secret by its name, never its content); kubernetes: read with the node's service "
	     "account"},
	    {"clients",
	     PV::POLICY,
	     {{"name", V},
	      {"issuer", V},
	      {"audiences", LV},
	      {"azp", LV},
	      {"requires", CONDITIONS},
	      {"roles_from", LV},
	      {"roles_constant", LV},
	      {"unmapped", V},
	      {"attributes", ATTRIBUTES},
	      {"subject", LV},
	      {"token_type", V},
	      {"client_id", V},
	      {"flows", LV},
	      {"secret_service", V},
	      {"secret", V},
	      {"implicit", B}},
	     "the clients of each issuer (spec 095)"},
	    {"role_mappings",
	     PV::POLICY,
	     {{"scope_kind", V}, {"scope_name", V}, {"source", V}, {"external_value", V}, {"role", V}},
	     "the role mappings (spec 095)"},
	    {"jwks_cache",
	     PV::POLICY,
	     {{"issuer", V},
	      {"location", V},
	      {"allowed", B},
	      {"fetched_at", TS},
	      {"age_seconds", I},
	      {"last_tried_at", TS},
	      {"error", V},
	      {"keys", I},
	      {"kids", LV}},
	     "what the node trusts right now: one row per key location (spec 071)"},
	    {"function_categories",
	     PV::POLICY,
	     {{"category", V}, {"comment", V}, {"builtin", B}},
	     "the function categories (spec 072)"},
	    {"function_category_members",
	     PV::POLICY,
	     {{"category", V}, {"database", V}, {"schema", V}, {"name", V}, {"kind", V}},
	     "the members of each category"},
	    {"function_grants",
	     PV::POLICY,
	     {{"role", V},
	      {"category", V},
	      {"database", V},
	      {"schema", V},
	      {"name", V},
	      {"kind", V},
	      {"allowed", B},
	      {"context", V}},
	     "the grants and denies of categories and functions; context 'user' - admitted in the user's context (spec "
	     "207)"},
	    {"function_status",
	     PV::POLICY,
	     {{"database", V},
	      {"schema", V},
	      {"name", V},
	      {"kind", V},
	      {"function_type", V},
	      {"categories", LV},
	      {"status", V},
	      {"present", B}},
	     "every function of the node beside its categories: never / categorized / uncategorized"},
	    {"resource_groups",
	     PV::POLICY,
	     {{"group", V},
	      {"window_start", I},
	      {"window_max", I},
	      {"batch_bytes", I},
	      {"max_result_rows", I},
	      {"queue_priority", I},
	      {"max_sessions", I},
	      {"comment", V},
	      {"is_default", B},
	      {"session_script", V},
	      {"session_on_error", V},
	      {"call_script", V},
	      {"call_on_error", V}},
	     "the resource groups (spec 085)"},
	    {"policy_sets",
	     PV::POLICY,
	     {{"set", V}, {"parts", LV}, {"within", LV}, {"repository", V}, {"comment", V}},
	     "the sets of files the policy is kept in, and what each may hold (spec 239)"},
	    {"policy_set_items",
	     PV::POLICY,
	     {{"set", V}, {"kind", V}, {"catalog", V}, {"name", V}, {"role", V}},
	     "what each set wrote (spec 239)"},
	    {"role_resource_groups",
	     PV::POLICY,
	     {{"role", V},
	      {"group", V},
	      {"session_script", V},
	      {"session_on_error", V},
	      {"call_script", V},
	      {"call_on_error", V}},
	     "which role is in which resource group"},
	    {"users",
	     PV::POLICY,
	     {{"login", V}, {"roles", LV}, {"claims", MAPV}, {"comment", V}, {"storage", V}},
	     "the native users (spec 192) - never a verifier or a key"},
	    {"source_cache_resets",
	     PV::CATALOG,
	     {{"database", V}, {"type", V}, {"attached", B}, {"level", V}, {"sql", V}, {"origin", V}},
	     "the script each attached physical catalog's metadata cache is reset by, per level - its own or its "
	     "extension's default; the answering node's catalogs (spec 214, 215)"},
	    {"catalog_schema",
	     PV::POLICY,
	     {{"build", I}, {"build_min_reader", I}, {"catalog", I}, {"min_reader", I}, {"mode", V}},
	     "this build's schema version and window, the catalog's, and the mode (spec 094)"},
	    // the node - the observe bundle
	    {"sessions",
	     PV::NODE,
	     {{"id", V},
	      {"subject", V},
	      {"roles", LV},
	      {"door", V},
	      {"idle_seconds", I},
	      {"expires_at", TS},
	      {"audit_level", V},
	      {"audit_level_source", V},
	      {"profile_level", V},
	      {"profile_source", V},
	      {"groups", LV},
	      {"charged_group", V},
	      {"trace_until", TSZ},
	      {"actor_session", V}},
	     "the live sessions of this node (never a handle); a pool's record of a user names its pool's (spec 223)"},
	    {"node_load",
	     PV::NODE,
	     {{"draining", B},
	      {"observe", V},
	      {"group", V},
	      {"group_known", B},
	      {"group_default", B},
	      {"config_target", I},
	      {"config_applied", I},
	      {"sessions_live", I},
	      {"sessions_max", I},
	      {"sessions_by_door", MAPI},
	      {"sessions_by_group", GROUPS},
	      {"sessions_idle_since", TS},
	      {"memory_used", I},
	      {"memory_working", I},
	      {"memory_limit", I},
	      {"memory_container_used", I},
	      {"memory_container_limit", I},
	      {"memory_container_reserve", I},
	      {"memory_extension", I},
	      {"memory_object_cache", I},
	      {"temp_used", I},
	      {"temp_limit", I},
	      {"memory_critical", B},
	      {"admit_new_session", B},
	      {"admit_new_quack_client", B},
	      {"admit_new_stream", B},
	      {"cpu_wait_percent", I}},
	     "the node's load report (spec 079), one row"},
	    {"node_doors",
	     PV::NODE,
	     {{"door", V}, {"uri", V}, {"seats", I}, {"seated", I}, {"seats_left", I}},
	     "the quack doors serving and their seats (spec 079), the TDS doors and their connections (spec 250)"},
	    {"node_streams",
	     PV::NODE,
	     {{"budget_bytes", I},
	      {"admit_bytes", I},
	      {"held_bytes", I},
	      {"producing", I},
	      {"queued", I},
	      {"refused", I},
	      {"parked", I},
	      {"forced", I},
	      {"promised_bytes", I},
	      {"reading", I},
	      {"demand_percent", I}},
	     "the doors' streams in the buffer pool (spec 080, 187, 246)"},
	    {"drain", PV::NODE, {{"draining", B}, {"sessions", I}}, "whether the node drains (spec 066)"},
	    {"lineage_status",
	     PV::NODE,
	     {{"status", V}, {"sending", B}, {"level", V}, {"namespace", V}},
	     "why lineage is or is not sent (spec 112)"},
	    {"audit_events",
	     PV::NODE,
	     {{"ts", TSZ},          {"seq", I},          {"kind", V},        {"level", V},       {"door", V},
	      {"session", V},       {"subject", V},      {"issuer", V},      {"roles", LV},      {"statement", V},
	      {"objects", OBJECTS}, {"verdict", V},      {"reason_code", V}, {"reason", V},      {"correlation_id", V},
	      {"traceparent", V},   {"trace_minted", B}, {"rows", I},        {"duration_us", I}, {"detail", V},
	      {"actor_subject", V}, {"actor_session", V}},
	     "the node's recent audit events - its ring (spec 069; the history is the sinks'); a pool that acted for the "
	     "principal by its subject and session (spec 223)"},
	    {"traces",
	     PV::NODE,
	     {{"ts", TSZ},
	      {"seq", I},
	      {"session", V},
	      {"door", V},
	      {"subject", V},
	      {"roles", LV},
	      {"statement", V},
	      {"outcome", V},
	      {"error", V},
	      {"text", V},
	      {"text_truncated", B},
	      {"objects", OBJECTS},
	      {"decide_us", I},
	      {"exec_us", I},
	      {"rows_out", I},
	      {"params", I},
	      {"explained", B},
	      {"rows_scanned", I},
	      {"bytes_read", I},
	      {"peak_memory", I},
	      {"objects_profile", V},
	      {"plan", V},
	      {"plan_truncated", B}},
	     "traced sessions' statements (spec 222): a principal holding trace reads its own, observe every one with "
	     "literals as ?"},
	};
}

// parameter shorthands
PlatformParam A(const char *name, const char *type = V, const char *fallback = "") {
	return PlatformParam {name, true, type, fallback};
}
//! The text an argument left out stands for; NULL where the target tells "not said" from ''
Value FallbackOf(const PlatformParam &param) {
	return param.fallback ? Value(param.fallback) : Value(); // untyped: a typed NULL is a cast, no constant
}
PlatformParam P(const char *name, const char *type = V, const char *fallback = "") {
	return PlatformParam {name, false, type, fallback};
}
using PR = PlatformRight;

vector<PlatformFunction> BuildFunctions() {
	auto catalog = A("catalog");
	auto name = A("name");
	auto mode = P("mode");
	auto comment = P("comment");
	auto grant_comment = P("comment", V, nullptr); // left out, the grant keeps the one it has (spec 234)
	auto role = A("role");
	return {
	    // the catalogs and their content: the policy bundle, or the manage capability on that catalog
	    {"create_catalog",
	     "acl_create_catalog",
	     {catalog, comment, mode},
	     {1, 2, 3},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "create a virtual catalog"},
	    {"alter_catalog",
	     "acl_alter_catalog",
	     {catalog, comment},
	     {2},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "change a catalog's comment"},
	    {"add_relation",
	     "acl_add_relation",
	     {catalog, name, A("phys"), P("columns"), P("rls"), comment, mode, P("primary_key"), P("on_insert"),
	      P("on_update")},
	     {5, 6, 7, 8, 10},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "a virtual table over a physical one (CREATE VIRTUAL TABLE)"},
	    {"add_view",
	     "acl_add_view",
	     {catalog, name, P("sql"), P("returns"), comment, mode, P("primary_key")},
	     {3, 4, 5, 6, 7},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "a virtual view (CREATE VIRTUAL VIEW)"},
	    {"add_schema_alias",
	     "acl_add_schema_alias",
	     {catalog, A("path"), A("phys_path"), comment, mode},
	     {3, 4, 5},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "a physical schema under a virtual path"},
	    {"expand_schema",
	     "acl_expand_schema",
	     {catalog, A("path"), A("phys_path"), comment, mode},
	     {3, 4, 5},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "one virtual record per object of a physical schema (spec 014)"},
	    {"refresh_schema_objects",
	     "acl_refresh_schema_objects",
	     {catalog, A("path"), P("prune", B)},
	     {2, 3},
	     0,
	     PR::CATALOG,
	     false,
	     I,
	     "re-read an expansion's source"},
	    {"add_table_function",
	     "acl_add_table_function",
	     {catalog, name, P("definition"), P("params"), P("returns"), comment, mode, P("primary_key")},
	     {3, 5, 6, 7, 8},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "a virtual table function (a macro)"},
	    {"add_table_function_alias",
	     "acl_add_table_function_alias",
	     {catalog, name, A("target"), P("params"), P("returns"), comment, mode},
	     {3, 6, 7},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "a virtual table function over an engine one"},
	    {"add_scalar",
	     "acl_add_scalar",
	     {catalog, name, P("definition"), P("params"), P("returns"), comment, mode},
	     {3, 5, 6, 7},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "a virtual scalar function (a macro)"},
	    {"add_scalar_alias",
	     "acl_add_scalar_alias",
	     {catalog, name, A("target"), P("params"), P("returns"), comment, mode},
	     {3, 6, 7},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "a virtual scalar function over an engine one"},
	    {"drop_relation",
	     "acl_drop_relation",
	     {catalog, name, mode},
	     {2, 3},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "drop a virtual table or view"},
	    {"alter_relation",
	     "acl_alter_relation",
	     {catalog, name, A("property"), P("value")},
	     {4},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "change one property of a relation: phys | columns | rls | view | types | on_insert | on_update"},
	    {"alter_schema_alias",
	     "acl_alter_schema_alias",
	     {catalog, A("path"), A("phys_path")},
	     {3},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "retarget a schema alias"},
	    {"alter_function",
	     "acl_alter_function",
	     {catalog, name, A("kind"), A("form"), P("definition")},
	     {5},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "redefine a virtual function"},
	    {"drop_schema_alias",
	     "acl_drop_schema_alias",
	     {catalog, A("path"), mode, P("cascade", B)},
	     {2, 3, 4},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "drop a schema alias"},
	    {"drop_function",
	     "acl_drop_function",
	     {catalog, name, A("kind"), mode},
	     {3, 4},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "drop a virtual function"},
	    {"comment",
	     "acl_comment",
	     {catalog, name, A("kind", V, "relation"), A("column_name"), P("comment")},
	     {5},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "document an object or one of its columns"},
	    {"refresh_schema",
	     "acl_refresh_schema",
	     {catalog, name},
	     {1, 2},
	     0,
	     PR::CATALOG,
	     false,
	     I,
	     "re-derive the stored schema of query-defined objects"},
	    {"repair_relation",
	     "acl_repair_relation",
	     {catalog, name, A("action"), P("spec")},
	     {3, 4},
	     0,
	     PR::CATALOG,
	     false,
	     I,
	     "mend a declared column list (spec 039)"},
	    {"set_key",
	     "acl_set_key",
	     {catalog, name, A("kind"), P("primary_key")},
	     {3, 4},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "the declared primary key of an object (spec 048)"},
	    {"add_reference",
	     "acl_add_reference",
	     {catalog, name, A("from_object"), A("to_object"), P("to_kind"), P("arguments"), P("pairs"), P("expression"),
	      P("cardinality"), P("optional"), P("join_method"), comment, mode},
	     {4, 5, 6, 7, 8, 9, 10, 11, 12, 13},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "declare a join path (spec 022)"},
	    {"drop_reference",
	     "acl_drop_reference",
	     {catalog, name, mode},
	     {2, 3},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "drop a declared join path"},
	    {"rematerialize_schema_caps",
	     "acl_rematerialize_schema_caps",
	     {catalog, A("path")},
	     {1, 2},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "rebuild a subtree's inherited grants (spec 015)"},
	    // handing out access: the policy bundle (spec 009 - managing a catalog does not include it)
	    {"grant_catalog",
	     "acl_grant_catalog",
	     {role, catalog, P("caps"), P("main", B), P("rls"), P("columns"), P("versions"), grant_comment},
	     {3, 4, 6, 7, 8},
	     1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "grant a catalog to a role"},
	    {"revoke_catalog",
	     "acl_revoke_catalog",
	     {role, catalog},
	     {2},
	     1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "revoke a catalog grant"},
	    {"grant_object",
	     "acl_grant_object",
	     {role, catalog, name, P("caps"), P("rls"), P("columns"), P("versions"), P("masks"), grant_comment},
	     {4, 6, 7, 8, 9},
	     1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "grant one object of a catalog, with its own policy (spec 011)"},
	    {"grant_schema",
	     "acl_grant_schema",
	     {role, catalog, A("path"), P("caps"), grant_comment, A("into_schema"), P("virtual_only", B)},
	     {4, 5, 7},
	     1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "grant a schema of a catalog (spec 015)"},
	    {"revoke_schema",
	     "acl_revoke_schema",
	     {role, catalog, A("path")},
	     {3},
	     1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "revoke a schema grant"},
	    {"alter_grant",
	     "acl_alter_grant",
	     {role, catalog, A("property"), P("value")},
	     {4},
	     1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "change a catalog grant: caps | main"},
	    {"drop_catalog",
	     "acl_drop_catalog",
	     {catalog, P("cascade", B), mode},
	     {1, 2, 3},
	     0,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "drop a catalog (taking it away from everyone who holds it)"},
	    // the rest of the policy: not catalog-specific, the policy bundle
	    {"create_role",
	     "acl_define_role",
	     {role, P("claims"), mode},
	     {2, 3},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "create a role (its default claims as name=value csv)"},
	    {"comment_function_category",
	     "acl_comment_function_category",
	     {A("category"), comment},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "a function category's comment (spec 120)"},
	    {"comment_role",
	     "acl_comment_role",
	     {role, comment},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "a role's comment (spec 120)"},
	    {"revoke_object",
	     "acl_revoke_object",
	     {role, catalog, name},
	     {3},
	     1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "revoke one object's own grant - the catalog's stays (spec 120)"},
	    {"alter_reference",
	     "acl_alter_reference",
	     {catalog, name, A("property"), P("value")},
	     {4},
	     0,
	     PR::CATALOG,
	     false,
	     B,
	     "a reference's comment, cardinality or optional (spec 120)"},
	    {"alter_role",
	     "acl_alter_role",
	     {role, P("claims")},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "change a role's default claims"},
	    {"drop_role", "acl_drop_role", {role, mode}, {1, 2}, -1, PR::POLICY, false, B, "drop a role"},
	    {"define_issuer",
	     "acl_define_issuer",
	     {name, P("spec"), P("mode", V, "replace")},
	     {1, 2, 3},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "an issuer (spec 095): {url, secret, service}"},
	    {"alter_issuer", "acl_alter_issuer", {name, P("spec")}, {2}, -1, PR::POLICY, false, B, "change an issuer"},
	    {"drop_issuer", "acl_drop_issuer", {name, mode}, {1, 2}, -1, PR::POLICY, false, B, "drop an issuer"},
	    {"define_client",
	     "acl_define_client",
	     {name, A("issuer"), P("spec"), P("mode", V, "replace")},
	     {2, 3, 4},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "a client of an issuer (spec 095)"},
	    {"alter_client", "acl_alter_client", {name, P("spec")}, {2}, -1, PR::POLICY, false, B, "change a client"},
	    {"drop_client", "acl_drop_client", {name, mode}, {1, 2}, -1, PR::POLICY, false, B, "drop a client"},
	    {"map_role",
	     "acl_map_role",
	     {A("scope_kind"), A("scope_name"), A("source"), A("external_value"), role},
	     {5},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "map a claim value to a role, for one client or issuer (spec 095)"},
	    {"drop_role_mapping",
	     "acl_drop_role_mapping",
	     {A("scope_kind"), A("scope_name"), A("source"), A("external_value"), role},
	     {5},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "drop a role mapping"},
	    {"create_function_category",
	     "acl_create_function_category",
	     {A("category"), comment},
	     {1, 2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "create a function category (spec 072)"},
	    {"drop_function_category",
	     "acl_drop_function_category",
	     {A("category"), mode},
	     {1, 2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "drop a function category"},
	    {"function_category_add",
	     "acl_function_category_add",
	     {A("category"), A("members", LV)},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "add members to a category"},
	    {"function_category_remove",
	     "acl_function_category_remove",
	     {A("category"), A("members", LV)},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "remove members from a category"},
	    {"grant_function_category",
	     "acl_grant_function_category",
	     {role, A("category"), P("allowed", V, "true")},
	     {2, 3},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "grant (or deny) a category to a role ('' = every role)"},
	    {"revoke_function_category",
	     "acl_revoke_function_category",
	     {role, A("category")},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "revoke a category grant"},
	    {"grant_function",
	     "acl_grant_function",
	     {role, A("function"), P("allowed", V, "true")},
	     {2, 3},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "grant (or deny) a function by name"},
	    {"revoke_function",
	     "acl_revoke_function",
	     {role, A("function")},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "revoke a function grant"},
	    {"session_profile",
	     "acl_session_profile",
	     {A("session"), P("level")},
	     {2},
	     -1,
	     PR::OPERATE,
	     false,
	     B,
	     "the operator's profile level on a session (spec 074)"},
	    {"session_trace",
	     "acl_session_trace",
	     {A("session"), P("minutes", I, "-1")},
	     {2},
	     -1,
	     PR::OPERATE,
	     false,
	     V,
	     "trace a session for its principal to read (spec 222; minutes -1 = the default, 0 = no longer) - only a "
	     "principal holding the trace capability"},
	    {"view_as",
	     "acl_session_view_as",
	     {A("role")},
	     {1},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "this session as role r, metadata only (spec 120.3); '' leaves the mode"},
	    {"session_audit_level",
	     "acl_session_audit_level",
	     {A("session"), P("level")},
	     {2},
	     -1,
	     PR::OPERATE,
	     false,
	     B,
	     "the operator's audit level on a session (spec 069); '' inherits"},
	    {"kill_session",
	     "acl_session_kill",
	     {A("session")},
	     {1},
	     -1,
	     PR::OPERATE,
	     false,
	     B,
	     "end a session by its id (spec 050)"},
	    {"drain", "acl_drain", {}, {0}, -1, PR::OPERATE, false, I, "stop seating new clients (spec 066)"},
	    {"resume", "acl_resume", {}, {0}, -1, PR::OPERATE, false, B, "seat new clients again (spec 066)"},
	    {"grant_source",
	     "acl_grant_source",
	     {role, A("source")},
	     {2},
	     -1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "grant a source (<database>[.<schema>]) to a role - it sees it under platform.attached and builds over it "
	     "(spec 118)"},
	    {"revoke_source",
	     "acl_revoke_source",
	     {role, A("source")},
	     {2},
	     -1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "revoke a source grant (spec 118)"},
	    {"refresh_source",
	     "acl_refresh_source",
	     {A("database"), P("schema"), P("table")},
	     {1, 2, 3},
	     -1,
	     PR::INFRASTRUCTURE,
	     false,
	     B,
	     "reset an attached physical catalog's metadata cache on every node - the whole source, a schema or a table "
	     "(spec 214)"},
	    {"set_source_cache_reset",
	     "acl_set_source_cache_reset",
	     {A("database"), A("level"), A("sql")},
	     {3},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "a physical catalog's own cache reset script at a level - TABLE, SCHEMA, SOURCE; '' = none (spec 214)"},
	    {"drop_source_cache_reset",
	     "acl_drop_source_cache_reset",
	     {A("database"), P("level")},
	     {1, 2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "back to the extension type's defaults - every level, or one (spec 214)"},
	    {"prune_policy_changes",
	     "acl_prune_policy_changes",
	     {P("keep", "BIGINT")},
	     {0, 1},
	     -1,
	     PR::INFRASTRUCTURE,
	     false,
	     "BIGINT",
	     "delete the policy change log's rows more than keep versions behind (default 1000) - with "
	     "acl_policy_changes_kept = 0 the platform's call (spec 213)"},
	    {"migrate_catalog",
	     "acl_migrate_catalog",
	     {A("database"), A("schema")},
	     {1, 2},
	     -1,
	     PR::ESCALATES,
	     false,
	     V,
	     "apply the schema steps to the policy catalog - every node's schema window (spec 094)"},
	    {"create_resource_group",
	     "acl_create_resource_group",
	     {A("group_name"), P("limits", V, "{}"), comment, P("is_default")},
	     {2, 3, 4},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "create a resource group (spec 085)"},
	    {"alter_resource_group",
	     "acl_alter_resource_group",
	     {A("group_name"), A("property"), P("value")},
	     {3},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "change a resource group: default"},
	    {"drop_resource_group",
	     "acl_drop_resource_group",
	     {A("group_name"), mode},
	     {1, 2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "drop a resource group"},
	    // spec 239: the sets of files
	    {"create_policy_set",
	     "acl_create_policy_set",
	     {A("set_name"), A("parts"), P("within"), comment, mode},
	     {2, 3, 4, 5},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "a set of files and what they may hold - JSON lists (spec 239)"},
	    {"alter_policy_set",
	     "acl_alter_policy_set",
	     {A("set_name"), A("property"), P("value"), P("within")},
	     {3, 4},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "change a policy set: contains, repository or comment"},
	    {"drop_policy_set",
	     "acl_drop_policy_set",
	     {A("set_name"), mode},
	     {1, 2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "forget a policy set; what it wrote stays"},
	    {"grant_policy_set",
	     "acl_grant_policy_set",
	     {role, A("right"), A("set_name")},
	     {3},
	     -1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "let a role plan or sync a policy set: 'plan' or 'sync' (spec 239)"},
	    {"revoke_policy_set",
	     "acl_revoke_policy_set",
	     {role, A("right"), A("set_name")},
	     {3},
	     -1,
	     PR::HANDS_OUT,
	     false,
	     B,
	     "take back a role's right to a policy set"},
	    // spec 223: the roles a pool's role may act for - the policy bundle's alone (PolicyBundleOnly)
	    {"set_act_for",
	     "acl_set_act_for",
	     {role, A("roles")},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "let a service's pool (its role) run a statement as a user whose token it carries, for these roles - a JSON "
	     "array of role names (spec 223)"},
	    {"drop_act_for",
	     "acl_drop_act_for",
	     {role},
	     {1},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "take away a pool's right to act for roles (spec 223)"},
	    // spec 251: who comes through which door - the policy bundle's alone (PolicyBundleOnly)
	    {"set_doors",
	     "acl_set_doors",
	     {role, A("doors")},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "the doors a role may come through - a JSON array of 'flight', 'quack', 'tds', '[]' for none (spec 251)"},
	    {"drop_doors",
	     "acl_drop_doors",
	     {role},
	     {1},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "a role takes the node's acl_default_doors again (spec 251)"},
	    {"grant_resource_group",
	     "acl_grant_resource_group",
	     {role, A("group_name")},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "put a role in a resource group"},
	    {"revoke_resource_group",
	     "acl_revoke_resource_group",
	     {role, A("group_name")},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "take a role out of a resource group"},
	    {"set_session_script",
	     "acl_set_session_script",
	     {A("group_name"), role, P("sql"), P("on_error", V, "fail"), P("kind", V, "session")},
	     {3, 4, 5},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "set the SQL a session runs as the node when it opens - a resource group's (role ''), a role's (group_name "
	     "''), or a role's grant of the group (both) (spec 181); kind 'call': a user context script, run on each "
	     "call in the user's context (spec 212)"},
	    // spec 192: native users - the policy bundle's alone (a password set is a sign-in handed out)
	    {"create_user",
	     "acl_create_user",
	     {A("login"), A("spec")},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "create a native user (spec 192): {password | verifier, roles, claims, comment, service}"},
	    {"alter_user",
	     "acl_alter_user",
	     {A("login"), A("spec")},
	     {2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "change a native user's roles, claims or comment - their tickets keep working (spec 192)"},
	    {"reset_user_password",
	     "acl_reset_user_password",
	     {A("login"), P("password"), P("is_verifier", "BOOLEAN", "false")},
	     {2, 3},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "set a native user's password - a new key, so every ticket of the user stops (spec 192)"},
	    {"drop_user",
	     "acl_drop_user",
	     {A("login"), P("mode")},
	     {1, 2},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "drop a native user (spec 192)"},
	    {"drop_session_script",
	     "acl_drop_session_script",
	     {A("group_name"), role, P("kind", V, "session")},
	     {2, 3},
	     -1,
	     PR::POLICY,
	     false,
	     B,
	     "drop a session script (spec 181), or with kind 'call' a user context script (spec 212)"},
	    {"session_scripts",
	     "acl_session_scripts",
	     {role, A("group_name")},
	     {1, 2},
	     -1,
	     PR::POLICY,
	     true,
	     "TABLE",
	     "the session scripts a session of the role runs on a node of the group, in their run order (spec 181)"},
	    {"try_session_script",
	     "acl_try_session_script",
	     {A("group_name"), role, P("sql"), P("on_error", V, "fail"), A("session_role"), A("session_group")},
	     {3, 4, 5, 6},
	     -1,
	     PR::POLICY,
	     true,
	     "TABLE",
	     "run what a session of session_role on a node of session_group would run, with this script in place of the "
	     "stored one - as the node, on a connection made for the trial and dropped after; nothing is stored (spec "
	     "183)"},
	    // privilege: passthrough alone - the admin scopes and the grants on `platform`
	    {"grant_admin",
	     "acl_grant_admin",
	     {role, A("scope")},
	     {2},
	     -1,
	     PR::ESCALATES,
	     false,
	     B,
	     "grant a bundle: observe | policy | passthrough (manage: policy + observe)"},
	    {"revoke_admin",
	     "acl_revoke_admin",
	     {role, A("scope")},
	     {1, 2},
	     -1,
	     PR::ESCALATES,
	     false,
	     B,
	     "revoke a bundle, or (no scope) every administration of the role"},
	    {"grant_platform",
	     "acl_grant_platform",
	     {role, A("kind"), A("object"), P("allowed", V, "true")},
	     {3, 4},
	     -1,
	     PR::ESCALATES,
	     false,
	     B,
	     "a point grant (or deny) on one view or function of platform"},
	    {"revoke_platform",
	     "acl_revoke_platform",
	     {role, A("kind"), A("object")},
	     {3},
	     -1,
	     PR::ESCALATES,
	     false,
	     B,
	     "revoke a point grant on platform"},
	    // spec 234: a management statement that answers rows
	    {"load_policy",
	     "acl_load_policy",
	     {A("document"), P("query")},
	     {1, 2},
	     -1,
	     PR::EACH_ENTRY,
	     true,
	     "TABLE",
	     "write many objects, roles and grants as one policy version (spec 234)"},
	    {"check_policy_load",
	     "acl_check_policy_load",
	     {A("document"), P("query")},
	     {1, 2},
	     -1,
	     PR::EACH_ENTRY,
	     true,
	     "TABLE",
	     "what load_policy would answer, nothing written (spec 234)"},
	    // spec 239: a set's files
	    {"plan_policy_set",
	     "acl_plan_policy_set",
	     {A("document"), P("query"), P("set_name"), P("repository"), P("plan"), P("empty")},
	     {3, 4, 5, 6},
	     -1,
	     PR::EACH_ENTRY,
	     true,
	     "TABLE",
	     "what a set's files would create, change and remove (spec 239)"},
	    {"sync_policy_set",
	     "acl_sync_policy_set",
	     {A("document"), P("query"), P("set_name"), P("repository"), P("plan"), P("empty")},
	     {3, 4, 5, 6},
	     -1,
	     PR::EACH_ENTRY,
	     true,
	     "TABLE",
	     "write the difference a set's plan shows (spec 239)"},
	    {"plan_policy_sets",
	     "acl_plan_policy_sets",
	     {A("document"), P("query"), P("repository"), P("plan")},
	     {1, 2, 3},
	     -1,
	     PR::EACH_ENTRY,
	     true,
	     "TABLE",
	     "plan_policy_set for several sets at once: each entry says its set (spec 239)"},
	    {"sync_policy_sets",
	     "acl_sync_policy_sets",
	     {A("document"), P("query"), P("repository"), P("plan")},
	     {1, 2, 3, 4},
	     -1,
	     PR::EACH_ENTRY,
	     true,
	     "TABLE",
	     "write several sets' difference as one version (spec 239)"},
	    {"export_policy",
	     "acl_export_policy",
	     {P("set_name"), P("catalog"), P("form")},
	     {0, 1, 2, 3},
	     -1,
	     PR::EACH_ENTRY,
	     true,
	     "TABLE",
	     "the policy, a set's or a catalog's, as the entries of a load - json or sql (spec 239)"},
	    {"backup_policy",
	     "acl_backup_policy",
	     {},
	     {0},
	     -1,
	     PR::ESCALATES,
	     true,
	     "TABLE",
	     "every row of the policy, a line of JSON each (spec 239)"},
	    {"restore_policy",
	     "acl_restore_policy",
	     {A("document"), P("query")},
	     {1, 2},
	     -1,
	     PR::ESCALATES,
	     true,
	     "TABLE",
	     "a backup's rows into a new policy, as one version (spec 239)"},
	    // read: table functions in FROM
	    {"check_catalog",
	     "acl_check_catalog",
	     {catalog},
	     {0, 1},
	     0,
	     PR::CATALOG,
	     true,
	     "TABLE",
	     "probe a catalog's stored facts against the source (spec 039)"},
	    {"effective_rights",
	     "acl_effective_rights",
	     {role, catalog, P("object")},
	     {2, 3},
	     1,
	     PR::CATALOG,
	     true,
	     "TABLE",
	     "what a role gets of a catalog's objects: caps, the deciding grant, MAIN, RLS, columns (spec 120)"},
	    {"check_grant",
	     "acl_check_grant",
	     {role, catalog, P("object"), P("rls"), P("columns"), P("caps"), P("masks")},
	     {5, 6, 7},
	     1,
	     PR::HANDS_OUT,
	     true,
	     "TABLE",
	     "what writing a grant would say - its predicate, the columns the role would read with their types - written "
	     "nowhere (spec 122)"},
	    {"exposures",
	     "acl_exposures",
	     {A("source"), P("schema"), P("object")},
	     {1, 2, 3},
	     -1,
	     PR::POLICY,
	     true,
	     "TABLE",
	     "the virtual objects reading a physical source and what each role gets of them (spec 120)"},
	    {"console_info",
	     "",
	     {},
	     {0},
	     -1,
	     PR::OPEN,
	     true,
	     "TABLE",
	     "the build, the contracts, the schema window, what this node has and what the caller holds"},
	};
}

// spec 126: acl's entries, then what a linked module registers at load (before the first statement)
vector<PlatformView> &ViewRegistry() {
	static vector<PlatformView> views = BuildViews();
	return views;
}

vector<PlatformFunction> &FunctionRegistry() {
	static vector<PlatformFunction> functions = BuildFunctions();
	return functions;
}

mutex &RegistryLock() {
	static mutex lock;
	return lock;
}

const vector<PlatformView> &Views() {
	return ViewRegistry();
}

const vector<PlatformFunction> &Functions() {
	return FunctionRegistry();
}

} // namespace

const vector<PlatformView> &PlatformViews() {
	return Views();
}

void RegisterPlatformView(PlatformView view) {
	lock_guard<mutex> guard(RegistryLock());
	auto &views = ViewRegistry();
	for (auto &existing : views) {
		if (StringUtil::CIEquals(existing.name, view.name)) {
			return;
		}
	}
	views.push_back(std::move(view));
}

void RegisterPlatformFunction(PlatformFunction function) {
	lock_guard<mutex> guard(RegistryLock());
	auto &functions = FunctionRegistry();
	for (auto &existing : functions) {
		if (StringUtil::CIEquals(existing.name, function.name)) {
			return;
		}
	}
	functions.push_back(std::move(function));
}

const vector<PlatformFunction> &PlatformFunctions() {
	return Functions();
}

optional_ptr<const PlatformView> FindPlatformView(const string &name) {
	for (auto &view : Views()) {
		if (StringUtil::CIEquals(view.name, name)) {
			return &view;
		}
	}
	return nullptr;
}

optional_ptr<const PlatformFunction> FindPlatformFunction(const string &name) {
	for (auto &function : Functions()) {
		if (StringUtil::CIEquals(function.name, name)) {
			return &function;
		}
	}
	return nullptr;
}

optional_ptr<const PlatformFunction> PlatformFunctionByTarget(const string &target) {
	for (auto &function : Functions()) {
		if (*function.target && StringUtil::CIEquals(function.target, target)) {
			return &function;
		}
	}
	return nullptr;
}

bool PolicyBundleOnly(const string &target) {
	static const char *ONLY[] = {
	    "acl_session_view_as", "acl_set_session_script", "acl_drop_session_script", "acl_session_scripts",
	    "acl_try_session_script", "acl_create_user", "acl_alter_user", "acl_reset_user_password", "acl_drop_user",
	    "acl_set_act_for", "acl_drop_act_for", "acl_set_doors", "acl_drop_doors",
	    // spec 239: whoever says what a set may hold, or who syncs it, says what a role may write
	    "acl_create_policy_set", "acl_alter_policy_set", "acl_grant_policy_set", "acl_revoke_policy_set",
	    // spec 264: a source's cache reset is a script the node runs as itself, as a session script is
	    "acl_set_source_cache_reset", "acl_drop_source_cache_reset"};
	for (auto name : ONLY) {
		if (StringUtil::CIEquals(target, name)) {
			return true;
		}
	}
	return false;
}

bool PlatformObjectName(const vector<string> &parts, string &leaf) {
	if (parts.size() == 2 && IsPlatformCatalog(parts[0])) {
		leaf = parts[1];
		return true;
	}
	if (parts.size() == 3 && IsPlatformCatalog(parts[0]) && StringUtil::CIEquals(parts[1], "main")) {
		leaf = parts[2];
		return true;
	}
	return false;
}

bool IsPlatformFunctionName(const vector<string> &parts) {
	string leaf;
	return PlatformObjectName(parts, leaf) && FindPlatformFunction(leaf);
}

//===--------------------------------------------------------------------===//
// Rights
//===--------------------------------------------------------------------===//

int PolicyStore::AdminRights::PlatformGrant(const string &kind, const string &object) const {
	auto entry = platform.find(StringUtil::Lower(kind) + ":" + StringUtil::Lower(object));
	if (entry == platform.end()) {
		return -1;
	}
	return entry->second ? 1 : 0;
}

bool PolicyStore::AdminRights::PolicySetRight(const string &set, bool sync) const {
	return PlatformGrant(SYNC_SET_KIND, set) == 1 || (!sync && PlatformGrant(PLAN_SET_KIND, set) == 1);
}

bool PolicyStore::AdminRights::MayAdminister() const {
	if (passthrough || unrestricted_manage || operate || cluster || !catalogs.empty()) {
		return true;
	}
	for (auto &grant : platform) {
		if (grant.second && StringUtil::StartsWith(grant.first, "function:")) {
			if (FindPlatformFunction(grant.first.substr(9))) {
				return true; // a read function too: CHECK VIRTUAL CATALOG is check_catalog's grammar
			}
		}
		if (grant.second && (StringUtil::StartsWith(grant.first, string(PLAN_SET_KIND) + ":") ||
		                     StringUtil::StartsWith(grant.first, string(SYNC_SET_KIND) + ":"))) {
			return true; // spec 239: its files are judged by the set
		}
	}
	return false;
}

bool PolicyStore::AdminRights::Privileged() const {
	return passthrough || unrestricted_manage || observe || operate || cluster || unknown_scope || !catalogs.empty() ||
	       !platform.empty();
}

vector<string> PolicyStore::AdminRights::Bundles() const {
	vector<string> out;
	if (observe) {
		out.emplace_back("observe");
	}
	if (operate) {
		out.emplace_back("operate");
	}
	if (cluster) {
		out.emplace_back("cluster");
	}
	if (unrestricted_manage) {
		out.emplace_back("policy");
	}
	if (passthrough) {
		out.emplace_back("passthrough");
	}
	return out;
}

bool PlatformAccess::ReadsView(const PlatformView &view, bool &rows_scoped) const {
	rows_scoped = false;
	if (!rights) {
		return false;
	}
	if (rights->passthrough) {
		return true;
	}
	auto point = rights->PlatformGrant("view", view.name);
	if (point == 0) {
		return false; // a deny wins over every bundle but the break-glass
	}
	if (point == 1) {
		return true; // granted by name: the view whole
	}
	switch (view.view_class) {
	case PlatformViewClass::NODE:
		return rights->observe;
	case PlatformViewClass::POLICY:
		return rights->unrestricted_manage;
	case PlatformViewClass::CLUSTER:
		return rights->cluster; // spec 118: the cluster bundle - or a point grant
	case PlatformViewClass::CATALOG:
	case PlatformViewClass::ROLES:
		if (rights->unrestricted_manage) {
			return true;
		}
		if (!rights->catalogs.empty()) {
			rows_scoped = true;
			return true;
		}
		return false;
	}
	return false;
}

bool PlatformAccess::CallsFunction(const PlatformFunction &function) const {
	if (!rights) {
		return false;
	}
	if (function.right == PlatformRight::OPEN) {
		return Any();
	}
	if (rights->passthrough) {
		return true;
	}
	auto point = rights->PlatformGrant("function", function.name);
	if (point == 0) {
		return false;
	}
	if (PolicyBundleOnly(function.target)) {
		return rights->Policy(); // the authorizer's rule (specs 120.3, 181): a point grant does not reach it
	}
	switch (function.right) {
	case PlatformRight::ESCALATES:
		return false; // passthrough's alone - a point grant never reaches them
	case PlatformRight::INFRASTRUCTURE:
		return rights->cluster; // the cluster bundle's (spec 118) - never a point grant
	default:
		break;
	}
	if (point == 1) {
		return true;
	}
	switch (function.right) {
	case PlatformRight::CATALOG:
		return rights->unrestricted_manage || !rights->catalogs.empty();
	case PlatformRight::POLICY:
	case PlatformRight::HANDS_OUT:
		return rights->unrestricted_manage;
	case PlatformRight::OPERATE:
		return rights->operate;
	case PlatformRight::EACH_ENTRY:
		return rights->MayAdminister();
	default:
		return false;
	}
}

bool PlatformAccess::Any() const {
	if (!rights) {
		return false;
	}
	if (rights->passthrough || rights->unrestricted_manage || rights->observe || !rights->catalogs.empty()) {
		return true;
	}
	for (auto &grant : rights->platform) {
		if (grant.second) {
			return true;
		}
	}
	return false;
}

//===--------------------------------------------------------------------===//
// The one authorizer
//===--------------------------------------------------------------------===//

namespace {

//! The call a compiled management statement makes: `SELECT acl_<fn>(…)` or `SELECT * FROM acl_<fn>(…)`
FunctionExpression &CompiledCall(SQLStatement &statement) {
	if (statement.type != StatementType::SELECT_STATEMENT) {
		throw BinderException("acl admin: a management statement compiles to one call");
	}
	auto &node = *statement.Cast<SelectStatement>().node;
	if (node.type != QueryNodeType::SELECT_NODE) {
		throw BinderException("acl admin: a management statement compiles to one call");
	}
	auto &select = node.Cast<SelectNode>();
	if (select.from_table && select.from_table->type == TableReferenceType::TABLE_FUNCTION) {
		return select.from_table->Cast<TableFunctionRef>().function->Cast<FunctionExpression>();
	}
	if (select.select_list.size() != 1 || select.select_list[0]->GetExpressionClass() != ExpressionClass::FUNCTION) {
		throw BinderException("acl admin: a management statement compiles to one call");
	}
	return select.select_list[0]->Cast<FunctionExpression>();
}

//! A constant argument's text, or "" when the argument is absent or NULL. A parameter where one is
//! judged is refused: what it will hold is not known before the call runs.
string ConstantArgument(FunctionExpression &call, idx_t index, const char *function) {
	auto &arguments = call.GetArguments();
	if (index >= arguments.size()) {
		return string();
	}
	auto &argument = arguments[index].GetExpression();
	if (argument.GetExpressionClass() != ExpressionClass::CONSTANT) {
		throw BinderException("acl admin: platform.%s: the argument that carries authorization must be a constant, "
		                      "not a parameter - it is judged before the call runs",
		                      function);
	}
	auto value = argument.Cast<ConstantExpression>().GetLiteral().ToValue();
	return value.IsNull() ? string() : value.ToString();
}

} // namespace

void AuthorizeAdminCall(SQLStatement &statement, const PolicyStore::AdminRights &rights) {
	auto &call = CompiledCall(statement);
	auto name = StringUtil::Lower(call.FunctionName().GetIdentifierName());
	auto function = PlatformFunctionByTarget(name);
	if (!function) {
		// a management call this table does not know: refuse rather than treat it as unscoped
		throw BinderException("acl admin: cannot authorize the management call \"%s\"", name);
	}
	string vcat;
	if (function->catalog_arg >= 0) {
		vcat = ConstantArgument(call, NumericCast<idx_t>(function->catalog_arg), function->name);
		if (IsPlatformCatalog(vcat)) {
			// spec 117: the system catalog is synthesized - no management call may name it as a catalog
			throw BinderException("acl admin: \"%s\" is the reserved system catalog of administration - no "
			                      "virtual catalog takes that name",
			                      vcat);
		}
	}
	if (rights.passthrough) {
		return;
	}
	auto point = rights.PlatformGrant("function", function->name);
	if (point == 0) {
		throw BinderException("acl admin: platform.%s is denied to the principal", function->name);
	}
	if (PolicyBundleOnly(name) && name != "acl_session_view_as" && !rights.unrestricted_manage) {
		// spec 181: a session script runs as the node - the policy bundle's alone, a point grant (one written before
		// the rule, or by hand) reaches nothing (view-as is judged by its own rule, ViewAsRefusal)
		throw BinderException("acl admin: platform.%s needs the policy bundle (an unrestricted manage scope) - no "
		                      "grant by name reaches it",
		                      function->name);
	}
	if (function->right == PlatformRight::EACH_ENTRY) {
		// spec 234: each entry is judged by the statement it stands for, on the connection the load runs it on - as
		// this principal. The call says there must be one: run without it, it is refused, never the operator's
		if (name != "acl_export_policy" && !ConstantArgument(call, 1, function->name).empty()) {
			throw BinderException("acl admin: %s FROM (<query>) runs the query as the node and requires a passthrough "
			                      "scope - send the entries themselves: '<json>'",
			                      name == "acl_load_policy"         ? "LOAD POLICY"
			                      : name == "acl_check_policy_load" ? "CHECK POLICY LOAD"
			                      : name == "acl_plan_policy_set"   ? "PLAN POLICY SET"
			                      : name == "acl_plan_policy_sets"  ? "PLAN POLICY SETS"
			                      : name == "acl_sync_policy_sets"  ? "SYNC POLICY SETS"
			                                                        : "SYNC POLICY SET");
		}
		auto &arguments = call.GetArgumentsMutable();
		while (arguments.size() < function->params.size()) {
			arguments.emplace_back(ConstantExpression::FromValue(Value("")));
		}
		while (arguments.size() > function->params.size()) {
			arguments.pop_back();
		}
		arguments.emplace_back(ConstantExpression::FromValue(Value::BOOLEAN(true)));
		return;
	}
	switch (function->right) {
	case PlatformRight::ESCALATES:
		if (name == "acl_migrate_catalog") {
			throw BinderException("acl admin: MIGRATE POLICY CATALOG moves the schema window of every node and "
			                      "requires a passthrough scope");
		}
		if (name == "acl_grant_platform" || name == "acl_revoke_platform") {
			throw BinderException("acl admin: grants on the platform catalog require a passthrough scope - a "
			                      "grantor that can grant everything is everything");
		}
		throw BinderException("acl admin: granting admin scopes requires a passthrough scope");
	case PlatformRight::INFRASTRUCTURE:
		// spec 118: the cluster bundle - never a point grant, and only the settings of the node's resources
		if (rights.cluster) {
			// spec 126: the function's own rule on an argument (the cluster bundle's settings allowlist)
			if (function->rule && function->rule_arg >= 0) {
				auto value = ConstantArgument(call, NumericCast<idx_t>(function->rule_arg), function->name);
				if (!function->rule(value)) {
					throw BinderException(function->rule_refusal ? function->rule_refusal
					                                             : "acl admin: \"%s\" is refused by the bundle's rule",
					                      value);
				}
			}
			return;
		}
		throw BinderException("acl admin: ACL CLUSTER changes the cluster's infrastructure (extensions, sources, "
		                      "settings) and requires the cluster bundle - manage administers the ACL, not the "
		                      "nodes");
	case PlatformRight::OPERATE:
		// spec 118: the node's runtime - the operate bundle (or a point grant), never the policy bundle
		if (rights.operate || point == 1) {
			return;
		}
		throw BinderException("acl admin: platform.%s is the node's operation and requires the operate bundle - "
		                      "the policy bundle administers the ACL, not the node",
		                      function->name);
	case PlatformRight::OPEN:
		return;
	default:
		break;
	}
	if (point == 1) {
		return; // granted by name
	}
	if (function->right == PlatformRight::HANDS_OUT) {
		if (!rights.unrestricted_manage) {
			throw BinderException("acl admin: granting access to a catalog requires an unrestricted manage "
			                      "scope - managing a catalog does not include handing it out");
		}
		return;
	}
	if (rights.unrestricted_manage) {
		return;
	}
	if (function->right == PlatformRight::POLICY || vcat.empty()) {
		// a call without the catalog argument (acl_check_catalog() over every catalog) stays unscoped
		throw BinderException(
		    "acl admin: this statement is not catalog-specific and needs an unrestricted manage scope");
	}
	// case-insensitive (spec 116): a write lands on the catalog as the policy spells it
	// (PolicyStore::SpellCatalog), and the policy holds one spelling per catalog name
	for (auto &catalog : rights.catalogs) {
		if (NamePath::KeyEquals(catalog, vcat) || StringUtil::CIEquals(catalog, vcat)) {
			return;
		}
	}
	throw BinderException("acl admin: no manage scope for catalog \"%s\"", vcat);
}

void AuthorizeSetCall(SQLStatement &statement, const PolicyStore::AdminRights &rights, bool scripts) {
	auto name = StringUtil::Lower(CompiledCall(statement).FunctionName().GetIdentifierName());
	auto function = PlatformFunctionByTarget(name);
	if (function && function->right == PlatformRight::INFRASTRUCTURE) {
		AuthorizeAdminCall(statement, rights); // the cluster profile: the cluster bundle's, beside the right to the set
		return;
	}
	if (!function || (function->right != PlatformRight::CATALOG && function->right != PlatformRight::POLICY &&
	                  function->right != PlatformRight::HANDS_OUT)) {
		throw BinderException("acl admin: a right to a policy set does not reach \"%s\"", name);
	}
	if (function->catalog_arg >= 0 &&
	    IsPlatformCatalog(
	        ConstantArgument(CompiledCall(statement), NumericCast<idx_t>(function->catalog_arg), function->name))) {
		throw BinderException("acl admin: the system catalog of administration is no policy set's");
	}
	if (rights.PlatformGrant("function", function->name) == 0) {
		throw BinderException("acl admin: platform.%s is denied to the principal", function->name);
	}
	bool of_script = name == "acl_set_session_script" || name == "acl_drop_session_script";
	if (PolicyBundleOnly(name) && !(of_script && scripts)) {
		throw BinderException("acl admin: platform.%s needs the policy bundle - a right to a policy set does not "
		                      "include it",
		                      function->name);
	}
}

namespace {

//! What a walk of a body reports: every call, and - when asked - every type it names
struct BodyCallbacks {
	const std::function<void(const QualifiedName &, FunctionKind)> &call;
	const std::function<void(const TypeExpression &)> &type;
};

//! The named types of a type as written, at any depth: a STRUCT's fields, a LIST's element (the constructors too)
void VisitTypeNames(ParsedExpression &expr, const std::function<void(const TypeExpression &)> &callback) {
	if (expr.GetExpressionClass() == ExpressionClass::TYPE) {
		auto &type = expr.Cast<TypeExpression>();
		callback(type);
		for (auto &child : type.GetChildren()) {
			if (child) {
				VisitTypeNames(*child, callback);
			}
		}
		return;
	}
	// a modifier, or a STRUCT's field carrying its type
	ParsedExpressionIterator::EnumerateChildren(expr,
	                                            [&](ParsedExpression &child) { VisitTypeNames(child, callback); });
}

//! A type written as text: a parameter's declared one, a leaf of a JSON structure
void VisitTypeText(const string &text, const std::function<void(const TypeExpression &)> &callback) {
	auto parsed = Parser(ParserOptions::Builtin()).ParseExpressionList("CAST(NULL AS " + text + ")");
	if (parsed.size() != 1 || parsed[0]->GetExpressionClass() != ExpressionClass::CAST) {
		throw BinderException("acl admin: \"%s\" is no type", text);
	}
	VisitTypeNames(parsed[0]->Cast<CastExpression>().TargetTypeMutable(), callback);
}

void VisitStructureTypes(duckdb_yyjson::yyjson_val *value,
                         const std::function<void(const TypeExpression &)> &callback) {
	using namespace duckdb_yyjson; // NOLINT
	size_t index, count;
	yyjson_val *key, *item;
	if (yyjson_is_str(value)) {
		VisitTypeText(string(yyjson_get_str(value), yyjson_get_len(value)), callback);
	} else if (yyjson_is_arr(value)) {
		yyjson_arr_foreach(value, index, count, item) {
			VisitStructureTypes(item, callback);
		}
	} else if (yyjson_is_obj(value)) {
		yyjson_obj_foreach(value, index, count, key, item) {
			VisitStructureTypes(item, callback);
		}
	}
}

//! What a function takes by a name in a text - a type, an aggregate - is a constant given by position, as the gate of a
//! principal's own statement asks (spec 267): anything else cannot be judged
string NamedByText(FunctionExpression &function, idx_t index, const char *what) {
	auto name = function.FunctionName().GetIdentifierName();
	for (auto &argument : function.GetArguments()) {
		if (argument.HasName()) {
			throw BinderException("acl admin: %s takes its arguments by position in a catalog admin's definition",
			                      name);
		}
	}
	auto &argument = function.GetArguments()[index].GetExpression();
	if (argument.GetExpressionClass() != ExpressionClass::CONSTANT) {
		throw BinderException("acl admin: %s of %s names types or a function, so in a catalog admin's definition it is "
		                      "a constant",
		                      what, name);
	}
	return argument.Cast<ConstantExpression>().GetLiteral().ToValue().ToString();
}

//! Specs 099, 267: the functions that take a type as a text - the names in it are the body's as a cast's are
void TextTypes(FunctionExpression &function, const std::function<void(const TypeExpression &)> &callback) {
	static const case_insensitive_set_t TYPED = {"from_json", "from_json_strict", "json_transform",
	                                             "json_transform_strict"};
	auto name = function.FunctionName().GetIdentifierName();
	auto &arguments = function.GetArguments();
	if (StringUtil::CIEquals(name, "make_type") && !arguments.empty()) {
		// the name alone; what follows are its modifiers, a STRUCT's fields by their names
		auto &type = arguments[0].GetExpression();
		QualifiedName named;
		string error;
		if (arguments[0].HasName() || type.GetExpressionClass() != ExpressionClass::CONSTANT ||
		    !QualifiedName::TryParse(type.Cast<ConstantExpression>().GetLiteral().ToValue().ToString(), named, error)) {
			throw BinderException("acl admin: make_type takes the type's name first, a constant, in a catalog admin's "
			                      "definition");
		}
		callback(TypeExpression(std::move(named), {}));
		return;
	}
	if (arguments.size() < 2) {
		return;
	}
	if (StringUtil::CIEquals(name, "variant_to_parquet_variant")) {
		VisitTypeText(NamedByText(function, 1, "the type"), callback);
		return;
	}
	if (!TYPED.count(name)) {
		return;
	}
	auto json = NamedByText(function, 1, "the structure");
	std::unique_ptr<duckdb_yyjson::yyjson_doc, void (*)(duckdb_yyjson::yyjson_doc *)> doc(
	    duckdb_yyjson::yyjson_read(json.c_str(), json.size(), 0), duckdb_yyjson::yyjson_doc_free);
	if (doc) { // no JSON: the call itself refuses it
		VisitStructureTypes(duckdb_yyjson::yyjson_doc_get_root(doc.get()), callback);
	}
}

//! The aggregate a list function is told by name - `list_aggregate(l, 'string_agg')` - is a call of it (spec 267)
bool NamedAggregate(FunctionExpression &function, QualifiedName &aggregate) {
	static const case_insensitive_set_t BY_NAME = {"list_aggregate", "list_aggr", "array_aggregate", "array_aggr",
	                                               "aggregate"};
	if (!BY_NAME.count(function.FunctionName().GetIdentifierName()) || function.GetArguments().size() < 2) {
		return false;
	}
	aggregate = QualifiedName(Identifier(NamedByText(function, 1, "the aggregate")));
	return true;
}

void WalkBodyNode(QueryNode &node, const BodyCallbacks &callback);

void WalkBodyExpr(ParsedExpression &expr, const std::set<const ParsedExpression *> &table_functions,
                  const BodyCallbacks &callback) {
	if (expr.GetExpressionClass() == ExpressionClass::FUNCTION) {
		auto &function = expr.Cast<FunctionExpression>();
		auto name = StringUtil::Lower(function.FunctionName().GetIdentifierName());
		bool marker = function.GetQualifiedName().Path().size() <= 1 &&
		              (name == "acl_claim" || name == "acl_arg" || name == "acl_has_role");
		if (!marker) {
			callback.call(function.GetQualifiedName(),
			              table_functions.count(&expr) ? FunctionKind::TABLE : FunctionKind::SCALAR);
			QualifiedName aggregate;
			if (NamedAggregate(function, aggregate)) {
				callback.call(aggregate, FunctionKind::SCALAR);
			}
		}
		if (callback.type) {
			TextTypes(function, callback.type);
		}
	} else if (expr.GetExpressionClass() == ExpressionClass::WINDOW) {
		callback.call(expr.Cast<WindowExpression>().GetQualifiedName(), FunctionKind::SCALAR);
	} else if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
		auto &subquery = expr.Cast<SubqueryExpression>().SubqueryMutable();
		if (subquery && subquery->node) {
			WalkBodyNode(*subquery->node, callback);
		}
	}
	if (callback.type && expr.GetExpressionClass() == ExpressionClass::CAST) {
		VisitTypeNames(expr.Cast<CastExpression>().TargetTypeMutable(), callback.type);
	} else if (callback.type && expr.GetExpressionClass() == ExpressionClass::TYPE) {
		VisitTypeNames(expr, callback.type);
		return;
	}
	ParsedExpressionIterator::EnumerateChildren(
	    expr, [&](ParsedExpression &child) { WalkBodyExpr(child, table_functions, callback); });
}

void WalkBodyNode(QueryNode &node, const BodyCallbacks &callback) {
	std::set<const ParsedExpression *> table_functions;
	BodyVisitor visitor;
	visitor.ref = [&](TableRef &ref) {
		if (ref.type == TableReferenceType::TABLE_FUNCTION) {
			table_functions.insert(ref.Cast<TableFunctionRef>().function.get());
		} else if (callback.type && ref.type == TableReferenceType::PIVOT) {
			for (auto &column : ref.Cast<PivotRef>().pivots) {
				if (!column.pivot_enum.empty()) { // `FOR a IN <enum>`: its labels are what it holds
					callback.type(TypeExpression(QualifiedName(column.pivot_enum), {}));
				}
			}
		}
	};
	visitor.expr = [&](unique_ptr<ParsedExpression> &child) {
		WalkBodyExpr(*child, table_functions, callback);
	};
	VisitBodyNode(node, visitor);
}

} // namespace

void WalkBodyCalls(const string &text, BodyShape shape,
                   const std::function<void(const QualifiedName &name, FunctionKind kind)> &call,
                   const std::function<void(const TypeExpression &type)> &type) {
	BodyCallbacks callback {call, type};
	auto trimmed = text;
	StringUtil::Trim(trimmed);
	if (trimmed.empty()) {
		return;
	}
	auto options = ParserOptions::Builtin();
	std::set<const ParsedExpression *> none;
	switch (shape) {
	case BodyShape::FUNCTION_NAME:
		call(NamePath::KeyToQualified(NameKey(trimmed, "acl admin", "function target")), FunctionKind::SCALAR);
		return;
	case BodyShape::EXPRESSION:
		for (auto &expr : Parser(options).ParseExpressionList(trimmed)) {
			RequireExpressionDepth(*expr, options);
			WalkBodyExpr(*expr, none, callback);
		}
		return;
	case BodyShape::COLUMNS: // spec 158: a grant's MASK items
		for (auto &mask : ReadMasks(trimmed)) {
			for (auto &expr : Parser(options).ParseExpressionList(mask.second)) {
				RequireExpressionDepth(*expr, options);
				WalkBodyExpr(*expr, none, callback);
			}
		}
		return;
	case BodyShape::SET_ITEMS: // spec 172: each item's expression
		for (auto &item : ReadWriteValues(trimmed, "the computed values", true)) {
			for (auto &expr : Parser(options).ParseExpressionList(item.second)) {
				RequireExpressionDepth(*expr, options);
				WalkBodyExpr(*expr, none, callback);
			}
		}
		return;
	case BodyShape::DECLARED_COLUMNS:
		for (auto &column : SplitDeclaredColumns(trimmed, "the object's column list", true)) {
			if (!column.expr.empty()) {
				for (auto &expr : Parser(options).ParseExpressionList(column.expr)) {
					RequireExpressionDepth(*expr, options);
					WalkBodyExpr(*expr, none, callback);
				}
			}
		}
		return;
	case BodyShape::SELECT: {
		Parser parser(options);
		parser.ParseQuery(trimmed);
		for (auto &statement : parser.statements) {
			if (statement->type != StatementType::SELECT_STATEMENT) {
				throw BinderException("acl admin: a definition body is one SELECT");
			}
			RequireStatementDepth(*statement, options);
			WalkBodyNode(*statement->Cast<SelectStatement>().node, callback);
		}
		return;
	}
	}
}

namespace {

//! The bodies one compiled call stores: (argument index, shape), and for an alias target its kind
struct BodyArgument {
	idx_t index;
	BodyShape shape;
	FunctionKind kind;
};

vector<BodyArgument> BodiesOf(const string &target, FunctionExpression &call) {
	auto text = [&](idx_t i) {
		auto &arguments = call.GetArguments();
		if (i >= arguments.size() || arguments[i].GetExpression().GetExpressionClass() != ExpressionClass::CONSTANT) {
			return string();
		}
		auto value = arguments[i].GetExpression().Cast<ConstantExpression>().GetLiteral().ToValue();
		return value.IsNull() ? string() : StringUtil::Lower(value.ToString());
	};
	auto S = FunctionKind::SCALAR;
	auto T = FunctionKind::TABLE;
	if (target == "acl_add_relation") {
		return {{3, BodyShape::DECLARED_COLUMNS, S},
		        {4, BodyShape::EXPRESSION, S},
		        {8, BodyShape::SET_ITEMS, S},
		        {9, BodyShape::SET_ITEMS, S}};
	}
	if (target == "acl_add_view") {
		return {{2, BodyShape::SELECT, S}};
	}
	if (target == "acl_add_table_function") {
		return {{2, BodyShape::SELECT, S}};
	}
	if (target == "acl_add_table_function_alias") {
		return {{2, BodyShape::FUNCTION_NAME, T}};
	}
	if (target == "acl_add_scalar") {
		return {{2, BodyShape::EXPRESSION, S}};
	}
	if (target == "acl_add_scalar_alias") {
		return {{2, BodyShape::FUNCTION_NAME, S}};
	}
	if (target == "acl_alter_relation") {
		auto field = text(2);
		if (field == "rls") {
			return {{3, BodyShape::EXPRESSION, S}};
		}
		if (field == "view") {
			return {{3, BodyShape::SELECT, S}};
		}
		if (field == "columns") {
			return {{3, BodyShape::DECLARED_COLUMNS, S}};
		}
		if (field == "on_insert" || field == "on_update") {
			return {{3, BodyShape::SET_ITEMS, S}}; // spec 172
		}
		return {};
	}
	if (target == "acl_alter_function") {
		auto kind = text(2) == "table" ? T : S;
		if (text(3) == "alias") {
			return {{4, BodyShape::FUNCTION_NAME, kind}};
		}
		return {{4, kind == T ? BodyShape::SELECT : BodyShape::EXPRESSION, S}};
	}
	if (target == "acl_alter_grant") {
		// spec 117 verification: ALTER GRANT … SET RLS / COLUMNS stores a body like GRANT does
		auto field = text(2);
		if (field == "rls") {
			return {{3, BodyShape::EXPRESSION, S}};
		}
		return {}; // spec 158: COLUMNS are names, never an expression
	}
	if (target == "acl_grant_catalog") {
		return {{4, BodyShape::EXPRESSION, S}};
	}
	if (target == "acl_grant_object") {
		// spec 158: the MASK items' expressions are bodies; COLUMNS are names
		return {{4, BodyShape::EXPRESSION, S}, {7, BodyShape::COLUMNS, S}};
	}
	if (target == "acl_check_grant") {
		// spec 122: a check is judged like the write it stands for
		return {{3, BodyShape::EXPRESSION, S}, {6, BodyShape::COLUMNS, S}};
	}
	if (target == "acl_repair_relation") {
		return {{3, BodyShape::DECLARED_COLUMNS, S}};
	}
	if (target == "acl_add_reference") {
		return {{7, BodyShape::EXPRESSION, S}};
	}
	return {};
}

} // namespace

void AuthorizeSources(vector<unique_ptr<SQLStatement>> &statements, const PolicyStore::AdminRights &rights,
                      PolicyStore &store) {
	if (rights.Policy() || !store.catalog) {
		return; // passthrough and policy build over every source (cluster only sees them); memory mode has none
	}
	auto granted = GrantedSources(rights);
	auto refuse = [&](const string &what, const string &name) {
		NoteDenyReason(Reason::NO_ACCESS);
		throw BinderException("acl admin: %s names %s, outside the sources granted to the principal - a catalog "
		                      "admin builds only over its sources: GRANT SOURCE <database>[.<schema>] TO ROLE <role> "
		                      "(policy or passthrough), and name the source in full (<database>.<schema>.<object>)",
		                      what, name);
	};
	auto text_of = [&](FunctionExpression &call, idx_t index, string &out) {
		auto &arguments = call.GetArguments();
		if (index >= arguments.size()) {
			return false;
		}
		auto &argument = arguments[index].GetExpression();
		if (argument.GetExpressionClass() != ExpressionClass::CONSTANT) {
			throw BinderException("acl admin: a physical name is judged against the granted sources before it is "
			                      "stored, so it must be a constant, not a parameter");
		}
		auto value = argument.Cast<ConstantExpression>().GetLiteral().ToValue();
		if (value.IsNull()) {
			return false;
		}
		out = value.ToString();
		return true;
	};
	auto parts_of = [](const string &key) {
		NamePath path;
		string error;
		return NamePath::TryFromKey(key, path, error) ? path.Parts() : StringUtil::Split(key, '.');
	};
	auto attached = [&](const string &name) {
		auto db = store.catalog->Db();
		return db && DatabaseManager::Get(*db).GetDatabase(Identifier(name)) != nullptr;
	};
	// spec 264: a type of an attached database is that source's - an ENUM's labels are its data
	std::function<void(const TypeExpression &)> judge_type = [&](const TypeExpression &type) {
		auto catalog = type.GetCatalog().GetIdentifierName();
		auto schema = type.GetSchema().GetIdentifierName();
		auto name = type.GetTypeName().GetIdentifierName();
		static const case_insensitive_set_t CONSTRUCTORS = {"struct", "list", "map", "union", "array", "tuple", "row"};
		if (catalog.empty() ? (schema.empty() || StringUtil::CIEquals(schema, "main")) &&
		                          (CONSTRUCTORS.count(name) || store.SystemTypeExists(name))
		                    : StringUtil::CIEquals(catalog, "system")) {
			return;
		}
		if (catalog.empty() || schema.empty() || !SourceGranted(granted, {catalog, schema}, true)) {
			refuse("the definition", "the type \"" + type.GetQualifiedName().ToString() + "\"");
		}
	};
	auto judge_types = [&](const std::function<void()> &walk) {
		try {
			walk();
		} catch (BinderException &) {
			throw;
		} catch (std::exception &ex) {
			throw BinderException("acl admin: a definition whose types do not parse cannot be judged: %s",
			                      ErrorData(ex).RawMessage());
		}
	};
	for (auto &statement : statements) {
		auto &call = CompiledCall(*statement);
		auto target = StringUtil::Lower(call.FunctionName().GetIdentifierName());
		if (target == "acl_check_catalog") {
			// spec 264: the check reads every source of the catalog as the node; what it finds in one the caller is not
			// granted it counts and does not name
			auto &arguments = call.GetArgumentsMutable();
			while (arguments.size() > 1) {
				arguments.pop_back();
			}
			if (arguments.empty()) {
				arguments.emplace_back(
				    ConstantExpression::Null()); // every catalog: the sources stand second (spec 278)
			}
			arguments.emplace_back(ConstantExpression::FromValue(Value(StringUtil::Join(granted, "\x1f"))));
			continue;
		}
		if (target == "acl_add_table_function" || target == "acl_add_table_function_alias" ||
		    target == "acl_add_scalar" || target == "acl_add_scalar_alias") {
			string params;
			if (text_of(call, 3, params) && !params.empty()) {
				judge_types([&]() {
					for (auto &type : acl_detail::CatalogBackend::DeclaredTypes(params)) {
						if (!type.empty()) {
							VisitTypeText(type, judge_type);
						}
					}
				});
			}
		}
		// the physical names a call stores: (argument, a schema path?, a function?)
		vector<std::tuple<idx_t, bool, bool>> names;
		if (target == "acl_add_relation") {
			names.emplace_back(2, false, false);
		} else if (target == "acl_add_schema_alias" || target == "acl_expand_schema" ||
		           target == "acl_alter_schema_alias") {
			names.emplace_back(2, true, false);
		} else if (target == "acl_grant_schema") {
			names.emplace_back(5, true, false); // spec 239: where a role's CREATE lands (INTO)
		} else if (target == "acl_grant_source") {
			names.emplace_back(1, true, false); // ... and no source is handed on by who was not given it
		} else if (target == "acl_add_table_function_alias" || target == "acl_add_scalar_alias") {
			names.emplace_back(2, false, true);
		} else if (target == "acl_alter_relation") {
			string field;
			if (text_of(call, 2, field) && StringUtil::CIEquals(field, "phys")) {
				names.emplace_back(3, false, false);
			}
		} else if (target == "acl_alter_function") {
			string form;
			if (text_of(call, 3, form) && StringUtil::CIEquals(form, "alias")) {
				names.emplace_back(4, false, true);
			}
		}
		if (target == "acl_refresh_schema_objects") {
			// spec 120.5 review: a refresh adds the records of whatever the expansion's source holds now - the source
			// is the expansion's stored origin, judged like the schema path it was created over
			string vcat, path;
			if (text_of(call, 0, vcat) && text_of(call, 1, path)) {
				// as the call reads them, whatever the spelling (specs 264, 278)
				vcat = store.SpellCatalog(NameKey(vcat, "acl admin", "catalog"));
				path = store.SpellName(vcat, NameKey(path, "acl admin", "schema path"));
				auto origin = store.catalog->Query("SELECT \"origin\" FROM " + store.catalog->Tbl("schemas") +
				                                   " WHERE " + KeyEqSql("\"vcat\"", acl_detail::Lit(vcat)) + " AND " +
				                                   KeyEqSql("\"path\"", acl_detail::Lit(path)));
				if (origin->RowCount() == 0) {
					refuse("the refresh", "a schema the catalog does not have"); // nothing to judge it by
				}
				if (!origin->Collection().GetValue(0, 0).IsNull()) {
					auto source = origin->Collection().GetValue(0, 0).ToString();
					if (!SourceGranted(granted, parts_of(source), true)) {
						refuse("the refresh", "\"" + source + "\"");
					}
				}
			}
		}
		for (auto &entry : names) {
			string name;
			if (!text_of(call, std::get<0>(entry), name) || name.empty()) {
				continue;
			}
			auto parts = parts_of(name);
			if (std::get<2>(entry) && (parts.size() < 2 || !attached(parts[0]))) {
				continue; // a builtin or the node's own function: the function gate's, not a source
			}
			// a schema path may be one database whole; an object is named <database>.<schema>.<object>
			if (parts.size() < (std::get<1>(entry) ? 1u : 2u) ||
			    !SourceGranted(*store.catalog->Db(), granted, parts, std::get<1>(entry))) {
				refuse("the definition", "\"" + name + "\"");
			}
		}
		// the tables a stored body reads: bound on the node, every one inside a granted source
		for (auto &body : BodiesOf(target, call)) {
			if (body.shape == BodyShape::FUNCTION_NAME) {
				continue; // reads no table
			}
			string text;
			if (!text_of(call, body.index, text) || StringUtil::Replace(text, " ", "").empty()) {
				continue;
			}
			judge_types([&]() {
				WalkBodyCalls(
				    text, body.shape, [](const QualifiedName &, FunctionKind) {}, judge_type);
			});
			if (body.shape == BodyShape::SET_ITEMS) {
				continue; // a computed value reads no table (no subquery in it, spec 172)
			}
			// a column list (a grant's, a relation's, a REMAP) is checked item by item, each expression as one
			vector<std::pair<string, bool>> pieces;
			if (body.shape == BodyShape::DECLARED_COLUMNS) {
				for (auto &column : SplitDeclaredColumns(text, "the object's column list", true)) {
					// a column named as is reads no table, nor does a star (no subquery inside it, spec 158 stage 2)
					if (!column.expr.empty() && !column.name.empty()) {
						pieces.emplace_back(column.expr, true);
					}
				}
			} else if (body.shape == BodyShape::COLUMNS) {
				for (auto &mask : ReadMasks(text)) {
					pieces.emplace_back(mask.second, true); // spec 158: a grant's MASK items
				}
			} else {
				pieces.emplace_back(text, body.shape == BodyShape::EXPRESSION);
			}
			vector<vector<string>> references;
			try {
				for (auto &piece : pieces) {
					auto baked = BakeTemplateForProbe(piece.first, ParserOptions::Builtin(), piece.second, {});
					auto probe = piece.second ? "SELECT (" + baked + ") AS \"value\"" : baked;
					ProbeConnection con(*store.catalog->Db());
					con.GetTableNames(probe, true); // the body must bind
					BodyReferences(piece.first, piece.second, references);
				}
			} catch (std::exception &ex) {
				throw BinderException("acl admin: a catalog admin's definition must bind, so the sources it reads "
				                      "can be checked: %s",
				                      ex.what());
			}
			// spec 138: each name the body WRITES, resolved to the entry duckdb binds it to - a physical view by its
			// own catalog, a one-part name in the default database, a two-part one as the binder reads it. What a
			// granted view or function reads inside is the constructor's (the owner: the virtual catalog is a facade)
			for (auto &reference : references) {
				auto shown = "\"" + NamePath(reference).ToKey() + "\"";
				vector<string> entry;
				try {
					entry = ResolvedReference(*store.catalog->Db(), reference);
				} catch (std::exception &) {
					refuse("the definition's body", shown); // ambiguous, or the source could not say: never a guess
				}
				if (entry.empty() || !SourceGranted(granted, entry, false)) {
					refuse("the definition's body", shown); // a name of no object (a file, a typo) reads no source
				}
			}
		}
	}
}

vector<std::pair<idx_t, string>> BodyItemExpressions(const string &text, BodyShape shape) {
	vector<std::pair<idx_t, string>> out;
	try {
		if (shape == BodyShape::COLUMNS) {
			ReadMasks(text, &out); // spec 158: a grant's MASK items, as they stand in the text
		}
	} catch (std::exception &) {
		out.clear(); // a list that does not read is refused where it is written
	}
	return out;
}

void QualifyBodies(vector<unique_ptr<SQLStatement>> &statements, PolicyStore &store) {
	if (!store.catalog) {
		return; // the memory store keeps names as written
	}
	for (auto &statement : statements) {
		auto &call = CompiledCall(*statement);
		auto target = StringUtil::Lower(call.FunctionName().GetIdentifierName());
		for (auto &body : BodiesOf(target, call)) {
			if (body.shape == BodyShape::FUNCTION_NAME || body.shape == BodyShape::SET_ITEMS) {
				continue; // spec 172: a computed value names no table
			}
			auto &arguments = call.GetArgumentsMutable();
			if (body.index >= arguments.size()) {
				continue;
			}
			auto &argument = arguments[body.index].GetExpressionMutable();
			if (argument->GetExpressionClass() != ExpressionClass::CONSTANT) {
				continue;
			}
			auto value = argument->Cast<ConstantExpression>().GetLiteral().ToValue();
			if (value.IsNull() || value.type().id() != LogicalTypeId::VARCHAR) {
				continue;
			}
			auto text = value.ToString();
			vector<string> unwritable;
			auto qualified = QualifiedBodyTables(*store.catalog->Db(), text, body.shape == BodyShape::SELECT,
			                                     BodyItemExpressions(text, body.shape), &unwritable);
			if (!unwritable.empty()) {
				throw BinderException(
				    "acl admin: a policy's tables are stored whole (spec 160), and this body names %s "
				    "in a form that is not - write it as %s",
				    unwritable[0], unwritable[0]);
			}
			if (qualified != text) {
				argument = ConstantExpression::FromValue(Value(qualified));
			}
		}
	}
}

void AuthorizeBodies(vector<unique_ptr<SQLStatement>> &statements, const PolicyStore::AdminRights &rights,
                     PolicyStore &store, const Principal &author) {
	if (rights.passthrough) {
		return; // the break-glass (and the anonymous gateway) store what they write
	}
	for (auto &statement : statements) {
		auto &call = CompiledCall(*statement);
		auto target = StringUtil::Lower(call.FunctionName().GetIdentifierName());
		for (auto &body : BodiesOf(target, call)) {
			auto &arguments = call.GetArguments();
			if (body.index >= arguments.size()) {
				continue;
			}
			auto &argument = arguments[body.index].GetExpression();
			if (argument.GetExpressionClass() != ExpressionClass::CONSTANT) {
				throw BinderException("acl admin: a definition body is judged before it is stored, so it must be a "
				                      "constant, not a parameter");
			}
			auto value = argument.Cast<ConstantExpression>().GetLiteral().ToValue();
			if (value.IsNull()) {
				continue;
			}
			auto judge = [&](const QualifiedName &name, FunctionKind kind) {
				auto kind_here = body.shape == BodyShape::FUNCTION_NAME ? body.kind : kind;
				auto decision = store.ResolveFunction(author, name, kind_here);
				if (decision.verdict == FunctionVerdict::UNKNOWN_QUALIFIED && body.shape != BodyShape::FUNCTION_NAME &&
				    kind_here != FunctionKind::TABLE &&
				    store.ResolveFunction(author, QualifiedName(name.Name()), kind_here).verdict ==
				        FunctionVerdict::ADMITTED) {
					// spec 278: duckdb's method call of a column (`x.lower()`) is, in a stored text, the call of
					// whatever function a schema or a database named `x` has when it is read
					NoteDenyReason(Reason::FUNCTION_DENIED);
					auto &path = name.Path();
					vector<string> column;
					for (idx_t i = 0; i + 1 < path.size(); i++) {
						column.push_back(SQLIdentifier::ToString(path[i]));
					}
					throw BinderException("acl admin: the definition calls \"%s\" of \"%s\", which its author may not "
					                      "call - a column's method call is written %s(%s, ...) in a stored body",
					                      name.Name().GetIdentifierName(), StringUtil::Join(column, "."),
					                      name.Name().GetIdentifierName(), StringUtil::Join(column, "."));
				}
				if (decision.verdict == FunctionVerdict::ADMITTED && name.Path().size() == 1 &&
				    !StringUtil::CIEquals(decision.key.database, "system")) {
					// ... and a bare name is what the node's default database has by then, not the function granted
					throw BinderException(
					    "acl admin: the definition calls \"%s\" - a function that is not the system's "
					    "is written whole in a stored body: %s",
					    name.Name().GetIdentifierName(), decision.key.ToString());
				}
				if (decision.verdict == FunctionVerdict::ADMITTED && decision.user_context) {
					// spec 264: granted AS USER, it runs in the caller's context - a stored body runs in the node's
					NoteDenyReason(Reason::FUNCTION_DENIED);
					throw BinderException("acl admin: the definition calls \"%s\", which its author may call in the "
					                      "user's context only (AS USER) - a definition does so with acl_user_call",
					                      name.Name().GetIdentifierName());
				}
				if (decision.verdict != FunctionVerdict::ADMITTED) {
					NoteDenyReason(Reason::FUNCTION_DENIED);
					auto shown = string(kind_here == FunctionKind::TABLE ? "table function \"" : "function \"") +
					             name.Name().GetIdentifierName() + "\"";
					throw BinderException("acl admin: the definition calls %s, which its author may not call - a "
					                      "stored body runs as the node, so it holds only what the author's own "
					                      "function gate admits (%s)",
					                      shown, decision.Why(shown));
				}
			};
			try {
				WalkBodyCalls(value.ToString(), body.shape, judge);
			} catch (BinderException &) {
				throw;
			} catch (std::exception &ex) {
				throw BinderException("acl admin: a definition body that does not parse cannot be judged: %s",
				                      ErrorData(ex).RawMessage());
			}
		}
	}
}

void AuthorizeRoleTargets(vector<unique_ptr<SQLStatement>> &statements, const PolicyStore::AdminRights &rights,
                          PolicyStore &store) {
	if (rights.passthrough) {
		return;
	}
	auto identity = store.Identity();
	// the issuer / client a mapping to an administering role hangs on: what repoints that trust is privileged. Names
	// compare as the store resolves them, in any case (spec 152: `ALTER ISSUER KC` is issuer kc)
	auto privileged_behind = [&](const string &issuer, const string &client) {
		for (auto &mapping : identity->mappings) {
			bool scoped = false;
			if (StringUtil::CIEquals(mapping.scope_kind, "client")) {
				if (!client.empty() && StringUtil::CIEquals(mapping.scope_name, client)) {
					scoped = true;
				}
				for (auto &each : identity->clients) {
					if (!issuer.empty() && StringUtil::CIEquals(each.name, mapping.scope_name) &&
					    StringUtil::CIEquals(each.issuer, issuer)) {
						scoped = true;
					}
				}
			} else if (!issuer.empty() && StringUtil::CIEquals(mapping.scope_name, issuer)) {
				scoped = true;
			}
			if (scoped && store.RolePrivileged(mapping.role)) {
				return mapping.role;
			}
		}
		return string();
	};
	// each statement's grant of a catalog's manage (the role it goes to), and the batch's own effects, whatever their
	// order (spec 152): sent one after the other a mapping and a manage grant to one role refuse the second, so one
	// batch holding both refuses too
	struct Target {
		string function;
		bool manage = false; // makes its role administer: a catalog's manage, or (spec 264) a right to a policy set
		string manage_role;
	};
	vector<Target> targets;
	unordered_set<string> mapped_here, managed_here;
	for (auto &statement : statements) {
		auto &call = CompiledCall(*statement);
		Target entry;
		entry.function = StringUtil::Lower(call.FunctionName().GetIdentifierName());
		if (entry.function == "acl_grant_catalog") {
			auto caps = ConstantArgument(call, 2, "grant_catalog");
			entry.manage = !caps.empty() && acl_detail::ParseCaps(caps).count("manage");
		} else if (entry.function == "acl_alter_grant") {
			auto field = StringUtil::Lower(ConstantArgument(call, 2, "alter_grant"));
			auto value = ConstantArgument(call, 3, "alter_grant");
			entry.manage = field == "caps" && !value.empty() && acl_detail::ParseCaps(value).count("manage");
		}
		entry.manage = entry.manage || entry.function == "acl_grant_policy_set";
		if (entry.manage) {
			entry.manage_role = ConstantArgument(call, 0, "grant");
			managed_here.insert(entry.manage_role);
		}
		if (entry.function == "acl_map_role") {
			mapped_here.insert(ConstantArgument(call, 4, "map_role"));
		}
		targets.push_back(std::move(entry));
	}
	// spec 264: the native user a role is given to (spec 192), whichever came first; users that cannot be read hold it
	bool users_read = false;
	vector<NativeUser> users;
	auto native_user_of = [&](const string &role) {
		if (!users_read) {
			users = store.NativeUsers();
			users_read = true;
		}
		for (auto &user : users) {
			for (auto &held : user.roles) {
				if (held == role) {
					return user.login;
				}
			}
		}
		return string();
	};
	for (idx_t index = 0; index < statements.size(); index++) {
		auto &call = CompiledCall(*statements[index]);
		auto &target = targets[index];
		if (target.function == "acl_session_view_as") {
			// spec 120.3: the policy bundle's (a point grant on platform.view_as does not reach it), and a view never
			// shows more than the viewer may read: a role holding administration is viewed by passthrough only
			auto why = store.ViewAsRefusal(rights, ConstantArgument(call, 0, "view_as"));
			if (!why.empty()) {
				throw BinderException("acl admin: %s", why);
			}
		}
		string issuer, client;
		if (target.function == "acl_alter_issuer" || target.function == "acl_define_issuer") {
			issuer = ConstantArgument(call, 0, "alter_issuer");
		} else if (target.function == "acl_alter_client") {
			client = ConstantArgument(call, 0, "alter_client");
		} else if (target.function == "acl_define_client") {
			client = ConstantArgument(call, 0, "define_client");
			issuer = ConstantArgument(call, 1, "define_client");
		}
		if (!issuer.empty() || !client.empty()) {
			auto role = privileged_behind(issuer, client);
			if (!role.empty()) {
				throw BinderException("acl admin: %s \"%s\" carries a mapping to \"%s\", which holds administration - "
				                      "changing whom it trusts hands that administration out, so it requires a "
				                      "passthrough scope",
				                      client.empty() ? "issuer" : "client", client.empty() ? issuer : client, role);
			}
		}
		// a grant that makes a mapped role administer a catalog hands it to whoever holds the claim: the
		// order (map first, grant after) must not reach what mapping it afterwards could not
		if (target.manage) {
			bool mapped = mapped_here.count(target.manage_role) > 0;
			for (auto &mapping : identity->mappings) {
				mapped = mapped || mapping.role == target.manage_role;
			}
			if (mapped) {
				throw BinderException("acl admin: \"%s\" is reached by a role mapping, so granting it a "
				                      "catalog's manage or a right to a policy set hands administration to whoever "
				                      "holds the claim - it requires a passthrough scope, as mapping to an "
				                      "administering role does",
				                      target.manage_role);
			}
			auto user = native_user_of(target.manage_role);
			if (!user.empty()) {
				throw BinderException("acl admin: user \"%s\" holds \"%s\", so granting it a catalog's manage or a "
				                      "right to a policy set makes an administrator of them - it requires a "
				                      "passthrough scope, as making such a user does",
				                      user, target.manage_role);
			}
		}
		// spec 192: a native user holding administration is passthrough's to make, change, give a password or drop -
		// else a policy administrator would set an administrator's password and sign in as them
		if (target.function == "acl_create_user" || target.function == "acl_alter_user" ||
		    target.function == "acl_reset_user_password" || target.function == "acl_drop_user") {
			auto login = ConstantArgument(call, 0, "user");
			vector<string> roles;
			if (target.function == "acl_create_user" || target.function == "acl_alter_user") {
				roles = RolesOfUserSpec(ConstantArgument(call, 1, "user"));
			}
			NativeUser existing;
			if (target.function != "acl_create_user" && store.ReadNativeUser(login, existing)) {
				roles.insert(roles.end(), existing.roles.begin(), existing.roles.end());
			}
			for (auto &role : roles) {
				if (managed_here.count(role) || store.RolePrivileged(role)) {
					throw BinderException(
					    "acl admin: user \"%s\" holds \"%s\", which holds administration - a user who "
					    "administers is made, changed and dropped by a passthrough scope",
					    login, role);
				}
			}
		}
		if (target.function != "acl_map_role") {
			continue;
		}
		auto role = ConstantArgument(call, 4, "map_role");
		if (managed_here.count(role)) {
			throw BinderException("acl admin: \"%s\" is given a catalog's manage by this batch, so mapping a claim to "
			                      "it hands that administration out - it requires a passthrough scope",
			                      role);
		}
		if (store.RolePrivileged(role)) {
			throw BinderException("acl admin: \"%s\" holds administration, so mapping a claim to it hands that "
			                      "administration out - it requires a passthrough scope, as granting the bundle does",
			                      role);
		}
	}
}

namespace {

[[noreturn]] void ThrowPartialNode(const string &group) {
	NoteDenyReason(Reason::MGMT_UNAUTHORIZED);
	throw BinderException("acl: this node attaches the sources of group \"%s\" only - run it on a node of a group "
	                      "that attaches every source",
	                      group);
}

} // namespace

namespace {

//! spec 176: a call that writes nothing the sources judge - the node's operation (OPERATE), console_info (OPEN) and
//! view-as, which sets the session's mode, never the policy (spec 120.3; a session in it must be able to leave it)
bool CallIsExempt(SQLStatement &statement) {
	auto target = StringUtil::Lower(CompiledCall(statement).FunctionName().GetIdentifierName());
	auto function = PlatformFunctionByTarget(target);
	return target == "acl_session_view_as" ||
	       (function && (function->right == PlatformRight::OPERATE || function->right == PlatformRight::OPEN));
}

} // namespace

void RefuseWritesOnPartialNode(const vector<unique_ptr<SQLStatement>> &statements, PolicyStore &store) {
	// the exempt calls first: the node's operation must not depend on reading the policy catalog (an incident is
	// when it is unreachable), and a batch of them costs no read
	bool writes = false;
	for (auto &statement : statements) {
		if (!CallIsExempt(*statement)) {
			writes = true;
		}
	}
	if (!writes) {
		return;
	}
	auto group = store.PartialSourcesGroup();
	if (!group.empty()) {
		ThrowPartialNode(group);
	}
}

namespace {

//! spec 232: the lazy sources a management call may probe - those its own arguments name (a physical name, a body), and
//! those under what it is about: the object of a grant, else its whole catalog. False: a call this cannot say of
bool SourcesOfCall(FunctionExpression &call, const PlatformFunction &function, PolicyStore &store,
                   const vector<string> &lazy, case_insensitive_set_t &wake) {
	vector<string> arguments;
	for (auto &child : call.GetArguments()) {
		auto &expression = child.GetExpression();
		if (expression.GetExpressionClass() != ExpressionClass::CONSTANT) {
			return false;
		}
		auto value = expression.Cast<ConstantExpression>().GetLiteral().ToValue();
		arguments.push_back(value.IsNull() ? string() : value.ToString());
	}
	for (auto &alias : lazy) {
		// the text as it is, never read as a name: an argument may be JSON, whose quotes are escaped. Over-reading
		// attaches a source for nothing; an alias that JSON itself would escape is always attached
		auto folded = StringUtil::Lower(alias);
		bool named = folded.find_first_of("\"\\") != string::npos;
		for (auto &argument : arguments) {
			named = named || StringUtil::Lower(argument).find(folded) != string::npos;
		}
		if (named) {
			wake.insert(alias);
		}
	}
	if (function.catalog_arg < 0) {
		return true;
	}
	auto at = NumericCast<idx_t>(function.catalog_arg);
	if (at >= arguments.size() || arguments[at].empty()) {
		return false; // no catalog named: every catalog
	}
	auto vcat = store.SpellCatalog(CatalogKey(arguments[at], function.name, "catalog"));
	auto target = string(function.target);
	string object;
	if ((target == "acl_grant_object" || target == "acl_revoke_object") && at + 1 < arguments.size()) {
		object = store.SpellName(vcat, NameKey(arguments[at + 1], function.name, "object"));
	}
	for (auto &alias : SourcesRead(store, vcat, object, lazy)) {
		wake.insert(alias);
	}
	return true;
}

} // namespace

void WakeLazySourcesForCalls(const vector<unique_ptr<SQLStatement>> &statements, PolicyStore &store) {
	auto lazy = store.LazySources();
	if (lazy.empty()) {
		return;
	}
	case_insensitive_set_t wake;
	for (auto &statement : statements) {
		if (CallIsExempt(*statement)) {
			continue;
		}
		auto function =
		    PlatformFunctionByTarget(StringUtil::Lower(CompiledCall(*statement).FunctionName().GetIdentifierName()));
		// the profile's writes (INFRASTRUCTURE) judge no stored fact against a source
		if (function && function->right == PlatformRight::INFRASTRUCTURE) {
			continue;
		}
		bool known = false;
		try {
			known = function && store.catalog && !store.catalog->FunctionMode() &&
			        SourcesOfCall(CompiledCall(*statement), *function, store, lazy, wake);
		} catch (std::exception &) { // NOLINT: what cannot be read here is the call's own to refuse
		}
		if (!known) {
			WakeLazySources(store);
			return;
		}
	}
	for (auto &alias : wake) {
		try {
			store.node_traits.attach_on_demand(alias);
		} catch (std::exception &) { // NOLINT: the probe names what it could not read
		}
	}
}

void WakeLazySources(PolicyStore &store) {
	// spec 177: a policy write probes what it stores against the sources, and the check reads them all - the node's
	// lazy sources are attached first. Best effort: a source that does not attach is the probe's to report, as a
	// source that is down
	for (auto &alias : store.LazySources()) {
		try {
			store.node_traits.attach_on_demand(alias);
		} catch (std::exception &) { // NOLINT: the probe names what it could not read
		}
	}
}

void AuthorizeMgmt(vector<unique_ptr<SQLStatement>> &statements, const PolicyStore::AdminRights &rights) {
	for (auto &statement : statements) {
		AuthorizeAdminCall(*statement, rights);
	}
}

//===--------------------------------------------------------------------===//
// A top-level platform.<op>(…) call
//===--------------------------------------------------------------------===//

namespace {

vector<string> PartsOf(const QualifiedName &name) {
	vector<string> parts;
	for (auto &part : name.Path()) {
		if (!part.empty()) {
			parts.push_back(part.GetIdentifierName());
		}
	}
	return parts;
}

//! The platform function a call names, or nullptr
optional_ptr<const PlatformFunction> PlatformCallOf(const ParsedExpression &expr) {
	if (expr.GetExpressionClass() != ExpressionClass::FUNCTION) {
		return nullptr;
	}
	string leaf;
	if (!PlatformObjectName(PartsOf(expr.Cast<FunctionExpression>().GetQualifiedName()), leaf)) {
		return nullptr;
	}
	return FindPlatformFunction(leaf);
}

//! Fold an argument written as a constant - a literal, a list literal of them, a struct literal - into its
//! value; false for anything else (a parameter is answered by the caller)
bool FoldConstant(const ParsedExpression &expr, Value &out) {
	if (expr.GetExpressionClass() == ExpressionClass::CONSTANT) {
		out = expr.Cast<ConstantExpression>().GetLiteral().ToValue();
		return true;
	}
	if (expr.GetExpressionClass() != ExpressionClass::FUNCTION) {
		return false;
	}
	auto &function = expr.Cast<FunctionExpression>();
	auto name = StringUtil::Lower(function.FunctionName().GetIdentifierName());
	if (name != "list_value" && name != "array_value") {
		return false;
	}
	vector<Value> items;
	for (auto &argument : function.GetArguments()) {
		if (argument.HasName()) {
			return false;
		}
		Value item;
		if (!FoldConstant(argument.GetExpression(), item)) {
			return false;
		}
		items.push_back(item.IsNull() ? Value(LogicalType::VARCHAR) : Value(item.ToString()));
	}
	out = Value::LIST(LogicalType::VARCHAR, std::move(items));
	return true;
}

//! A capability list (`['select', 'insert']`) as the caps JSON the target takes
string CapsJson(const Value &value) {
	vector<string> entries;
	case_insensitive_set_t named;
	for (auto &item : ListValue::GetChildren(value)) {
		if (item.IsNull()) {
			continue;
		}
		auto capability = StringUtil::Lower(item.ToString());
		StringUtil::Trim(capability);
		if (!capability.empty() && named.insert(capability).second) { // each once, an empty item none
			entries.push_back(JsonQuote(capability) + ": true");
		}
	}
	return "{" + StringUtil::Join(entries, ", ") + "}";
}

//! The argument as the target signature takes it
unique_ptr<ParsedExpression> TypedArgument(const PlatformFunction &function, const PlatformParam &param,
                                           unique_ptr<ParsedExpression> expr) {
	if (expr->GetExpressionClass() == ExpressionClass::PARAMETER) {
		if (param.authz) {
			throw BinderException("acl admin: platform.%s: \"%s\" carries authorization and must be a constant, not "
			                      "a parameter - it is judged before the call runs",
			                      function.name, param.name);
		}
		return expr;
	}
	Value value;
	if (!FoldConstant(*expr, value)) {
		throw BinderException("acl admin: platform.%s: \"%s\" takes a constant%s - a management call reads no "
		                      "data",
		                      function.name, param.name, param.authz ? "" : " or a parameter");
	}
	auto type = string(param.type);
	if (value.type().id() == LogicalTypeId::LIST) {
		if (type == LV) {
			return ConstantExpression::FromValue(value);
		}
		auto name = string(param.name);
		if (name == "caps") {
			return ConstantExpression::FromValue(Value(CapsJson(value)));
		}
		// a list where the target takes text: the csv the grammar writes (columns, claims, members)
		vector<string> items;
		for (auto &item : ListValue::GetChildren(value)) {
			if (!item.IsNull()) {
				items.push_back(item.ToString());
			}
		}
		return ConstantExpression::FromValue(Value(StringUtil::Join(items, ", ")));
	}
	if (value.IsNull()) {
		// an explicit NULL is the argument left out: the target's fallback (a NULL would make the call NULL)
		if (type == B) {
			return ConstantExpression::FromValue(Value::BOOLEAN(false));
		}
		if (type == LV) {
			return ConstantExpression::FromValue(Value::LIST(LogicalType::VARCHAR, {}));
		}
		return ConstantExpression::FromValue(FallbackOf(param));
	}
	if (type == B) {
		if (value.type().id() == LogicalTypeId::BOOLEAN) {
			return ConstantExpression::FromValue(value);
		}
		auto text = StringUtil::Lower(value.ToString());
		if (text != "true" && text != "false") {
			throw BinderException("acl admin: platform.%s: \"%s\" is true or false", function.name, param.name);
		}
		return ConstantExpression::FromValue(Value::BOOLEAN(text == "true"));
	}
	if (type == LV) {
		return ConstantExpression::FromValue(Value(value.ToString()));
	}
	// text: a boolean written for an `allowed` / `is_default` flag is its word
	if (value.type().id() == LogicalTypeId::BOOLEAN) {
		return ConstantExpression::FromValue(Value(BooleanValue::Get(value) ? "true" : "false"));
	}
	return ConstantExpression::FromValue(Value(value.ToString()));
}

//! The call's arguments put in the target's places: named ones by name, gaps filled with NULL up to the
//! smallest signature that takes them
vector<unique_ptr<ParsedExpression>> PlaceArguments(const PlatformFunction &function, FunctionExpression &call) {
	vector<unique_ptr<ParsedExpression>> slots(function.params.size());
	idx_t positional = 0;
	bool named_seen = false;
	for (auto &argument : call.GetArgumentsMutable()) {
		idx_t index;
		if (argument.HasName()) {
			named_seen = true;
			auto written = argument.GetName().GetIdentifierName();
			index = DConstants::INVALID_INDEX;
			for (idx_t i = 0; i < function.params.size(); i++) {
				if (StringUtil::CIEquals(function.params[i].name, written)) {
					index = i;
				}
			}
			if (index == DConstants::INVALID_INDEX) {
				vector<string> names;
				for (auto &param : function.params) {
					names.emplace_back(param.name);
				}
				throw BinderException("acl admin: platform.%s takes no argument \"%s\" (it takes: %s)", function.name,
				                      written, StringUtil::Join(names, ", "));
			}
		} else {
			if (named_seen) {
				throw BinderException("acl admin: platform.%s: a positional argument after a named one", function.name);
			}
			index = positional++;
			if (index >= function.params.size()) {
				throw BinderException("acl admin: platform.%s takes at most %llu arguments", function.name,
				                      function.params.size());
			}
		}
		if (slots[index]) {
			throw BinderException("acl admin: platform.%s: \"%s\" is given twice", function.name,
			                      function.params[index].name);
		}
		slots[index] = TypedArgument(function, function.params[index], std::move(argument.GetExpressionMutable()));
	}
	idx_t needed = 0;
	for (idx_t i = 0; i < slots.size(); i++) {
		if (slots[i]) {
			needed = i + 1;
		}
	}
	idx_t arity = DConstants::INVALID_INDEX;
	for (auto candidate : function.arities) {
		if (candidate >= needed) {
			arity = candidate;
			break;
		}
	}
	if (arity == DConstants::INVALID_INDEX) {
		throw BinderException("acl admin: platform.%s takes at most %llu arguments", function.name,
		                      function.arities.back());
	}
	vector<unique_ptr<ParsedExpression>> out;
	for (idx_t i = 0; i < arity; i++) {
		if (slots[i]) {
			out.push_back(std::move(slots[i]));
		} else {
			// a gap before an argument given (or below the smallest signature): the target's own fallback
			auto &param = function.params[i];
			auto type = string(param.type);
			if (type == B) {
				out.push_back(ConstantExpression::FromValue(Value::BOOLEAN(false)));
			} else if (type == LV) {
				out.push_back(ConstantExpression::FromValue(Value::LIST(LogicalType::VARCHAR, {})));
			} else {
				out.push_back(ConstantExpression::FromValue(FallbackOf(param)));
			}
		}
	}
	return out;
}

//! `SELECT * FROM platform.<read function>(…)` and nothing else
bool TopLevelRead(SelectStatement &statement, FunctionExpression *&call) {
	if (!statement.node || statement.node->type != QueryNodeType::SELECT_NODE) {
		return false;
	}
	auto &node = statement.node->Cast<SelectNode>();
	if (node.select_list.size() != 1 || node.select_list[0]->GetExpressionClass() != ExpressionClass::STAR ||
	    !node.from_table || node.from_table->type != TableReferenceType::TABLE_FUNCTION) {
		return false;
	}
	auto &star = node.select_list[0]->Cast<StarExpression>();
	if (!star.ExcludeList().empty() || !star.ReplaceList().empty() || !star.RenameList().empty() || star.IsColumns() ||
	    star.Expression() || !star.RelationName().empty()) {
		return false;
	}
	auto &ref = node.from_table->Cast<TableFunctionRef>();
	if (!ref.function || !PlatformCallOf(*ref.function) || !ref.alias.empty() || !ref.column_name_alias.empty() ||
	    ref.subquery || ref.sample) {
		return false;
	}
	bool bare = !node.where_clause && !node.having && !node.qualify && !node.sample &&
	            node.groups.group_expressions.empty() && node.groups.grouping_sets.empty() && node.modifiers.empty() &&
	            node.cte_map.map.empty();
	if (!bare) {
		return false;
	}
	call = &ref.function->Cast<FunctionExpression>();
	return true;
}

//! The bare top-level shape: one item, no FROM, nothing that would make the call per row or conditional
bool TopLevelSelect(SelectStatement &statement, FunctionExpression *&call) {
	if (!statement.node || statement.node->type != QueryNodeType::SELECT_NODE) {
		return false;
	}
	auto &node = statement.node->Cast<SelectNode>();
	if (node.select_list.size() != 1 || !PlatformCallOf(*node.select_list[0])) {
		return false;
	}
	bool bare = (!node.from_table || node.from_table->type == TableReferenceType::EMPTY_FROM) && !node.where_clause &&
	            !node.having && !node.qualify && !node.sample && node.groups.group_expressions.empty() &&
	            node.groups.grouping_sets.empty() && node.modifiers.empty() && node.cte_map.map.empty();
	if (!bare) {
		return false;
	}
	call = &node.select_list[0]->Cast<FunctionExpression>();
	return true;
}

unique_ptr<SQLStatement> CompiledStatement(const PlatformFunction &function, FunctionExpression &call) {
	if (call.Distinct() || call.Filter() || (call.OrderBy() && !call.OrderBy()->orders.empty())) {
		throw BinderException("acl admin: platform.%s is a management call - no DISTINCT, FILTER or ORDER BY",
		                      function.name);
	}
	auto arguments = PlaceArguments(function, call);
	auto node = make_uniq<SelectNode>();
	if (function.table) {
		node->select_list.push_back(make_uniq<StarExpression>());
		auto ref = make_uniq<TableFunctionRef>();
		ref->function = make_uniq<FunctionExpression>(Identifier(function.target), std::move(arguments));
		node->from_table = std::move(ref);
	} else {
		auto target = make_uniq<FunctionExpression>(Identifier(function.target), std::move(arguments));
		// the user's alias, else the operation's name - what the grammar's form answers too
		target->SetAlias(call.GetAlias().empty() ? Identifier(function.name) : call.GetAlias());
		node->select_list.push_back(std::move(target));
		node->from_table = make_uniq<EmptyTableRef>();
	}
	auto statement = make_uniq<SelectStatement>();
	statement->node = std::move(node);
	return std::move(statement);
}

} // namespace

bool CompilePlatformCall(SQLStatement &statement, unique_ptr<SQLStatement> &compiled) {
	FunctionExpression *call = nullptr;
	bool read_form = false;
	if (statement.type == StatementType::SELECT_STATEMENT) {
		if (!TopLevelSelect(statement.Cast<SelectStatement>(), call) &&
		    !TopLevelRead(statement.Cast<SelectStatement>(), call)) {
			return false;
		}
		read_form = call && !statement.Cast<SelectStatement>().node->Cast<SelectNode>().select_list.empty() &&
		            statement.Cast<SelectStatement>().node->Cast<SelectNode>().select_list[0]->GetExpressionClass() ==
		                ExpressionClass::STAR;
	} else if (statement.type == StatementType::CALL_STATEMENT) {
		auto &function = statement.Cast<CallStatement>().function;
		if (!function || !PlatformCallOf(*function)) {
			return false;
		}
		call = &function->Cast<FunctionExpression>();
	} else {
		return false;
	}
	auto leaf = call->FunctionName().GetIdentifierName();
	auto function = FindPlatformFunction(leaf);
	if (function->table) {
		if (statement.type == StatementType::SELECT_STATEMENT && !read_form) {
			throw BinderException("acl admin: platform.%s is a table function - SELECT * FROM platform.%s(…)",
			                      function->name, function->name);
		}
		if (function->right == PlatformRight::OPEN) {
			return false; // console_info is a read: the rewriter answers it
		}
		// check_catalog: `SELECT * FROM platform.check_catalog(…)` / CALL - the call CHECK VIRTUAL CATALOG
		// is, compiled and audited as it (spec 117 review); inside a larger query the rewriter answers it
	} else if (read_form) {
		return false;
	}
	compiled = CompiledStatement(*function, *call);
	// the user's parameters ride on: the compiled call carries exactly the ones written (the golden rule)
	compiled->named_param_map = statement.named_param_map;
	compiled->has_anonymous_parameters = statement.has_anonymous_parameters;
	compiled->stmt_location = statement.stmt_location;
	return true;
}

//===--------------------------------------------------------------------===//
// The views
//===--------------------------------------------------------------------===//

namespace {

//! The rows of the principal's catalogs only: `vcat` IN its catalogs, compared as names compare
string InCatalogs(const string &column, const std::set<string> &catalogs) {
	vector<string> folded;
	for (auto &catalog : catalogs) {
		folded.push_back(KeyFoldSql(Lit(catalog)));
	}
	if (folded.empty()) {
		return "false";
	}
	return KeyFoldSql(column) + " IN (" + StringUtil::Join(folded, ", ") + ")";
}

string Ident(const string &name) {
	return "\"" + StringUtil::Replace(name, "\"", "\"\"") + "\"";
}

//! `SELECT CAST("c" AS T) AS "c", …` over the body - the view's declared shape, whatever the source says
string Typed(const PlatformView &view, const string &body) {
	vector<string> items;
	for (auto &column : view.columns) {
		items.push_back("CAST(" + Ident(column.name) + " AS " + TypeText(column.type) + ") AS " + Ident(column.name));
	}
	return "SELECT " + StringUtil::Join(items, ", ") + " FROM (" + body + ") __platform_" + view.name;
}

//! spec 181: a session script and its ON ERROR as a view shows them - fail (the default, stored NULL) or continue,
//! NULL where no script is set. Only to the policy bundle: a reader by a point grant on the view sees NULLs (a script
//! is the node's power, and may name what the node reaches)
string ScriptColumnsSql(bool shown) {
	if (!shown) {
		return "NULL::VARCHAR AS \"session_script\", NULL::VARCHAR AS \"session_on_error\", NULL::VARCHAR AS "
		       "\"call_script\", NULL::VARCHAR AS \"call_on_error\"";
	}
	// spec 212: a user context script beside the session's - ON ERROR FAIL CALL is the default, stored NULL
	return "\"session_script\", CASE WHEN \"session_script\" IS NULL THEN NULL ELSE coalesce(\"session_on_error\", "
	       "'fail') END AS \"session_on_error\", \"call_script\", CASE WHEN \"call_script\" IS NULL THEN NULL ELSE "
	       "coalesce(\"call_on_error\", 'fail') END AS \"call_on_error\"";
}

//! spec 195: a catalog grant's stored COLUMNS (spec 158: no writer stores one; a read under it refuses) shown whole, as
//! one item - nothing reads its items
string CatalogGrantColumnsSql() {
	return "CASE WHEN coalesce(trim(\"columns\"), '') = '' THEN []::VARCHAR[] ELSE [\"columns\"] END";
}

//! spec 260: the schema an object's key lies in, as `platform.schemas` writes a path ("main": the root's objects) -
//! what an administrator's tree filters by, a schema at a time
string SchemaColumnSql(const string &key) {
	return "coalesce(nullif(" + KeyParentSql(key) + ", ''), 'main') AS \"schema\"";
}

//! The body of a view read from the policy catalog's tables; empty when the view does not read them
string TableBody(acl_detail::CatalogBackend &catalog, const string &view, bool scoped, const std::set<string> &cats,
                 bool scripts_shown) {
	auto table = [&](const char *name) {
		return catalog.Tbl(name);
	};
	auto where = [&](const string &column) {
		return scoped ? " WHERE " + InCatalogs(column, cats) : string();
	};
	if (view == "catalogs") {
		return "SELECT \"vcat\" AS \"catalog\", \"comment\" FROM " + table("catalogs") + where("\"vcat\"");
	}
	if (view == "relations") {
		return "SELECT \"vcat\" AS \"catalog\", \"vname\" AS \"name\", \"form\", \"phys\", \"view_sql\", \"rls\","
		       " \"rls_checked\", \"origin\", \"comment\", \"alias_types\", \"enum_types\", \"created_by\", " +
		       SchemaColumnSql("\"vname\"") + " FROM " + table("relations") + where("\"vcat\"");
	}
	if (view == "relation_columns") {
		return "SELECT \"vcat\" AS \"catalog\", \"vname\" AS \"relation\", \"pos\", \"name\", \"expr\", \"nullable\" "
		       "FROM " +
		       table("relation_columns") + where("\"vcat\"");
	}
	if (view == "write_values") {
		return "SELECT \"vcat\" AS \"catalog\", \"vname\" AS \"relation\", \"verb\", \"pos\", \"column\", \"expr\" "
		       "FROM " +
		       table("relation_write_values") + where("\"vcat\"");
	}
	if (view == "schemas") {
		return "SELECT \"vcat\" AS \"catalog\", \"path\", \"phys_path\", \"origin\", \"comment\", \"created_by\" "
		       "FROM " +
		       table("schemas") + where("\"vcat\"");
	}
	if (view == "functions") {
		return "SELECT \"vcat\" AS \"catalog\", \"vname\" AS \"name\", \"kind\", \"form\", \"target\", \"template\","
		       " acl_platform_params(\"params\") AS \"params\", \"comment\", \"created_by\", " +
		       SchemaColumnSql("\"vname\"") + " FROM " + table("functions") + where("\"vcat\"");
	}
	if (view == "function_columns") {
		return "SELECT \"vcat\" AS \"catalog\", \"vname\" AS \"function\", \"kind\", \"pos\", \"name\", \"type\","
		       " \"comment\", \"nullable\" FROM " +
		       table("object_columns") + " WHERE \"kind\" <> 'relation'" +
		       (scoped ? " AND " + InCatalogs("\"vcat\"", cats) : string());
	}
	if (view == "references") {
		return "SELECT \"vcat\" AS \"catalog\", \"name\", \"from_vname\" AS \"from_object\", \"to_vname\" AS "
		       "\"to_object\", \"to_kind\", \"expr\" AS \"expression\", \"cardinality\", \"optional\", "
		       "\"join_method\", \"comment\", \"created_by\", " +
		       SchemaColumnSql("\"from_vname\"") + " FROM " + table("references") + where("\"vcat\"");
	}
	if (view == "reference_columns") {
		return "SELECT \"vcat\" AS \"catalog\", \"name\" AS \"reference\", \"pos\", \"side\", \"column\", \"param\" "
		       "FROM " +
		       table("reference_columns") + where("\"vcat\"");
	}
	if (view == "keys") {
		return "SELECT \"vcat\" AS \"catalog\", \"vname\" AS \"object\", \"kind\", \"pos\", \"column\" FROM " +
		       table("keys") + where("\"vcat\"");
	}
	if (view == "roles") {
		if (scoped) {
			// a catalog admin sees the NAMES of the roles holding its catalogs, nothing about them
			return "SELECT DISTINCT \"role\", NULL AS \"comment\", NULL AS \"session_script\", NULL AS "
			       "\"session_on_error\", NULL AS \"call_script\", NULL AS \"call_on_error\", NULL::VARCHAR[] AS "
			       "\"act_for\", NULL::VARCHAR[] AS \"doors\" FROM " +
			       table("role_catalogs") + where("\"vcat\"");
		}
		// spec 181: ON ERROR as written - FAIL SESSION is the default, stored as NULL. Spec 223: the roles it may act
		// for, by name. Spec 251: its doors - NULL is none stated, [] is none
		return "SELECT \"role\", \"comment\", " + ScriptColumnsSql(scripts_shown) +
		       ", (SELECT list(a.\"target\" ORDER BY a.\"target\") FROM " + table("role_act_for") +
		       " a WHERE a.\"role\" = r.\"role\") AS \"act_for\", (SELECT CASE WHEN count(*) > 0 THEN "
		       "coalesce(list(d.\"door\" ORDER BY d.\"door\") FILTER (WHERE d.\"door\" <> ''), []) END FROM " +
		       table("role_doors") + " d WHERE d.\"role\" = r.\"role\") AS \"doors\" FROM " + table("roles") + " r";
	}
	if (view == "role_claims") {
		return "SELECT \"role\", \"claim\", \"value\" FROM " + table("role_claims");
	}
	if (view == "grants") {
		return "SELECT \"role\", \"vcat\" AS \"catalog\", \"is_main\", acl_platform_caps(\"caps\") AS \"caps\", "
		       "\"rls\", \"rls_checked\", " +
		       CatalogGrantColumnsSql() + " AS \"columns\", \"versions\", \"comment\" FROM " + table("role_catalogs") +
		       where("\"vcat\"");
	}
	if (view == "schema_grants") {
		return "SELECT \"role\", \"vcat\" AS \"catalog\", \"schema_path\", acl_platform_caps(\"caps\") AS \"caps\", "
		       "\"inherited\", \"into\", \"virtual_only\", \"comment\" FROM " +
		       table("role_schemas") + where("\"vcat\"");
	}
	if (view == "object_grants") {
		return "SELECT \"role\", \"vcat\" AS \"catalog\", \"vname\" AS \"object\", acl_platform_caps(\"caps\") AS "
		       "\"caps\", \"rls\", \"rls_checked\", acl_platform_grant_columns(\"columns\") AS \"columns\", "
		       "\"versions\", acl_platform_grant_masks(\"masks\") AS \"masks\", \"comment\" FROM " +
		       table("role_object_caps") + where("\"vcat\"");
	}
	if (view == "admins") {
		return "SELECT \"role\", \"scope\", nullif(\"vcat\", '') AS \"catalog\" FROM " + table("admins");
	}
	if (view == "platform_grants") {
		return "SELECT \"role\", \"object\", \"kind\", \"allowed\" FROM " + table("platform_grants");
	}
	if (view == "issuers") {
		return "SELECT \"name\", \"url\", \"secret_service\", \"secret\", coalesce(\"kubernetes\", false) AS "
		       "\"kubernetes\" FROM " +
		       table("issuers");
	}
	if (view == "clients") {
		return "SELECT \"name\", \"issuer\", acl_platform_list(\"audiences\") AS \"audiences\", "
		       "acl_platform_list(\"azp\") AS \"azp\", acl_platform_conditions(\"requires\") AS \"requires\", "
		       "acl_platform_list(\"roles_from\") AS \"roles_from\", acl_platform_list(\"roles_constant\") AS "
		       "\"roles_constant\", \"unmapped\", acl_platform_attributes(\"attributes\") AS \"attributes\", "
		       "acl_platform_list(\"subject\") AS \"subject\", \"token_type\", \"client_id\", "
		       "acl_platform_list(\"flows\") AS \"flows\", \"secret_service\", \"secret\", \"implicit\" FROM " +
		       table("clients");
	}
	if (view == "role_mappings") {
		return "SELECT \"scope_kind\", \"scope_name\", \"source\", \"external_value\", \"role\" FROM " +
		       table("role_mappings");
	}
	if (view == "resource_groups") {
		return "SELECT \"group\", \"window_start\", \"window_max\", \"batch_bytes\", \"max_result_rows\", "
		       "\"queue_priority\", \"max_sessions\", \"comment\", \"is_default\", " +
		       ScriptColumnsSql(scripts_shown) + " FROM " + table("resource_groups");
	}
	if (view == "policy_sets") {
		return "SELECT \"set\", acl_platform_list(\"parts\") AS \"parts\", acl_platform_list(\"within\") AS "
		       "\"within\", \"repository\", \"comment\" FROM " +
		       table("policy_sets");
	}
	if (view == "policy_set_items") {
		return "SELECT \"set\", \"kind\", nullif(\"vcat\", '') AS \"catalog\", nullif(\"vname\", '') AS \"name\", "
		       "nullif(\"role\", '') AS \"role\" FROM " +
		       table("policy_set_items");
	}
	if (view == "role_resource_groups") {
		return "SELECT \"role\", \"group\", " + ScriptColumnsSql(scripts_shown) + " FROM " +
		       table("role_resource_groups");
	}
	return string();
}

//! spec 215: platform.source_cache_resets over acl_source_cache_resets() - the script only to the policy bundle (a
//! script is the node's power, as a session script: a reader by a point grant or a catalog admin sees NULL), a catalog
//! admin only the databases its catalogs are over (relations' and live aliases' physical heads)
string SourceCacheResetsBody(PolicyStore &store, bool scoped, const PolicyStore::AdminRights &rights) {
	string body = string("SELECT \"database\", \"type\", \"attached\", \"level\", ") +
	              (rights.Policy() ? "\"sql\"" : "NULL::VARCHAR AS \"sql\"") +
	              ", \"origin\" FROM acl_source_cache_resets()";
	if (scoped) {
		std::set<string> folded;
		for (auto &vcat : rights.catalogs) {
			for (auto &database : store.CatalogSourceDatabases(nullptr, vcat)) {
				folded.insert(Lit(KeyFold(database)));
			}
		}
		body += folded.empty() ? " WHERE false"
		                       : " WHERE " + KeyFoldSql("\"database\"") + " IN (" +
		                             StringUtil::Join(vector<string>(folded.begin(), folded.end()), ", ") + ")";
	}
	return body;
}

//! The body of a view read through a function (any mode of the store); empty when it is not one
string FunctionBody(const string &view) {
	if (view == "jwks_cache") {
		return "SELECT * FROM acl_jwks_cache()";
	}
	if (view == "users") {
		return "SELECT * FROM acl_users()";
	}
	if (view == "function_categories" || view == "function_category_members" || view == "function_grants") {
		return "SELECT * FROM acl_" + view + "()";
	}
	if (view == "function_status") {
		return "SELECT \"database\", \"schema\", \"name\", \"kind\", \"function_type\", \"categories\", \"status\","
		       " \"present\" FROM acl_function_status()";
	}
	if (view == "catalog_schema") {
		return "SELECT s.build AS \"build\", s.build_min_reader AS \"build_min_reader\", s.catalog AS \"catalog\","
		       " s.min_reader AS \"min_reader\", s.mode AS \"mode\" FROM (SELECT acl_catalog_schema() AS s)";
	}
	if (view == "sessions" || view == "node_load" || view == "node_doors" || view == "node_streams") {
		return "SELECT * FROM acl_platform_" + view + "()";
	}
	if (view == "audit_events") {
		return "SELECT \"ts\", \"seq\", \"kind\", \"level\", \"door\", \"session\", \"subject\", \"issuer\","
		       " \"roles\", \"statement\", \"objects\", \"verdict\", \"reason_code\", \"reason\", \"correlation_id\","
		       " \"traceparent\", \"trace_minted\", \"rows\", \"duration_us\", \"detail\", \"actor_subject\","
		       " \"actor_session\" FROM acl_audit_events()";
	}
	if (view == "drain") {
		return "SELECT acl_drain_status() = 'draining' AS \"draining\", acl_session_count() AS \"sessions\"";
	}
	if (view == "traces") {
		return "SELECT * FROM acl_traces('')"; // read through PlatformTracesSql, which names its reader's scope
	}
	if (view == "lineage_status") {
		return "SELECT acl_lineage_status() AS \"status\", acl_lineage_status() = 'on' AS \"sending\","
		       " current_setting('acl_lineage_level') AS \"level\", current_setting('acl_lineage_namespace') AS "
		       "\"namespace\"";
	}
	return string();
}

} // namespace

bool PlatformViewSql(PolicyStore &store, const PolicyStore::AdminRights &rights, const string &name, string &sql) {
	auto view = FindPlatformView(name);
	if (!view) {
		return false;
	}
	PlatformAccess access;
	access.rights = &rights;
	bool scoped = false;
	if (!access.ReadsView(*view, scoped)) {
		return false;
	}
	auto body = view->body ? string(view->body) : FunctionBody(view->name);
	if (StringUtil::CIEquals(view->name, "source_cache_resets")) {
		body = SourceCacheResetsBody(store, scoped, rights);
	}
	if (body.empty()) {
		if (!store.catalog || store.catalog->FunctionMode()) {
			NoteDenyReason(Reason::UNAVAILABLE);
			throw BinderException("acl_rewrite: platform.%s needs a policy catalog - this policy source cannot "
			                      "enumerate it (acl_use_db)",
			                      view->name);
		}
		body = TableBody(*store.catalog, view->name, scoped, rights.catalogs, rights.Policy());
	}
	sql = Typed(*view, body);
	return true;
}

bool PlatformTracesSql(PolicyStore &store, const PolicyStore::AdminRights &rights, const Principal &principal,
                       bool quack, string &sql) {
	auto view = FindPlatformView("traces");
	if (!view) {
		return false;
	}
	PlatformAccess access;
	access.rights = &rights;
	bool scoped = false;
	TraceReadScope scope;
	if (!quack && access.ReadsView(*view, scoped)) {
		// the node's reader: every principal's statements, never a literal of theirs nor more of an error than its
		// class
		scope.all = true;
		scope.redact = true;
	} else if (store.PrincipalMainCap(principal, "trace")) {
		// its own: by its identity, or - a role a gateway asserts, which is no person - by the session it reads from
		scope.identity = TraceIdentity(principal);
		scope.session = principal.session;
	} else {
		return false;
	}
	auto key = store.traces.NoteScope(std::move(scope));
	sql = Typed(*view, "SELECT * FROM acl_traces('" + key + "')");
	return true;
}

bool PlatformReadFunctionSql(PolicyStore &store, const Principal &principal, const PolicyStore::AdminRights &rights,
                             const string &name, const vector<Value> &arguments, string &sql) {
	auto function = FindPlatformFunction(name);
	if (!function || !function->table) {
		return false;
	}
	PlatformAccess access;
	access.rights = &rights;
	if (!access.CallsFunction(*function)) {
		return false;
	}
	if (function->right == PlatformRight::OPEN) {
		// console_info(): what a console reads to show only what works
		if (!arguments.empty()) {
			throw BinderException("acl_rewrite: platform.console_info takes no arguments");
		}
		string build;
#ifdef EXT_VERSION_ACL
		build = EXT_VERSION_ACL;
#endif
		auto list = [](const vector<string> &items) {
			vector<string> quoted;
			for (auto &item : items) {
				quoted.push_back(Lit(item));
			}
			return "[" + StringUtil::Join(quoted, ", ") + "]::VARCHAR[]";
		};
		vector<string> views, functions, catalogs(rights.catalogs.begin(), rights.catalogs.end());
		for (auto &view : Views()) {
			views.emplace_back(view.name);
		}
		for (auto &each : Functions()) {
			functions.emplace_back(each.name);
		}
		auto bundles = rights.Bundles();
		vector<string> readable, callable;
		// spec 125: a standalone node refuses the profile's writes and its drift (spec 118.2), so it does not offer
		// them - the profile's reads stay, they read on any node
		bool cluster_node = store.ClusterNode();
		for (auto &view : Views()) {
			bool scoped;
			if (access.ReadsView(view, scoped) && (cluster_node || !StringUtil::CIEquals(view.name, "drift"))) {
				readable.emplace_back(view.name);
			}
		}
		for (auto &each : Functions()) {
			if (access.CallsFunction(each) && (cluster_node || each.right != PlatformRight::INFRASTRUCTURE)) {
				callable.emplace_back(each.name);
			}
		}
		sql = "SELECT " + Lit(build.empty() ? string("dev") : build) + " AS \"build\", " +
		      std::to_string(AuditHooks::CONTRACT_VERSION) + "::BIGINT AS \"audit_contract\", " +
		      std::to_string(AclConnectionContract::VERSION) +
		      "::BIGINT AS \"connection_contract\", s.build AS \"schema_build\", s.build_min_reader AS "
		      "\"schema_build_min_reader\", s.catalog AS \"schema_catalog\", s.min_reader AS \"schema_min_reader\", "
		      "s.mode AS \"schema_mode\", " +
		      list(views) + " AS \"views\", " + list(functions) + " AS \"functions\", " + list(readable) +
		      " AS \"my_views\", " + list(callable) + " AS \"my_functions\", " + list(bundles) + " AS \"bundles\", " +
		      list(catalogs) + " AS \"admin_catalogs\", " + Lit(cluster_node ? "cluster" : "standalone") +
		      " AS \"deployment\", " + list(GrantableAdminScopes()) +
		      " AS \"scopes\" FROM (SELECT acl_catalog_schema() AS s)";
		return true;
	}
	if (function->right == PlatformRight::EACH_ENTRY) {
		throw BinderException("acl_rewrite: platform.%s is a management statement of its own, never part of a query",
		                      function->name);
	}
	// check_catalog([vcat]), effective_rights(role, catalog[, object]), exposures(source[, …]): the authorizer
	// judges each like its grammar / its right (spec 117, 120)
	if (std::find(function->arities.begin(), function->arities.end(), arguments.size()) == function->arities.end()) {
		throw BinderException("acl_rewrite: platform.%s does not take %llu arguments", function->name,
		                      static_cast<unsigned long long>(arguments.size()));
	}
	vector<unique_ptr<ParsedExpression>> children;
	for (auto &argument : arguments) {
		children.push_back(ConstantExpression::FromValue(argument));
	}
	auto node = make_uniq<SelectNode>();
	node->select_list.push_back(make_uniq<StarExpression>());
	auto ref = make_uniq<TableFunctionRef>();
	ref->function = make_uniq<FunctionExpression>(Identifier(function->target), std::move(children));
	node->from_table = std::move(ref);
	auto statement = make_uniq<SelectStatement>();
	statement->node = std::move(node);
	AuthorizeAdminCall(*statement, rights);
	// spec 176: what probes the stored facts against the sources (the catalog's check, a grant's check) does not run
	// on a node that attaches only part of them - it would answer a source missing that the group never attaches
	if (function->target == string("acl_check_catalog") || function->target == string("acl_check_grant")) {
		auto group = store.PartialSourcesGroup();
		if (!group.empty()) {
			ThrowPartialNode(group);
		}
	}
	if (function->target == string("acl_check_grant")) {
		// spec 177: its body (an RLS naming a table) is qualified and probed below, at parse - before its own wake
		WakeLazySources(store);
	}
	vector<unique_ptr<SQLStatement>> judged;
	judged.push_back(std::move(statement));
	// spec 122: a read function carrying a body (check_grant's RLS and columns) is judged by its author's function
	// gate as the write it stands for would be - and answers what the write stores (spec 160)
	QualifyBodies(judged, store);
	AuthorizeBodies(judged, rights, store, principal);
	AuthorizeSources(judged, rights, store); // spec 264: as the statement of its own is
	sql = judged[0]->ToString();
	return true;
}

//===--------------------------------------------------------------------===//
// The listings' share
//===--------------------------------------------------------------------===//

void PlatformListingCtes(const PolicyStore::AdminRights &rights, string &objects, string &columns,
                         const ListingScope &scope) {
	// rows (path, vname, comment, type) and (path, vname, pos, name, type): the views in `main`, and (spec
	// 118.3) the physical tree under `attached` - a schema row has a NULL vname (an empty schema is a node)
	objects.clear();
	columns.clear();
	PlatformAccess access;
	access.rights = &rights;
	if (!access.Any()) {
		return;
	}
	vector<string> object_rows, column_rows;
	for (auto &view : Views()) {
		bool scoped;
		if (!access.ReadsView(view, scoped)) {
			continue;
		}
		object_rows.push_back("('main', " + Lit(view.name) + ", " + Lit(view.comment) + ", 'VIEW')");
		for (idx_t i = 0; i < view.columns.size(); i++) {
			column_rows.push_back("('main', " + Lit(view.name) + ", " + std::to_string(i + 1) + ", " +
			                      Lit(view.columns[i].name) + ", " + Lit(TypeText(view.columns[i].type)) + ")");
		}
	}
	objects = "SELECT NULL::VARCHAR AS path, NULL::VARCHAR AS vname, NULL::VARCHAR AS comment, NULL::VARCHAR AS type "
	          "WHERE false";
	columns = "SELECT NULL::VARCHAR AS path, NULL::VARCHAR AS vname, NULL::BIGINT AS pos, NULL::VARCHAR AS name, "
	          "NULL::VARCHAR AS type WHERE false";
	if (!object_rows.empty()) {
		objects += " UNION ALL SELECT * FROM (VALUES " + StringUtil::Join(object_rows, ", ") +
		           ") AS p(path, vname, comment, type)";
		columns += " UNION ALL SELECT * FROM (VALUES " + StringUtil::Join(column_rows, ", ") +
		           ") AS p(path, vname, pos, name, type)";
	}
	// the physical tree: every source, or only the granted ones (a catalog admin) - never read otherwise;
	// spec 119: and only what the query asks about - another catalog reads none of it, a schema under
	// `attached` only its source
	bool asks_platform = scope.catalogs.empty();
	for (auto &catalog : scope.catalogs) {
		asks_platform = asks_platform || IsPlatformCatalog(catalog);
	}
	vector<string> asked; // `<alias>[.<schema>]` keys named by an `attached.…` schema filter; empty = every one
	bool asks_tree = asks_platform;
	if (asks_platform && !scope.schemas.empty()) {
		asks_tree = false;
		for (auto &shown : scope.schemas) {
			NamePath path;
			string error;
			if (!NamePath::TryFromKey(NamePath::FromDisplay(shown), path, error) || path.Parts().empty() ||
			    !StringUtil::CIEquals(path.Parts()[0], "attached")) {
				continue;
			}
			asks_tree = true;
			auto parts = path.Parts();
			if (parts.size() == 1) {
				asked.clear(); // the `attached` schema itself: its children are every source
				break;
			}
			asked.push_back(
			    NamePath(vector<string>(parts.begin() + 1, parts.begin() + std::min<idx_t>(parts.size(), 3))).ToKey());
		}
	}
	string sources;
	auto literal_list = [](const vector<string> &keys) {
		vector<string> quoted;
		for (auto &key : keys) {
			quoted.push_back(Lit(key));
		}
		return "[" + StringUtil::Join(quoted, ", ") + "]::VARCHAR[]";
	};
	if (!asks_tree) {
		// nothing of the tree is asked about
	} else if (SeesAllSources(rights)) {
		sources = asked.empty() ? string("NULL") : literal_list(asked);
	} else {
		auto granted = GrantedSources(rights);
		vector<string> keep;
		for (auto &source : granted) {
			NamePath granted_path;
			string error;
			bool wanted = asked.empty();
			for (auto &want : asked) {
				NamePath want_path;
				wanted = wanted || (NamePath::TryFromKey(source, granted_path, error) &&
				                    NamePath::TryFromKey(want, want_path, error) &&
				                    StringUtil::CIEquals(granted_path.Parts()[0], want_path.Parts()[0]));
			}
			if (wanted) {
				keep.push_back(source);
			}
		}
		if (!keep.empty()) {
			sources = literal_list(keep);
		}
	}
	if (!sources.empty()) {
		objects += " UNION ALL SELECT path, vname, comment, type FROM acl_platform_attached(" + sources + ")";
		columns += " UNION ALL SELECT path, vname, pos, name, type FROM acl_platform_attached_columns(" + sources + ")";
	}
}

vector<PlatformFunctionRow> PlatformFunctionRows(const PolicyStore::AdminRights &rights) {
	vector<PlatformFunctionRow> out;
	PlatformAccess access;
	access.rights = &rights;
	for (auto &function : Functions()) {
		if (!access.CallsFunction(function)) {
			continue;
		}
		PlatformFunctionRow row;
		row.name = function.name;
		row.kind = function.table ? "table" : "scalar";
		row.returns = function.returns;
		for (auto &param : function.params) {
			row.parameters.emplace_back(param.name);
			row.parameter_types.push_back(TypeText(param.type));
		}
		row.comment = function.comment;
		out.push_back(std::move(row));
	}
	return out;
}

//===--------------------------------------------------------------------===//
// The node's state and the typed conversions
//===--------------------------------------------------------------------===//

namespace {

struct PlatformInfo : TableFunctionInfo {
	PlatformInfo(shared_ptr<PolicyStore> store_p, string view_p) : store(std::move(store_p)), view(std::move(view_p)) {
	}
	shared_ptr<PolicyStore> store;
	string view;
};

struct PlatformBindData : TableFunctionData {
	shared_ptr<PolicyStore> store;
	string view;
};

struct PlatformRowsState : GlobalTableFunctionState {
	vector<vector<Value>> rows;
	idx_t next = 0;
};

using JsonVal = duckdb_yyjson::yyjson_val;

Value JsonBigint(JsonVal *value) {
	if (!value || !duckdb_yyjson::yyjson_is_num(value)) {
		return Value(LogicalType::BIGINT);
	}
	if (duckdb_yyjson::yyjson_is_int(value)) {
		return Value::BIGINT(duckdb_yyjson::yyjson_get_sint(value));
	}
	return Value::BIGINT(static_cast<int64_t>(duckdb_yyjson::yyjson_get_num(value)));
}

Value JsonBool(JsonVal *value) {
	if (!value || !duckdb_yyjson::yyjson_is_bool(value)) {
		return Value(LogicalType::BOOLEAN);
	}
	return Value::BOOLEAN(duckdb_yyjson::yyjson_get_bool(value));
}

Value JsonText(JsonVal *value) {
	if (!value || !duckdb_yyjson::yyjson_is_str(value)) {
		return Value(LogicalType::VARCHAR);
	}
	return Value(duckdb_yyjson::yyjson_get_str(value));
}

JsonVal *Field(JsonVal *object, const char *name) {
	return object && duckdb_yyjson::yyjson_is_obj(object) ? duckdb_yyjson::yyjson_obj_get(object, name) : nullptr;
}

//! What a JSON value says, as text: a string itself, anything else its JSON
string JsonValueText(JsonVal *value) {
	if (duckdb_yyjson::yyjson_is_str(value)) {
		return duckdb_yyjson::yyjson_get_str(value);
	}
	size_t size = 0;
	auto text = duckdb_yyjson::yyjson_val_write(value, 0, &size);
	if (!text) {
		return string();
	}
	string out(text, size);
	free(text); // NOLINT: yyjson's allocation
	return out;
}

vector<Value> JsonStrings(JsonVal *value) {
	vector<Value> out;
	if (!value || !duckdb_yyjson::yyjson_is_arr(value)) {
		return out;
	}
	duckdb_yyjson::yyjson_arr_iter iter;
	duckdb_yyjson::yyjson_arr_iter_init(value, &iter);
	while (auto item = duckdb_yyjson::yyjson_arr_iter_next(&iter)) {
		out.emplace_back(JsonValueText(item));
	}
	return out;
}

struct JsonDocument {
	explicit JsonDocument(const string &text) {
		doc = duckdb_yyjson::yyjson_read(text.c_str(), text.size(), 0);
	}
	~JsonDocument() {
		if (doc) {
			duckdb_yyjson::yyjson_doc_free(doc);
		}
	}
	JsonDocument(const JsonDocument &) = delete;
	JsonDocument &operator=(const JsonDocument &) = delete;
	JsonVal *Root() const {
		return doc ? duckdb_yyjson::yyjson_doc_get_root(doc) : nullptr;
	}
	duckdb_yyjson::yyjson_doc *doc = nullptr;
};

//! The calling call's own session, when it is a session of that one call (a cookie-less Flight call): the node's
//! listings and counts leave it out - a console reads a node with such calls (spec 066's addendum), and its read is
//! nobody connected to the node
string CallOwnSession(ClientContext &context, PolicyStore &store) {
	auto own = CallingSession(context);
	return !own.empty() && store.SessionPerCall(own) ? own : string();
}

vector<vector<Value>> NodeRows(ClientContext &context, PolicyStore &store, const string &view) {
	vector<vector<Value>> rows;
	if (view == "sessions") {
		auto own = CallOwnSession(context, store);
		for (auto &session : store.SessionList()) {
			if (!own.empty() && session.id == own) {
				continue;
			}
			vector<Value> roles, groups;
			for (auto &role : session.roles) {
				roles.emplace_back(role);
			}
			for (auto &group : session.groups) {
				groups.emplace_back(group);
			}
			auto text = [](const string &value) {
				return value.empty() ? Value(LogicalType::VARCHAR) : Value(value);
			};
			rows.push_back({Value(session.id), text(session.subject), Value::LIST(LogicalType::VARCHAR, roles),
			                text(session.door), Value::BIGINT(session.idle_seconds),
			                session.expires_at > 0 ? Value::TIMESTAMP(Timestamp::FromEpochSeconds(session.expires_at))
			                                       : Value(LogicalType::TIMESTAMP),
			                text(session.level), text(session.level_source), text(session.profile_level),
			                text(session.profile_source), Value::LIST(LogicalType::VARCHAR, groups),
			                text(session.charged_group),
			                session.trace_until_us > 0 ? Value::TIMESTAMPTZ(timestamp_tz_t(session.trace_until_us))
			                                           : Value(LogicalType::TIMESTAMP_TZ),
			                text(session.actor_session)});
		}
		return rows;
	}
	auto &db = DatabaseInstance::GetDatabase(context);
	JsonDocument doc(NodeLoadJson(db, store, CallingSession(context)));
	auto root = doc.Root();
	if (!root) {
		throw BinderException("acl: the load report is not a document");
	}
	if (view == "node_load") {
		auto sessions = Field(root, "sessions");
		vector<Value> door_keys, door_values, group_keys, group_values;
		auto by_door = Field(sessions, "by_door");
		if (by_door && duckdb_yyjson::yyjson_is_obj(by_door)) {
			duckdb_yyjson::yyjson_obj_iter iter;
			duckdb_yyjson::yyjson_obj_iter_init(by_door, &iter);
			while (auto key = duckdb_yyjson::yyjson_obj_iter_next(&iter)) {
				door_keys.emplace_back(duckdb_yyjson::yyjson_get_str(key));
				door_values.push_back(JsonBigint(duckdb_yyjson::yyjson_obj_iter_get_val(key)));
			}
		}
		auto by_group = Field(sessions, "by_group");
		if (by_group && duckdb_yyjson::yyjson_is_obj(by_group)) {
			duckdb_yyjson::yyjson_obj_iter iter;
			duckdb_yyjson::yyjson_obj_iter_init(by_group, &iter);
			while (auto key = duckdb_yyjson::yyjson_obj_iter_next(&iter)) {
				auto entry = duckdb_yyjson::yyjson_obj_iter_get_val(key);
				group_keys.emplace_back(duckdb_yyjson::yyjson_get_str(key));
				child_list_t<Value> pair {{"live", JsonBigint(Field(entry, "live"))},
				                          {"max", JsonBigint(Field(entry, "max"))}};
				group_values.push_back(Value::STRUCT(std::move(pair)));
			}
		}
		auto group_type = MapType::ValueType(GroupsType());
		auto config = Field(root, "config");
		auto admit = Field(root, "admit");
		auto memory = Field(root, "memory");
		// spec 175: since when the node has had no live session, as a time (null while it has one)
		auto idle_since = JsonBigint(Field(sessions, "idle_since"));
		auto idle_at = idle_since.IsNull()
		                   ? Value(LogicalType::TIMESTAMP)
		                   : Value::TIMESTAMP(Timestamp::FromEpochSeconds(idle_since.GetValue<int64_t>()));
		rows.push_back({JsonBool(Field(root, "draining")),
		                JsonText(Field(root, "observe")),
		                JsonText(Field(root, "group")),
		                JsonBool(Field(root, "group_known")),
		                JsonBool(Field(root, "group_default")),
		                JsonBigint(Field(config, "target")),
		                JsonBigint(Field(config, "applied")),
		                JsonBigint(Field(sessions, "live")),
		                JsonBigint(Field(sessions, "max")),
		                Value::MAP(LogicalType::VARCHAR, LogicalType::BIGINT, door_keys, door_values),
		                Value::MAP(LogicalType::VARCHAR, group_type, group_keys, group_values),
		                idle_at,
		                JsonBigint(Field(memory, "used")),
		                JsonBigint(Field(memory, "working")),
		                JsonBigint(Field(memory, "limit")),
		                JsonBigint(Field(memory, "container_used")),
		                JsonBigint(Field(memory, "container_limit")),
		                JsonBigint(Field(memory, "container_reserve")),
		                JsonBigint(Field(memory, "extension")),
		                JsonBigint(Field(memory, "object_cache")),
		                JsonBigint(Field(memory, "temp_used")),
		                JsonBigint(Field(memory, "temp_limit")),
		                JsonBool(Field(memory, "critical")),
		                JsonBool(Field(admit, "new_session")),
		                JsonBool(Field(admit, "new_quack_client")),
		                JsonBool(Field(admit, "new_stream")),
		                JsonBigint(Field(Field(root, "cpu"), "wait_percent"))});
		return rows;
	}
	if (view == "node_doors") {
		auto quack = Field(root, "quack");
		auto doors = Field(quack, "doors");
		if (doors && duckdb_yyjson::yyjson_is_arr(doors)) {
			duckdb_yyjson::yyjson_arr_iter iter;
			duckdb_yyjson::yyjson_arr_iter_init(doors, &iter);
			while (auto door = duckdb_yyjson::yyjson_arr_iter_next(&iter)) {
				rows.push_back({Value("quack"), JsonText(Field(door, "uri")), JsonBigint(Field(quack, "seats")),
				                JsonBigint(Field(door, "seated")), JsonBigint(Field(door, "seats_left"))});
			}
		}
		// spec 250: a TDS door counts its connections; seats are the quack door's
		auto tds = Field(Field(root, "tds"), "doors");
		if (tds && duckdb_yyjson::yyjson_is_arr(tds)) {
			duckdb_yyjson::yyjson_arr_iter iter;
			duckdb_yyjson::yyjson_arr_iter_init(tds, &iter);
			while (auto door = duckdb_yyjson::yyjson_arr_iter_next(&iter)) {
				rows.push_back({Value("tds"), JsonText(Field(door, "uri")), Value(LogicalType::BIGINT),
				                JsonBigint(Field(door, "connections")), Value(LogicalType::BIGINT)});
			}
		}
		return rows;
	}
	// node_streams
	auto streams = Field(root, "streams");
	if (streams && duckdb_yyjson::yyjson_is_obj(streams)) {
		rows.push_back({JsonBigint(Field(streams, "budget_bytes")), JsonBigint(Field(streams, "admit_bytes")),
		                JsonBigint(Field(streams, "held_bytes")), JsonBigint(Field(streams, "producing")),
		                JsonBigint(Field(streams, "queued")), JsonBigint(Field(streams, "refused")),
		                JsonBigint(Field(streams, "parked")), JsonBigint(Field(streams, "forced")),
		                JsonBigint(Field(streams, "promised_bytes")), JsonBigint(Field(streams, "reading")),
		                JsonBigint(Field(streams, "demand_percent"))});
	}
	return rows;
}

unique_ptr<FunctionData> NodeBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                  vector<Identifier> &names) {
	auto bind = make_uniq<PlatformBindData>();
	auto &info = input.info->Cast<PlatformInfo>();
	bind->store = info.store;
	bind->view = info.view;
	auto view = FindPlatformView(bind->view);
	if (!view) {
		throw InternalException("acl platform: no view behind acl_platform_%s", bind->view);
	}
	for (auto &column : view->columns) {
		names.push_back(Identifier(column.name));
		return_types.push_back(TypeOf(column.type));
	}
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> NodeInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<PlatformBindData>();
	auto state = make_uniq<PlatformRowsState>();
	state->rows = NodeRows(context, *bind.store, bind.view);
	return std::move(state);
}

void NodeScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<PlatformRowsState>();
	idx_t count = 0;
	while (state.next < state.rows.size() && count < STANDARD_VECTOR_SIZE) {
		auto &row = state.rows[state.next++];
		for (idx_t col = 0; col < row.size() && col < output.ColumnCount(); col++) {
			output.data[col].SetValue(count, row[col]);
		}
		count++;
	}
	output.SetChildCardinality(count);
}

//! acl_platform_caps(caps_json) -> STRUCT of every capability; NULL when the caps are unstated
void CapsFunc(DataChunk &args, ExpressionState &, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto value = args.GetValue(0, row);
		auto text = value.IsNull() ? string() : value.ToString();
		StringUtil::Trim(text);
		if (text.empty()) {
			result.SetValue(row, Value(CapsType()));
			continue;
		}
		auto caps = acl_detail::ParseCaps(text);
		child_list_t<Value> children;
		for (auto capability : CAPABILITIES) {
			children.emplace_back(capability, Value::BOOLEAN(caps.count(capability) > 0));
		}
		result.SetValue(row, Value::STRUCT(std::move(children)));
	}
}

//! acl_platform_list(text) -> VARCHAR[]: a client's stored list (audiences, flows, …) as the policy reads it
//! (`ReadStoredList`); a row that does not read (the policy refuses it) is one item, its text - a listing neither
//! fails on it nor hides it
void ListFunc(DataChunk &args, ExpressionState &, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto value = args.GetValue(0, row);
		if (value.IsNull()) {
			result.SetValue(row, Value(LogicalType::LIST(LogicalType::VARCHAR)));
			continue;
		}
		vector<Value> items;
		try {
			for (auto &item : ReadStoredList(value.ToString())) {
				items.emplace_back(item);
			}
		} catch (std::exception &) {
			items = {Value(value.ToString())};
		}
		result.SetValue(row, Value::LIST(LogicalType::VARCHAR, std::move(items)));
	}
}

//! acl_platform_params(text) -> VARCHAR[]: a function's stored parameter list read as its probes read it (spec 194's
//! `StoredParameters`): `name` or `name TYPE`, the type as duckdb prints it; a row that does not read is one item, its
//! text - a listing neither fails on it nor hides it
void ParamsFunc(DataChunk &args, ExpressionState &, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto value = args.GetValue(0, row);
		if (value.IsNull()) {
			result.SetValue(row, Value(LogicalType::LIST(LogicalType::VARCHAR)));
			continue;
		}
		auto text = value.ToString();
		StringUtil::Trim(text);
		vector<Value> items;
		auto parameters = StoredParameters(text);
		for (auto &parameter : parameters) {
			auto name = SQLIdentifier::ToString(parameter.name);
			items.emplace_back(parameter.type.empty() ? name : name + " " + parameter.type);
		}
		if (parameters.empty() && !text.empty()) {
			items.emplace_back(text);
		}
		result.SetValue(row, Value::LIST(LogicalType::VARCHAR, std::move(items)));
	}
}

//! acl_platform_map(json_object) -> MAP(VARCHAR, VARCHAR): a string value as itself, anything else as JSON
void MapFunc(DataChunk &args, ExpressionState &, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto value = args.GetValue(0, row);
		vector<Value> keys, values;
		if (!value.IsNull()) {
			JsonDocument doc(value.ToString());
			auto root = doc.Root();
			if (root && duckdb_yyjson::yyjson_is_obj(root)) {
				duckdb_yyjson::yyjson_obj_iter iter;
				duckdb_yyjson::yyjson_obj_iter_init(root, &iter);
				while (auto key = duckdb_yyjson::yyjson_obj_iter_next(&iter)) {
					keys.emplace_back(duckdb_yyjson::yyjson_get_str(key));
					values.emplace_back(JsonValueText(duckdb_yyjson::yyjson_obj_iter_get_val(key)));
				}
			}
		}
		if (value.IsNull()) {
			result.SetValue(row, Value(LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR)));
			continue;
		}
		result.SetValue(row, Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, keys, values));
	}
}

//! acl_platform_conditions(json) -> LIST(STRUCT(path, op, values)): a client's REQUIRE (spec 095)
void ConditionsFunc(DataChunk &args, ExpressionState &, Vector &result) {
	auto item_type = ListType::GetChildType(ConditionsType());
	for (idx_t row = 0; row < args.size(); row++) {
		auto value = args.GetValue(0, row);
		vector<Value> items;
		if (!value.IsNull()) {
			JsonDocument doc(value.ToString());
			auto root = doc.Root();
			if (root && duckdb_yyjson::yyjson_is_arr(root)) {
				duckdb_yyjson::yyjson_arr_iter iter;
				duckdb_yyjson::yyjson_arr_iter_init(root, &iter);
				while (auto item = duckdb_yyjson::yyjson_arr_iter_next(&iter)) {
					child_list_t<Value> children {
					    {"path", JsonText(Field(item, "path"))},
					    {"op", JsonText(Field(item, "op"))},
					    {"values", Value::LIST(LogicalType::VARCHAR, JsonStrings(Field(item, "values")))}};
					items.push_back(Value::STRUCT(std::move(children)));
				}
			}
		}
		result.SetValue(row, Value::LIST(item_type, std::move(items)));
	}
}

//! acl_platform_attributes(json) -> LIST(STRUCT(name, paths, constant)): a client's ATTRIBUTES (spec 095)
void AttributesFunc(DataChunk &args, ExpressionState &, Vector &result) {
	auto item_type = ListType::GetChildType(AttributesType());
	for (idx_t row = 0; row < args.size(); row++) {
		auto value = args.GetValue(0, row);
		vector<Value> items;
		if (!value.IsNull()) {
			JsonDocument doc(value.ToString());
			auto root = doc.Root();
			if (root && duckdb_yyjson::yyjson_is_arr(root)) {
				duckdb_yyjson::yyjson_arr_iter iter;
				duckdb_yyjson::yyjson_arr_iter_init(root, &iter);
				while (auto item = duckdb_yyjson::yyjson_arr_iter_next(&iter)) {
					child_list_t<Value> children {
					    {"name", JsonText(Field(item, "name"))},
					    {"paths", Value::LIST(LogicalType::VARCHAR, JsonStrings(Field(item, "paths")))},
					    {"constant", JsonText(Field(item, "constant"))}};
					items.push_back(Value::STRUCT(std::move(children)));
				}
			}
		}
		result.SetValue(row, Value::LIST(item_type, std::move(items)));
	}
}

//! acl_platform_grant_columns(text) - spec 158: an object grant's stored COLUMNS as GRANT_COLUMNS; NULL when it does
//! not read
void GrantColumnsFunc(DataChunk &args, ExpressionState &, Vector &result) {
	for (idx_t row = 0; row < args.size(); row++) {
		auto value = args.GetValue(0, row);
		try {
			auto test = ReadColumnTest(value.IsNull() ? string() : value.ToString());
			vector<Value> names;
			for (auto &name : test.names) {
				names.emplace_back(name);
			}
			auto mode = test.All() ? "all" : test.kind == acl_detail::ColumnTest::Kind::EXCEPT ? "except" : "only";
			child_list_t<Value> children {{"mode", Value(mode)},
			                              {"names", Value::LIST(LogicalType::VARCHAR, std::move(names))}};
			result.SetValue(row, Value::STRUCT(std::move(children)));
		} catch (std::exception &) {
			result.SetValue(row, Value(GrantColumnsType()));
		}
	}
}

//! acl_platform_grant_masks(text) - spec 158: an object grant's stored MASK as GRANT_MASKS; NULL when it does not read
void GrantMasksFunc(DataChunk &args, ExpressionState &, Vector &result) {
	auto item_type = ListType::GetChildType(GrantMasksType());
	for (idx_t row = 0; row < args.size(); row++) {
		auto value = args.GetValue(0, row);
		try {
			vector<Value> items;
			for (auto &mask : ReadMasks(value.IsNull() ? string() : value.ToString())) {
				child_list_t<Value> children {{"column", Value(mask.first)}, {"mask", Value(mask.second)}};
				items.push_back(Value::STRUCT(std::move(children)));
			}
			result.SetValue(row, Value::LIST(item_type, std::move(items)));
		} catch (std::exception &) {
			result.SetValue(row, Value(GrantMasksType()));
		}
	}
}

} // namespace

void RegisterAclPlatform(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	for (auto view : {"sessions", "node_load", "node_doors", "node_streams"}) {
		auto name = string("acl_platform_") + view;
		TableFunction function(Identifier(name), {}, NodeScan, NodeBind, NodeInit);
		function.function_info = make_shared_ptr<PlatformInfo>(store, view);
		loader.RegisterFunction(function);
	}
	auto scalar = [&](const char *name, const LogicalType &returns, const scalar_function_t &fn) {
		ScalarFunction function(Identifier(name), {LogicalType::VARCHAR}, returns, fn);
		MarkAclScalar(function, store);
		loader.RegisterFunction(function);
	};
	scalar("acl_platform_caps", CapsType(), CapsFunc);
	scalar("acl_platform_list", LogicalType::LIST(LogicalType::VARCHAR), ListFunc);
	scalar("acl_platform_params", LogicalType::LIST(LogicalType::VARCHAR), ParamsFunc);
	scalar("acl_platform_map", LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR), MapFunc);
	scalar("acl_platform_conditions", ConditionsType(), ConditionsFunc);
	scalar("acl_platform_attributes", AttributesType(), AttributesFunc);
	scalar("acl_platform_grant_columns", GrantColumnsType(), GrantColumnsFunc);
	scalar("acl_platform_grant_masks", GrantMasksType(), GrantMasksFunc);
	RegisterAclPlatformSources(loader, store);
	RegisterAclPrincipalFunctionRows(loader, store);
	RegisterAclPlatformRights(loader, store);
	RegisterAclSessionScripts(loader, store); // spec 181
}

} // namespace acl
} // namespace duckdb
