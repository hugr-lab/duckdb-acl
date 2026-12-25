// hugr-node spec 074, acl's side: the cluster profile as the `bootstrap` part of a policy set. The writers and the
// CLUSTER rules are the platform part's; a module in small stands for it here (SET and RESET of a setting, INSTALL and
// REMOVE of an extension), writing cluster_items as hugr-node's do. Build + run via `GEN=ninja make test-cpp`.
#include "acl_test_util.hpp"
#include "acl_door_common.hpp"
#include "acl_extension.hpp"
#include "acl_mgmt_rules.hpp"
#include "acl_platform.hpp"
#include "acl_policy_catalog.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <algorithm>

using namespace duckdb;
using namespace acl_test;

namespace {

//! What the module was asked to do beside its rows
std::vector<std::string> prepared;
bool prepare_fails = false;
int writes_on_the_store = 0;

//! acl_cluster_setting(verb, scope, name, value) / acl_cluster_extension(verb, scope, name, version, source, comment)
void WriteItem(DataChunk &args, ExpressionState &state, Vector &result, const string &kind, bool commented) {
	auto &store = acl::StoreOf(state);
	auto text = [&](idx_t column) {
		return args.data[column].GetValue(0).ToString();
	};
	auto verb = text(0), scope = text(1), name = text(2);
	bool gone = verb == "reset" || verb == "remove";
	auto spec = "{\"value\": \"" + text(3) + "\"}";
	auto comment = commented ? text(5) : string();
	if (!store.OnWorkingCopy()) {
		writes_on_the_store++;
	}
	auto &catalog = *store.catalog;
	auto lit = [](const string &value) {
		return "'" + StringUtil::Replace(value, "'", "''") + "'";
	};
	auto version = catalog.WriteWithReads(
	    [&](const std::function<unique_ptr<QueryResult>(const string &)> &, vector<string> &statements) {
		    auto table = catalog.Tbl("cluster_items");
		    statements.push_back("DELETE FROM " + table + " WHERE scope = " + lit(scope) + " AND kind = " + lit(kind) +
		                         " AND name = " + lit(name));
		    if (!gone) {
			    statements.push_back("INSERT INTO " + table + " VALUES (" + lit(scope) + ", " + lit(kind) + ", " +
			                         lit(name) + ", " + lit(spec) + ", 'restart', (SELECT CAST(value AS BIGINT) FROM " +
			                         catalog.Tbl("meta") + " WHERE key = 'config_version'), 7, " + lit(comment) + ")");
		    }
	    },
	    "config_version", [](int64_t) {});
	result.SetValue(0, Value::BIGINT(version));
}
void SettingFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	WriteItem(args, state, result, "setting", false);
}
void ExtensionFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	WriteItem(args, state, result, "extension", true);
}

string GroupOf(acl::MgmtCall &call, ParseResult &part) {
	auto clause = acl::MgmtCall::Optional(part);
	return clause ? call.NameValue(clause->Cast<ListParseResult>().GetChild(2), "a group") : string();
}

arena_ptr<TransformResultValue> FinalizeSetting(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	acl::MgmtCall call(transformer, "acl_cluster_setting");
	bool set = acl::MgmtCall::Keyword(list.GetChild(1)) == "set";
	auto name = call.NameValue(list.GetChild(2), "a setting");
	auto value = set ? call.Quoted(list.GetChild(4), "a value") : string();
	for (auto &arg : {string(set ? "set" : "reset"), GroupOf(call, list.GetChild(set ? 5 : 3)), name, value}) {
		call.Arg(Value(arg));
	}
	return call.Result();
}

arena_ptr<TransformResultValue> FinalizeExtension(PEGTransformer &transformer, ParseResult &parse_result) {
	auto &list = parse_result.Cast<ListParseResult>();
	acl::MgmtCall call(transformer, "acl_cluster_extension");
	auto verb = acl::MgmtCall::Keyword(list.GetChild(1));
	auto name = call.NameValue(list.GetChild(3), "an extension");
	for (auto &arg : {verb, GroupOf(call, list.GetChild(4)), name, string(), string("hugr"), string()}) {
		call.Arg(Value(arg));
	}
	return call.Result();
}

//! Before the first database: acl's grammars are compiled when it is linked in and loads
void RegisterToyRules() {
	vector<GrammarChange> rules;
	rules.push_back(GrammarChange::AddRule("AclClusterInGroup <- 'IN' 'GROUP' AclNameValue"));
	rules.push_back(
	    GrammarChange::AddRule("AclClusterSet <- 'CLUSTER' 'SET' AclNameValue '=' AclQuotedValue AclClusterInGroup?",
	                           acl::MgmtStart<FinalizeSetting>));
	rules.push_back(GrammarChange::AddRule("AclClusterReset <- 'CLUSTER' 'RESET' AclNameValue AclClusterInGroup?",
	                                       acl::MgmtStart<FinalizeSetting>));
	rules.push_back(GrammarChange::AddRule("AclClusterVerb <- 'INSTALL' / 'REMOVE'"));
	rules.push_back(GrammarChange::AddRule(
	    "AclClusterExtension <- 'CLUSTER' AclClusterVerb 'EXTENSION' AclNameValue AclClusterInGroup?",
	    acl::MgmtStart<FinalizeExtension>));
	acl::RegisterMgmtRules(
	    "cluster",
	    {{"AclClusterSet", {"set"}, ""}, {"AclClusterReset", {"reset"}, ""}, {"AclClusterExtension", {}, ""}},
	    std::move(rules), "CLUSTER expects SET, RESET, INSTALL or REMOVE");
	auto param = [](const char *name) {
		return acl::PlatformParam {name, true, "VARCHAR", ""};
	};
	acl::RegisterPlatformFunction({"cluster_setting",
	                               "acl_cluster_setting",
	                               {param("verb"), param("scope"), param("name"), param("value")},
	                               {4},
	                               -1,
	                               acl::PlatformRight::INFRASTRUCTURE,
	                               false,
	                               "BIGINT",
	                               "a setting"});
	acl::RegisterPlatformFunction(
	    {"cluster_extension",
	     "acl_cluster_extension",
	     {param("verb"), param("scope"), param("name"), param("version"), param("repository"), param("comment")},
	     {6},
	     -1,
	     acl::PlatformRight::INFRASTRUCTURE,
	     false,
	     "BIGINT",
	     "an extension"});
	acl::RegisterAdminScope(acl::AdminScope::CLUSTER);
}

class ToyNodeExtension : public Extension {
public:
	void Load(ExtensionLoader &loader) override {
		auto store = acl::PolicyStore::Of(loader.GetDatabaseInstance());
		const LogicalType v = LogicalType::VARCHAR;
		ScalarFunction setting("acl_cluster_setting", {v, v, v, v}, LogicalType::BIGINT, SettingFunc);
		acl::MarkAclScalar(setting, store);
		loader.RegisterFunction(setting);
		ScalarFunction extension("acl_cluster_extension", {v, v, v, v, v, v}, LogicalType::BIGINT, ExtensionFunc);
		acl::MarkAclScalar(extension, store);
		loader.RegisterFunction(extension);
		store->node_traits.profile_prepare = [](const vector<acl::PolicyStore::ClusterItem> &items) {
			if (prepare_fails) {
				throw BinderException("the store has no such extension");
			}
			for (auto &item : items) {
				prepared.push_back(item.kind + " " + item.name + (item.scope.empty() ? "" : " in " + item.scope));
			}
		};
		store->node_traits.profile_sql = [](const acl::PolicyStore::ClusterItem &item) {
			auto in_group = item.scope.empty() ? string() : " IN GROUP " + item.scope;
			if (item.kind == "extension") {
				return "CLUSTER INSTALL EXTENSION " + item.name + in_group;
			}
			auto value = item.spec.substr(string("{\"value\": \"").size());
			return "CLUSTER SET " + item.name + " = '" + value.substr(0, value.find('"')) + "'" + in_group;
		};
	}
	std::string Name() override {
		return "toy_node";
	}
	std::string Version() const override {
		return "";
	}
};

bool Has(const std::string &text, const std::string &needle) {
	return text.find(needle) != std::string::npos;
}

//! Every row, a cell apart by '|', a row by a line
std::string Rows(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "error: " + result->GetError();
	}
	std::string out;
	for (idx_t row = 0; row < result->RowCount(); row++) {
		for (idx_t column = 0; column < result->ColumnCount(); column++) {
			out += (column ? "|" : "") + result->Collection().GetValue(column, row).ToString();
		}
		out += "\n";
	}
	return out;
}

} // namespace

int main() {
	RegisterToyRules();
	DuckDB db(nullptr);
	db.LoadStaticExtension<ToyNodeExtension>();
	Connection con(db);
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
	Exec(con, "ATTACH ':memory:' AS store");
	Exec(con, "SELECT acl_use_db('store', 'acl', true)");
	auto version = [&]() {
		return Rows(con, "SELECT value FROM store.acl.meta WHERE key = 'config_version'");
	};
	auto items = [&]() {
		return Rows(con, "SELECT scope, kind, name, spec, version FROM store.acl.cluster_items ORDER BY ALL");
	};
	const std::string files =
	    "$j$[{\"kind\": \"sql\", \"file\": \"n.sql\", \"sql\": \"CLUSTER INSTALL EXTENSION mssql; "
	    "CLUSTER SET threads = '8' IN GROUP etl; CLUSTER SET threads = '4'\"}]$j$";
	auto start = version();

	Scenario("the part is named, and `all` does not hold it", [&] {
		Exec(con, "ACL ADMIN CREATE RESOURCE GROUP etl");
		Exec(con, "ACL ADMIN CREATE POLICY SET everything CONTAINS (all)");
		auto plan = Rows(con, "ACL ADMIN PLAN POLICY SET everything " + files);
		Check(Has(plan, "the set does not contain bootstrap"), "refused in `all`: " + plan);
		Exec(con, "ACL ADMIN CREATE POLICY SET nodes CONTAINS (bootstrap)");
	});

	Scenario("a plan touches nothing: no item, no version, nothing prepared", [&] {
		auto plan = Rows(con, "ACL ADMIN PLAN POLICY SET nodes " + files);
		Check(Has(plan, "create|extension|NULL|mssql"), "the extension: " + plan);
		Check(Has(plan, "create|node_setting|NULL|threads in group etl"), "the group's setting");
		Check(Has(plan, "each node takes it at its restart"), "when the nodes take it");
		Check(items().empty() && version() == start && prepared.empty() && writes_on_the_store == 0, "nothing written");
	});

	Scenario("what cannot be prepared writes nothing", [&] {
		prepare_fails = true;
		auto sync = Rows(con, "ACL ADMIN SYNC POLICY SET nodes " + files);
		prepare_fails = false;
		Check(Has(sync, "the store has no such extension"), "refused: " + sync);
		Check(items().empty() && version() == start, "nothing written");
	});

	Scenario("a sync is one version of the profile, and the next is none", [&] {
		auto sync = Rows(con, "ACL ADMIN SYNC POLICY SET nodes " + files);
		Check(Has(sync, "synced"), "written: " + sync);
		auto now = version();
		Check(std::stoi(now) == std::stoi(start) + 1, "one config_version: " + start + " -> " + now);
		auto held = items();
		Check(std::count(held.begin(), held.end(), '\n') == 3, "three items: " + held);
		Check(Rows(con, "SELECT DISTINCT version FROM store.acl.cluster_items") == now, "each of the version");
		Check(prepared.size() == 3, "prepared once each");
		Check(writes_on_the_store == 0, "no writer ran on the node's own store");
		auto again = Rows(con, "ACL ADMIN SYNC POLICY SET nodes " + files);
		Check(Has(again, "unchanged") && version() == now && items() == held && prepared.size() == 3,
		      "unchanged: " + again);
	});

	Scenario("an item no file holds is removed by the plan's id; the others keep their version", [&] {
		const std::string fewer = "$j$[{\"kind\": \"sql\", \"sql\": \"CLUSTER INSTALL EXTENSION mssql; CLUSTER SET "
		                          "threads = '6'\"}]$j$";
		auto before = version();
		auto refused = Rows(con, "ACL ADMIN SYNC POLICY SET nodes " + fewer);
		Check(Has(refused, "would remove 1"), "a removal needs the id: " + refused);
		auto id = Rows(con, "SELECT name FROM acl_plan_policy_set(" + fewer + ", '', 'nodes') WHERE action = 'plan'");
		id.pop_back();
		auto sync = Rows(con, "ACL ADMIN SYNC POLICY SET nodes " + fewer + " PLAN '" + id + "'");
		Check(Has(sync, "remove|node_setting|NULL|threads in group etl") && Has(sync, "synced"), sync);
		Check(items() ==
		          "|extension|mssql|{\"value\": \"\"}|" + before + "|setting|threads|{\"value\": \"6\"}|" + version(),
		      "what stands: " + items());
	});

	Scenario("a write of the profile beside a plan makes its id stale", [&] {
		const std::string none = "$j$[{\"kind\": \"sql\", \"sql\": \"CLUSTER INSTALL EXTENSION mssql\"}]$j$";
		auto id = Rows(con, "SELECT name FROM acl_plan_policy_set(" + none + ", '', 'nodes') WHERE action = 'plan'");
		id.pop_back();
		Exec(con, "ACL ADMIN CLUSTER SET threads = '9'");
		Check(writes_on_the_store == 1, "a statement alone writes the store itself");
		auto sync = Rows(con, "ACL ADMIN SYNC POLICY SET nodes " + none + " PLAN '" + id + "'");
		Check(Has(sync, "the files or the policy changed"), "refused: " + sync);
	});

	Scenario("a file states items, and never takes one away", [&] {
		for (auto statement : {"CLUSTER RESET threads", "CLUSTER REMOVE EXTENSION mssql"}) {
			auto plan = Rows(con, std::string("ACL ADMIN PLAN POLICY SET nodes $j$[{\"kind\": \"sql\", \"sql\": \"") +
			                          statement + "\"}]$j$");
			Check(Has(plan, "a policy file says what the nodes have"), statement + (": " + plan));
		}
	});

	Scenario("the profile is exported in its own statements, and plans as no difference", [&] {
		Exec(con, "ACL ADMIN CLUSTER SET threads = '2' IN GROUP etl");
		auto sql = Rows(con, "SELECT file, entry FROM acl_export_policy('nodes', '', 'sql') ORDER BY ALL");
		Check(sql == "nodes/_cluster.sql|CLUSTER INSTALL EXTENSION mssql;\nnodes/_cluster.sql|CLUSTER SET threads = "
		             "'9';\nnodes/etl.sql|CLUSTER SET threads = '2' IN GROUP etl;\n",
		      sql);
		Exec(con, "CREATE TABLE exported AS SELECT entry FROM acl_export_policy('nodes')");
		auto plan = Rows(con, "SELECT DISTINCT action, before, after FROM acl_plan_policy_set('', 'SELECT entry FROM "
		                      "memory.exported', 'nodes') WHERE action <> 'plan'");
		Check(plan == "adopt|NULL|NULL\n", "adopted as it stands: " + plan);
	});

	Scenario("the cluster bundle is needed beside the right to the set", [&] {
		Exec(con, "ACL ADMIN CREATE ROLE ci");
		Exec(con, "ACL ADMIN GRANT SYNC ON POLICY SET nodes TO ROLE ci");
		auto refused = Rows(con, "ACL ROLE \"ci\" PLAN POLICY SET nodes " + files);
		Check(Has(refused, "requires the cluster bundle"), "without it: " + refused);
		auto hidden = Rows(con, "ACL ROLE \"ci\" EXPORT POLICY SET nodes");
		Check(hidden.empty(), "nor is the profile exported: " + hidden);
		Exec(con, "ACL ADMIN GRANT ADMIN CLUSTER TO ROLE ci");
		auto allowed = Rows(con, "ACL ROLE \"ci\" PLAN POLICY SET nodes " + files);
		Check(Has(allowed, "|plan|") || Has(allowed, "plan|"), "with it: " + allowed);
		Check(!Has(allowed, "refused"), "no line refused");
	});

	std::cout << (failures == 0 ? "PASS" : "FAIL") << "\n";
	return failures == 0 ? 0 : 1;
}
