// Spec 232: acl_reached_sources asks one name for all the names a role's grants decide alike (ReachDecider). Here
// policies written at random - nested schema grants, object grants, views, names that sort between a schema and its
// objects, quoted and differently spelled ones - are answered as acl_exposures answers, which asks every name.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include <random>
#include <set>

using namespace duckdb;
using namespace acl_test;

namespace {

std::set<std::string> Rows(Connection &con, const std::string &sql) {
	std::set<std::string> out;
	auto result = con.Query(sql);
	if (!Check(!result->HasError(), sql.substr(0, 120) + (result->HasError() ? ": " + result->GetError() : ""))) {
		return out;
	}
	for (idx_t row = 0; row < result->RowCount(); row++) {
		out.insert(result->Collection().GetValue(0, row).ToString());
	}
	return out;
}

} // namespace

int main(int argc, char *argv[]) {
	return RunMain("spec 232: what a role reaches, by its own grants", [] {
		DuckDB db(nullptr);
		Connection con(db);
		Exec(con, "LOAD acl");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store','acl',true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "SET GLOBAL acl_version_check_interval=0");
		Exec(con, "ATTACH ':memory:' AS s0");
		Exec(con, "ATTACH ':memory:' AS s1");
		Exec(con, "ATTACH ':memory:' AS s2");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		std::mt19937 random(232);
		auto pick = [&](size_t count) {
			return std::uniform_int_distribution<size_t>(0, count - 1)(random);
		};
		// `a-b` sorts between `a` and `a.x`, `a0` after them; a quoted dot is no level
		const std::vector<std::string> schemas = {"a", "a.b", "a.b.c", "a-b", "a0", "\"a.b\"", "B", "b.d"};
		const std::vector<std::string> caps = {"{}", "{\"select\": true}", "{\"insert\": true}", "",
		                                       "{\"manage\": true}"};
		int differ = 0, reached = 0, denied = 0;
		const int policies = 60;
		for (int round = 0; round < policies; round++) {
			std::string sql = "BEGIN; ";
			for (auto table : {"relations", "role_catalogs", "role_schemas", "role_object_caps"}) {
				sql += std::string("DELETE FROM store.acl.") + table + "; ";
			}
			std::vector<std::string> names;
			for (int i = 0; i < 12; i++) {
				auto at = pick(schemas.size() + 1);
				auto name = (at == schemas.size() ? std::string() : schemas[at] + ".") + "t" + std::to_string(i);
				names.push_back(name);
				auto source = "s" + std::to_string(pick(3));
				bool view = pick(3) == 0;
				sql += "INSERT INTO store.acl.relations (\"vcat\", \"vname\", \"form\", \"phys\", \"view_sql\") VALUES "
				       "('c', '" +
				       name + "', '" + (view ? "view" : "alias") + "', " +
				       (view ? "NULL, 'SELECT 1 FROM " + source + ".main.t'" : "'" + source + ".main.t', NULL") + "); ";
			}
			for (int r = 0; r < 4; r++) {
				auto role = "r" + std::to_string(r);
				sql += "INSERT INTO store.acl.role_catalogs (\"role\", \"vcat\", \"is_main\", \"caps\") VALUES ('" +
				       role + "', 'c', true, '" + caps[pick(6) == 0 ? 1 : 0] + "'); ";
				for (auto &schema : schemas) {
					if (pick(5) == 0) {
						sql += "INSERT INTO store.acl.role_schemas (\"role\", \"vcat\", \"schema_path\", \"caps\") "
						       "VALUES ('" +
						       role + "', 'c', '" + schema + "', '" + caps[pick(caps.size())] + "'); ";
					}
				}
				for (auto name : names) {
					if (pick(8) == 0) {
						name[0] = pick(3) == 0 && name[0] == 'a' ? 'A' : name[0]; // a grant spells it its own way
						sql += "INSERT INTO store.acl.role_object_caps (\"role\", \"vcat\", \"vname\", \"caps\") "
						       "VALUES ('" +
						       role + "', 'c', '" + name + "', '" + caps[pick(caps.size())] + "'); ";
					}
				}
			}
			sql +=
			    "UPDATE store.acl.meta SET \"value\" = CAST(CAST(\"value\" AS BIGINT) + 1 AS VARCHAR) WHERE \"key\" = "
			    "'policy_version'; COMMIT;";
			auto written = con.Query(sql);
			if (written->HasError()) {
				Check(false, "the policy is written: " + written->GetError());
				return;
			}
			for (auto source : {"s0", "s1", "s2"}) {
				auto every = Rows(con, std::string("SELECT DISTINCT \"role\" FROM acl_exposures('") + source +
				                           "') WHERE \"role\" IS NOT NULL AND len(\"caps\") > 0");
				std::set<std::string> answered;
				for (int r = 0; r < 4; r++) {
					auto role = "r" + std::to_string(r);
					auto rows =
					    Rows(con, "SELECT \"role\" FROM acl_reached_sources(['" + role + "'], ['" + source + "'])");
					answered.insert(rows.begin(), rows.end());
				}
				reached += static_cast<int>(every.size());
				denied += 4 - static_cast<int>(every.size());
				if (answered != every) {
					differ++;
					Check(false, "policy " + std::to_string(round) + ", " + source + ": " +
					                 std::to_string(answered.size()) + " roles answered, " +
					                 std::to_string(every.size()) + " by acl_exposures\n" + sql);
				}
				auto together =
				    Rows(con, std::string("SELECT \"source\" FROM acl_reached_sources(['r0','r1','r2','r3'], "
				                          "['s0', 's1', 's2']) WHERE \"source\" = '") +
				                  source + "'");
				if (together.empty() != every.empty()) {
					differ++;
					Check(false, "policy " + std::to_string(round) + ", " + source + ": the roles asked together");
				}
			}
		}
		Check(differ == 0, std::to_string(policies) + " random policies: " + std::to_string(differ) + " differ");
		Check(reached > 50 && denied > 50,
		      "both answers occurred: " + std::to_string(reached) + " reached, " + std::to_string(denied) + " not");
	});
}
