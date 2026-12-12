// spec 213 stage 1 (B): a listing whose policy version moved since it was built answers instead of refusing. A
// prepared listing on a gateway's bound connection - prepared, then the operator writes the policy, then executed -
// was refused with "the policy changed while the listing was built - run it again (a prepared listing: prepare it
// again)"; it now lists at the version the node holds when it runs. sqllogictest cannot prepare under ACL (PREPARE is
// no principal's statement), so this is C++. Build + run via `make test-cpp`.

#include "acl_test_util.hpp"

using namespace duckdb;
using namespace acl_test;

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("a policy version that moves under a listing (spec 213 stage 1)", [&]() {
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ATTACH ':memory:' AS phys");
		Exec(con, "CREATE TABLE phys.main.orders AS SELECT 1 AS id");
		Exec(con, "CREATE TABLE phys.main.more AS SELECT 2 AS id");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS phys.main.orders");
		Exec(con, "ACL ADMIN CREATE ROLE analyst");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN");

		Connection bound(db);
		Exec(bound, "SELECT acl_bind_role('analyst')");

		for (auto &surface : {std::string("SELECT count(*) FROM information_schema.tables WHERE table_catalog = 'c'"),
		                      std::string("SELECT count(*) FROM information_schema.columns WHERE table_catalog = 'c'"),
		                      std::string("SELECT count(*) FROM duckdb_tables() WHERE database_name = 'c'")}) {
			Scenario("prepared, the policy written, executed: " + surface, [&]() {
				auto prepared = bound.Prepare(surface);
				if (!CheckOk(*prepared, "the listing prepares")) {
					return;
				}
				auto first = prepared->Execute();
				if (!CheckOk(*first, "it runs at the version it was prepared at")) {
					return;
				}
				// the operator writes the policy: a new version (each scenario a write of its own)
				Exec(con, "ACL ADMIN CREATE OR REPLACE VIRTUAL TABLE c.more AS phys.main.more");
				auto again = prepared->Execute();
				Check(!again->HasError(),
				      "after the policy moved it answers: " + (again->HasError() ? again->GetError() : std::string()));
			});
		}

		Scenario("a listing on the bound connection after the write sees the new object", [&]() {
			auto result = bound.Query("SELECT count(*) FROM information_schema.tables WHERE table_catalog = 'c' AND "
			                          "table_name = 'more'");
			if (CheckOk(*result, "the listing runs")) {
				Check(result->Collection().GetValue(0, 0).GetValue<int64_t>() == 1, "c.more is listed");
			}
		});
	});
}
