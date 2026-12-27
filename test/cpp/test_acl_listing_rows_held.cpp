// spec 249: a listing holds the rows it walks. The policy cache may let go of them at any moment - a policy write, the
// limit, the pool short of memory - while a listing's facts read the objects' names from them: freed under the walk,
// the node died. Four roles' listings run here over a cache with room for one, each putting another's out: every one
// answers every object, and the process lives. Build + run via `make test-cpp`.

#include "acl_test_util.hpp"

#include <atomic>
#include <chrono>
#include <iostream>
#include <thread>

using namespace duckdb;
using namespace acl_test;

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("a listing's rows live as long as it walks them (spec 249)", [&]() {
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ATTACH ':memory:' AS phys");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		const int64_t objects = 400;
		for (int64_t i = 0; i < objects; i++) {
			auto n = std::to_string(i);
			Exec(con, "CREATE TABLE phys.main.a_physical_table_" + n + "(id INTEGER)");
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.a_schema_with_a_long_name.a_virtual_table_with_a_long_name_" +
			              n + " AS phys.main.a_physical_table_" + n);
		}
		const idx_t readers_count = 4;
		for (idx_t t = 0; t < readers_count; t++) {
			auto role = "reader" + std::to_string(t);
			Exec(con, "ACL ADMIN CREATE ROLE " + role);
			Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE " + role + " WITH (select) MAIN");
		}
		// room for about one role's listing: each one kept puts another's out, while that one is walked
		Exec(con, "SET GLOBAL acl_policy_cache_limit='300KB'");

		std::atomic<bool> stop {false};
		std::atomic<idx_t> listed {0}, wrong {0};
		vector<std::thread> readers;
		for (idx_t t = 0; t < readers_count; t++) {
			readers.emplace_back([&, t]() {
				Connection reader(db);
				while (!stop) {
					auto result = reader.Query("ACL ROLE \"reader" + std::to_string(t) +
					                           "\" SELECT count(*) FROM information_schema.columns");
					if (result->HasError()) {
						if (wrong++ == 0) {
							std::cerr << result->GetError().substr(0, 300) << "\n";
						}
					} else if (result->Collection().GetValue(0, 0).GetValue<int64_t>() != objects) {
						wrong++;
					}
					listed++;
				}
			});
		}
		std::this_thread::sleep_for(std::chrono::seconds(5));
		stop = true;
		for (auto &reader : readers) {
			reader.join();
		}
		bool ok = Check(listed > 0, "listings ran while the cache was emptied: " + std::to_string(listed.load()));
		return Check(wrong == 0, "each answered every object, wrong: " + std::to_string(wrong.load())) && ok;
	});
}
