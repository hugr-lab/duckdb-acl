// spec 213 stage 1 (B): a listing whose policy version moved since it was built answers instead of refusing. A
// prepared listing on a gateway's bound connection - prepared, then the operator writes the policy, then executed -
// was refused with "the policy changed while the listing was built - run it again (a prepared listing: prepare it
// again)"; it now lists at the version the node holds when it runs. sqllogictest cannot prepare under ACL (PREPARE is
// no principal's statement), so this is C++. Build + run via `make test-cpp`.

#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"

#include "acl_policy.hpp"
#include "acl_policy_catalog.hpp"

#include <algorithm>
#include <chrono>
#include <mutex>

using namespace duckdb;
using namespace acl_test;

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("a policy version that moves under a listing, and the platform's hook (spec 213)", [&]() {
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

		// spec 249: what a listing reads is the roles' catalogs - taken when it runs, never when it was prepared
		Scenario("prepared, another catalog granted, executed: the listing shows it", [&]() {
			Exec(con, "CREATE TABLE phys.main.far(a INTEGER, b INTEGER)");
			Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG later");
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE later.far AS phys.main.far");
			Exec(con, "ACL ADMIN CREATE ROLE grows");
			Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE grows WITH (select)");
			Connection reader(db);
			Exec(reader, "SELECT acl_bind_role('grows')");
			auto listed = [](QueryResult &result) {
				return result.HasError() ? int64_t(-1) : result.Collection().GetValue(0, 0).GetValue<int64_t>();
			};
			std::string far = " WHERE table_name = 'far'";
			auto tables = reader.Prepare("SELECT count(*) FROM information_schema.tables" + far);
			auto columns = reader.Prepare("SELECT count(*) FROM information_schema.columns" + far);
			Check(listed(*tables->Execute()) == 0 && listed(*columns->Execute()) == 0, "a catalog not held: nothing");
			Exec(con, "ACL ADMIN GRANT CATALOG later TO ROLE grows WITH (select)");
			Exec(reader, "SELECT 1"); // a statement of the node reads the new version
			Check(listed(*tables->Execute()) == 1, "the table of the catalog granted since");
			Check(listed(*columns->Execute()) == 2, "and its columns");
		});

		// spec 213 D: the hook the platform fills - the version a write committed, never one that wrote nothing - and
		// the check a told node runs at once
		Scenario(
		    "NodeTraits::policy_written: the version of each write, nothing for a write that wrote nothing", [&]() {
			    auto store = acl::PolicyStore::Of(*db.instance);
			    std::mutex seen_lock;
			    std::vector<int64_t> seen;
			    store->node_traits.policy_written = [&](int64_t version) {
				    std::lock_guard<std::mutex> guard(seen_lock);
				    seen.push_back(version);
			    };
			    Exec(con, "CREATE SCHEMA IF NOT EXISTS phys.marts");
			    Exec(con, "ACL ADMIN CREATE VIRTUAL SCHEMA IF NOT EXISTS c.marts AS phys.marts");
			    Exec(con, "ACL ADMIN GRANT SCHEMA c.marts TO ROLE analyst WITH (select, create, drop)");
			    auto stored = [&]() {
				    return con
				        .Query("SELECT CAST(\"value\" AS BIGINT) FROM store.acl.meta WHERE \"key\" = 'policy_version'")
				        ->Collection()
				        .GetValue(0, 0)
				        .GetValue<int64_t>();
			    };
			    Check(!seen.empty() && seen.back() == stored(), "an operator's write told its version");
			    auto told = seen.size();
			    Exec(con, "ACL ROLE \"analyst\" CREATE TABLE c.marts.t AS SELECT 1 AS i");
			    Exec(con, "ACL ROLE \"analyst\" ALTER TABLE c.marts.t RENAME TO t2");
			    // spec 214: no record, but the source's DDL - a 'source' row each, told like any version
			    Check(seen.size() == told + 2 && seen.back() == stored(),
			          "a principal's table and rename under a live alias told their sources' versions");
			    Exec(con, "ACL ROLE \"analyst\" CREATE VIEW c.marts.v AS SELECT 1 AS i");
			    Check(seen.size() == told + 3 && seen.back() == stored(), "a view's record told its version");
			    store->node_traits.policy_written = nullptr;
		    });

		Scenario("NodeTraits::policy_adopted: what an adopted version changed, or everything", [&]() {
			auto store = acl::PolicyStore::Of(*db.instance);
			std::vector<std::string> seen;
			auto statement = [&]() {
				Exec(bound, "SELECT count(*) FROM information_schema.tables WHERE table_catalog = 'c'");
			};
			Exec(con, "SET GLOBAL acl_version_check_interval = 0");
			Exec(con, "ACL ADMIN CREATE ROLE adopted_role");
			statement();
			store->node_traits.policy_adopted = [&](const vector<acl::PolicyStore::PolicyTouched> &changes,
			                                        bool everything) {
				if (everything) {
					seen.push_back("everything");
				}
				for (auto &change : changes) {
					seen.push_back(change.kind + ":" + change.vcat + ":" + change.name);
				}
			};
			auto holds = [&](const std::string &what) {
				return std::find(seen.begin(), seen.end(), what) != seen.end();
			};
			statement();
			Check(seen.empty(), "no new version, nothing told");
			Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE adopted_role WITH (select)");
			statement();
			Check(holds("role:c:adopted_role") && !holds("everything"), "a grant names its role");
			seen.clear();
			Exec(con, "ACL ADMIN CREATE RESOURCE GROUP adopted_group (max_sessions 1)");
			statement();
			Check(holds("group::adopted_group") && !holds("everything"), "a group's row names the group");
			seen.clear();
			Exec(con, "UPDATE store.acl.meta SET \"value\" = CAST(CAST(\"value\" AS BIGINT) + 1 AS VARCHAR) WHERE "
			          "\"key\" = 'policy_version'");
			statement();
			Check(seen == std::vector<std::string> {"everything"}, "a version with no row is everything");
			store->node_traits.policy_adopted = nullptr;
		});

		Scenario("acl_policy_notices: no poll - a notice applies, the versions told within an interval at once", [&]() {
			auto store = acl::PolicyStore::Of(*db.instance);
			TestClock clock; // the intervals pass when the scenario says so
			store->catalog->clock = clock.Source();
			auto bump = [&]() {
				Exec(con, "UPDATE store.acl.meta SET \"value\" = CAST(CAST(\"value\" AS BIGINT) + 1 AS VARCHAR) WHERE "
				          "\"key\" = 'policy_version'");
			};
			auto statement = [&]() {
				Exec(bound, "SELECT count(*) FROM information_schema.tables WHERE table_catalog = 'c'");
			};
			Exec(con, "SET GLOBAL acl_policy_notices = true");
			Exec(con, "SET GLOBAL acl_version_check_interval = 0");
			statement();
			auto before = store->PolicyVersion();
			bump(); // another node's write, not told
			statement();
			Check(store->PolicyVersion() == before,
			      "untold, a write is not read - there is no poll, even at interval 0");
			store->PolicyNotice(before + 1);
			statement();
			Check(store->PolicyVersion() == before + 1, "told, the next statement applies it");

			Exec(con, "SET GLOBAL acl_version_check_interval = 400");
			statement();
			auto at = store->PolicyVersion();
			bump();
			store->PolicyNotice(at + 1);
			bump();
			store->PolicyNotice(at + 2);
			statement();
			Check(store->PolicyVersion() == at, "within the interval of the last check nothing is read");
			clock.Advance(std::chrono::milliseconds(400));
			statement();
			Check(store->PolicyVersion() == at + 2, "past the interval one apply takes every version told: " +
			                                            std::to_string(store->PolicyVersion() - at));
			store->PolicyNotice(-1); // "something changed": read at the next due check, nothing to apply
			clock.Advance(std::chrono::milliseconds(400));
			statement();
			Check(store->PolicyVersion() == at + 2, "a notice with nothing new changes nothing");
			bump(); // not told: the notice before was answered, it is no poll from then on
			clock.Advance(std::chrono::milliseconds(400));
			statement();
			Check(store->PolicyVersion() == at + 2, "... and is answered once");
			Exec(con, "SET GLOBAL acl_policy_settle = 0");
			store->PolicyNotice(at + 3);
			statement();
			Check(store->PolicyVersion() == at + 3, "told of it, it is");
			// spec 249: a series of writes is adopted once it is quiet - never later than the interval after its first
			Exec(con, "SET GLOBAL acl_version_check_interval = 1000");
			Exec(con, "SET GLOBAL acl_policy_settle = 300");
			clock.Advance(std::chrono::milliseconds(1000));
			auto quiet = store->PolicyVersion();
			bump();
			store->PolicyNotice(quiet + 1);
			statement();
			Check(store->PolicyVersion() == quiet, "just told: a series may go on");
			clock.Advance(std::chrono::milliseconds(299));
			statement();
			Check(store->PolicyVersion() == quiet, "not quiet for long enough");
			clock.Advance(std::chrono::milliseconds(1));
			statement();
			Check(store->PolicyVersion() == quiet + 1, "quiet for acl_policy_settle: applied");
			clock.Advance(std::chrono::milliseconds(1000));
			int64_t told = quiet + 1;
			int waited = 0;
			while (store->PolicyVersion() == quiet + 1 && waited < 5000) {
				bump();
				store->PolicyNotice(++told);
				statement();
				if (store->PolicyVersion() == quiet + 1) {
					clock.Advance(std::chrono::milliseconds(50));
					waited += 50;
				}
			}
			Check(waited == 1000,
			      "a series that never pauses is applied an interval after its first write: " + std::to_string(waited));
			store->catalog->clock = std::chrono::steady_clock::now;
			store->catalog->checked_once = false; // by the node's own clock from here
			Exec(con, "RESET GLOBAL acl_policy_settle");
			Exec(con, "SET GLOBAL acl_policy_notices = false");
			Exec(con, "SET GLOBAL acl_version_check_interval = 1000");
		});

		Scenario("a listing on the bound connection after the write sees the new object", [&]() {
			auto result = bound.Query("SELECT count(*) FROM information_schema.tables WHERE table_catalog = 'c' AND "
			                          "table_name = 'more'");
			if (CheckOk(*result, "the listing runs")) {
				Check(result->Collection().GetValue(0, 0).GetValue<int64_t>() == 1, "c.more is listed");
			}
		});
	});
}
