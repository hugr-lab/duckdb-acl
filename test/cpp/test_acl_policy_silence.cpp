// spec 272: how long a node serves on the rights it holds while the policy catalog does not answer, and what it does
// not keep. A store that is silent: `acl_policy_max_staleness` seconds from its last answer, then every statement is
// refused, until it answers again; a schema this build may not read, and this node's own write not adopted yet: refused
// at once. Answers about a name as long as the client likes, and what was read before the whole policy was replaced,
// are not kept.

#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"

#include "acl_policy.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_pool_cache.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <thread>

using namespace duckdb;
using namespace acl_test;

namespace {

//! Stands once, at the first read after it is armed
std::atomic<bool> armed {false}, standing {false}, released {false};

void GateOnce(DataChunk &args, ExpressionState &, Vector &result) {
	if (armed.exchange(false)) {
		standing = true;
		Eventually([] { return released.load(); });
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("test_acl_policy_silence", [&]() {
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin = true");
		Exec(con, "CREATE TABLE t AS SELECT 1 AS id");
		for (auto statement : {"CREATE VIRTUAL CATALOG c", "CREATE VIRTUAL TABLE c.t AS memory.main.t", "CREATE ROLE r",
		                       "CREATE ROLE late", "GRANT CATALOG c TO ROLE r WITH (select) MAIN",
		                       "GRANT CATALOG c TO ROLE late WITH (select) MAIN"}) {
			Exec(con, string("ACL ADMIN ") + statement);
		}
		auto store = acl::PolicyStore::Of(*db.instance);
		TestClock clock;
		store->catalog->clock = clock.Source();
		auto seconds = [&](int64_t count) {
			clock.Advance(std::chrono::seconds(count));
		};
		auto error = [&](const string &role = "r") {
			auto result = con.Query("ACL ROLE \"" + role + "\" SELECT id FROM t");
			return result->HasError() ? result->GetError() : string();
		};
		auto silent = [&]() {
			Exec(con, "ALTER TABLE store.acl.meta RENAME TO meta_away");
		};
		auto answers = [&]() {
			Exec(con, "ALTER TABLE store.acl.meta_away RENAME TO meta");
		};

		Scenario("a store that is silent for a while", [&] {
			Check(error().empty(), "the store answers: " + error());
			silent();
			seconds(2);
			Check(error().empty(), "the statement that finds it silent goes on: " + error());
			Check(error().empty(), "and the next");
			seconds(57);
			auto listed = con.Query("ACL ROLE \"r\" SELECT count(*) FROM information_schema.tables");
			Check(error().empty(), "a listing, which asks the store anew, ends nothing for the others");
			Check(error().empty(), "until the bound");
			seconds(2);
			auto refused = error();
			Check(!refused.empty(), "past it a statement is refused: " + refused);
			auto next = error();
			Check(next == refused, "and the next with the same words, though it asks the store nothing: " + next);
			answers();
			seconds(2);
			Check(error().empty(), "it answers again: " + error());
		});
		Scenario("no staleness allowed", [&] {
			Exec(con, "SET GLOBAL acl_policy_max_staleness = 0");
			silent();
			seconds(2);
			Check(!error().empty() && !error().empty(), "every statement is refused");
			answers();
			seconds(2);
			Check(error().empty(), "it answers again: " + error());
			Exec(con, "RESET GLOBAL acl_policy_max_staleness");
		});
		Scenario("a node that is told of writes", [&] {
			Exec(con, "SET GLOBAL acl_policy_notices = true");
			seconds(3600); // nothing is asked, and nothing need be
			Check(error().empty(), "an hour without a write: " + error());
			silent();
			store->PolicyNotice(1000000);
			seconds(2);
			Check(error().empty() && error().empty(), "told while the store is silent, it serves on: " + error());
			seconds(60);
			Check(!error().empty() && !error().empty(), "past the bound it is refused");
			answers();
			Exec(con, "RESET GLOBAL acl_policy_notices");
			store->catalog->notified = -1;
			seconds(2);
			Check(error().empty(), "it answers again: " + error());
		});
		Scenario("this node's own write is not served past", [&] {
			Exec(con, "ACL ADMIN CREATE ROLE another");
			silent();
			Check(!error().empty() && !error().empty(), "every statement waits for its version");
			answers();
			seconds(2);
			Check(error().empty(), "adopted: " + error());
		});
		Scenario("a schema this build may not read", [&] {
			Exec(con, "CREATE TABLE store.acl.meta_kept AS FROM store.acl.meta");
			Exec(con, "UPDATE store.acl.meta SET \"value\" = '9999' WHERE \"key\" IN ('schema_version', "
			          "'min_reader_version')");
			seconds(2);
			Check(!error().empty() && !error().empty(), "every statement is refused at once");
			Exec(con, "UPDATE store.acl.meta SET \"value\" = k.\"value\" FROM store.acl.meta_kept k WHERE "
			          "k.\"key\" = meta.\"key\"");
			seconds(2);
			Check(error().empty(), "back in its window: " + error());
		});

		Scenario("an answer about a very long name is not kept", [&] {
			auto decided = [&](const string &name) {
				con.Query("ACL ROLE \"r\" SELECT \"" + name + "\"(1)");
				return store->function_decisions.decisions.size();
			};
			auto before = decided("short_one");
			Check(decided("short_two") == before + 1, "a name is kept");
			Check(decided(string(100000, 'x')) == before + 1, "a very long one is not");
			auto held = [&]() {
				auto &cache = db.instance->GetObjectCache();
				auto registry = cache.Get<acl::PoolCacheRegistry>(acl::PoolCacheRegistry::ObjectType());
				return registry ? NumericCast<int64_t>(registry->HeldBytes()) : int64_t(-1);
			};
			auto bytes = held();
			Check(bytes > 0, "the cache tells its size: " + std::to_string(bytes));
			for (auto text : {"SELECT 1 FROM \"", "SELECT \""}) {
				con.Query("ACL ROLE \"r\" " + string(text) + string(1000000, 'y') + "\"" +
				          (string(text) == "SELECT \"" ? "(1)" : ""));
			}
			Check(held() - bytes < 100000,
			      "a long table's or function's name adds nothing: " + std::to_string(held() - bytes));
		});

		Scenario("a role's catalogs read before the whole policy was replaced are not kept", [&] {
			ExtensionLoader loader(*db.instance, "test");
			ScalarFunction gate("catalogs_gate", {LogicalType::VARCHAR}, LogicalType::BOOLEAN, GateOnce);
			gate.SetVolatile();
			loader.RegisterFunction(gate);
			auto replaced = [&]() {
				Exec(con, "UPDATE store.acl.meta SET \"value\" = (CAST(\"value\" AS BIGINT) + 1)::VARCHAR WHERE "
				          "\"key\" = 'policy_version'");
				seconds(2);
			};
			Exec(con, "CREATE TABLE store.acl.catalogs_kept AS FROM store.acl.role_catalogs");
			Exec(con, "DROP TABLE store.acl.role_catalogs");
			Exec(con, "CREATE VIEW store.acl.role_catalogs AS FROM store.acl.catalogs_kept WHERE \"role\" <> 'late' OR "
			          "system.main.catalogs_gate(\"role\")");
			replaced();
			Check(error().empty(), "the version is adopted: " + error());
			armed = true;
			std::atomic<bool> done {false};
			std::thread late([&]() {
				Connection own(db);
				own.Query("ACL ROLE \"late\" SELECT id FROM t");
				done = true;
			});
			Check(Eventually([&] { return standing || done; }) && !done, "the role's catalogs are being read");
			replaced();
			Check(error().empty(), "another role's statement adopts the next version: " + error());
			idx_t kept_before = store->catalog->held_catalogs.size();
			released = true;
			late.join();
			Check(store->catalog->held_catalogs.size() == kept_before, "the list of the old version is not kept");
			Check(error("late").empty(), "the role reads on: " + error("late"));
		});
		store->catalog->clock = std::chrono::steady_clock::now;
	});
}
