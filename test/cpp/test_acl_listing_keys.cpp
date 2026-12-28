// Spec 224 A: a listing's physical keys are never literals of its SQL. A scope that names only a catalog used to put
// one key per relation into the listing's text (sources and unread alike) - 200,000 literals cost seconds and
// gigabytes to parse. The SQL now names the scope and the readers ask the backend for the keys (kept per version and
// scope); the rows are the same.

#include "acl_policy.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_test_util.hpp"
#include "duckdb/main/database.hpp"

#include <chrono>

using namespace duckdb;
using acl_test::Check;
using acl_test::Exec;
using acl_test::Scenario;

namespace {

string Count(Connection &con, const string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "ERROR: " + result->GetError();
	}
	return result->Collection().GetValue(0, 0).ToString();
}

} // namespace

int main() {
	return acl_test::RunMain("test_acl_listing_keys", []() {
		DuckDB db(nullptr);
		Connection con(db);
		Exec(con, "LOAD acl");
		Exec(con, "ATTACH ':memory:' AS phys");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store','acl',true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		const int tables = 300;
		for (int i = 0; i < tables; i++) {
			auto name = "t" + std::to_string(1000 + i);
			Exec(con, "CREATE TABLE phys.main." + name + " (id INTEGER)");
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c." + name + " AS phys.main." + name);
		}
		Exec(con, "ACL ADMIN CREATE ROLE analyst");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN");
		auto store = acl::PolicyStore::Of(*db.instance);
		acl::Principal principal;
		principal.roles = {"analyst"};

		Scenario("a catalog scope's listing SQL names the scope, not each relation's key", [&]() {
			acl::ListingScope scope;
			scope.catalogs = {"c"};
			auto sql = store->catalog->MetadataListingSql(principal, "tables", string(), string(), scope);
			Check(sql.find("phys.main.t1150") == string::npos && sql.find("t1150") == string::npos,
			      "no relation's key in the SQL of a catalog scope");
			auto keys = store->catalog->ListingSourceKeys(principal.roles, scope);
			Check(keys->sources.size() == tables,
			      "the backend gives the readers every relation's key (" + std::to_string(keys->sources.size()) + ")");
		});

		Scenario("a scope naming a table reads that table", [&]() {
			acl::ListingScope scope;
			scope.catalogs = {"c"};
			scope.tables = {"t1150"};
			auto keys = store->catalog->ListingSourceKeys(principal.roles, scope);
			Check(keys->sources.size() == 1 && keys->sources[0] == "phys.main.t1150",
			      "one key, the table's: " + (keys->sources.empty() ? string() : keys->sources[0]));
		});

		Scenario("a role that sees few relations: their objects are read, not the schema's (spec 260)", [&]() {
			acl::ListingScope unscoped;
			auto all = store->catalog->ListingSourceKeys(principal.roles, unscoped);
			Check(all->sources.size() == 1 && all->sources[0] == "phys.main",
			      "a role that sees them all reads the schema (" + std::to_string(all->sources.size()) +
			          " keys: " + (all->sources.empty() ? string() : all->sources[0]) + ")");
			Exec(con, "ACL ADMIN CREATE ROLE few");
			Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE few WITH () MAIN");
			acl::Principal seldom;
			seldom.roles = {"few"};
			for (auto name : {"t1003", "t1150"}) {
				Exec(con, string("ACL ADMIN GRANT TABLE c.") + name + " TO ROLE few WITH (select)");
			}
			auto rows = Count(con, "ACL ROLE \"few\" SELECT string_agg(table_name, ',' ORDER BY table_name) FROM "
			                       "information_schema.columns");
			Check(rows == "t1003,t1150", "the listing is the two tables': " + rows);
			auto keys = store->catalog->ListingSourceKeys(seldom.roles, unscoped);
			Check(keys->sources.size() == 2, "two keys: " + std::to_string(keys->sources.size()));
			// a grant's write is a new key: what the role sees now is what is read
			Exec(con, "ACL ADMIN GRANT TABLE c.t1200 TO ROLE few WITH (select)");
			rows = Count(con, "ACL ROLE \"few\" SELECT count(*) FROM information_schema.columns");
			Check(rows == "3", "the table granted since is listed with its column: " + rows);
			Check(store->catalog->ListingSourceKeys(seldom.roles, unscoped)->sources.size() == 3, "three keys");
		});

		Scenario("a scope naming 20,000 relations reads them by two lists, never by a pair each (spec 241)", [&]() {
			// as a bulk load writes them: rows of the store, the version bumped
			Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG big");
			acl::ListingScope unheld;
			unheld.catalogs = {"big"};
			Check(store->catalog->ListingSourceKeys(principal.roles, unheld)->sources.empty(),
			      "a catalog the roles hold no grant on: no source (spec 249)");
			Exec(con, "ACL ADMIN GRANT CATALOG big TO ROLE analyst WITH (select)");
			Exec(con, "INSERT INTO store.acl.relations (\"vcat\", \"vname\", \"form\", \"phys\") SELECT 'big', "
			          "'s.n' || i, 'alias', 'phys.far.n' || i FROM range(20000) r(i)");
			Exec(con, "UPDATE store.acl.meta SET \"value\" = CAST(CAST(\"value\" AS BIGINT) + 1 AS VARCHAR) WHERE "
			          "\"key\" = 'policy_version'");
			Exec(con, "ACL ROLE \"analyst\" SELECT 1"); // the version adopted
			acl::ListingScope scope;
			scope.catalogs = {"big", "c"};
			scope.schemas = {"s", "main"};
			scope.tables = {"t1150", "nowhere"};
			for (int i = 0; i < 20000; i++) {
				scope.tables.push_back("n" + std::to_string(i));
			}
			auto started = std::chrono::steady_clock::now();
			auto keys = store->catalog->ListingSourceKeys(principal.roles, scope);
			auto seconds =
			    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - started).count();
			// an OR of 20,000 pairs overflowed the thread's stack, or ran for minutes
			Check(seconds < 20, "read in " + std::to_string(seconds) + " s");
			Check(keys->sources.size() == 20001,
			      "every named relation's key and no other (" + std::to_string(keys->sources.size()) + ")");
			Exec(con, "ACL ADMIN DROP VIRTUAL CATALOG big CASCADE");
		});

		Scenario("a relation written after a listing: the next catalog-scoped listing reads its key", [&]() {
			acl::ListingScope scope;
			scope.catalogs = {"c"};
			Check(Count(con, "ACL ROLE \"analyst\" SELECT count(*) FROM information_schema.tables WHERE "
			                 "table_catalog = 'c'") == std::to_string(tables),
			      "the keys are kept for the scope");
			Exec(con, "CREATE TABLE phys.main.t_new (id INTEGER)");
			// a targeted write (spec 220: an object change) - the epoch stays, the objects' generation moves
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.t_new AS phys.main.t_new");
			Check(Count(con, "ACL ROLE \"analyst\" SELECT count(*) FROM information_schema.tables WHERE "
			                 "table_catalog = 'c'") == std::to_string(tables + 1),
			      "the new relation is listed");
			// the listing adopted the write (EnsureFresh); the keys it read are the new generation's
			auto keys = store->catalog->ListingSourceKeys(principal.roles, scope);
			bool found = false;
			for (auto &key : keys->sources) {
				found = found || key == "phys.main.t_new";
			}
			Check(found, "the new relation's key is read");
			Exec(con, "ACL ADMIN DROP VIRTUAL TABLE c.t_new");
			Check(Count(con, "ACL ROLE \"analyst\" SELECT count(*) FROM information_schema.tables WHERE "
			                 "table_catalog = 'c'") == std::to_string(tables),
			      "the dropped relation is not");
		});

		Scenario("the rows are the listing's: scoped, unscoped, by schema, by table", [&]() {
			Check(Count(con, "ACL ROLE \"analyst\" SELECT count(*) FROM information_schema.tables") ==
			          std::to_string(tables),
			      "no scope");
			Check(Count(con, "ACL ROLE \"analyst\" SELECT count(*) FROM information_schema.tables WHERE "
			                 "table_catalog = 'c'") == std::to_string(tables),
			      "a catalog scope");
			Check(Count(con, "ACL ROLE \"analyst\" SELECT count(*) FROM information_schema.tables WHERE "
			                 "table_catalog = 'c' AND table_name = 't1150'") == "1",
			      "a table scope");
			Check(Count(con, "ACL ROLE \"analyst\" SELECT count(*) FROM information_schema.columns WHERE "
			                 "table_catalog = 'c' AND table_name = 't1150'") == "1",
			      "a table's columns");
		});
	});
}
