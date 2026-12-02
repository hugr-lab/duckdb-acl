// acl's caches are entries of duckdb's object cache (spec 189): what a principal's statement resolves (the object's
// policy, the parsed templates, a description, the callable functions) weighs into the buffer pool's OBJECT_CACHE
// tag, the pool's eviction (EvictToMemoryLimit, here asked directly) drops it, and a dropped entry is computed again -
// the answer the same. A policy change is never answered from the old version's entries, and one role set's entry is
// never another's.

#include "acl_test_util.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/object_cache.hpp"

using namespace duckdb;
using acl_test::Check;
using acl_test::Exec;
using acl_test::Scenario;

namespace {

//! The rows of a query as `|`-joined lines, joined by ` ; `
string Rows(Connection &con, const string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "ERROR: " + result->GetError();
	}
	string out;
	while (true) {
		auto chunk = result->Fetch();
		if (!chunk || chunk->size() == 0) {
			break;
		}
		for (idx_t row = 0; row < chunk->size(); row++) {
			if (!out.empty()) {
				out += " ; ";
			}
			for (idx_t col = 0; col < chunk->ColumnCount(); col++) {
				out += (col > 0 ? "|" : "") + chunk->GetValue(col, row).ToString();
			}
		}
	}
	return out;
}

//! duckdb_memory()'s OBJECT_CACHE row
int64_t ObjectCacheRow(Connection &con) {
	auto result = con.Query("SELECT memory_usage_bytes FROM duckdb_memory() WHERE tag = 'OBJECT_CACHE'");
	if (result->HasError()) {
		throw std::runtime_error(result->GetError());
	}
	auto chunk = result->Fetch();
	return chunk && chunk->size() ? chunk->GetValue(0, 0).GetValue<int64_t>() : -1;
}

} // namespace

int main() {
	return acl_test::RunMain("test_acl_pool_cache", []() {
		DuckDB db(nullptr);
		Connection con(db);
		auto &object_cache = db.instance->GetObjectCache();
		Exec(con, "SET allow_parser_override_extension='STRICT'");
		Exec(con, "LOAD acl");
		Exec(con, "ATTACH ':memory:' AS phys");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "CREATE TABLE phys.main.orders AS SELECT range AS id, range * 10 AS amount, 'n' || range AS note"
		          " FROM range(5)");
		Exec(con, "SELECT acl_use_db('store','acl',true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS phys.main.orders");
		Exec(con, "ACL ADMIN CREATE ROLE analyst");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN RLS 'id < 3'");
		Exec(con, "ACL ADMIN CREATE ROLE clerk");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE clerk WITH (select) MAIN RLS 'id >= 3'");
		// the policy's own reads above may have kept nothing; start from an empty cache either way
		object_cache.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
		auto empty = object_cache.GetCurrentMemory();
		const string read = "ACL ROLE \"analyst\" SELECT id, amount FROM orders ORDER BY id";

		Scenario("a principal's resolution is the pool's", [&]() {
			Check(Rows(con, read) == "0|0 ; 1|10 ; 2|20", "the analyst reads its rows");
			Check(object_cache.GetCurrentMemory() > empty, "the object cache holds what the read resolved");
			Check(ObjectCacheRow(con) >= int64_t(object_cache.GetCurrentMemory()) && ObjectCacheRow(con) > 0,
			      "and duckdb_memory()'s OBJECT_CACHE row counts it");
		});

		Scenario("evicted by the pool, computed again", [&]() {
			object_cache.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			Check(object_cache.GetCurrentMemory() == 0, "the pool's eviction dropped every entry");
			Check(Rows(con, read) == "0|0 ; 1|10 ; 2|20", "the same read answers the same rows");
			Check(object_cache.GetCurrentMemory() > 0, "and keeps its entries again");
		});

		Scenario("one role set's entry is never another's", [&]() {
			Check(Rows(con, "ACL ROLE \"clerk\" SELECT id FROM orders ORDER BY id") == "3 ; 4",
			      "the clerk reads its own rows, not the analyst's kept policy");
			Check(Rows(con, read) == "0|0 ; 1|10 ; 2|20", "and the analyst still its");
		});

		Scenario("a policy change is not answered from the old version's entries", [&]() {
			Exec(con, "ACL ADMIN ALTER GRANT CATALOG c TO ROLE analyst SET RLS 'id = 4'");
			Check(Rows(con, read) == "4|40", "the analyst reads by the new predicate at once");
			Exec(con, "ACL ADMIN REVOKE CATALOG c FROM ROLE analyst");
			Check(Rows(con, read).rfind("ERROR", 0) == 0, "and nothing once its grant is revoked");
		});
	});
}
