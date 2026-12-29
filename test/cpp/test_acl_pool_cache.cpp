// acl's caches are entries of duckdb's object cache (spec 189): what a principal's statement resolves (the object's
// policy, the parsed templates, a description, the callable functions) weighs into the buffer pool's OBJECT_CACHE
// tag, the pool's eviction (EvictToMemoryLimit, here asked directly) drops it, and a dropped entry is computed again -
// the answer the same. A policy change is never answered from the old version's entries, and one role set's entry is
// never another's. Spec 203: a role set's rights are entries too (no map of ours outside the pool); an entry is not
// answered past a TTL its reader asks for; one nobody read for the TTL is deleted by the sweep, and the registry of
// keys forgets what the pool evicted.

#include "acl_policy.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_policy_chunks.hpp"
#include "acl_pool_cache.hpp"
#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <atomic>
#include <thread>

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
		// spec 249: acl holds its entries itself; this test is of the ones the pool evicts
		Exec(con, "SET GLOBAL acl_policy_cache_limit = '0'");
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

		Scenario("a role set's description of an object is never another role set's (spec 143's key)", [&]() {
			auto store = acl::PolicyStore::Of(*db.instance);
			acl::Principal both;
			both.roles = {"analyst", "clerk"};
			Check(store->DescribeObject(both, "c", "main", "orders") != nullptr, "analyst + clerk see c.orders");
			acl::Principal one;
			one.roles = {string("analyst\x1f") + "clerk"}; // one role, spelled as the two joined by the old separator
			Check(store->DescribeObject(one, "c", "main", "orders") == nullptr,
			      "a role holding nothing is described nothing - never the role set its joined name spelled");
		});

		Scenario("a description holds the rows it reads while the pool drops them (spec 242)", [&]() {
			// a policy change or the pool's eviction drops the principal's kept rows at any moment: a description that
			// reads them without holding them reads freed memory - a node died of it under a changing policy
			auto store = acl::PolicyStore::Of(*db.instance);
			acl::Principal analyst;
			analyst.roles = {"analyst"};
			std::atomic<bool> stop {false};
			std::atomic<idx_t> wrong {0}, described {0};
			vector<std::thread> threads;
			for (idx_t i = 0; i < 4; i++) {
				threads.emplace_back([&]() {
					while (!stop) {
						auto description = store->DescribeObject(analyst, "c", "main", "orders");
						if (!description || description->table != "orders" || description->columns.size() != 3) {
							wrong++;
						}
						described++;
					}
				});
			}
			for (idx_t i = 0; i < 2; i++) {
				threads.emplace_back([&]() {
					while (!stop) {
						object_cache.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
					}
				});
			}
			std::this_thread::sleep_for(std::chrono::seconds(3));
			stop = true;
			for (auto &thread : threads) {
				thread.join();
			}
			Check(described > 0 && wrong == 0, "every description is the object's: " + std::to_string(wrong.load()) +
			                                       " wrong of " + std::to_string(described.load()));
		});

		Scenario("a role set's rights are an entry of the object cache (spec 203)", [&]() {
			object_cache.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			// an administration statement asks for the principal's rights
			Rows(con, "ACL ROLE \"analyst\" SELECT count(*) FROM duckdb_tables()");
			Check(object_cache.GetCurrentMemory() > 0, "what the statement resolved is weighed into the pool");
		});

		// the helpers on an object cache of the test's own, over the instance's pool: every acl object below is made
		// and read by this binary's code (an object the library made is the library's layout)
		ObjectCache own(db.instance->GetBufferPool());
		auto registry = own.GetOrCreate<acl::PoolCacheRegistry>(acl::PoolCacheRegistry::ObjectType());

		Scenario("an entry is not answered past the TTL its reader asks for (spec 203)", [&]() {
			acl::PoolCachePut<int>(own, "acl_test_ttl", "k", make_shared_ptr<const int>(7), 64);
			Check(acl::PoolCacheGet<int>(own, "acl_test_ttl", "k", 10000) != nullptr, "young: answered");
			std::this_thread::sleep_for(std::chrono::milliseconds(30));
			Check(acl::PoolCacheGet<int>(own, "acl_test_ttl", "k", 10) == nullptr,
			      "older than the TTL asked: built again by the reader");
			Check(acl::PoolCacheGet<int>(own, "acl_test_ttl", "k") != nullptr,
			      "a reader that asks for no TTL still has it (the version bounds it)");
		});

		Scenario("an entry nobody read for the TTL is deleted by the sweep; the registry forgets the evicted", [&]() {
			acl::PoolCachePut<int>(own, "acl_test_idle", "read", make_shared_ptr<const int>(1), 64);
			acl::PoolCachePut<int>(own, "acl_test_idle", "unread", make_shared_ptr<const int>(2), 64);
			registry->Sweep(own, 0, []() { return int64_t(0); }); // a sweep with no TTL deletes nothing
			Check(acl::PoolCacheGet<int>(own, "acl_test_idle", "unread") != nullptr, "no TTL: kept");
			std::this_thread::sleep_for(std::chrono::milliseconds(200));
			// the TTL is what passed since the read, however long that took: the one read is younger, the other older
			auto read_at = acl::SteadyMs();
			acl::PoolCacheGet<int>(own, "acl_test_idle", "read"); // read: young again
			auto deleted = registry->Sweep(own, 0, [&]() { return acl::SteadyMs() - read_at + 1; });
			Check(deleted >= 1, "the sweep deleted what nobody read for the TTL: " + std::to_string(deleted));
			Check(acl::PoolCacheGet<int>(own, "acl_test_idle", "unread") == nullptr, "the unread one is gone");
			Check(acl::PoolCacheGet<int>(own, "acl_test_idle", "read") != nullptr, "the read one stays");
			own.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			registry->Sweep(own, 0, []() { return int64_t(0); });
			Check(registry->Count() == 0, "evicted by the pool: forgotten by the registry");
		});

		Scenario("held entries: a limit of their own, the least recently read go, the pool takes none (spec 249)",
		         [&]() {
			         registry->SetHeldLimit(1000);
			         auto put = [&](const char *key, vector<string> tags = {}) {
				         return acl::PoolCachePut<int>(own, "acl_test_held", key, make_shared_ptr<const int>(1), 150,
				                                       std::move(tags));
			         };
			         auto kept = [&](const char *key) {
				         return acl::PoolCacheGet<int>(own, "acl_test_held", key) != nullptr;
			         };
			         put("a");
			         put("b");
			         own.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			         Check(kept("a") && kept("b"), "the pool's eviction leaves them");
			         put("c");
			         Check(kept("a"), "a is read again: b is the one read longest ago");
			         Check(put("d") == 1 && !kept("b") && kept("a") && kept("c") && kept("d"), "over the limit b goes");
			         Check(registry->HeldBytes() <= 1000, "within the limit: " + std::to_string(registry->HeldBytes()));
			         acl::PoolCachePut<int>(own, "acl_test_held", "large", make_shared_ptr<const int>(1), 5000);
			         Check(kept("large") && kept("a"),
			               "one larger than the limit is the pool's to keep, and drops no other");
			         own.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			         Check(!kept("large"), "... and to evict");
			         registry->SetHeldLimit(0);
			         Check(registry->HeldBytes() == 0 && !kept("a"), "a smaller limit applies at once");
			         registry->SetHeldLimit(1 << 20);
			         put("x", {"role 1", "name 1"});
			         put("y", {"role 1", "name 2"});
			         put("z", {"role 2", "name 2"});
			         registry->DropTagged({"name 1", "none"});
			         Check(!kept("x") && kept("y") && kept("z"), "what depends on a changed thing goes, nothing else");
			         registry->DropTagged({"role 1", "name 2"});
			         Check(registry->HeldBytes() == 0, "and gives its bytes back");
			         // a user's new password forgets the user read before: held, or the pool's to keep
			         put("w", {"role 1"});
			         acl::PoolCachePut<int>(own, "acl_test_held", "wide", make_shared_ptr<const int>(1), 2 << 20);
			         Check(kept("w") && kept("wide"), "one held, one too large to be");
			         acl::PoolCacheDrop(own, "acl_test_held", "w");
			         acl::PoolCacheDrop(own, "acl_test_held", "wide");
			         Check(!kept("w") && !kept("wide") && registry->HeldBytes() == 0, "both are forgotten");
			         registry->SetHeldLimit(0);
		         });

		Scenario("a pool short of memory does not empty the policy cache; a change only drops (spec 249)", [&]() {
			Exec(con, "SET GLOBAL acl_policy_cache_limit = '16MB'");
			auto loads = [&]() {
				return Rows(con, "SELECT coalesce(sum(value), 0)::BIGINT FROM acl_metrics() WHERE name = "
				                 "'acl.policy.cache_loads'");
			};
			Rows(con, read);
			auto before = loads();
			object_cache.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			auto checks = [&](const char *cache) {
				return Rows(con, string("SELECT coalesce(sum(value), 0)::BIGINT FROM acl_metrics() WHERE name = "
				                        "'acl.policy.checks' AND attributes LIKE '%\"") +
				                     cache + "\"%'");
			};
			auto hits = checks("hit"), misses = checks("miss");
			Check(Rows(con, read) == "0|0 ; 1|10 ; 2|20" && loads() == before, "the rights are not read again");
			Check(checks("hit") != hits && checks("miss") == misses, "a decision the cache answered is a hit");
			Exec(con, "SET GLOBAL acl_policy_cache_limit = '0'");
			object_cache.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			Rows(con, read);
			Check(checks("miss") != misses, "one that read the policy store is a miss");
			Exec(con, "SET GLOBAL acl_policy_cache_limit = '16MB'");
			Rows(con, read);
			object_cache.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			Rows(con, read);
			before = loads();
			// the store says another version: nothing the write named is held, and nothing is read for it
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.other AS phys.main.orders");
			Rows(con, read);
			Check(loads() == before, "a write of another object's: nothing is read (" + before + " / " + loads() + ")");
			for (auto good : {"64MB", "2%", "0.5%"}) { // a size, or a part of memory_limit
				Exec(con, string("SET GLOBAL acl_policy_cache_limit = '") + good + "'");
				before = loads();
				Rows(con, read);
				Check(loads() == before, string("the rights stay held under ") + good);
			}
			for (auto bad : {"x", "101%", "-1%", ""}) {
				Check(Rows(con, string("SET GLOBAL acl_policy_cache_limit = '") + bad + "'").rfind("ERROR", 0) == 0,
				      string("refused as a limit: '") + bad + "'");
			}
			Exec(con, "SET GLOBAL acl_policy_cache_limit = '0'");
		});

		Scenario("a names index whose marks a later version dropped is not answered from (spec 249)", [&]() {
			auto &backend = *acl::PolicyStore::Of(*db.instance)->catalog;
			// an index read before `late` was written, by the generation it was asked by
			acl::ChunkScope scope;
			scope.epoch = backend.cache_epoch;
			scope.version = backend.version;
			auto index = make_shared_ptr<acl::NameIndex>();
			index->read_at = backend.version;
			auto generation = backend.names_generations["c"];
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.late AS phys.main.orders");
			Rows(con, read);
			scope.version = backend.version;
			acl::AskedNames asked;
			asked.folds = {"late"};
			acl::CatalogNames::Part part;
			part.index = index;
			backend.PatchNames("c", generation, asked, part, scope);
			Check(scope.consistent && part.patched.count("late") && !part.patched["late"].empty(),
			      "the name written since is read by itself");
			// another version of the catalog's functions drops the marks between the two
			Exec(con, "ACL ADMIN CREATE VIRTUAL SCALAR c.f(k INTEGER) RETURNS INTEGER AS acl_arg(1) * 2");
			Rows(con, read);
			scope.version = backend.version;
			acl::CatalogNames::Part stale;
			stale.index = index;
			backend.PatchNames("c", generation, asked, stale, scope);
			Check(!scope.consistent, "without its marks the index is asked for again");
			Exec(con, "ACL ADMIN DROP VIRTUAL SCALAR c.f");
			Exec(con, "ACL ADMIN DROP VIRTUAL TABLE c.late");
		});

		Scenario("a policy change is not answered from the old version's entries", [&]() {
			Exec(con, "ACL ADMIN ALTER GRANT CATALOG c TO ROLE analyst SET RLS 'id = 4'");
			Check(Rows(con, read) == "4|40", "the analyst reads by the new predicate at once");
			Exec(con, "ACL ADMIN REVOKE CATALOG c FROM ROLE analyst");
			Check(Rows(con, read).rfind("ERROR", 0) == 0, "and nothing once its grant is revoked");
		});
	});
}
