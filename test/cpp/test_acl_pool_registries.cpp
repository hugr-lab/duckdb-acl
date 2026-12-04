// What the store's registries and the audit keep is counted in duckdb's buffer pool (spec 190): the principal texts
// and the write guards (tag EXTENSION, never evicted by the pool, bounded in bytes by their own rule), the audit's
// queue and ring (bounded in bytes beside their counts, an event the pool has no room for dropped and counted).
// Everything counted is given back when it is forgotten.

#include "acl_test_util.hpp"
#include "acl_policy.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/buffer_manager.hpp"

using namespace duckdb;
using acl_test::Check;
using acl_test::Exec;
using acl_test::Scenario;

namespace {

//! duckdb_memory()'s EXTENSION row
int64_t ExtensionRow(Connection &con) {
	auto result = con.Query("SELECT memory_usage_bytes FROM duckdb_memory() WHERE tag = 'EXTENSION'");
	if (result->HasError()) {
		throw std::runtime_error(result->GetError());
	}
	auto chunk = result->Fetch();
	return chunk && chunk->size() ? chunk->GetValue(0, 0).GetValue<int64_t>() : -1;
}

int64_t Scalar(Connection &con, const string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		throw std::runtime_error(sql + ": " + result->GetError());
	}
	auto chunk = result->Fetch();
	return chunk && chunk->size() && !chunk->GetValue(0, 0).IsNull() ? chunk->GetValue(0, 0).GetValue<int64_t>() : -1;
}

int64_t Metric(Connection &con, const string &name, const string &attributes_like = "%") {
	return Scalar(con, "SELECT value FROM acl_metrics() WHERE name = '" + name + "' AND attributes LIKE '" +
	                       attributes_like + "'");
}

} // namespace

int main() {
	return acl_test::RunMain("test_acl_pool_registries", []() {
		Scenario("the principal texts are counted in the pool and bounded in bytes", [&]() {
			DuckDB db(nullptr);
			Connection con(db);
			auto base = ExtensionRow(con);
			{
				acl::PrincipalTextRegistry texts;
				texts.pool.Attach(*db.instance);
				acl::PrincipalText text;
				text.object_parts.push_back(string(1024 * 1024, 'x')); // 1 MiB of names
				for (uint64_t hash = 0; hash < 100; hash++) {
					texts.Note(hash, text);
				}
				auto held = texts.pool.Held();
				Check(held > 32 * 1024 * 1024 && held <= 65 * 1024 * 1024,
				      "100 MiB noted, at most 64 MiB kept: " + std::to_string(held));
				Check(ExtensionRow(con) - base >= held, "the pool's EXTENSION row counts what it keeps");
				acl::PrincipalText out;
				Check(!texts.Find(0, out), "the least recently used text is forgotten");
				Check(texts.Find(99, out) && out.object_parts.size() == 1, "the newest is kept");
				texts.Note(99, text);
				Check(texts.pool.Held() == held, "a text noted again is counted once");
			}
			Check(ExtensionRow(con) == base, "a registry that goes gives back everything it counted");
		});

		Scenario("the write guards are counted in the pool", [&]() {
			DuckDB db(nullptr);
			Connection con(db);
			auto base = ExtensionRow(con);
			{
				acl::WriteGuardRegistry guards;
				guards.pool.Attach(*db.instance);
				for (idx_t i = 0; i < 80; i++) {
					acl::GuardRead read;
					read.sql = string(1024 * 1024, 'r');
					guards.Note("key" + std::to_string(i), read);
				}
				auto held = guards.pool.Held();
				Check(held > 32 * 1024 * 1024 && held <= 65 * 1024 * 1024,
				      "80 MiB of reads, at most 64 MiB kept: " + std::to_string(held));
				Check(ExtensionRow(con) - base >= held, "the pool's EXTENSION row counts them");
				acl::GuardRead read;
				Check(guards.Find("key79", read) && !guards.Find("key0", read),
				      "the oldest forgotten, the newest kept");
			}
			Check(ExtensionRow(con) == base, "and gives them back when it goes");
		});

		Scenario("a principal's statement leaves the store's registries counted", [&]() {
			DuckDB db(nullptr);
			Connection con(db);
			Exec(con, "LOAD acl");
			Exec(con, "ACL ROLE \"analyst\" SELECT 42");
			Exec(con, "SELECT acl_audit_flush()");
			auto registries = Metric(con, "acl.registries.held_bytes");
			Check(registries > 0, "its principal text is counted: " + std::to_string(registries));
			Check(ExtensionRow(con) == registries + Metric(con, "acl.audit.held_bytes"),
			      "the EXTENSION row is the registries' and the audit's, nothing else");
		});

		Scenario("the audit's ring is counted in the pool and bounded in bytes", [&]() {
			DuckDB db(nullptr);
			Connection con(db);
			Exec(con, "LOAD acl");
			Exec(con, "SET GLOBAL acl_audit_level='all'");
			for (int i = 0; i < 50; i++) {
				con.Query("SELECT acl_session_open('not-a-jwt')");
			}
			Exec(con, "SELECT acl_audit_flush()");
			auto held = Metric(con, "acl.audit.held_bytes");
			auto events = Scalar(con, "SELECT count(*) FROM acl_audit_events()");
			Check(events >= 50 && held > events * 200,
			      "the ring's events weigh in the pool: " + std::to_string(events) + " events, " +
			          std::to_string(held) + " bytes");
			Check(ExtensionRow(con) >= held, "duckdb_memory()'s EXTENSION row counts them");

			Exec(con, "SET GLOBAL acl_audit_buffer_bytes=8192");
			Exec(con, "SELECT acl_session_open('not-a-jwt')");
			Exec(con, "SELECT acl_audit_flush()");
			auto bounded = Metric(con, "acl.audit.held_bytes");
			auto kept = Scalar(con, "SELECT count(*) FROM acl_audit_events()");
			Check(bounded > 0 && bounded <= 8192,
			      "past its bytes the ring lets the oldest go: " + std::to_string(bounded) + " bytes");
			Check(kept > 0 && kept < events, "fewer events kept: " + std::to_string(kept));
			Exec(con, "SET GLOBAL acl_audit_buffer=0");
			Exec(con, "SELECT acl_session_open('not-a-jwt')");
			Exec(con, "SELECT acl_audit_flush()");
			Check(Metric(con, "acl.audit.held_bytes") == bounded, "an event no ring keeps is given back");
		});

		Scenario("the audit's queue is bounded in bytes", [&]() {
			DuckDB db(nullptr);
			Connection con(db);
			Exec(con, "LOAD acl");
			Exec(con, "SET GLOBAL acl_audit_level='all'");
			Exec(con, "SET GLOBAL acl_audit_queue_bytes=1");
			auto before = Scalar(con, "SELECT acl_audit_dropped()");
			Exec(con, "SELECT acl_session_open('not-a-jwt')");
			Exec(con, "SELECT acl_audit_flush()");
			Check(Scalar(con, "SELECT acl_audit_dropped()") > before, "an event past the queue's bytes is dropped");
			Check(Scalar(con, "SELECT count(*) FROM acl_audit_events()") == 0, "and reaches no ring");
			Check(Metric(con, "acl.audit.held_bytes") == 0, "nothing of it stays counted");
		});

		Scenario("an event the pool has no room for is dropped, not the query's memory taken", [&]() {
			DuckDB db(nullptr);
			Connection con(db);
			Exec(con, "LOAD acl");
			Exec(con, "SET GLOBAL acl_audit_level='all'");
			Exec(con, "SET temp_directory=''"); // nothing the pool could spill to make room
			Exec(con, "SET memory_limit='64MB'");
			// the room taken as a query's would take it, down to less than one event weighs
			auto &buffers = BufferManager::GetBufferManager(*db.instance);
			idx_t taken = 0;
			for (idx_t chunk = 1024 * 1024; chunk >= 64; chunk /= 2) {
				while (acl::PoolReserve(*db.instance, chunk)) {
					taken += chunk;
				}
			}
			// a refusal at parse: its event is emitted before the statement asks the pool for anything
			for (int i = 0; i < 10; i++) {
				con.Query("ACL TOKEN 'not-a-jwt' SELECT 1");
			}
			buffers.FreeReservedMemory(taken);
			Exec(con, "SELECT acl_audit_flush()");
			Check(taken > 0, "the pool was full");
			Check(Metric(con, "acl.audit.dropped", "%\"where\":\"pool\"%") >= 10,
			      "every refusal's event dropped where the pool had no room, counted");
		});
	});
}
