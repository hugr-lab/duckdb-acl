// spec 224 B: a level statement's page is walked when the listing's producers bind - at each execution, in the
// statement's own transaction. The two cases sqllogictest cannot reach (PREPARE is no principal's statement; it runs
// one connection at a time): a prepared page executed across policy writes answers the page as it stands then, and a
// page inside a client's open transaction drops a relation whose physical table that transaction cannot see, as the
// whole listing does - never a page short of rows that exist for it. Build + run via `make test-cpp`.

#include "acl_test_util.hpp"

using namespace duckdb;
using namespace acl_test;

namespace {

std::vector<std::string> Names(QueryResult &result) {
	std::vector<std::string> out;
	if (result.HasError()) {
		return out;
	}
	while (true) {
		auto chunk = result.Fetch();
		if (!chunk || chunk->size() == 0) {
			break;
		}
		for (idx_t row = 0; row < chunk->size(); row++) {
			out.push_back(chunk->GetValue(0, row).ToString());
		}
	}
	return out;
}

std::string Shown(const std::vector<std::string> &names) {
	std::string out;
	for (auto &name : names) {
		out += (out.empty() ? "" : ", ") + name;
	}
	return "[" + out + "]";
}

bool CheckNames(QueryResult &result, const std::vector<std::string> &expected, const std::string &what) {
	if (result.HasError()) {
		return Check(false, what + ": " + result.GetError());
	}
	auto names = Names(result);
	return Check(names == expected, what + " - " + Shown(names));
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("a listing's page is walked at each execution, in the statement's transaction (spec 224 B)", [&]() {
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ATTACH ':memory:' AS phys");
		Exec(con, "CREATE SCHEMA phys.s");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		for (int i = 0; i < 6; i++) {
			Exec(con, "CREATE TABLE phys.s.t" + std::to_string(i) + "(a INTEGER)");
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.s.t" + std::to_string(i) + " AS phys.s.t" + std::to_string(i));
		}
		Exec(con, "ACL ADMIN CREATE ROLE analyst");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN");

		Connection bound(db);
		Exec(bound, "SELECT acl_bind_role('analyst')");
		const std::string where = "FROM information_schema.tables WHERE table_catalog = 'c' AND table_schema = 's'";
		const std::string page = "SELECT table_name " + where + " ORDER BY table_name LIMIT 3";
		// the whole listing's answer: a conjunct the page does not read keeps it
		const std::string whole =
		    "SELECT table_name " + where + " AND table_name IS NOT NULL ORDER BY table_name LIMIT 3";

		Scenario("a prepared page executed across policy writes answers the page as it stands", [&]() {
			auto prepared = bound.Prepare(page);
			if (!CheckOk(*prepared, "the page prepares")) {
				return;
			}
			auto first = prepared->Execute();
			CheckNames(*first, {"t0", "t1", "t2"}, "first execution");
			// a relation that sorts first, written after the prepare
			Exec(con, "CREATE TABLE phys.s.a0(a INTEGER)");
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.s.a0 AS phys.s.a0");
			auto second = prepared->Execute();
			CheckNames(*second, {"a0", "t0", "t1"}, "after a create, the new relation is on the page");
			// a relation of the page dropped: the page stays full
			Exec(con, "ACL ADMIN DROP VIRTUAL TABLE c.s.t0");
			auto third = prepared->Execute();
			CheckNames(*third, {"a0", "t1", "t2"}, "after a drop, the page is still full");
		});

		Scenario("a page in an open transaction drops what that transaction cannot see, as the whole listing", [&]() {
			// a relation over a physical table that does not exist yet: the listing drops it
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.s.a1 AS phys.s.late");
			Exec(bound, "BEGIN TRANSACTION");
			// the transaction reads the source first: its snapshot of phys starts here
			auto before = bound.Query(page);
			CheckNames(*before, {"a0", "t1", "t2"}, "in the transaction, before the table exists");
			// another connection creates the physical table and commits
			Exec(con, "CREATE TABLE phys.s.late(a INTEGER)");
			auto paged = bound.Query(page);
			auto old = bound.Query(whole);
			auto paged_names = Names(*paged);
			auto old_names = Names(*old);
			Check(!paged->HasError() && !old->HasError() && paged_names == old_names && paged_names.size() == 3,
			      "in the transaction the page equals the whole listing's, and is full - " + Shown(paged_names) +
			          " / " + Shown(old_names));
			Exec(bound, "COMMIT");
			auto after = bound.Query(page);
			CheckNames(*after, {"a0", "a1", "t1"}, "after the commit, the relation is listed");
		});
	});
}
