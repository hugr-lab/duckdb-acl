// spec 151: the record a principal's DDL writes answers nothing. A CREATE / DROP / RENAME of a principal in a schema
// that records its objects writes the catalog record (`acl_register_created`, `acl_register_view`, ...) - since spec
// 200 stage 3 at the statement's end, in C++, the DDL answering as duckdb answers it; a view is its record alone, a
// `PRAGMA acl_…(…)`: the client is answered `Success` with no row - never the record's arguments (the physical name, a
// view's rewritten body), which a `SELECT acl_…(…)` answered as its column's name.
// Names are what sqllogictest cannot see, so they are checked here. Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

using namespace duckdb;
using namespace acl_test;

namespace {

void Setup(Connection &con, const std::string &extension) {
	Exec(con, "LOAD '" + extension + "'");
	Exec(con, "ATTACH ':memory:' AS phys");
	Exec(con, "CREATE SCHEMA phys.lake");
	Exec(con, "CREATE TABLE phys.lake.orders(id INT, tenant VARCHAR, amount INT)");
	Exec(con, "INSERT INTO phys.lake.orders VALUES (1, 'acme', 100), (2, 'globex', 200)");
	Exec(con, "ATTACH ':memory:' AS aclcat");
	Exec(con, "SELECT acl_use_db('aclcat', 'acl', true)");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
	Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG sales");
	// an expansion: it shows only its own records, so every object a principal makes there gets one
	Exec(con, "ACL ADMIN CREATE VIRTUAL SCHEMA sales.vs FROM phys.lake");
	Exec(con, "ACL ADMIN CREATE ROLE wide CLAIMS (tenant = 'acme')");
	Exec(con, "ACL ADMIN GRANT CATALOG sales TO ROLE wide CAPS '{}' MAIN");
	Exec(con, "ACL ADMIN GRANT SCHEMA sales.vs TO ROLE wide WITH (select, create, drop)");
	Exec(con, "ACL ADMIN GRANT TABLE sales.vs.orders TO ROLE wide WITH (select) COLUMNS (id, amount) "
	          "RLS (tenant = acl_claim('tenant'))");
}

//! What a client is answered: `Success`, no rows, nothing of the record's arguments
//! What a DDL answers: duckdb's own answer - `Success` and no row, or a CREATE TABLE's `Count` (spec 200 stage 3: the
//! record is no statement after it) - never the record's call, its arguments (a physical name, a view's body)
bool AnswersNothing(QueryResult &result, const std::string &what) {
	if (!CheckOk(result, what)) {
		return false;
	}
	auto names = result.GetNames();
	auto name = names.size() == 1 ? names[0].GetIdentifierName() : std::string("none");
	bool ok = Check(name == "Success" || name == "Count",
	                what + ": the one column is duckdb's answer, not the record's call (" + name + ")");
	return Check(name == "Count" ? result.RowCount() <= 1 : result.RowCount() == 0, what + ": no row of the record") &&
	       ok;
}

std::string One(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "ERROR: " + result->GetError();
	}
	if (result->RowCount() == 0) {
		return "(none)";
	}
	return result->Collection().GetValue(0, 0).ToString();
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("acl DDL records (spec 151)", [&]() {
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Setup(con, extension);
		const std::string wide = "ACL ROLE \"wide\" ";

		Scenario("every DDL a record follows answers Success and no row", [&]() {
			AnswersNothing(*con.Query(wide + "CREATE TABLE vs.t1(i INTEGER)"), "CREATE TABLE");
			AnswersNothing(*con.Query(wide + "CREATE TABLE vs.t2 AS SELECT 1 AS x"), "CREATE TABLE AS");
			AnswersNothing(*con.Query(wide + "CREATE VIEW vs.v1 AS SELECT id, amount FROM vs.orders"), "CREATE VIEW");
			AnswersNothing(*con.Query(wide + "ALTER TABLE vs.t2 RENAME TO t3"), "ALTER TABLE RENAME");
			AnswersNothing(*con.Query(wide + "ALTER VIEW vs.v1 RENAME TO v2"), "ALTER VIEW RENAME");
			AnswersNothing(*con.Query(wide + "DROP VIEW vs.v2"), "DROP VIEW");
			AnswersNothing(*con.Query(wide + "DROP TABLE vs.t3"), "DROP TABLE");
			AnswersNothing(*con.Query(wide + "DROP TABLE vs.t1"), "DROP TABLE");
			// ...and each record was written
			Check(One(con, wide + "SELECT string_agg(table_name, ',' ORDER BY table_name) FROM "
			                      "information_schema.tables") == "orders",
			      "made, renamed and dropped: only orders is left");
		});

		Scenario("a prefixed text holding a second statement runs none of it", [&]() {
			// a prefix covers one statement, the last of its text (spec 200 stage 4b)
			auto result = con.Query(wide + "CREATE TABLE vs.b1(i INTEGER); SELECT 42 AS answer");
			Check(result->HasError() && result->GetError().find("covers one statement") != std::string::npos,
			      "the text is refused whole");
			Check(One(con, wide + "SELECT count(*) FROM information_schema.tables WHERE table_name = 'b1'") == "0",
			      "...the CREATE before the query never ran");
		});

		Scenario("a prepared CREATE VIEW announces Success", [&]() {
			// the view is its record alone - one statement, which Flight prepares at GetFlightInfo
			auto view = con.Prepare(wide + "CREATE VIEW vs.pv AS SELECT id FROM vs.orders");
			if (CheckOk(*view, "a CREATE VIEW prepares")) {
				auto names = view->GetNames();
				Check(names.size() == 1 && names[0].GetIdentifierName() == "Success",
				      "its announced column is Success, not the view's rewritten body");
				AnswersNothing(*view->Execute(), "...and executes");
			}
			Check(One(con, wide + "SELECT count(*) FROM vs.pv") == "1", "the view reads the author's slice");
			AnswersNothing(*con.Query(wide + "DROP VIEW vs.pv"), "cleanup");
		});

		Scenario("a prepared CREATE TABLE writes its record when it runs (spec 200 stage 3)", [&]() {
			// the DDL is one statement now - its record rides on its decision and is written at its end - so it
			// prepares; before, a DDL and its record were two statements, which Prepare refused
			auto create = con.Prepare(wide + "CREATE TABLE vs.prepared_t(i INTEGER)");
			if (CheckOk(*create, "a CREATE TABLE in an expansion prepares")) {
				auto ran = create->Execute();
				Check(!ran->HasError(), "...and executes: " + (ran->HasError() ? ran->GetError() : std::string()));
			}
			Check(One(con, wide + "SELECT count(*) FROM vs.prepared_t") == "0",
			      "the record was written: the new table reads under the role");
			AnswersNothing(*con.Query(wide + "DROP TABLE vs.prepared_t"), "cleanup");
		});

		Scenario("a PREPARE writes no record, each execution does (spec 268)", [&]() {
			auto drop = con.Prepare(wide + "DROP TABLE vs.orders");
			CheckOk(*drop, "a DROP prepares");
			Check(One(con, wide + "SELECT count(*) FROM vs.orders") == "1",
			      "prepared, never run: the object keeps its record and the role its slice");
			auto create = con.Prepare(wide + "CREATE TABLE vs.later(i INTEGER)");
			CheckOk(*create, "a CREATE prepares");
			Check(One(con, "SELECT count(*) FROM aclcat.acl.relations WHERE vname = 'vs.later'") == "0",
			      "prepared, not run: nothing recorded");
			// other statements ran since: the execution finds its records by its text
			auto ran = create->Execute();
			Check(!ran->HasError(), "it executes: " + (ran->HasError() ? ran->GetError() : std::string()));
			ran.reset();
			Check(One(con, wide + "SELECT count(*) FROM vs.later") == "0", "executed: recorded, and read by the role");
			AnswersNothing(*con.Query(wide + "DROP TABLE vs.later"), "cleanup");
		});

		Scenario("a CREATE in a client's transaction writes its record in it (spec 200 stage 3)", [&]() {
			// inside a client's transaction the record is written at the statement's end, in that transaction (a
			// failure there aborts it, so its COMMIT refuses with the reason)
			Exec(con, "BEGIN");
			auto created = con.Query(wide + "CREATE TABLE vs.in_txn(i INTEGER)");
			Check(!created->HasError(), "the CREATE runs: " + (created->HasError() ? created->GetError() : ""));
			Exec(con, "COMMIT");
			Check(One(con, wide + "SELECT count(*) FROM vs.in_txn") == "0", "committed with its record");
			AnswersNothing(*con.Query(wide + "DROP TABLE vs.in_txn"), "cleanup");
		});

		Scenario("a principal cannot run a record itself", [&]() {
			auto refused = One(con, wide + "PRAGMA acl_register_created('sales', 'vs.orders', 'phys.lake.orders')");
			Check(refused.find("PRAGMA \"acl_register_created\" is not permitted under ACL") != std::string::npos,
			      "a principal's PRAGMA is one of the two answered names: " + refused);
		});
	});
}
