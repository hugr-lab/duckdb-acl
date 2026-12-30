// spec 271: a statement duckdb reads on a bound connection while a result is open is not decided (duckdb reads types
// and column lists of its own there), so it never runs: also where the same text was decided on the connection before.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

using namespace duckdb;
using namespace acl_test;

namespace {

//! The rows a statement answers, -1 when it is refused
int64_t RowsOf(QueryResult &result) {
	return result.HasError() ? -1 : NumericCast<int64_t>(result.RowCount());
}

} // namespace

int main() {
	return RunMain("test_acl_bound_reads", []() {
		DuckDB db(nullptr);
		Connection con(db);
		Exec(con, "LOAD acl");
		Exec(con, "CREATE TABLE t AS SELECT range AS id FROM range(5)");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin = true");
		for (auto statement : {"CREATE VIRTUAL CATALOG c", "CREATE VIRTUAL TABLE c.t AS memory.main.t RLS 'id = 1'",
		                       "CREATE ROLE r", "GRANT CATALOG c TO ROLE r WITH (select) MAIN"}) {
			Exec(con, string("ACL ADMIN ") + statement);
		}
		Connection bound(db);
		Exec(bound, "SELECT acl_bind_role('r')");
		const string text = "SELECT id FROM t";

		Scenario("a text read while a result is open does not run", [&] {
			auto before = bound.Query(text);
			Check(RowsOf(*before) == 1, "decided, the text reads the role's rows");
			vector<duckdb::unique_ptr<SQLStatement>> read;
			{
				auto open = bound.Submit(text);
				read = bound.ExtractStatements(text);
			}
			Check(read.size() == 1, "duckdb read the text");
			auto result = bound.Query(std::move(read[0]));
			Check(result->HasError(),
			      "the statement nobody decided is refused, it answered " + std::to_string(RowsOf(*result)) + " rows");
		});
		Scenario("the connection goes on",
		         [&] { Check(RowsOf(*bound.Query(text)) == 1, "the same text, read again, is decided again"); });
		Scenario("a prepared statement of another text goes on", [&] {
			auto prepared = bound.Prepare("SELECT id FROM t WHERE id < 3");
			CheckOk(*prepared, "prepared");
			{
				auto open = bound.Submit(text);
				bound.ExtractStatements(text);
			}
			auto result = prepared->Execute();
			Check(RowsOf(*result) == 1, "it runs as it was decided");
		});
	});
}
