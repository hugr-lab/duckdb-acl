// spec 271: a statement duckdb reads on a bound connection while a result is open is not decided (duckdb reads types
// and column lists of its own there), so it never runs: also where the same text was decided on the connection before.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"
#include "acl_binding.hpp"
#include "acl_profile.hpp"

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
		// a prepared statement runs with no parse of its own, so a decision that waits for its statement goes on
		// waiting
		auto held_open = bound.Prepare("SELECT id FROM t WHERE id < 9");
		CheckOk(*held_open, "prepared");
		Scenario("nor where its decision was never used", [&] {
			const string waiting = "SELECT id FROM t WHERE id < 4";
			bound.ExtractStatements(waiting); // decided, and not run
			vector<duckdb::unique_ptr<SQLStatement>> read;
			{
				vector<Value> none;
				auto open = held_open->Submit(none);
				CheckOk(*open, "the prepared statement runs");
				read = bound.ExtractStatements(waiting);
			}
			auto result = bound.Query(std::move(read[0]));
			Check(result->HasError(),
			      "the statement nobody decided is refused, it answered " + std::to_string(RowsOf(*result)) + " rows");
		});
		Scenario("nor where another connection decided it", [&] {
			const string theirs = "SELECT id FROM t WHERE id < 7";
			Connection other(db);
			Exec(other, "SELECT acl_bind_role('r')");
			vector<duckdb::unique_ptr<SQLStatement>> read;
			{
				vector<Value> none;
				auto open = held_open->Submit(none);
				read = bound.ExtractStatements(theirs);
			}
			other.ExtractStatements(theirs); // its decision waits on this thread
			auto result = bound.Query(std::move(read[0]));
			Check(result->HasError(),
			      "the statement nobody decided is refused, it answered " + std::to_string(RowsOf(*result)) + " rows");
		});
		Scenario("two texts read so are both refused", [&] {
			const string one = "SELECT id FROM t WHERE id < 5", two = "SELECT id FROM t WHERE id < 6";
			bound.Query(one);
			bound.Query(two);
			vector<duckdb::unique_ptr<SQLStatement>> read_one, read_two;
			{
				auto open = bound.Submit(two);
				read_one = bound.ExtractStatements(one);
				read_two = bound.ExtractStatements(two);
			}
			Check(bound.Query(std::move(read_two[0]))->HasError(), "the second is refused");
			Check(bound.Query(std::move(read_one[0]))->HasError(), "the first is refused");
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
		Scenario("a door's prepared statement outlives what the connection remembers", [&] {
			const string kept = "SELECT id FROM t WHERE id < 8";
			auto prepared = bound.Prepare(kept);
			CheckOk(*prepared, "prepared");
			acl::ProfileNote note;
			Check(acl::TakeConnectionProfileNote(*bound.context, note), "the door keeps the statement's note");
			for (uint64_t other = 1; other <= 5000; other++) {
				acl::AclBinding::Get(*bound.context)->NoteDecided(other, string());
			}
			Check(prepared->Execute()->HasError(), "without the note a text the connection forgot is refused");
			acl::SetConnectionProfileNote(*bound.context, note);
			Check(RowsOf(*prepared->Execute()) == 1, "given its note back it runs");
			Check(RowsOf(*prepared->Execute()) == 1, "and again, for each row of parameters");
			vector<duckdb::unique_ptr<SQLStatement>> read;
			{
				vector<Value> none;
				auto open = prepared->Submit(none);
				read = bound.ExtractStatements(kept);
			}
			Check(bound.Query(std::move(read[0]))->HasError(), "the note lets no text nobody decided run");
		});
	});
}
