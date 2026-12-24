// spec 237: a principal's "column not found" is not what makes a scanner drop its caches. postgres_scanner watches
// every planning error of the node (ClientContextState::OnPlanningError): on duckdb's COLUMN_NOT_FOUND it clears every
// PostgreSQL attachment and asks for the statement to be planned again. A watcher of the same kind stands for it here.
// Build + run via `make test-cpp`.

#include "acl_test_util.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_context_state.hpp"

using namespace duckdb;
using namespace acl_test;

namespace {

//! What postgres_scanner's state does, its cache a count
struct ScannerState : public ClientContextState {
	idx_t cleared = 0;
	bool CanRequestRebind() override {
		return true;
	}
	RebindQueryInfo OnPlanningError(ClientContext &, SQLStatement &, ErrorData &error) override {
		auto subtype = error.ExtraInfo().find("error_subtype");
		if (error.Type() != ExceptionType::BINDER || subtype == error.ExtraInfo().end() ||
		    subtype->second != "COLUMN_NOT_FOUND") {
			return RebindQueryInfo::DO_NOT_REBIND;
		}
		cleared++;
		return RebindQueryInfo::ATTEMPT_TO_REBIND;
	}
};

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("acl column error (spec 237)", [&]() {
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		Exec(con, "ATTACH ':memory:' AS phys");
		Exec(con, "CREATE TABLE phys.main.orders(id INT, tenant VARCHAR, secret_note VARCHAR)");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS phys.main.orders COLUMNS (id, tenant)");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.plain AS phys.main.orders");
		Exec(con, "ACL ADMIN CREATE ROLE r");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE r MAIN WITH (select, update, explain)");
		Exec(con, "ACL ADMIN CREATE ROLE root");
		Exec(con, "SELECT acl_grant_admin('root', 'passthrough')");
		auto scanner = make_shared_ptr<ScannerState>();
		con.context->registered_state->Insert("scanner", scanner);
		const std::string role = "ACL ROLE \"r\" ";

		auto refused = [&](const std::string &sql, const std::string &column) {
			scanner->cleared = 0;
			auto error = con.Query(sql)->GetError();
			Check(error.find("\"" + column + "\"") != std::string::npos, sql + ": says the column (" + error + ")");
			Check(error.find("ACL_COLUMN") == std::string::npos, sql + ": no word of acl's own");
			return scanner->cleared;
		};
		Scenario("a principal's statement clears nothing", [&]() {
			Check(refused(role + "SELECT nope FROM orders", "nope") == 0, "a declared table");
			Check(refused(role + "SELECT nope FROM plain", "nope") == 0, "a table without a column list");
			Check(refused(role + "SELECT id FROM orders WHERE nope = 1", "nope") == 0, "a predicate");
			Check(refused(role + "SELECT (SELECT nope) FROM orders", "nope") == 0, "a subquery");
			Check(refused(role + "UPDATE plain SET id = nope", "nope") == 0, "a write");
			Check(refused(role + "EXPLAIN SELECT nope FROM orders", "nope") == 0, "an EXPLAIN");
		});
		Scenario("a Prepare and a client's JSON errors", [&]() {
			scanner->cleared = 0;
			auto prepared = con.Prepare(role + "SELECT nope FROM orders WHERE id = $1");
			Check(prepared->HasError() && scanner->cleared == 0, "a Prepare clears nothing");
			Check(prepared->GetError().find("ACL_COLUMN") == std::string::npos, "nor names acl's subtype");
			Exec(con, "SET errors_as_json = true");
			auto json = con.Query(role + "SELECT nope FROM orders")->GetError();
			Check(json.find("\"COLUMN_NOT_FOUND\"") != std::string::npos, "JSON says duckdb's subtype: " + json);
			Exec(con, "SET errors_as_json = false");
		});
		Scenario("a connection bound to the principal, as a door's", [&]() {
			Connection bound(db);
			Exec(bound, "SELECT acl_bind_role('r')");
			auto watcher = make_shared_ptr<ScannerState>();
			bound.context->registered_state->Insert("scanner", watcher);
			auto error = bound.Query("SELECT nope FROM orders")->GetError();
			Check(error.find("\"nope\"") != std::string::npos, "says the column: " + error);
			Check(bound.Prepare("SELECT nope FROM orders WHERE id = $1")->HasError(), "a Prepare is refused");
			Check(watcher->cleared == 0, "neither clears anything");
		});
		Scenario("the client reads duckdb's subtype", [&]() {
			auto result = con.Query(role + "SELECT nope FROM orders");
			auto &extra = result->GetErrorObject().ExtraInfo();
			auto subtype = extra.find("error_subtype");
			Check(subtype != extra.end() && subtype->second == "COLUMN_NOT_FOUND", "error_subtype is duckdb's");
		});
		Scenario("the operator's statement does, and so does NATIVE", [&]() {
			Check(refused("SELECT nope FROM phys.main.orders", "nope") == 1, "the operator's");
			Check(refused("ACL ROLE \"root\" ACL NATIVE SELECT nope FROM phys.main.orders", "nope") == 1, "NATIVE");
		});
	});
}
