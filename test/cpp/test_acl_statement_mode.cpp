// spec 201: a native connection - the Flight door's `x-acl-statement-mode: native` on its calls (a BoundCall's
// `native`). A statement its client wrote no marker before is decided as `ACL NATIVE` would decide it (passthrough
// judged per statement), its USE too: the connection sees the node's physical catalog as it is; a management statement
// stays one; nothing of it outlives the call. The door's binding and its call are no SQL, hence a standalone binary
// (the door's own judgment of the header on every call is the Flight e2e's, admin.sh). Build + run via `GEN=ninja
// make test-cpp`.

#include "acl_binding.hpp"
#include "acl_test_util.hpp"

using namespace duckdb;
using namespace acl_test;

namespace {

std::string OpenSession(Connection &con, const std::string &token) {
	auto result = con.Query("SELECT acl_session_open('" + token + "')");
	if (result->HasError() || result->RowCount() == 0) {
		return std::string();
	}
	auto value = result->Collection().GetValue(0, 0);
	return value.IsNull() ? std::string() : value.ToString();
}

std::string Answer(QueryResult &result) {
	if (result.HasError()) {
		return "error: " + result.GetError();
	}
	if (result.RowCount() == 0) {
		return "no rows";
	}
	return result.Collection().GetValue(0, 0).ToString();
}

bool Has(const std::string &text, const std::string &needle) {
	return text.find(needle) != std::string::npos;
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	DBConfig config;
	config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
	DuckDB db(nullptr, &config);
	Connection con(db);

	return RunMain("acl: a call's statement mode (spec 201)", [&]() {
		Exec(con, "LOAD '" + extension + "'");
		Exec(con, "CREATE TABLE phys(id INT)");
		Exec(con, "INSERT INTO phys VALUES (1), (2), (3)");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.v AS memory.main.phys");
		Exec(con, "ACL ADMIN CREATE ROLE ops");
		Exec(con, "ACL ADMIN GRANT ADMIN passthrough TO ROLE ops");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE ops WITH (select) MAIN");
		Exec(con, "ACL ADMIN CREATE ROLE analyst");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN");
		Exec(con, "SELECT acl_define_token('ops-token', 'ops', '')");
		Exec(con, "SELECT acl_define_token('analyst-token', 'analyst', '')");
		auto ops = OpenSession(con, "ops-token");
		auto analyst = OpenSession(con, "analyst-token");
		if (!Check(!ops.empty() && !analyst.empty(), "the tokens open sessions")) {
			return;
		}
		Connection door(db);
		acl::BindSession(*door.context, ops, "flight");
		auto Called = [&](Connection &on, bool native, const std::string &sql) {
			acl::BoundCall call;
			call.native = native;
			acl::BoundCallScope scope(*on.context, call);
			return on.Query(sql);
		};
		const std::string physical = "SELECT count(*) FROM memory.main.phys";

		Scenario("the call's mode (Flight's x-acl-statement-mode)", [&]() {
			auto data = Called(door, false, physical);
			Check(Has(Answer(*data), "no access to object"),
			      "data: the physical table is no object of the catalog - " + Answer(*data));
			auto native = Called(door, true, physical);
			Check(Answer(*native) == "3", "native: the same statement reads the node - " + Answer(*native));
			auto batch = Called(door, true, physical + "; SELECT max(id) FROM memory.main.phys");
			Check(Answer(*batch) == "3", "native: each statement of the call - " + Answer(*batch));
			auto virtual_read = Called(door, false, "SELECT count(*) FROM c.v");
			Check(Answer(*virtual_read) == "3", "data again on the next call - " + Answer(*virtual_read));
			// a management statement stays one: it answers its (ok, message) row
			auto management = Called(door, true, "CREATE ROLE made_in_native");
			Check(Answer(*management) == "true", "a management statement stays management - " + Answer(*management));
			// a USE is the node's: the physical catalog as it is
			auto use = Called(door, true, "USE store");
			Check(!use->HasError(), "a native USE names a physical database - " + Answer(*use));
			auto current = Called(door, true, "SELECT current_database()");
			Check(Answer(*current) == "store", "... and the connection reads in it - " + Answer(*current));
			Called(door, true, "USE memory");
			auto virtual_use = Called(door, true, "USE c");
			Check(Has(Answer(*virtual_use), "c"), "a virtual catalog is no database there - " + Answer(*virtual_use));
			// the client's own marker keeps its meaning
			auto marked = Called(door, false, "ACL NATIVE " + physical);
			Check(Answer(*marked) == "3", "ACL NATIVE stays a marker - " + Answer(*marked));
		});

		Scenario("a native connection is the node's own, as its CLI: a principal named in its text", [&]() {
			Exec(con, "SET GLOBAL acl_audit_level = 'all'");
			auto as_role = Called(door, true, "ACL ROLE \"analyst\" SELECT count(*) FROM c.v");
			Check(Answer(*as_role) == "3", "ACL ROLE on a native connection reads as the role - " + Answer(*as_role));
			auto role_physical = Called(door, true, "ACL ROLE \"analyst\" " + physical);
			Check(Has(Answer(*role_physical), "no access to object"),
			      "... and the role reads no physical table - " + Answer(*role_physical));
			auto batch = Called(door, true, "ACL ROLE \"analyst\" SELECT count(*) FROM c.v; " + physical);
			Check(Answer(*batch) == "3", "each statement of a batch its own - " + Answer(*batch));
			// the event of a statement under the role carries the native connection's session
			Exec(con, "SELECT acl_audit_flush()");
			auto events = con.Query("SELECT count(*) FROM acl_audit_events() WHERE kind = 'statement' AND "
			                        "list_contains(roles, 'analyst') AND session <> ''");
			Check(!events->HasError() && Answer(*events) != "0",
			      "the role's statement is audited with the native connection's session - " + Answer(*events));
			// a plain connection still refuses a principal in its text (spec 200)
			auto plain = Called(door, false, "ACL ROLE \"analyst\" SELECT count(*) FROM c.v");
			Check(Has(Answer(*plain), "bound to its principal"), "a plain connection refuses it - " + Answer(*plain));
		});

		Scenario("negative tests of the gate", [&]() {
			// a role without passthrough: its native statement is refused, whichever way the mode came
			Connection other(db);
			acl::BindSession(*other.context, analyst, "flight");
			auto by_call = Called(other, true, physical);
			Check(Has(Answer(*by_call), "administration scope"),
			      "native by the call needs passthrough - " + Answer(*by_call));
			// spec 272: naming a principal is the native connection's too, and asks for the same right
			auto as_role = Called(other, true, "ACL ROLE \"ops\" SELECT count(*) FROM v");
			Check(as_role->HasError() && Has(as_role->GetError(), "passthrough"),
			      "ACL ROLE by the call needs passthrough - " + Answer(*as_role));
			// a call's mode on a connection no door bound means nothing: a gateway's prefixed statement stays data
			auto prefixed = Called(con, true, "ACL ROLE \"ops\" " + physical);
			Check(Has(Answer(*prefixed), "no access to object"),
			      "a prefixed statement on an unbound connection stays data - " + Answer(*prefixed));
			// ... and a door's load is never native: it is the door's composed INSERT, judged as the load
			acl::BoundCall load;
			load.ingest = true;
			load.native = true;
			acl::BoundCallScope scope(*door.context, load);
			auto ingest = door.Query(physical);
			Check(Has(Answer(*ingest), "ingest"), "a load stays a load - " + Answer(*ingest));
		});
	});
}
