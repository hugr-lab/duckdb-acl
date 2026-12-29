// spec 234: a policy load is judged on a copy, so another write may land meanwhile. The load is then judged again on
// what stands: its answer is never of a policy that is gone, and the other write is never undone.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"

#include "duckdb/main/extension/extension_loader.hpp"

#include <atomic>
#include <thread>

using namespace duckdb;
using namespace acl_test;

namespace {

void Run(Connection &con, const string &sql) {
	auto result = con.Query(sql);
	Check(!result->HasError(), result->HasError() ? sql.substr(0, 80) + ": " + result->GetError() : sql.substr(0, 80));
}

string One(Connection &con, const string &sql) {
	auto result = con.Query(sql);
	return result->HasError() ? "error: " + result->GetError() : result->Collection().GetValue(0, 0).ToString();
}

//! What a load judges last (Gate): its judgement stands there until the scenario lets it go
std::atomic<bool> judging {false}, go_on {true};

unique_ptr<FunctionData> BindGate(ClientContext &, TableFunctionBindInput &, vector<LogicalType> &types,
                                  vector<Identifier> &names) {
	judging = true;
	Eventually([] { return go_on.load(); });
	types.push_back(LogicalType::INTEGER);
	names.push_back(Identifier("n"));
	return make_uniq<TableFunctionData>();
}

void NoRows(ClientContext &, TableFunctionInput &, DataChunk &) {
}

//! A new object each time: one that stands already is not read again
string Gate() {
	static int number = 0;
	return R"({"kind":"table","catalog":"sales","name":"gate)" + std::to_string(number++) +
	       R"(","source":"phys.main.gated"})";
}

string Document(int tables, const string &more) {
	string out = "[" + more;
	for (int i = 0; i < tables; i++) {
		out += (i || !more.empty() ? "," : "") + string(R"({"kind":"table","catalog":"sales","name":"t)") +
		       std::to_string(i) +
		       R"(","source":"phys.main.orders","grants":[{"role":"analyst","caps":["select"],"columns":["id"]}]})";
	}
	return out + "," + Gate() + "]";
}

//! `other` run while the load is judged on its copy; answers the load's error
string LoadWhile(DuckDB &db, const string &document, const string &other, bool &overlapped,
                 const string &who = "ACL ADMIN") {
	std::atomic<bool> done {false};
	judging = go_on = false;
	string error;
	std::thread load([&]() {
		Connection con(db);
		auto result = con.Query(who + " LOAD POLICY '" + document + "'");
		error = result->HasError() ? result->GetError() : string();
		done = true;
	});
	Connection con(db);
	Eventually([&] { return done || judging; });
	Run(con, other);
	overlapped = judging && !done;
	go_on = true;
	load.join();
	return error;
}

} // namespace

int main() {
	return RunMain("a policy load beside other writes (spec 234)", [] {
		DuckDB db(nullptr);
		Connection con(db);
		ExtensionLoader loader(*db.instance, "test");
		loader.RegisterFunction(TableFunction("load_gate", {}, NoRows, BindGate));
		for (auto sql : {"SET GLOBAL acl_allow_anonymous_admin=true", "ATTACH ':memory:' AS phys",
		                 "ATTACH ':memory:' AS store", "CREATE TABLE phys.main.orders AS SELECT 1 AS id, 'n' AS note",
		                 "CREATE VIEW phys.main.gated AS SELECT n FROM system.main.load_gate()",
		                 "SELECT acl_use_db('store', 'acl', true)", "ACL ADMIN CREATE VIRTUAL CATALOG sales",
		                 "ACL ADMIN CREATE ROLE analyst", "ACL ADMIN CREATE ROLE other",
		                 "ACL ADMIN CREATE VIRTUAL TABLE sales.base AS phys.main.orders",
		                 "ACL ADMIN GRANT CATALOG sales TO ROLE other CAPS '{\"select\": true}'"}) {
			Run(con, sql);
		}
		const string version = "SELECT value::BIGINT FROM store.acl.meta WHERE key = 'policy_version'";
		const string copies = "SELECT count(*) FROM duckdb_databases() WHERE database_name LIKE 'acl_load%'";

		Scenario("a write beside the load stands, and so does the load", [&] {
			auto before = std::stoll(One(con, version));
			bool overlapped = false;
			auto error = LoadWhile(db, Document(120, ""), "ACL ADMIN REVOKE CATALOG sales FROM ROLE other", overlapped);
			Check(overlapped, "the write landed while the load was judged");
			Check(error.empty(), "the load is written: " + error);
			Check(std::stoll(One(con, version)) == before + 2, "each of them is one version");
			Check(One(con, "SELECT count(*) FROM store.acl.role_catalogs WHERE role = 'other'") == "0",
			      "the revoke is not undone");
			Check(One(con, "SELECT count(*) FROM store.acl.role_object_caps WHERE role = 'analyst'") == "120",
			      "every grant of the load is there");
			Check(One(con, copies) == "0", "no copy stays");
		});

		Scenario("what the other write took away refuses the load", [&] {
			auto before = std::stoll(One(con, version));
			bool overlapped = false;
			// the grant is judged first, on a policy where the object still stands
			auto error = LoadWhile(
			    db,
			    Document(120, R"({"kind":"grant","catalog":"sales","name":"base","role":"other","caps":["select"]})"),
			    "ACL ADMIN DROP VIRTUAL TABLE sales.base", overlapped);
			Check(overlapped, "the write landed while the load was judged");
			Check(error.find("sales.base to role other") != string::npos, "the grant is refused: " + error);
			Check(std::stoll(One(con, version)) == before + 1, "only the drop is written");
			Check(One(con, "SELECT count(*) FROM store.acl.role_object_caps WHERE vname = 'base'") == "0",
			      "no grant of a dropped object");
			Check(One(con, copies) == "0", "no copy stays");
		});

		Scenario("a right taken away meanwhile refuses the load", [&] {
			Run(con, "ACL ADMIN CREATE ROLE keeper");
			Run(con, "ACL ADMIN GRANT ADMIN policy TO ROLE keeper");
			string document = "[";
			for (int i = 0; i < 120; i++) {
				document += string(i ? "," : "") + R"({"kind":"grant","catalog":"sales","name":"t)" +
				            std::to_string(i) + R"(","role":"other","caps":["select"]})";
			}
			document += "," + Gate() + "]";
			bool overlapped = false;
			auto error = LoadWhile(db, document, "ACL ADMIN REVOKE ADMIN policy FROM ROLE keeper", overlapped,
			                       "ACL ROLE \"keeper\"");
			Check(overlapped, "the write landed while the load was judged");
			Check(!error.empty(), "the load is refused: " + error.substr(0, 200));
			Check(One(con, "SELECT count(*) FROM store.acl.role_object_caps WHERE role = 'other'") == "0",
			      "none of its grants is written");
		});

		// t0..t119 stand from the first scenario
		auto grants = [](const string &role) {
			string document = "[";
			for (int i = 0; i < 120; i++) {
				document += string(i ? "," : "") + R"({"kind":"grant","catalog":"sales","name":"t)" +
				            std::to_string(i) + "\",\"role\":\"" + role + R"(","caps":["select"],"columns":["id"]})";
			}
			return document + "]";
		};

		Scenario("grants are written while others write other things all the time (spec 249)", [&] {
			Run(con, "ACL ADMIN CREATE VIRTUAL CATALOG etl");
			Run(con, "ACL ADMIN CREATE ROLE wide");
			Run(con, "ACL ADMIN CREATE VIRTUAL TABLE sales.beside AS phys.main.orders");
			auto before = std::stoll(One(con, version));
			std::atomic<bool> stop {false};
			std::atomic<int> writes {0};
			std::thread writer([&]() {
				Connection own(db);
				// a table of another catalog, a table of the same one, another role's grant on a table the load names
				const string sqls[] = {"ACL ADMIN CREATE OR REPLACE VIRTUAL TABLE etl.w AS phys.main.orders",
				                       "ACL ADMIN CREATE OR REPLACE VIRTUAL TABLE sales.beside AS phys.main.orders",
				                       "ACL ADMIN GRANT TABLE sales.t1 TO ROLE other"};
				while (!stop) {
					auto result = own.Query(sqls[writes % 3]);
					if (result->HasError()) {
						break;
					}
					writes++;
				}
			});
			while (writes < 3) {
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
			}
			int at_start = writes;
			auto error = One(con, "ACL ADMIN LOAD POLICY '" + grants("wide") + "'");
			int during = writes - at_start;
			stop = true;
			writer.join();
			Check(error == "written", "the load is written: " + error);
			Check(during >= 5, "others wrote meanwhile: " + std::to_string(during));
			Check(std::stoll(One(con, version)) == before + writes + 1, "each write is one version");
			Check(One(con, "SELECT count(*) FROM store.acl.role_object_caps WHERE role = 'wide'") == "120",
			      "every grant of the load is there");
			Check(One(con, "SELECT count(*) FROM store.acl.role_object_caps WHERE role = 'other'") == "1",
			      "and so is the other one");
		});

		Scenario("a load of grants is judged again when its object, catalog or role is written", [&] {
			for (auto &other :
			     {std::make_pair(string("ACL ADMIN DROP VIRTUAL TABLE sales.t7"), string("sales.t7 to role")),
			      std::make_pair(string("ACL ADMIN DROP VIRTUAL CATALOG sales CASCADE"), string("sales.t0 to role"))}) {
				Run(con, "ACL ADMIN CREATE OR REPLACE VIRTUAL TABLE sales.t7 AS phys.main.orders");
				Run(con, "ACL ADMIN CREATE OR REPLACE VIRTUAL TABLE sales.gated AS phys.main.gated");
				// grants alone, the last one over the gate: a grant's expressions are bound against its source
				auto document = grants("late");
				document.back() = ',';
				document += R"({"kind":"grant","catalog":"sales","name":"gated","role":"late","caps":["select"],)"
				            R"("columns":["n"],"rls":"n > 0"}])";
				bool overlapped = false;
				auto error = LoadWhile(db, document, other.first, overlapped);
				Check(overlapped, "the write landed while the load was judged");
				Check(error.find(other.second) != string::npos, "the grant is refused: " + error.substr(0, 300));
				Check(One(con, "SELECT count(*) FROM store.acl.role_object_caps WHERE role = 'late'") == "0",
				      "none of its grants is written");
			}
		});

		Scenario("two loads at once: both are written", [&] {
			vector<string> errors(2);
			vector<std::thread> threads;
			for (int i = 0; i < 2; i++) {
				threads.emplace_back([&, i]() {
					Connection own(db);
					auto result = own.Query("ACL ADMIN LOAD POLICY '{\"kind\": \"role\", \"name\": \"r" +
					                        std::to_string(i) + "\"}'");
					errors[i] = result->HasError() ? result->GetError() : string();
				});
			}
			for (auto &thread : threads) {
				thread.join();
			}
			Check(errors[0].empty() && errors[1].empty(), "neither failed: " + errors[0] + errors[1]);
			Check(One(con, "SELECT count(*) FROM store.acl.roles WHERE role IN ('r0', 'r1')") == "2",
			      "both roles stand");
		});
	});
}
