// spec 205 step 4e: one load per key at a time, and none waits for another's key. Statements of principals run at
// once - reads of one table, of different tables, listings by one role set and by different ones - load each policy
// chunk the node keeps no more often than the same statements one after another (`acl.policy.cache_loads`), and each
// answers what it answers alone; a slow load of one role's chunk holds no other role's read, while a second statement
// of the slow role waits for that load instead of loading again. Spec 271: function grants read before a change are not
// kept after it.

#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <atomic>
#include <map>
#include <thread>

using namespace duckdb;
using acl_test::Check;
using acl_test::Eventually;
using acl_test::Exec;
using acl_test::Scenario;

namespace {

//! A load of the store's rows that stands until the scenario lets it go
std::atomic<bool> loading {false}, go_on {false};

void Gate(DataChunk &args, ExpressionState &, Vector &result) {
	loading = true;
	Eventually([] { return go_on.load(); });
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! Stands once, at the first read after it is armed
std::atomic<bool> armed {false}, standing {false}, released {false};

void GateOnce(DataChunk &args, ExpressionState &, Vector &result) {
	if (armed.exchange(false)) {
		standing = true;
		Eventually([] { return released.load(); });
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! The rows of a query as `|`-joined lines, joined by ` ; ` (an error as `ERROR: ...`)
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

const vector<string> KINDS = {"role", "names", "object", "function", "listing", "callable"};

//! acl.policy.cache_loads by kind
std::map<string, int64_t> Loads(Connection &con) {
	std::map<string, int64_t> out;
	for (auto &kind : KINDS) {
		auto result = con.Query("SELECT coalesce(sum(value), 0) FROM acl_metrics() WHERE name = "
		                        "'acl.policy.cache_loads' AND attributes = '{\"kind\":\"" +
		                        kind + "\"}'");
		if (result->HasError()) {
			throw std::runtime_error(result->GetError());
		}
		out[kind] = result->Fetch()->GetValue(0, 0).GetValue<int64_t>();
	}
	return out;
}

std::map<string, int64_t> Since(const std::map<string, int64_t> &before, const std::map<string, int64_t> &after) {
	std::map<string, int64_t> out;
	for (auto &kind : KINDS) {
		out[kind] = after.at(kind) - before.at(kind);
	}
	return out;
}

string Text(const std::map<string, int64_t> &loads) {
	string out;
	for (auto &entry : loads) {
		out += (out.empty() ? "" : " ") + entry.first + "=" + std::to_string(entry.second);
	}
	return out;
}

//! each statement on a connection of its own, all released at once; the answers in the statements' order
vector<string> Together(DuckDB &db, const vector<string> &statements) {
	vector<string> out(statements.size());
	std::atomic<idx_t> ready {0};
	std::atomic<bool> go {false};
	vector<std::thread> threads;
	for (idx_t i = 0; i < statements.size(); i++) {
		threads.emplace_back([&, i]() {
			Connection con(db);
			ready++;
			while (!go) {
				std::this_thread::yield();
			}
			out[i] = Rows(con, statements[i]);
		});
	}
	while (ready < statements.size()) {
		std::this_thread::yield();
	}
	go = true;
	for (auto &thread : threads) {
		thread.join();
	}
	return out;
}

} // namespace

int main() {
	return acl_test::RunMain("test_acl_single_flight", []() {
		DuckDB db(nullptr);
		Connection con(db);
		auto &object_cache = db.instance->GetObjectCache();
		Exec(con, "LOAD acl");
		// spec 249: acl holds its entries itself; this test is of the ones the pool evicts
		Exec(con, "SET GLOBAL acl_policy_cache_limit = '0'");
		Exec(con, "ATTACH ':memory:' AS phys");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store','acl',true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		for (idx_t i = 0; i < 16; i++) {
			auto name = "t" + std::to_string(i);
			Exec(con,
			     "CREATE TABLE phys.main." + name + " AS SELECT range AS id FROM range(" + std::to_string(i + 1) + ")");
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c." + name + " AS phys.main." + name);
		}
		for (idx_t i = 0; i < 4; i++) {
			Exec(con, "ACL ADMIN ADD TABLE FUNCTION c.f" + std::to_string(i) +
			              " MACRO 'SELECT * FROM phys.main.t0 WHERE id >= acl_arg(1)'");
		}
		for (auto role : {"r1", "r2", "r3", "slow"}) {
			Exec(con, string("ACL ADMIN CREATE ROLE ") + role);
			Exec(con, string("ACL ADMIN GRANT CATALOG c TO ROLE ") + role + " WITH (select) MAIN");
		}
		Exec(con, "ACL ADMIN GRANT TABLE c.t3 TO ROLE r2 WITH (select) COLUMNS (id)");
		auto cold = [&]() {
			object_cache.EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
		};
		// the statements one after another from a cold cache: what each answers, and what they load together
		auto alone = [&](const vector<string> &statements, std::map<string, int64_t> &loads) {
			cold();
			auto before = Loads(con);
			vector<string> answers;
			for (auto &statement : statements) {
				answers.push_back(Rows(con, statement));
			}
			loads = Since(before, Loads(con));
			return answers;
		};
		auto at_once = [&](const vector<string> &statements, std::map<string, int64_t> &loads) {
			cold();
			auto before = Loads(con);
			auto answers = Together(db, statements);
			loads = Since(before, Loads(con));
			return answers;
		};
		auto same = [&](const string &what, const vector<string> &statements) {
			std::map<string, int64_t> one, many;
			auto expected = alone(statements, one);
			auto answers = at_once(statements, many);
			bool answered = true;
			for (idx_t i = 0; i < statements.size(); i++) {
				answered = answered && answers[i] == expected[i] && answers[i].rfind("ERROR", 0) != 0;
			}
			Check(answered, what + ": every statement answers what it answers alone");
			Check(many == one,
			      what + ": loaded at once what they load one after another (" + Text(many) + " / " + Text(one) + ")");
		};

		Scenario("sixteen reads of one table at once", [&]() {
			same("one table, one role set", vector<string>(16, "ACL ROLE \"r1\" SELECT count(*) FROM t7"));
		});

		Scenario("sixteen listings of one role set at once", [&]() {
			same("information_schema.tables",
			     vector<string>(16, "ACL ROLE \"r1\" SELECT count(*), max(table_name) FROM information_schema.tables"));
			same("duckdb_functions", vector<string>(16, "ACL ROLE \"r1\" SELECT count(*) FROM duckdb_functions() "
			                                            "WHERE database_name = 'c'"));
		});

		Scenario("reads of different tables and listings by different role sets at once", [&]() {
			vector<string> statements;
			vector<string> role_sets = {"r1", "r2", "r1,r2", "r3"};
			for (idx_t i = 0; i < 16; i++) {
				auto prefix = "ACL ROLE \"" + role_sets[i % role_sets.size()] + "\" ";
				statements.push_back(i % 2 ? prefix + "SELECT count(*) FROM t" + std::to_string(i / 2)
				                           : prefix + "SELECT count(*) FROM information_schema.columns");
			}
			same("mixed", statements);
		});

		Scenario("a slow load of one role holds no other role's read", [&]() {
			// the load of role `slow` stands in the store's own table until the scenario lets it go
			ExtensionLoader loader(*db.instance, "test");
			ScalarFunction gate("load_gate", {LogicalType::VARCHAR}, LogicalType::BOOLEAN, Gate);
			gate.SetVolatile();
			loader.RegisterFunction(gate);
			Exec(con,
			     "INSERT INTO store.acl.role_object_caps (\"role\", \"vcat\", \"vname\", \"caps\") VALUES ('slow', "
			     "'c', 'x', '{}')");
			Exec(con, "CREATE TABLE store.acl.caps_kept AS FROM store.acl.role_object_caps");
			Exec(con, "DROP TABLE store.acl.role_object_caps");
			Exec(con, "CREATE VIEW store.acl.role_object_caps AS FROM store.acl.caps_kept WHERE \"role\" <> 'slow' OR "
			          "system.main.load_gate(\"role\")");
			Exec(con, "UPDATE store.acl.meta SET \"value\" = (CAST(\"value\" AS BIGINT) + 1)::VARCHAR WHERE \"key\" = "
			          "'policy_version'");
			Exec(con, "SET GLOBAL acl_version_check_interval = 0");
			Rows(con, "ACL ROLE \"r3\" SELECT count(*) FROM t1"); // the version adopted, the names loaded
			cold();
			Rows(con, "ACL ROLE \"r3\" SELECT count(*) FROM t1"); // the names again, outside what is counted
			auto before = Loads(con);
			std::atomic<bool> slow_done {false}, other_done {false};
			string slow_answer, second_answer, other_answer;
			std::thread slow([&]() {
				Connection own(db);
				slow_answer = Rows(own, "ACL ROLE \"slow\" SELECT count(*) FROM t1");
				slow_done = true;
			});
			Check(Eventually([&] { return loading || slow_done; }) && !slow_done, "the slow role's load has begun");
			std::thread second([&]() {
				Connection own(db);
				second_answer = Rows(own, "ACL ROLE \"slow\" SELECT count(*) FROM t2");
			});
			std::thread other([&]() {
				Connection own(db);
				other_answer = Rows(own, "ACL ROLE \"r2\" SELECT count(*) FROM t2");
				other_done = true;
			});
			Check(Eventually([&] { return other_done.load(); }) && !slow_done,
			      "another role's read ended while the slow load stands");
			go_on = true;
			slow.join();
			second.join();
			other.join();
			auto loads = Since(before, Loads(con));
			Check(slow_answer == "2" && second_answer == "3" && other_answer == "3",
			      "each answers its own: " + slow_answer + ", " + second_answer + ", " + other_answer);
			Check(loads["role"] == 2, "the slow role's chunk loaded once, the other role's once: " + Text(loads));
		});

		Scenario("the function grants read before a change are not kept after it", [&]() {
			ExtensionLoader loader(*db.instance, "test");
			ScalarFunction gate("grants_gate", {LogicalType::VARCHAR}, LogicalType::BOOLEAN, GateOnce);
			gate.SetVolatile();
			loader.RegisterFunction(gate);
			auto next_version = [&]() {
				Exec(con, "UPDATE store.acl.meta SET \"value\" = (CAST(\"value\" AS BIGINT) + 1)::VARCHAR WHERE "
				          "\"key\" = 'policy_version'");
			};
			Exec(con, "CREATE TABLE store.acl.grants_kept AS FROM store.acl.function_grants");
			Exec(con, "DROP TABLE store.acl.function_grants");
			Exec(con, "CREATE VIEW store.acl.function_grants AS FROM store.acl.grants_kept WHERE "
			          "system.main.grants_gate(\"role\")");
			next_version();
			armed = true;
			std::atomic<bool> first_done {false};
			string first_answer;
			std::thread first([&]() {
				Connection own(db);
				first_answer = Rows(own, "ACL ROLE \"r1\" SELECT upper('a')");
				first_done = true;
			});
			Check(Eventually([&] { return standing || first_done; }) && !first_done, "the grants are being read");
			Exec(con, "INSERT INTO store.acl.grants_kept (\"role\", \"category\", \"database\", \"schema\", \"name\", "
			          "\"kind\", \"allowed\") VALUES ('r1', '', 'system', 'main', 'upper', 'scalar', false)");
			next_version();
			// a statement that calls nothing adopts the version, and reads no function grants
			Check(Rows(con, "ACL ROLE \"r1\" SELECT id FROM t0") == "0", "another statement adopts the change");
			released = true;
			first.join();
			Check(first_answer == "A", "the statement that began before the change is answered: " + first_answer);
			auto after = Rows(con, "ACL ROLE \"r1\" SELECT upper('a')");
			Check(after.rfind("ERROR", 0) == 0, "the next one is refused what the change took: " + after);
		});
	});
}
