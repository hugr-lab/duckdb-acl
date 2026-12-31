// spec 275: a node short of memory can end any statement of a principal, whatever it asked the line for memory: the
// connection's own state counts it from its start to its end. The operator's are not among them.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"
#include "acl_memory_guard.hpp"
#include "acl_policy.hpp"

#include <atomic>
#include <chrono>
#include <thread>

using namespace duckdb;
using namespace acl_test;

namespace {

//! Reads no table, so it asks for no memory; it goes on until it is interrupted
constexpr const char *LONG = "SELECT max(hash(a.range, b.range)) FROM range(100000000) a, range(100000) b";

//! Waits for a state, half a minute at most
template <class STATE>
bool Eventually(STATE &&state) {
	for (auto until = std::chrono::steady_clock::now() + std::chrono::seconds(30); !state();) {
		if (std::chrono::steady_clock::now() > until) {
			return false;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	return true;
}

//! A statement on a thread of its own, interrupted if the test leaves it
struct Running {
	Running(Connection &con_p, const string &sql)
	    : con(con_p), thread([this, sql]() {
		      result = con.Query(sql);
		      over = true;
	      }) {
	}
	~Running() {
		End();
	}
	QueryResult &End() {
		while (thread.joinable() && !over) {
			con.Interrupt();
			std::this_thread::yield();
		}
		return Wait();
	}
	QueryResult &Wait() {
		if (thread.joinable()) {
			thread.join();
		}
		return *result;
	}

	Connection &con;
	duckdb::unique_ptr<QueryResult> result;
	std::atomic<bool> over {false};
	std::thread thread;
};

} // namespace

int main() {
	return RunMain("test_acl_running_statements", []() {
		DuckDB db(nullptr);
		Connection con(db);
		Exec(con, "LOAD acl");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin = true");
		for (auto statement :
		     {"CREATE VIRTUAL CATALOG c", "CREATE ROLE r", "GRANT CATALOG c TO ROLE r WITH (select) MAIN"}) {
			Exec(con, string("ACL ADMIN ") + statement);
		}
		auto &places = acl::PolicyStore::Of(*db.instance)->memory_places;
		auto ends_one = [&]() {
			places.Look();
			return places.EndOne();
		};
		Connection bound(db);
		Exec(bound, "SELECT acl_bind_role('r')");

		Scenario("a statement that asked for nothing is ended, and its client reads why", [&] {
			Running statement(bound, LONG);
			Check(Eventually(ends_one), "it is among the running ones");
			auto &result = statement.Wait();
			Check(result.HasError() && result.GetError().find("Out of Memory Error: the node is short of memory") == 0,
			      result.HasError() ? result.GetError() : "it was not ended");
			Check(!ends_one() && !ends_one(), "it is over, and nobody else runs");
			CheckOk(*bound.Query("SELECT 1"), "the connection goes on");
		});
		Scenario("so is one behind a prefix, and an interrupt of another reads as one", [&] {
			Connection gateway(db);
			Running statement(gateway, string("ACL ROLE \"r\" ") + LONG);
			Check(Eventually(ends_one), "it is among the running ones");
			auto ended = statement.Wait().GetError();
			Check(ended.find("short of memory") != string::npos, ended);
			Running other(bound, LONG);
			auto interrupted = other.End().GetError();
			Check(interrupted.find("short of memory") == string::npos, interrupted);
		});
		Scenario("a result its client still reads", [&] {
			Connection gateway(db);
			auto open = gateway.Submit("ACL ROLE \"r\" SELECT hash(range) FROM range(10000000000)");
			CheckOk(*open, "submitted");
			QueryResultStream<> rows(std::move(open));
			Check(rows.Fetch() != nullptr, "it gives rows");
			Check(Eventually(ends_one), "it is among the running ones until its end");
			string error;
			try {
				while (rows.Fetch()) {
				}
				error = rows.HasError() ? rows.GetError() : "it came to its end";
			} catch (std::exception &ex) {
				error = ErrorData(ex).Message();
			}
			Check(error.find("short of memory") != string::npos, error);
		});
		Scenario("the operator's statement is not", [&] {
			Connection operators(db);
			// a text of its own: one a principal ran is known as a principal's (spec 155)
			Running own(operators, string(LONG) + " WHERE b.range >= 0");
			Running statement(bound, LONG);
			Check(Eventually(ends_one), "the principal's is");
			Check(statement.Wait().HasError(), "it was ended");
			Check(!ends_one() && !ends_one() && !own.over, "the operator's goes on");
		});
	});
}
