// spec 177 (hugr-node spec 035 stage 2): a source the node keeps lazy is attached on demand - by the rewrite of a
// principal's statement that reads it (a relation's physical name, or a database a policy text in the rewritten
// statement names), again before an execution of a statement decided earlier (QueryBegin), and before a policy
// write's probes and the catalog's check. A listing never wakes one. The traits are the platform part's
// (PolicyStore::NodeTraits::lazy_sources / attach_on_demand); here they are set by hand.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include "acl_policy.hpp"

#include <algorithm>
#include <cstdio>

using namespace duckdb;
using namespace acl_test;

namespace {

//! the error of a statement, or "" when it ran
std::string ErrorOf(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	return result->HasError() ? result->GetError() : std::string();
}

bool Attached(Connection &con, const std::string &name) {
	auto result = con.Query("SELECT count(*) FROM duckdb_databases() WHERE database_name = '" + name + "'");
	return !result->HasError() && result->Collection().GetValue(0, 0).GetValue<int64_t>() == 1;
}

} // namespace

int main(int argc, char *argv[]) {
	return RunMain("spec 177: a source attached on demand", [] {
		const std::string path = "build/test_acl_lazy_sources.duckdb";
		std::remove(path.c_str());
		std::remove((path + ".wal").c_str());
		DBConfig config;
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD acl");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store','acl',true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ATTACH '" + path + "' AS lazy");
		Exec(con, "CREATE TABLE lazy.main.t AS SELECT 1 AS a");
		Exec(con, "CREATE TABLE lazy.main.u AS SELECT 2 AS b");
		Exec(con, "CREATE TABLE lazy.main.w AS SELECT 3 AS c");
		Exec(con, "ATTACH ':memory:' AS steady");
		Exec(con, "CREATE TABLE steady.main.s AS SELECT 4 AS d");
		Exec(con, "ACL ADMIN CREATE ROLE analyst");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.t AS lazy.main.t");
		// an operator's view: its SQL names the source - only the rewritten statement shows it
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.v AS 'SELECT b FROM lazy.main.u'");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.s AS steady.main.s");
		// a live schema alias: its objects resolve to the source's tables at the read
		Exec(con, "ACL ADMIN CREATE VIRTUAL SCHEMA c.arch AS lazy.main");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select, insert, delete) MAIN");
		auto store = acl::PolicyStore::Of(*db.instance);
		if (!Check(store != nullptr, "the instance has a policy store")) {
			return;
		}
		const std::string principal = "ACL ROLE 'analyst' ";

		std::vector<std::string> calls;
		std::string failure;
		store->node_traits.lazy_sources = [] {
			return vector<string> {"lazy"};
		};
		store->node_traits.attach_on_demand = [&](const string &alias) {
			calls.push_back(alias);
			if (!failure.empty()) {
				throw InvalidInputException(failure);
			}
			Connection own(db);
			auto attached = own.Query("SELECT count(*) FROM duckdb_databases() WHERE database_name = '" + alias + "'");
			if (attached->Collection().GetValue(0, 0).GetValue<int64_t>() == 0) {
				auto result = own.Query("ATTACH '" + path + "' AS " + alias);
				if (result->HasError()) {
					throw InvalidInputException("acl: source %s could not be attached", alias);
				}
			}
		};
		auto detach = [&] {
			Exec(con, "DETACH DATABASE IF EXISTS lazy");
			calls.clear();
		};

		Scenario("a relation's physical name in a lazy source attaches it", [&] {
			detach();
			auto result = con.Query(principal + "SELECT a FROM t");
			CheckColumn(*result, {1}, "the read of the lazy source");
			Check(!calls.empty() && calls.front() == "lazy", "the trait was asked for the source");
			Check(Attached(con, "lazy"), "the source is attached");
		});

		Scenario("a database a policy text names (an operator's view) attaches it", [&] {
			detach();
			auto result = con.Query(principal + "SELECT b FROM v");
			CheckColumn(*result, {2}, "the view over the lazy source");
			Check(Attached(con, "lazy"), "the view's source is attached");
		});

		Scenario("a live schema alias over a lazy source attaches it", [&] {
			detach();
			auto result = con.Query(principal + "SELECT a FROM arch.t");
			CheckColumn(*result, {1}, "the read through the alias");
			Check(Attached(con, "lazy"), "the alias's source is attached");
		});

		Scenario("a write into a lazy source attaches it (an INSERT's target is the node's name)", [&] {
			detach();
			auto error = ErrorOf(con, principal + "INSERT INTO t VALUES (5)");
			Check(error.empty(), "the INSERT: " + error);
			Check(Attached(con, "lazy"), "the target's source is attached");
			detach();
			error = ErrorOf(con, principal + "DELETE FROM t WHERE a = 5");
			Check(error.empty(), "the DELETE: " + error);
		});

		Scenario("a role registering an existing table of a lazy source (VIRTUAL ONLY) attaches it", [&] {
			Exec(con, "ACL ADMIN CREATE ROLE curator");
			Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE curator CAPS '{}' MAIN");
			Exec(con, "ACL ADMIN GRANT SCHEMA c.arch TO ROLE curator WITH (select, create) VIRTUAL ONLY");
			detach();
			auto error = ErrorOf(con, "ACL ROLE 'curator' CREATE TABLE arch.w(c INTEGER)");
			Check(error.empty(), "the registration: " + error);
			Check(Attached(con, "lazy"), "the record's source is attached");
		});

		Scenario("negative: a principal's own physical name wakes nothing - it is refused first", [&] {
			detach();
			auto error = ErrorOf(con, principal + "SELECT * FROM lazy.main.t");
			Check(!error.empty(), "the physical name is refused: " + error);
			Check(calls.empty(), "the trait was not asked");
		});

		Scenario("negative: a management call the principal may not make wakes nothing", [&] {
			detach();
			auto error = ErrorOf(con, principal + "CREATE ROLE refused_by_rights");
			Check(!error.empty(), "the write is refused: " + error);
			Check(calls.empty(), "the trait was not asked");
		});

		Scenario("a statement reading no lazy source wakes none", [&] {
			detach();
			auto result = con.Query(principal + "SELECT d FROM s");
			CheckColumn(*result, {4}, "the read of another source");
			Check(calls.empty(), "the trait was not asked");
			Check(!Attached(con, "lazy"), "the lazy source stays detached");
		});

		Scenario("a listing never wakes a source", [&] {
			detach();
			auto tables = ErrorOf(con, principal + "SELECT * FROM information_schema.tables");
			Check(tables.empty(), "the tables listing: " + tables);
			auto show = ErrorOf(con, principal + "SHOW TABLES");
			Check(show.empty(), "SHOW TABLES: " + show);
			Check(calls.empty(), "the trait was not asked");
			Check(!Attached(con, "lazy"), "the lazy source stays detached");
		});

		Scenario("a statement decided earlier attaches it again before it runs (a source idle since)", [&] {
			Exec(con, "ATTACH '" + path + "' AS lazy");
			auto prepared = con.Prepare(principal + "SELECT a FROM t");
			if (!CheckOk(*prepared, "prepared")) {
				return;
			}
			detach();
			auto result = prepared->Execute();
			CheckColumn(*result, {1}, "the execution after the source went idle");
			Check(!calls.empty(), "the trait was asked at the execution");
		});

		Scenario("a source that does not attach refuses the statement with what the trait says", [&] {
			detach();
			failure = "acl: source lazy could not be attached (IOException)";
			auto error = ErrorOf(con, principal + "SELECT a FROM t");
			Check(error.find("could not be attached (IOException)") != std::string::npos, "the refusal: " + error);
			failure.clear();
		});

		Scenario("a policy write's probes and the catalog's check have every lazy source attached first", [&] {
			detach();
			auto write = ErrorOf(con, "ACL ADMIN CREATE VIRTUAL TABLE c.w AS lazy.main.w");
			Check(write.empty(), "a relation over the lazy source is written: " + write);
			Check(!calls.empty(), "the trait was asked before the probe");
			detach();
			auto findings = con.Query("ACL ADMIN CHECK VIRTUAL CATALOG c");
			Check(!findings->HasError(), "the check runs: " + (findings->HasError() ? findings->GetError() : ""));
			Check(Attached(con, "lazy"), "the check had the source attached");
			detach();
			auto own = con.Query("SELECT count(*) FROM acl_check_catalog('c') WHERE kind = 'source_missing'");
			CheckColumn(*own, {0}, "the operator's own call of the check finds no source missing");
			Check(Attached(con, "lazy"), "the operator's own check had the source attached");
		});

		Scenario("spec 232: a policy write attaches the lazy sources it may probe, no other", [&] {
			const std::string other = "build/test_acl_lazy_sources_other.duckdb";
			std::remove(other.c_str());
			Exec(con, "ATTACH '" + other + "' AS other");
			Exec(con, "CREATE TABLE other.main.o AS SELECT 6 AS e");
			store->node_traits.lazy_sources = [] {
				return vector<string> {"lazy", "other"};
			};
			auto attach = store->node_traits.attach_on_demand;
			store->node_traits.attach_on_demand = [&](const string &alias) {
				if (alias != "other") {
					attach(alias);
					return;
				}
				calls.push_back(alias);
				Connection own(db);
				own.Query("ATTACH IF NOT EXISTS '" + other + "' AS other");
			};
			auto detach_both = [&] {
				detach();
				Exec(con, "DETACH DATABASE IF EXISTS other");
				calls.clear();
			};
			auto woken = [&](const std::string &sql) {
				detach_both();
				auto error = ErrorOf(con, sql);
				Check(error.empty(), sql + ": " + error);
				std::string names;
				for (auto name : {"lazy", "other"}) {
					if (std::find(calls.begin(), calls.end(), name) != calls.end()) {
						names += names.empty() ? name : std::string("+") + name;
					}
				}
				return names;
			};
			auto expect = [&](const std::string &sql, const std::string &wanted) {
				auto got = woken(sql);
				Check(got == wanted, sql + " attaches [" + wanted + "], got [" + got + "]");
			};
			Exec(con, "ACL ADMIN CREATE ROLE reader");
			expect("ACL ADMIN CREATE ROLE clerk", "");
			expect("ACL ADMIN CREATE VIRTUAL CATALOG d", "");
			expect("ACL ADMIN CREATE VIRTUAL TABLE d.o AS other.main.o", "other");
			// a body whose only mention of the source is a two-part name, the source detached
			expect("ACL ADMIN CREATE VIRTUAL VIEW d.two AS 'SELECT e FROM other.o'", "other");
			expect("ACL ADMIN GRANT CATALOG d TO ROLE reader WITH (select) MAIN", "other");
			expect("ACL ADMIN GRANT TABLE c.t TO ROLE reader WITH (select)", "lazy");
			expect("ACL ADMIN GRANT TABLE c.arch.w TO ROLE reader WITH (select)", "lazy"); // the live alias it is under
			expect("ACL ADMIN GRANT TABLE c.s TO ROLE reader WITH (select)", "");
			expect("ACL ADMIN GRANT TABLE c.s TO ROLE reader WITH (select) RLS (d IN (SELECT e FROM \"other\".main.o))",
			       "other");
			// the grant's own body is now on the object: the next write about it probes that source
			expect("ACL ADMIN GRANT TABLE c.s TO ROLE analyst WITH (select)", "other");
			expect("ACL ADMIN GRANT CATALOG c TO ROLE reader WITH (select)", "lazy+other");

			// what the policy reads of a source does not depend on the source being attached
			auto reached = [&](const std::string &what) {
				auto rows = con.Query("SELECT count(DISTINCT source) FROM acl_reached_sources(['reader'], ['other'])");
				CheckColumn(*rows, {1}, what);
			};
			Exec(con, "ACL ADMIN DROP VIRTUAL TABLE d.o");
			// the operator's own call stores the text as it is; ACL ADMIN's is stored with the full name
			Exec(con, "ACL ADMIN DROP VIRTUAL VIEW d.two");
			Exec(con, "SELECT acl_register_view('d', 'two', 'SELECT e FROM other.o')");
			Exec(con, "ACL ADMIN REVOKE CATALOG c FROM ROLE reader");
			detach_both();
			reached("a detached source is reached through a two-part name in a view");
			Exec(con, "ATTACH '" + other + "' AS other");
			reached("... and attached, the same");
			detach_both();
			store->node_traits.attach_on_demand = attach;
			store->node_traits.lazy_sources = [] {
				return vector<string> {"lazy"};
			};
			std::remove(other.c_str());
			std::remove((other + ".wal").c_str());
		});

		Scenario("spec 210: attach_lazy_sources attaches the lazy sources behind a catalog, by a grant on it", [&] {
			detach();
			auto refused = ErrorOf(con, principal + "SELECT attach_lazy_sources('c')");
			Check(refused.find("not allowed") != std::string::npos, "without a grant the call is refused: " + refused);
			Check(calls.empty() && !Attached(con, "lazy"), "a refused call attaches nothing");
			Exec(con, "ACL ADMIN GRANT FUNCTION attach_lazy_sources SCALAR TO ROLE analyst");
			auto answer = con.Query(principal + "SELECT attach_lazy_sources('c')");
			if (Check(!answer->HasError(),
			          "the granted call runs: " + (answer->HasError() ? answer->GetError() : ""))) {
				Check(answer->Collection().GetValue(0, 0).ToString() == "1 lazy source(s) attached",
				      "it answers how many, never which: " + answer->Collection().GetValue(0, 0).ToString());
			}
			Check(!calls.empty() && calls.front() == "lazy", "the trait was asked for the source");
			Check(Attached(con, "lazy"), "the source is attached");
			detach();
			auto other = con.Query(principal + "SELECT attach_lazy_sources('nope')");
			Check(!other->HasError() && other->Collection().GetValue(0, 0).ToString() == "0 lazy source(s) attached",
			      "a catalog the principal holds no grant on attaches nothing");
			Check(calls.empty() && !Attached(con, "lazy"), "nothing was asked for it");
			auto computed = ErrorOf(con, principal + "SELECT attach_lazy_sources(lower('C'))");
			Check(!computed.empty(), "the catalog's name is a constant");
			detach();
			auto own = con.Query("SELECT attach_lazy_sources('c')");
			Check(!own->HasError() && own->Collection().GetValue(0, 0).ToString() == "1 lazy source(s) attached",
			      "the operator's own call attaches them too");
			Check(Attached(con, "lazy"), "the operator's call had the source attached");
		});

		store->node_traits.lazy_sources = nullptr;
		store->node_traits.attach_on_demand = nullptr;
		Scenario("no traits: nothing is attached on demand", [&] {
			Exec(con, "DETACH DATABASE IF EXISTS lazy");
			auto error = ErrorOf(con, principal + "SELECT a FROM t");
			Check(!error.empty(), "the read of a detached source fails at bind");
		});
		std::remove(path.c_str());
		std::remove((path + ".wal").c_str());
	});
}
