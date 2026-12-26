// Spec 249: metadata listings run on connections kept with a prepared listing. One statement answers every role, so
// what is checked is that nobody is answered with another's run; that the kept connections do not keep the database;
// and that what a listing reads of the policy stays kept until an object it shows is written.

#include "acl_policy.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_test_util.hpp"
#include "duckdb/main/connection_manager.hpp"
#include "duckdb/main/database.hpp"

#include <atomic>
#include <thread>

using namespace duckdb;
using acl_test::Check;
using acl_test::Exec;
using acl_test::Scenario;

namespace {

string Column(Connection &con, const string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "ERROR: " + result->GetError();
	}
	string out;
	for (idx_t i = 0; i < result->Collection().Count(); i++) {
		out += (i ? "," : "") + result->Collection().GetValue(0, i).ToString();
	}
	return out;
}

int64_t FactReads(Connection &con) {
	auto text = Column(
	    con, "SELECT coalesce(sum(value), 0)::BIGINT FROM acl_metrics() WHERE name = 'acl.policy.cache_loads' AND "
	         "attributes::VARCHAR LIKE '%listing_facts%'");
	return std::stoll(text);
}

void Policy(Connection &con) {
	Exec(con, "LOAD acl");
	Exec(con, "ATTACH ':memory:' AS phys");
	Exec(con, "ATTACH ':memory:' AS store");
	Exec(con, "SELECT acl_use_db('store','acl',true)");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
	Exec(con, "SET GLOBAL acl_policy_settle=0");
	Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
	for (string name : {"t0", "t1", "t2", "t3"}) {
		Exec(con, "CREATE TABLE phys.main." + name + " (id INTEGER)");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c." + name + " AS phys.main." + name);
		Exec(con, "ACL ADMIN CREATE ROLE r" + name);
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE r" + name + " CAPS '{}' MAIN");
		Exec(con, "ACL ADMIN GRANT TABLE c." + name + " TO ROLE r" + name + " CAPS '{\"select\": true}'");
	}
}

} // namespace

int main() {
	return acl_test::RunMain("test_acl_listing_pool", []() {
		const string tables = " SELECT table_name FROM information_schema.tables ORDER BY ALL";

		Scenario("clients of different roles at once: each its own rows", [&]() {
			DuckDB db(nullptr);
			Connection con(db);
			Policy(con);
			Exec(con, "SET GLOBAL acl_listing_connections=3");
			Check(Column(con, "ACL ROLE \"rt0\"" + tables) == "t0", "this client keeps the pool");
			std::atomic<int> wrong {0}, runs {0};
			std::vector<std::thread> clients;
			for (int i = 0; i < 8; i++) {
				clients.emplace_back([&, i]() {
					Connection own(db);
					auto name = "t" + std::to_string(i % 4);
					for (int k = 0; k < 40; k++) {
						wrong += Column(own, "ACL ROLE \"r" + name + "\"" + tables) != name;
						runs++;
					}
				});
			}
			for (auto &client : clients) {
				client.join();
			}
			Check(wrong == 0, std::to_string(runs.load()) + " listings, " + std::to_string(wrong.load()) + " wrong");
			auto open = ConnectionManager::Get(*db.instance).GetConnectionList().size();
			Check(open > 1 && open <= 1 + 3,
			      "connections are kept, no more than the setting says (" + std::to_string(open - 1) + " of 3)");
		});

		Scenario("the last client that listed something takes the kept connections with it", [&]() {
			weak_ptr<DatabaseInstance> instance;
			{
				DuckDB db(nullptr);
				Connection con(db);
				instance = db.instance;
				Policy(con);
				auto first = Column(con, "ACL ROLE \"rt0\"" + tables);
				Check(first == "t0", "a listing (" + first + ")");
				{
					Connection other(db);
					Check(Column(other, "ACL ROLE \"rt1\"" + tables) == "t1", "another client's");
				}
				Check(ConnectionManager::Get(*db.instance).GetConnectionList().size() > 1, "a connection is kept");
			}
			Check(instance.expired(), "the database is closed");
		});

		Scenario("a run cut short: its connection is nobody's, the next listing is right", [&]() {
			DuckDB db(nullptr);
			Connection con(db);
			Policy(con);
			for (int i = 0; i < 5; i++) {
				Check(Column(con, "ACL ROLE \"rt2\" SELECT 1 FROM information_schema.columns LIMIT 1") == "1",
				      "cut short");
				Check(Column(con, "ACL ROLE \"rt3\"" + tables) == "t3", "whole");
			}
		});

		Scenario("a listing's facts are kept until an object it shows is written", [&]() {
			DuckDB db(nullptr);
			Connection con(db);
			Policy(con);
			const string listing = "ACL ROLE \"rt0\" SELECT coalesce(\"comment\", '-') FROM duckdb_tables()";
			Check(Column(con, listing) == "-", "no comment");
			auto read = FactReads(con);
			Check(read > 0, "the first listing read them (" + std::to_string(read) + ")");
			Check(Column(con, listing) == "-" && FactReads(con) == read, "the second reads nothing");
			Exec(con, "ACL ADMIN COMMENT ON VIRTUAL TABLE c.t1 IS 'of another'");
			Check(Column(con, listing) == "-" && FactReads(con) == read, "a write of an object it does not show");
			Exec(con, "ACL ADMIN COMMENT ON VIRTUAL TABLE c.t0 IS 'its own'");
			Check(Column(con, listing) == "its own", "a write of its own is seen");
			Check(FactReads(con) > read, "and read again");
			// three more objects: what is kept is not asked for again
			for (string name : {"t1", "t2", "t3"}) {
				Exec(con, "ACL ADMIN GRANT TABLE c." + name + " TO ROLE rt0 CAPS '{\"select\": true}'");
			}
			Column(con, listing);
			read = FactReads(con);
			Check(Column(con, listing + " WHERE table_name = 't2'") == "-" && FactReads(con) == read,
			      "one of the objects listed reads nothing");
			Exec(con, "ACL ADMIN COMMENT ON VIRTUAL TABLE c.t2 IS 'written'");
			auto comments = Column(con, listing + " ORDER BY table_name");
			Check(comments == "its own,of another,written,-", "all four, as written (" + comments + ")");
			auto one = FactReads(con) - read;
			Check(one > 0 && one <= 2, "the one written is read again, the others not (" + std::to_string(one) + ")");
		});
	});
}
