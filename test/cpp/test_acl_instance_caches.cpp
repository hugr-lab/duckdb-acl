// Two duckdb instances in one process share no cache of acl's (spec 191): what one instance computed or fetched -
// a stored expression's verdict (spec 148), an issuer's discovery document for the doors (spec 064) - is kept in
// that instance's object cache, and the other computes or fetches it for itself. (The quack provider secret's
// refresh chain is test_acl_oidc_provider.cpp's.)

#include "acl_test_util.hpp"
#include "acl_door_auth.hpp"
#include "acl_policy.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/object_cache.hpp"
#include "httplib.hpp"

#include <atomic>
#include <thread>

using namespace duckdb;
using acl_test::Check;
using acl_test::Exec;
using acl_test::Scenario;

namespace {

//! An issuer whose discovery document counts its reads
struct CountingIssuer {
	duckdb_httplib::Server server;
	std::thread thread;
	int port = 0;
	std::atomic<int> reads {0};

	string Url() const {
		return "http://127.0.0.1:" + std::to_string(port);
	}
	void Start() {
		server.Get("/.well-known/openid-configuration",
		           [this](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
			           reads++;
			           res.set_content("{\"issuer\":\"" + Url() + "\",\"token_endpoint\":\"" + Url() + "/token\"}",
			                           "application/json");
		           });
		port = server.bind_to_any_port("127.0.0.1");
		thread = std::thread([this] { server.listen_after_bind(); });
		server.wait_until_ready();
	}
	~CountingIssuer() {
		server.stop();
		if (thread.joinable()) {
			thread.join();
		}
	}
};

void Policy(Connection &con) {
	Exec(con, "SET allow_parser_override_extension='STRICT'");
	Exec(con, "LOAD acl");
	Exec(con, "ATTACH ':memory:' AS phys");
	Exec(con, "ATTACH ':memory:' AS store");
	Exec(con, "CREATE TABLE phys.main.orders AS SELECT range AS id FROM range(5)");
	Exec(con, "SET GLOBAL acl_policy_cache_limit = '0'"); // spec 249: the entries in the object cache, read below
	Exec(con, "SELECT acl_use_db('store','acl',true)");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
	Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
	Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS phys.main.orders");
	Exec(con, "ACL ADMIN CREATE ROLE analyst");
	Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN RLS 'id < 3'");
}

bool Kept(DuckDB &db, const string &type, const string &key) {
	return db.instance->GetObjectCache().GetObject(type + "\x1d" + key) != nullptr;
}

} // namespace

int main() {
	return acl_test::RunMain("test_acl_instance_caches", []() {
		Scenario("a stored expression's verdict is its instance's", [&]() {
			DuckDB a(nullptr);
			DuckDB b(nullptr);
			Connection con_a(a);
			Connection con_b(b);
			Policy(con_a);
			Policy(con_b);
			const string read = "ACL ROLE \"analyst\" SELECT count(*) FROM orders";
			a.instance->GetObjectCache().EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			b.instance->GetObjectCache().EvictToReduceMemory(NumericLimits<idx_t>::Maximum());
			Check(con_a.Query(read)->Collection().GetValue(0, 0) == Value::BIGINT(3),
			      "the first instance reads by its RLS");
			Check(Kept(a, "acl_expression_verdict", "id < 3"), "the RLS's verdict is kept in its object cache");
			Check(!Kept(b, "acl_expression_verdict", "id < 3"), "and not in the other instance's");
			Check(con_b.Query(read)->Collection().GetValue(0, 0) == Value::BIGINT(3), "the other reads by its own");
			Check(Kept(b, "acl_expression_verdict", "id < 3"), "and keeps the verdict it computed itself");
		});

		Scenario("an issuer's discovery for the doors is its instance's", [&]() {
			CountingIssuer issuer;
			issuer.Start();
			DuckDB a(nullptr);
			DuckDB b(nullptr);
			Connection con_a(a);
			Connection con_b(b);
			for (auto *con : {&con_a, &con_b}) {
				Exec(*con, "LOAD acl");
				Exec(*con, "SET GLOBAL acl_jwks_locations='http://127.0.0.1:'");
			}
			auto store_a = acl::PolicyStore::Of(*a.instance);
			auto store_b = acl::PolicyStore::Of(*b.instance);
			Check(acl::DiscoverEndpointsCached(*store_a, issuer.Url()).Ok(), "the first instance discovers");
			Check(acl::DiscoverEndpointsCached(*store_a, issuer.Url()).Ok() && issuer.reads == 1,
			      "and answers again from its cache");
			Check(acl::DiscoverEndpointsCached(*store_b, issuer.Url()).Ok() && issuer.reads == 2,
			      "the other instance reads the document for itself: " + std::to_string(issuer.reads.load()));
		});
	});
}
