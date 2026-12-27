// Native users (spec 192) at work: a ticket is a token wherever one is - the RLS a user's claims read through
// `ACL TOKEN`, an expired ticket refused, a ticket of one instance verified by another reading the same users - and the
// quack door's token endpoint signs a user in for the client's provider secret (spec 061), whose ticket then carries a
// TOKEN-less ATTACH. The forms, their rights and the sign-in's limits are test/sql/acl_native_users.test's; the Flight
// door's Basic handshake is test/e2e/flight/auth.sh's.

#include "acl_test_util.hpp"

#include <array>
#include <cstdio>
#include <fstream>
#include <unistd.h>

using namespace duckdb;
using acl_test::Check;
using acl_test::CheckOk;
using acl_test::Exec;
using acl_test::Scenario;

namespace {

const char *const TLS_DOOR = "quack:localhost:31992";
const char *const PLAIN_DOOR = "quack:localhost:31993";

bool FileExists(const std::string &path) {
	std::ifstream probe(path);
	return probe.good();
}

std::string Shell(const std::string &command) {
	std::string out;
	auto pipe = popen(command.c_str(), "r");
	if (!pipe) {
		return out;
	}
	std::array<char, 4096> buffer {};
	while (fgets(buffer.data(), static_cast<int>(buffer.size()), pipe)) {
		out += buffer.data();
	}
	pclose(pipe);
	return out;
}

std::string Scalar(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "error: " + result->GetError();
	}
	auto value = result->Collection().GetValue(0, 0);
	return value.IsNull() ? "NULL" : value.ToString();
}

void Policy(Connection &con, const std::string &secrets) {
	Exec(con, "SET secret_directory='" + secrets + "'");
	Exec(con, "CREATE TABLE orders AS SELECT i AS id, CASE WHEN i % 2 = 0 THEN 'acme' ELSE 'globex' END AS tenant "
	          "FROM range(6) t(i)");
	Exec(con, "ATTACH ':memory:' AS store");
	Exec(con, "SELECT acl_use_db('store', 'acl', true)");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
	Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
	Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS memory.main.orders");
	Exec(con, "ACL ADMIN CREATE ROLE analyst");
	Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN");
	Exec(con, "ACL ADMIN GRANT TABLE c.orders TO ROLE analyst RLS 'tenant = acl_claim(''tenant'')'");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	auto tmpdir = std::string(getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	auto secrets = tmpdir + "/acl-native-users-" + std::to_string(::getpid());
	return acl_test::RunMain("native users: tickets and the quack door's token endpoint (spec 192)", [&] {
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
		config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		if (Scalar(con, "SELECT count(*) FROM duckdb_functions() WHERE function_name = 'acl_flight_serve'") == "0") {
			// native users need the crypto of a build with the doors (OpenSSL); a build without them refuses by name
			auto refused = con.Query("SELECT acl_create_user('x', '{\"password\": \"p\"}')");
			Check(refused->HasError() && refused->GetError().find("build with the doors") != std::string::npos,
			      "a build without the doors refuses native users by name");
			std::cout << "  skip: the rest needs a build with the doors\n";
			return;
		}
		Policy(con, secrets);
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ACL ADMIN CREATE USER alice PASSWORD 'wonder' ROLES (analyst) CLAIMS (tenant = 'acme')");
		Exec(con, "ACL ADMIN CREATE USER bob PASSWORD 'builder' ROLES (analyst) CLAIMS (tenant = 'globex')");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");

		Scenario("a ticket is a token: its claims are what RLS reads", [&] {
			auto alice = Scalar(con, "SELECT acl_user_sign_in('alice', 'wonder')");
			Check(alice.rfind("acl1.", 0) == 0, "alice signs in: " + alice);
			Check(Scalar(con, "ACL TOKEN '" + alice + "' SELECT count(*) FROM orders WHERE tenant = 'acme'") == "3",
			      "her ticket reads acme's rows");
			Check(Scalar(con, "ACL TOKEN '" + alice + "' SELECT count(*) FROM orders") == "3", "and only them");
			auto bob = Scalar(con, "SELECT acl_user_sign_in('bob', 'builder')");
			Check(Scalar(con, "ACL TOKEN '" + bob + "' SELECT min(tenant) FROM orders") == "globex",
			      "bob's ticket reads globex's");
			auto forged = alice.substr(0, alice.rfind('.') + 1) + "AAAA";
			Check(Scalar(con, "ACL TOKEN '" + forged + "' SELECT 1").find("token rejected") != std::string::npos,
			      "a ticket whose mac is not the user's is rejected");
		});

		Scenario("a ticket past its lifetime is refused", [&] {
			Exec(con, "SET GLOBAL acl_user_ticket_lifetime = 0");
			Exec(con, "SET GLOBAL acl_jwt_clock_skew = 0");
			auto stale = Scalar(con, "SELECT acl_user_sign_in('alice', 'wonder')");
			auto refused = Scalar(con, "ACL TOKEN '" + stale + "' SELECT 1");
			Exec(con, "SET GLOBAL acl_user_ticket_lifetime = 43200");
			Exec(con, "SET GLOBAL acl_jwt_clock_skew = 60");
			Check(refused.find("expired") != std::string::npos, "an expired ticket is rejected: " + refused);
		});

		Scenario("another instance reading the same users verifies the ticket", [&] {
			auto ticket = Scalar(con, "SELECT acl_user_sign_in('alice', 'wonder')");
			DuckDB other(nullptr, &config);
			Connection other_con(other);
			Exec(other_con, "LOAD '" + extension + "'");
			Policy(other_con, secrets);
			Check(Scalar(other_con, "ACL TOKEN '" + ticket + "' SELECT count(*) FROM orders") == "3",
			      "the other instance reads alice's slice with her ticket");
		});

		Scenario("a node that keeps no users has none: a sign-in is refused, never an error for everyone", [&] {
			// a cluster node without a secrets service, or one keeping no persistent secrets, reads no user - the
			// Flight door then takes every login to its IdP as before
			DBConfig bare_config;
			bare_config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
			bare_config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
			bare_config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
			bare_config.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
			DuckDB bare(nullptr, &bare_config);
			Connection bare_con(bare);
			Exec(bare_con, "LOAD '" + extension + "'");
			Check(Scalar(bare_con, "SELECT acl_user_sign_in('alice', 'wonder')") == "NULL",
			      "no user to sign in, and no error");
			Check(Scalar(bare_con, "SELECT count(*) FROM acl_users()") == "0", "and none listed");
			Check(Scalar(bare_con, "SELECT count(*) FROM acl_audit_events() WHERE reason_code = 'source_error'") == "0",
			      "a missing storage is no source error (which refused every IdP user's handshake too)");
		});

		Scenario("the quack door is its users' token endpoint: a provider secret signs in, its ticket ATTACHes", [&] {
			auto quack_ext = std::string("build/release/extension/quack/quack.duckdb_extension");
			auto httpfs_ext = std::string("build/release/extension/httpfs/httpfs.duckdb_extension");
			if (!FileExists(quack_ext) || !FileExists(httpfs_ext)) {
				std::cout << "  skip: the round trip needs an ACL_QUACK=1 build\n";
				return;
			}
			if (Shell("command -v openssl 2>/dev/null").empty() || Shell("command -v curl 2>/dev/null").empty()) {
				std::cout << "  skip: no openssl / curl\n";
				return;
			}
			Exec(con, "LOAD '" + httpfs_ext + "'");
			Exec(con, "LOAD '" + quack_ext + "'");
			auto cert = secrets + "-cert.pem";
			auto key = secrets + "-key.pem";
			Shell("openssl req -x509 -newkey rsa:2048 -keyout '" + key + "' -out '" + cert +
			      "' -days 2 -nodes -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null");
			Exec(con, "SET GLOBAL acl_default_doors = 'flight,quack'");
			Exec(con, "SELECT acl_quack_serve('" + std::string(TLS_DOOR) + "', 'server-token', '" + cert + "', '" +
			              key + "')");
			Exec(con, "SET GLOBAL acl_default_doors = 'flight,quack'");
			Exec(con, "SELECT acl_quack_serve('" + std::string(PLAIN_DOOR) + "', 'server-token')");
			auto discovery = Shell("curl -sk https://localhost:31992/.well-known/openid-configuration");
			Check(discovery.find("\"token_endpoint\":\"https://localhost:31992/acl/token\"") != std::string::npos,
			      "the door's discovery names its token endpoint: " + discovery);
			auto wrong = Shell("curl -sk -d 'grant_type=password&username=alice&password=nope' "
			                   "https://localhost:31992/acl/token");
			Check(wrong.find("invalid_grant") != std::string::npos, "a wrong password is invalid_grant: " + wrong);
			auto other_grant = Shell("curl -sk -d 'grant_type=client_credentials' https://localhost:31992/acl/token");
			Check(other_grant.find("unsupported_grant_type") != std::string::npos,
			      "only the password grant: " + other_grant);
			auto cleartext = Shell("curl -s -m 3 -o /dev/null -w '%{http_code}' -d "
			                       "'grant_type=password&username=alice&password=wonder' "
			                       "http://localhost:31993/acl/token");
			Check(cleartext == "404", "a cleartext door has no token endpoint: " + cleartext);
			// the client: its provider secret signs in at the TLS door, and its ticket attaches through the plain one
			Exec(con, "SET ca_cert_file = '" + cert + "'");
			auto minted = con.Query("CREATE SECRET n (TYPE quack, PROVIDER oidc, SCOPE '" + std::string(PLAIN_DOOR) +
			                        "', FLOW 'password', ISSUER 'https://localhost:31992', CLIENT_ID 'acl', "
			                        "USERNAME 'alice', PASSWORD 'wonder')");
			Check(!minted->HasError(), "the provider secret signs in at the door: " +
			                               (minted->HasError() ? minted->GetError() : std::string()));
			auto refused = con.Query("CREATE SECRET m (TYPE quack, PROVIDER oidc, SCOPE 'quack:localhost:1', FLOW "
			                         "'password', ISSUER 'https://localhost:31992', CLIENT_ID 'acl', USERNAME "
			                         "'alice', PASSWORD 'nope')");
			Check(refused->HasError() && refused->GetError().find("invalid_grant") != std::string::npos,
			      "a wrong password is the door's refusal: " +
			          (refused->HasError() ? refused->GetError() : std::string("it minted")));
			if (!minted->HasError()) {
				Exec(con, "ATTACH '" + std::string(PLAIN_DOOR) + "' AS remote (TYPE quack)");
				Check(Scalar(con, "SELECT count(*) FROM remote.main.orders") == "3",
				      "the TOKEN-less ATTACH reads as alice: acme's rows");
				Exec(con, "DETACH remote");
			}
			Exec(con, "SELECT acl_quack_stop('" + std::string(TLS_DOOR) + "')");
			Exec(con, "SELECT acl_quack_stop('" + std::string(PLAIN_DOOR) + "')");
			std::remove(cert.c_str());
			std::remove(key.c_str());
		});

		Shell("rm -rf '" + secrets + "'");
	});
}
