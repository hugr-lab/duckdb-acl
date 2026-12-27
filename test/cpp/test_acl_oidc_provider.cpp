// The quack OIDC secret provider (spec 061) against a fake IdP: CREATE SECRET runs the configured
// flow at create time and stores the minted token in the shape quack reads. Exercises every flow's
// happy path and protocol refusal, the fresh-mint-on-replace rule (the cache serves refresh tokens
// only, and only the device flow's - spec 191), and — where a quack build is present — the full round trip: a
// TOKEN-less ATTACH rides the provider-minted secret through a served quack door. Build + run via `GEN=ninja make
// test-cpp`.

#include "acl_test_util.hpp"

#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "httplib.hpp"

#include <atomic>
#include <fstream>
#include <thread>

using namespace duckdb;
using namespace acl_test;

namespace {

//! The fixture issuer's HS256 token: roles ["analyst"], tid=acme, exp in 2100 - the same one every
//! session test uses, so the round trip's RLS answers are predictable.
const char *const TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUiLCJyb2xlcyI6WyJhbmFseXN0Il0sInRpZCI6ImFjbWUifQ.C"
    "2rTehH2D3jptrk0TWAepMNA5XjhgHBCEYVr1NzJm7xa7ygxGtgCV9NpejZV3FFT2ex7QaC5xaoFHy59n5VbOw8I9t5_5qUvGkbDu"
    "SvyEYCLBlzdSczLOn7Su7k9rSIsMVvmbamtp_IhgyF1_ct0e1hm03Q2Vrm509omfcDvs9W8AyV9aPHUWui8bC-7hzw__gyiiZsRH"
    "8PEqZr3JqSPL5FdHp54d7YdGkgMZAR-TkB68NhjvcEmIaNG4Dr2ncL78Brj21nwtTIo3HbeNmhKzUbEp0uwH_-XkV2kxkKQXc2Ty"
    "sjble9-G50jiFYfciBfmh6rGkct3o-XcVwdC3YV1A";

//! A fake IdP with counters, so the test can see WHICH grant answered.
struct FakeIdp {
	duckdb_httplib::Server server;
	std::thread thread;
	int port = 0;
	std::atomic<int> password_grants {0};
	std::atomic<int> refresh_grants {0};
	std::atomic<int> device_grants {0};

	std::string Issuer() const {
		return "http://127.0.0.1:" + std::to_string(port);
	}

	void Start() {
		server.Get("/.well-known/openid-configuration",
		           [this](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
			           res.set_content("{\"issuer\":\"" + Issuer() + "\",\"token_endpoint\":\"" + Issuer() +
			                               "/token\",\"device_authorization_endpoint\":\"" + Issuer() + "/device\"}",
			                           "application/json");
		           });
		server.Post("/device", [this](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
			res.set_content("{\"device_code\":\"dc-1\",\"user_code\":\"WDJB\",\"verification_uri\":\"" + Issuer() +
			                    "/activate\",\"interval\":0,\"expires_in\":60}",
			                "application/json");
		});
		server.Post("/token", [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			auto grant = req.get_param_value("grant_type");
			auto deny = [&](const std::string &code) {
				res.status = 400;
				res.set_content("{\"error\":\"" + code + "\",\"error_description\":\"refused\"}", "application/json");
			};
			if (grant == "client_credentials") {
				if (req.get_param_value("client_secret") == "s3cr3t") {
					res.set_content("{\"access_token\":\"cc-token\",\"expires_in\":120}", "application/json");
				} else {
					deny("invalid_client");
				}
				return;
			}
			if (grant == "password") {
				password_grants++;
				if (req.get_param_value("password") == "pw") {
					// the fixture's own HS256 token, so the quack round trip verifies at the door
					res.set_content("{\"access_token\":\"" + std::string(TOKEN) +
					                    "\",\"refresh_token\":\"rt-1\",\"expires_in\":60}",
					                "application/json");
				} else {
					deny("invalid_grant");
				}
				return;
			}
			if (grant == "refresh_token") {
				refresh_grants++;
				if (req.get_param_value("refresh_token") == "rt-1") {
					res.set_content("{\"access_token\":\"" + std::string(TOKEN) + "\",\"expires_in\":60}",
					                "application/json");
				} else {
					deny("invalid_grant");
				}
				return;
			}
			if (grant == "urn:ietf:params:oauth:grant-type:device_code") {
				device_grants++;
				res.set_content("{\"access_token\":\"device-token\",\"refresh_token\":\"rt-1\",\"expires_in\":90}",
				                "application/json");
				return;
			}
			deny("unsupported_grant_type");
		});
		port = server.bind_to_any_port("127.0.0.1");
		thread = std::thread([this] { server.listen_after_bind(); });
		server.wait_until_ready();
	}

	void Stop() {
		server.stop();
		if (thread.joinable()) {
			thread.join();
		}
	}
	//! RAII, like the embed test's fixture: if any Exec throws mid-test, the unwind must not destroy
	//! a joinable thread - that is a std::terminate which core-dumps and loses the buffered output,
	//! masking the real failure. Stop() is safe to call twice.
	~FakeIdp() {
		Stop();
	}
};

bool FileExists(const std::string &path) {
	std::ifstream probe(path);
	return probe.good();
}

//! The canonical policy fixture of the session tests: a physical orders table, the HS256 issuer,
//! a virtual catalog with claim-driven RLS, and the analyst role the TOKEN carries.
void SetupFixture(Connection &con) {
	// the RLS travels on the GRANT, not inline on the virtual table: the inline form breaks quack's
	// attach-time view composition today (a pre-existing bug recorded in spec 061's notes), and the
	// grant-borne shape is what the quack integration tests serve
	Exec(con, "ATTACH ':memory:' AS store");
	Exec(con, "CREATE TABLE orders(id INTEGER, tenant VARCHAR)");
	Exec(con, "INSERT INTO orders VALUES (1,'acme'),(2,'acme'),(3,'globex')");
	Exec(con, "SELECT acl_use_db('store','acl',true)");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
	Exec(con, "SET GLOBAL acl_jwks_locations = 'test/idp/'");
	Exec(con, "SELECT acl_define_issuer('test/idp/s', '{\"url\": \"test/idp/s\", \"client\": {\"audiences\": "
	          "[\"api://acl-test\"], \"roles_from\": [\"roles\"], \"attributes\": {\"tid\": \"tenant\"}}}')");
	Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
	Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS memory.main.orders");
	Exec(con, "ACL ADMIN CREATE ROLE analyst");
	Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select, insert) MAIN");
	Exec(con, "ACL ADMIN GRANT TABLE c.orders TO ROLE analyst CAPS '{\"select\": true}' "
	          "RLS 'tenant = acl_claim(''tenant'')' COLUMNS 'id,tenant'");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("the quack OIDC secret provider against a fake IdP (spec 061)", [&] {
		FakeIdp idp;
		idp.Start();

		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		// Hermetic, deliberately: duckdb maps secret type "quack" to the REAL quack extension
		// (EXTENSION_SECRET_TYPES), so wherever the extension repository serves quack for this
		// platform, `CREATE SECRET (TYPE quack)` autoinstalls it - registering the very type whose
		// absence the first scenario asserts, and colliding with the manual registration below. The
		// distribution run against duckdb main found this the day the nightly repo started carrying
		// quack. This test is about OUR provider against a fake IdP, never about the repo's quack.
		config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
		config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");

		Scenario("before quack's type exists, CREATE SECRET is the type lookup's refusal", [&] {
			auto refused = con.Query("CREATE SECRET early (TYPE quack, PROVIDER oidc, FLOW 'token', TOKEN 't')");
			Check(refused->HasError() && refused->GetError().find("quack") != std::string::npos,
			      "refused by the type lookup: " + (refused->HasError() ? refused->GetError() : "it passed"));
		});

		// the round trip needs the quack extension; without a quack build the flows still run by
		// registering the TYPE the way quack would (a KeyValueSecret type named quack)
		auto quack_ext = std::string("build/release/extension/quack/quack.duckdb_extension");
		auto httpfs_ext = std::string("build/release/extension/httpfs/httpfs.duckdb_extension");
		bool quack_loaded = false;
		if (FileExists(quack_ext) && FileExists(httpfs_ext)) {
			auto loaded_httpfs = con.Query("LOAD '" + httpfs_ext + "'");
			auto loaded = con.Query("LOAD '" + quack_ext + "'");
			quack_loaded = !loaded->HasError() && !loaded_httpfs->HasError();
			if (!quack_loaded) {
				std::cout << "  note: quack/httpfs did not load, provider-only run: " << loaded->GetError() << "\n";
			}
		} else {
			std::cout << "  note: no quack build, provider-only run\n";
		}
		if (!quack_loaded) {
			SecretType secret_type;
			secret_type.name = Identifier("quack");
			secret_type.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
			secret_type.default_provider = "oidc";
			SecretManager::Get(*db.instance).RegisterSecretType(secret_type);
		}

		Scenario("every flow mints through the IdP, and refusals are the protocol's own", [&] {
			auto ok = con.Query("CREATE SECRET cc (TYPE quack, PROVIDER oidc, SCOPE 'quack:a', FLOW "
			                    "'client_credentials', ISSUER '" +
			                    idp.Issuer() + "', CLIENT_ID 'svc', CLIENT_SECRET 's3cr3t')");
			Check(!ok->HasError(), "client_credentials mints: " + (ok->HasError() ? ok->GetError() : ""));
			auto bad = con.Query("CREATE SECRET cc2 (TYPE quack, PROVIDER oidc, SCOPE 'quack:b', FLOW "
			                     "'client_credentials', ISSUER '" +
			                     idp.Issuer() + "', CLIENT_ID 'svc', CLIENT_SECRET 'wrong')");
			Check(bad->HasError() && bad->GetError().find("invalid_client") != std::string::npos,
			      "a wrong client secret surfaces the IdP's refusal: " + bad->GetError());
			auto pw = con.Query("CREATE SECRET pw (TYPE quack, PROVIDER oidc, SCOPE 'quack:c', FLOW 'password', "
			                    "ISSUER '" +
			                    idp.Issuer() + "', CLIENT_ID 'cli', USERNAME 'analyst', PASSWORD 'pw')");
			Check(!pw->HasError(), "password mints: " + (pw->HasError() ? pw->GetError() : ""));
			auto dev = con.Query("CREATE SECRET dev (TYPE quack, PROVIDER oidc, SCOPE 'quack:d', FLOW 'device', "
			                     "ISSUER '" +
			                     idp.Issuer() + "', CLIENT_ID 'cli')");
			Check(!dev->HasError(),
			      "device mints (instant grant, no pending): " + (dev->HasError() ? dev->GetError() : ""));
			auto missing = con.Query("CREATE SECRET nf (TYPE quack, PROVIDER oidc, SCOPE 'quack:e', ISSUER '" +
			                         idp.Issuer() + "', CLIENT_ID 'cli')");
			Check(missing->HasError() && missing->GetError().find("FLOW") != std::string::npos,
			      "no flow and no token is refused with guidance");
			auto listed = con.Query("SELECT count(*)::BIGINT FROM duckdb_secrets() WHERE type='quack'");
			if (CheckOk(*listed, "duckdb_secrets answers")) {
				Check(listed->Collection().GetValue(0, 0).GetValue<int64_t>() >= 3, "the provider secrets stand");
			}
		});

		Scenario("an https issuer is reached over TLS in a build that carries OpenSSL", [&] {
			// spec 076 regression: the shared core tested a macro nobody defined (ACL_OIDC_TLS) until
			// duckdb-ext-common v0.2.0, so every https issuer failed with "https needs a TLS-enabled
			// build" in the very build that has TLS. Port 1 refuses: the error must be the network's.
			auto flight = con.Query("SELECT count(*)::BIGINT FROM duckdb_functions() WHERE function_name = "
			                        "'acl_flight_serve'");
			if (!CheckOk(*flight, "duckdb_functions answers") ||
			    flight->Collection().GetValue(0, 0).GetValue<int64_t>() == 0) {
				std::cout << "  note: a build without the flight door carries no OpenSSL - https is refused there\n";
				return;
			}
			auto refused = con.Query("CREATE SECRET tls_probe (TYPE quack, PROVIDER oidc, SCOPE 'quack:tls', FLOW "
			                         "'client_credentials', ISSUER 'https://127.0.0.1:1', CLIENT_ID 'svc', "
			                         "CLIENT_SECRET 's')");
			auto error = refused->HasError() ? refused->GetError() : std::string("it passed");
			Check(refused->HasError() && error.find("TLS-enabled build") == std::string::npos &&
			          error.find("https request failed") != std::string::npos,
			      "the https request went out and the network refused it: " + error);
		});

		Scenario("a device replace re-mints FRESH - through the refresh token, never a cached access token", [&] {
			auto before_refresh = idp.refresh_grants.load();
			auto before_device = idp.device_grants.load();
			auto replaced = con.Query("CREATE OR REPLACE SECRET dev (TYPE quack, PROVIDER oidc, SCOPE 'quack:d', "
			                          "FLOW 'device', ISSUER '" +
			                          idp.Issuer() + "', CLIENT_ID 'cli')");
			Check(!replaced->HasError(), "the replace mints again");
			Check(idp.refresh_grants.load() == before_refresh + 1, "...via grant_type=refresh_token (silent)");
			Check(idp.device_grants.load() == before_device, "...and the user was not asked again");
			// the fake IdP's refresh answers carry NO new refresh token (RFC 6749 allows it) - the
			// chain must survive rotation, so the SECOND replace still refreshes silently
			auto again = con.Query("CREATE OR REPLACE SECRET dev (TYPE quack, PROVIDER oidc, SCOPE 'quack:d', "
			                       "FLOW 'device', ISSUER '" +
			                       idp.Issuer() + "', CLIENT_ID 'cli')");
			Check(!again->HasError(), "the second replace mints too");
			Check(idp.refresh_grants.load() == before_refresh + 2,
			      "...still via the refresh chain (rotation without a new token did not kill it)");
			Check(idp.device_grants.load() == before_device, "...and the user still was not asked");
			// a different OAUTH_SCOPE is a different credential shape: it must NOT ride this chain
			auto other_scope = con.Query("CREATE SECRET dev_narrow (TYPE quack, PROVIDER oidc, SCOPE 'quack:f', "
			                             "FLOW 'device', ISSUER '" +
			                             idp.Issuer() + "', CLIENT_ID 'cli', OAUTH_SCOPE 'narrow')");
			Check(!other_scope->HasError(), "a scoped secret mints");
			Check(idp.device_grants.load() == before_device + 1,
			      "...through the FULL grant - a different scope never rides another scope's chain");
		});

		Scenario("a password flow runs its grant every time: the IdP judges the password (spec 191)", [&] {
			// it rode the refresh chain: a replace naming the same user minted with ANY password, never sent
			auto before_refresh = idp.refresh_grants.load();
			auto before_password = idp.password_grants.load();
			auto wrong = con.Query("CREATE OR REPLACE SECRET pw (TYPE quack, PROVIDER oidc, SCOPE 'quack:c', "
			                       "FLOW 'password', ISSUER '" +
			                       idp.Issuer() + "', CLIENT_ID 'cli', USERNAME 'analyst', PASSWORD 'wrong')");
			Check(wrong->HasError() && wrong->GetError().find("invalid_grant") != std::string::npos,
			      "a replace with a wrong password is the IdP's refusal: " +
			          (wrong->HasError() ? wrong->GetError() : std::string("it minted")));
			auto right = con.Query("CREATE OR REPLACE SECRET pw (TYPE quack, PROVIDER oidc, SCOPE 'quack:c', "
			                       "FLOW 'password', ISSUER '" +
			                       idp.Issuer() + "', CLIENT_ID 'cli', USERNAME 'analyst', PASSWORD 'pw')");
			Check(!right->HasError(), "the right password mints");
			Check(idp.password_grants.load() == before_password + 2 && idp.refresh_grants.load() == before_refresh,
			      "each through the password grant, none through a refresh");
		});

		Scenario("another instance in the process rides no chain of this one's (spec 191)", [&] {
			// the chain was the OIDC core's process-wide cache: a second instance's CREATE SECRET of the same shape
			// refreshed through the first instance's chain - its user never asked
			DBConfig other_config;
			other_config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
			other_config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
			other_config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
			DuckDB other(nullptr, &other_config);
			Connection other_con(other);
			Exec(other_con, "LOAD '" + extension + "'");
			SecretType secret_type;
			secret_type.name = Identifier("quack");
			secret_type.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
			secret_type.default_provider = "oidc";
			SecretManager::Get(*other.instance).RegisterSecretType(secret_type);
			auto before_refresh = idp.refresh_grants.load();
			auto before_device = idp.device_grants.load();
			auto minted = other_con.Query("CREATE SECRET dev (TYPE quack, PROVIDER oidc, SCOPE 'quack:d', "
			                              "FLOW 'device', ISSUER '" +
			                              idp.Issuer() + "', CLIENT_ID 'cli')");
			Check(!minted->HasError(), "the other instance mints");
			Check(idp.device_grants.load() == before_device + 1 && idp.refresh_grants.load() == before_refresh,
			      "through the full grant - the first instance's refresh chain is not its");
			auto again = con.Query("CREATE OR REPLACE SECRET dev (TYPE quack, PROVIDER oidc, SCOPE 'quack:d', "
			                       "FLOW 'device', ISSUER '" +
			                       idp.Issuer() + "', CLIENT_ID 'cli')");
			Check(!again->HasError() && idp.refresh_grants.load() == before_refresh + 1,
			      "while the first instance still rides its own");
		});

		if (quack_loaded) {
			Scenario("the round trip: a TOKEN-less ATTACH rides the provider's secret through the door", [&] {
				SetupFixture(con);
				Exec(con, "SET GLOBAL acl_default_doors = 'flight,quack'");
				Exec(con, "SELECT acl_quack_serve('quack:localhost:31961', 'test-server-token')");
				Exec(con, "CREATE OR REPLACE SECRET rt (TYPE quack, PROVIDER oidc, SCOPE "
				          "'quack:localhost:31961', FLOW 'password', ISSUER '" +
				              idp.Issuer() + "', CLIENT_ID 'cli', USERNAME 'analyst', PASSWORD 'pw')");
				Exec(con, "ATTACH 'quack:localhost:31961' AS remote (TYPE quack)");
				auto rows = con.Query("SELECT count(*)::BIGINT FROM remote.main.orders");
				if (CheckOk(*rows, "the TOKEN-less ATTACH answers")) {
					Check(rows->Collection().GetValue(0, 0).GetValue<int64_t>() == 2,
					      "...with the acme slice the minted token names: " +
					          rows->Collection().GetValue(0, 0).ToString());
				}
				Exec(con, "DETACH remote");
				Exec(con, "SELECT acl_quack_stop('quack:localhost:31961')");
			});
		} else {
			std::cout << "  skip: the quack round trip needs an ACL_QUACK=1 build\n";
		}

		idp.Stop();
	});
}
