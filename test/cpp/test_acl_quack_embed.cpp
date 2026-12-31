// The embedded quack door (spec 063): quack's server compiled INTO acl, replacing the spec-062
// loopback front. One listener owns the public address - it answers the unauthenticated
// /.well-known/quack-auth itself, speaks the quack protocol directly (a real client ATTACHes and
// reads its own RLS slice), and terminates TLS where asked. Exercised end to end: discovery names the
// fixture issuers; a real quack client rides the embedded server; an ISSUER-less provider secret
// discovers the issuer from the door; the TLS variant serves the same discovery over https; and a
// leaked server of a dead instance is reclaimed by a later serve of the same address.
//
// Needs an ACL_QUACK=1 build for the client leg (the quack loadable does the ATTACH); skips it
// gracefully otherwise. httpfs is loaded so the server has a writable crypto module for its RNG.

#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"
#include "duckdb/storage/block_allocator.hpp"

#include "oidc_core.hpp"

#include "httplib.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <regex>
#include <thread>

using namespace duckdb;
using namespace acl_test;

namespace {

const char *const TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUiLCJyb2xlcyI6WyJhbmFseXN0Il0sInRpZCI6ImFjbWUifQ.C"
    "2rTehH2D3jptrk0TWAepMNA5XjhgHBCEYVr1NzJm7xa7ygxGtgCV9NpejZV3FFT2ex7QaC5xaoFHy59n5VbOw8I9t5_5qUvGkbDu"
    "SvyEYCLBlzdSczLOn7Su7k9rSIsMVvmbamtp_IhgyF1_ct0e1hm03Q2Vrm509omfcDvs9W8AyV9aPHUWui8bC-7hzw__gyiiZsRH"
    "8PEqZr3JqSPL5FdHp54d7YdGkgMZAR-TkB68NhjvcEmIaNG4Dr2ncL78Brj21nwtTIo3HbeNmhKzUbEp0uwH_-XkV2kxkKQXc2Ty"
    "sjble9-G50jiFYfciBfmh6rGkct3o-XcVwdC3YV1A";

// spec 097: service principals of the same issuer - roles `observer` (GRANT ADMIN observe), `mgr`
// (an unrestricted manage), `catmgr` (manage of one catalog only) and `pt` (passthrough)
const char *const PASSTHROUGH_TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InN2Yy1wdCIsInJvbGVzIjpbInB0Il19.ea3v4v03I4CVy724GyV"
    "uOP4yfco_jaZfpBoaFGlIj7YAaNmejrf8OPfOlanQFTtwQWkHWo0tmpvNSxcpkR7EHDHq2PLTEtNOrPfxntauCAtWNIvW4gO4o7s"
    "NcSKChiunvxuUQXPgo5sRcMtIT2mIKIeHZFwtHHYGbskLRdmbBq7YCTggf1SfRoXIp-2DVbOaqiBsTyM1k65ak5VHpxORDYALQU7"
    "fkiHavbUsEe7TFlfu2aNLQfw0MV42ODdRnrt_gPfS7I_hoy1CA4uN7gOE8E2trm5Zv6nGyVIdqTMCr6s1cQWy0WW4TRubkSZvSik"
    "QG01rRsPLOi5C3jNkBdalVQ";
const char *const OBSERVER_TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InN2Yy1vYnNlcnZlciIsInJvbGVzIjpbIm9ic2VydmVyIl19.DB5"
    "7ToRZb-AS6ei1s17oZMJMWuafJACzI5SfYFEiDRypcaYrWAfNpELBfmOVC9dZ9U8ZpGUM5D9FfIr6FOZu09kyBwjCCwBysGVwM9c"
    "fTgEMh_5lTVvc7XUjChnnKr1Bv3Au56agB78j5JF5ZhYgOIfjkSaZS86ACPiAsyp3z2szyCyCTfZwd9_pEewZCHtvt0DcI5mNG-I"
    "9IuEVCzkQ_hLQOjs8c3axJj7uu345g6b0blWo8AfxcoKNErwZ8JQDBte0AG9Psvio2gvOJVF8tYkfQKgXVvfu0x2_LrQTXdlG1aJ"
    "L7Bf5RRoCbhmfF1Wd2xuTy7R2V2TuxbQaymBGwA";
const char *const MANAGER_TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InN2Yy1tZ3IiLCJyb2xlcyI6WyJtZ3IiXX0.LYv-MIDAqch_cTM5"
    "qG7hI5t-9X2rC9-klo5wNxN6X_0HzoLB6WUT4ue-Lj-_081sV0g9LVOBWzqrr_9UbtVi5yeDF1u8civJ2SO1pg-tRmJHBDvzuV8Z"
    "Q5Te0VDC0AzXg4g7RxejGpkKZhDoCBS4EfJs1IEKWYfULaN4TM1awHU0A1uBb7MsxCSkYBnuceFdggI_xDnXyRsaR0GkKaHh1Wrj"
    "f5tNON_pO8hUSbpJcyGfilalN-WGrmE-vEB9oW-DVB4VnDRVQ4wTHCdcVq9R3upkB1uU4UtPbUyx8t9Sddma6kCY-QABatkrk-VM"
    "wBUMCV4CcMmBLgUDZyGjzfaWUQ";
const char *const CATALOG_MANAGER_TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InN2Yy1jYXRtZ3IiLCJyb2xlcyI6WyJjYXRtZ3IiXX0.b0iVRlBx"
    "6-5vWHE2F1XCYFGIjbl5fDJUH7AD4Yiid8KMboO6Xuj6MwXOTp3Hkf9bTto6cd99luOzuaz2NIqIbkMoYlNwFH2I2jfMUvgaO_8H"
    "1ZnNApIJQjjs8S3sMynw1PZlHJCECoIvdVKwC1Kw8ZEIaI165fw6V-4XL2EP65QMtlF9JP33LrWWMEoXGgCQSlzP0oA6Ty2JSh-P"
    "shyeNwBG1ixz6QWYXRGPxQwS-gwuLK61Ng_ZmTUqne3ckZ99cWbIyieaRR37XMwVQXLyhWMoBc8J7bgiY8MSdui201iv4o5yByth"
    "oycYrjbhFiju4oMVnPqXfN9DwiGo2IzS9Q";

struct ObservedResult {
	int status = 0;
	std::string body;
	std::string error;
	std::string www_authenticate;
};

//! spec 097: GET with an `Authorization: Bearer` header ("" = none) against the door
ObservedResult GetObserved(const std::string &path, const std::string &token) {
	duckdb_httplib::Client client("localhost", 31975);
	duckdb_httplib::Headers headers;
	if (!token.empty()) {
		headers.emplace("Authorization", "Bearer " + token);
	}
	ObservedResult result;
	auto response = client.Get(path, headers);
	if (!response) {
		result.error = "no response";
		return result;
	}
	result.status = response->status;
	result.body = response->body;
	result.www_authenticate = response->get_header_value("WWW-Authenticate");
	return result;
}

//! The same fake IdP the provider test uses, trimmed to the password grant.
struct FakeIdp {
	duckdb_httplib::Server server;
	std::thread thread;
	int port = 0;

	std::string Issuer() const {
		return "http://127.0.0.1:" + std::to_string(port);
	}

	void Start() {
		server.Get("/.well-known/openid-configuration", [this](const duckdb_httplib::Request &,
		                                                       duckdb_httplib::Response &res) {
			res.set_content("{\"issuer\":\"" + Issuer() + "\",\"token_endpoint\":\"" + Issuer() + "/token\"}",
			                "application/json");
		});
		server.Post("/token", [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			if (req.get_param_value("grant_type") == "password" && req.get_param_value("password") == "pw") {
				res.set_content("{\"access_token\":\"" + std::string(TOKEN) + "\",\"expires_in\":60}",
				                "application/json");
			} else {
				res.status = 400;
				res.set_content("{\"error\":\"invalid_grant\"}", "application/json");
			}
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
	//! RAII: if any Exec throws mid-test, the unwind must not destroy a joinable thread (that is a
	//! std::terminate). Stop() is safe to call twice.
	~FakeIdp() {
		Stop();
	}
};

bool FileExists(const std::string &path) {
	std::ifstream probe(path);
	return probe.good();
}

std::string Shell(const std::string &command) {
	auto *pipe = popen(command.c_str(), "r");
	if (!pipe) {
		return "";
	}
	std::string out;
	char buffer[512];
	while (fgets(buffer, sizeof(buffer), pipe)) {
		out += buffer;
	}
	pclose(pipe);
	return out;
}

void SetupFixture(Connection &con, const std::string &httpfs_ext, const std::string &extra_issuer) {
	// The embedded server's RNG needs a crypto module. httpfs provides one (its OpenSSL util), but acl
	// registers its own OpenSSL-backed one at serve time too, so an empty httpfs_ext exercises that
	// self-contained path — no httpfs, no force_mbedtls_unsafe.
	if (!httpfs_ext.empty()) {
		Exec(con, "LOAD '" + httpfs_ext + "'");
	}
	Exec(con, "ATTACH ':memory:' AS store");
	Exec(con, "CREATE TABLE orders(id INTEGER, tenant VARCHAR)");
	Exec(con, "INSERT INTO orders VALUES (1,'acme'),(2,'acme'),(3,'globex')");
	Exec(con, "SELECT acl_use_db('store','acl',true)");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
	Exec(con, "SET GLOBAL acl_jwks_locations = 'test/idp/'");
	Exec(con, "SELECT acl_define_issuer('test/idp/s', '{\"url\": \"test/idp/s\", \"client\": {\"audiences\": "
	          "[\"api://acl-test\"], \"roles_from\": [\"roles\"], \"attributes\": {\"tid\": \"tenant\"}}}')");
	if (!extra_issuer.empty()) {
		// registered ONLY so door discovery would list two issuers; removed again below. Carries a
		// client_id, so discovery must advertise it in the spec-064 shape. The stub IdP is http on
		// loopback: the node fetches its discovery only from a location the operator listed (spec 071)
		Exec(con, "SET GLOBAL acl_jwks_locations = 'https://, test/idp/, " + extra_issuer + "/'");
		Exec(con, "SELECT acl_define_issuer('" + extra_issuer + "', '{\"url\": \"" + extra_issuer +
		              "\", \"client\": {\"audiences\": [\"api://acl-test\"], \"roles_from\": [\"roles\"], "
		              "\"client_id\": \"door-app\"}}')");
	}
	Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
	Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS memory.main.orders");
	Exec(con, "ACL ADMIN CREATE ROLE analyst");
	Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select, insert) MAIN");
	Exec(con, "ACL ADMIN GRANT TABLE c.orders TO ROLE analyst CAPS '{\"select\": true}' "
	          "RLS 'tenant = acl_claim(''tenant'')' COLUMNS 'id,tenant'");
	// spec 097: who may read the load report and the metrics
	Exec(con, "ACL ADMIN CREATE ROLE observer");
	Exec(con, "ACL ADMIN GRANT ADMIN observe TO ROLE observer");
	Exec(con, "ACL ADMIN CREATE ROLE mgr");
	Exec(con, "ACL ADMIN GRANT ADMIN manage TO ROLE mgr");
	Exec(con, "ACL ADMIN CREATE ROLE catmgr");
	Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE catmgr CAPS '{\"manage\": true}'");
	Exec(con, "ACL ADMIN CREATE ROLE pt");
	Exec(con, "ACL ADMIN GRANT ADMIN passthrough TO ROLE pt");
	// a privileged role - observe included - is reached only through the client's own mapping (spec 095)
	for (auto role : {"observer", "mgr", "catmgr", "pt"}) {
		Exec(con, std::string("ACL ADMIN MAP CLAIM '") + role + "' FROM CLIENT 'test/idp/s' TO ROLE " + role);
	}
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("the embedded quack door: discovery + real client + TLS (spec 063)", [&] {
		auto quack_ext = std::string("build/release/extension/quack/quack.duckdb_extension");
		auto httpfs_ext = std::string("build/release/extension/httpfs/httpfs.duckdb_extension");
		if (!FileExists(quack_ext) || !FileExists(httpfs_ext)) {
			std::cout << "  skip: the embedded-door test needs an ACL_QUACK=1 build\n";
			return;
		}
		FakeIdp idp;
		idp.Start();

		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		Exec(con, "LOAD '" + quack_ext + "'"); // the CLIENT half, for the ATTACH leg; no clash (acl_quack_* names)
		SetupFixture(con, httpfs_ext, idp.Issuer());
		Exec(con, "SET GLOBAL acl_default_doors = 'flight,quack'");
		Exec(con, "SELECT acl_quack_serve('quack:localhost:31975', 'server-token')");

		Scenario("the door advertises its issuers, unauthenticated", [&] {
			auto answer = duckdb::acl::oidc::HttpGet("http://localhost:31975/.well-known/quack-auth");
			Check(answer.Ok(), "the well-known answers: " + answer.error);
			Check(answer.body.find("test/idp/s") != std::string::npos &&
			          answer.body.find(idp.Issuer()) != std::string::npos,
			      "...naming both configured issuers: " + answer.body);
			// spec 064: the document is the doors' shared shape - the reachable IdP's entry carries
			// its client_id and the token endpoint the IdP's own discovery names; the unreachable
			// fixture issuer stays named, endpoint-less
			Check(answer.body.find("\"client_id\":\"door-app\"") != std::string::npos,
			      "...with the issuer's client_id: " + answer.body);
			Check(answer.body.find("\"token_endpoint\":\"" + idp.Issuer() + "/token\"") != std::string::npos,
			      "...and the IdP's live token endpoint: " + answer.body);
		});

		Scenario("a real quack client reads its own slice through the embedded server", [&] {
			Exec(con, "ATTACH 'quack:localhost:31975' AS remote (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto rows = con.Query("SELECT count(*)::BIGINT FROM remote.main.orders");
			if (CheckOk(*rows, "the ATTACH answers")) {
				Check(rows->Collection().GetValue(0, 0).GetValue<int64_t>() == 2,
				      "...with the acme slice (RLS applied)");
			}
			Exec(con, "DETACH remote");
		});

		Scenario("a statement in flight keeps its connection while no heartbeat gets through (spec 217)", [&] {
			// a node too starved to serve heartbeats: they count as no message. The client may be silent 1 s; the
			// statement takes 3 s before it runs, ACTIVE meanwhile, its last message older than that - and a
			// CONNECT's seat sweep meanwhile closes every connection whose client was silent too long
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "CREATE OR REPLACE TABLE leased_rows AS SELECT i FROM range(4096) t(i)");
			Exec(con, "ACL ADMIN CREATE OR REPLACE VIRTUAL TABLE c.leased_rows AS memory.main.leased_rows");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			auto read_while_swept = [&](const std::string &alias) {
				Exec(con, "ATTACH 'quack:localhost:31975' AS " + alias + " (TYPE quack, TOKEN '" + std::string(TOKEN) +
				              "', HEARTBEAT_TIMEOUT 1)");
				Exec(con, "SET GLOBAL acl_quack_debug_heartbeats_ignored = true");
				Exec(con, "SET GLOBAL acl_quack_debug_statement_delay_ms = 3000");
				std::string error;
				int64_t rows = -1;
				std::atomic<bool> over {false};
				std::thread reader([&] {
					Connection reading(db);
					auto result = reading.Query("SELECT count(*)::BIGINT FROM (SELECT i + 0 AS j FROM " + alias +
					                            ".main.leased_rows)");
					if (result->HasError()) {
						error = result->GetError();
					} else {
						rows = result->Collection().GetValue(0, 0).GetValue<int64_t>();
					}
					over = true;
				});
				// a seat sweep again and again while the statement waits, whichever are past the 1 s silence; the
				// statements of an ATTACH wait as well, so each has a thread of its own
				std::vector<std::thread> sweeps;
				while (!over) {
					sweeps.emplace_back([&, alias, number = sweeps.size()] {
						Connection sweeping(db);
						auto name = alias + "_sweep_" + std::to_string(number);
						sweeping.Query("ATTACH 'quack:localhost:31975' AS " + name + " (TYPE quack, TOKEN '" +
						               std::string(TOKEN) + "')");
						sweeping.Query("DETACH " + name);
					});
					std::this_thread::sleep_for(std::chrono::milliseconds(400));
				}
				reader.join();
				for (auto &sweep : sweeps) {
					sweep.join();
				}
				Exec(con, "SET GLOBAL acl_quack_debug_statement_delay_ms = 0");
				Exec(con, "SET GLOBAL acl_quack_debug_heartbeats_ignored = false");
				con.Query("DETACH " + alias);
				return std::make_pair(rows, error);
			};
			// bounded below the client's own timeout: the running statement keeps nothing - closed by the sweep, as
			// before
			Exec(con, "SET GLOBAL acl_quack_running_silence_max = 1");
			auto bounded = read_while_swept("silence_bounded");
			Check(bounded.first == -1 && bounded.second.find("lease") != std::string::npos,
			      "a statement the bound does not cover is closed mid-flight: " + bounded.second);
			// the default (an hour): the statement keeps its connection while it runs
			Exec(con, "RESET GLOBAL acl_quack_running_silence_max");
			auto held = read_while_swept("silence_held");
			Check(held.first == 4096, "a running statement keeps its connection through the sweeps: " +
			                              (held.second.empty() ? std::to_string(held.first) : held.second));
			// an idle connection still closes when no heartbeat gets through
			Exec(con, "ATTACH 'quack:localhost:31975' AS silence_idle (TYPE quack, TOKEN '" + std::string(TOKEN) +
			              "', HEARTBEAT_TIMEOUT 1)");
			Exec(con, "SET GLOBAL acl_quack_debug_heartbeats_ignored = true");
			std::this_thread::sleep_for(std::chrono::milliseconds(2500));
			auto idle = con.Query("SELECT count(*) FROM silence_idle.main.leased_rows");
			Exec(con, "SET GLOBAL acl_quack_debug_heartbeats_ignored = false");
			Check(idle->HasError() && idle->GetError().find("lease ran out") != std::string::npos,
			      "an idle connection whose heartbeats go unserved closes: " +
			          (idle->HasError() ? idle->GetError() : std::string("answered")));
			con.Query("DETACH silence_idle");
		});

		Scenario("the silence a client asks for is lowered to the node's (spec 269)", [&] {
			Exec(con, "SET GLOBAL acl_quack_heartbeat_max = 1");
			Exec(con, "ATTACH 'quack:localhost:31975' AS long_silence (TYPE quack, TOKEN '" + std::string(TOKEN) +
			              "', HEARTBEAT_TIMEOUT 3600)");
			std::this_thread::sleep_for(std::chrono::milliseconds(2500));
			auto kept = con.Query("SELECT count(*) FROM long_silence.main.orders");
			Check(!kept->HasError(), "the client was told, and keeps to it: " +
			                             (kept->HasError() ? kept->GetError() : std::string("read")));
			Exec(con, "SET GLOBAL acl_quack_debug_heartbeats_ignored = true");
			std::this_thread::sleep_for(std::chrono::milliseconds(2500));
			auto idle = con.Query("SELECT count(*) FROM long_silence.main.orders");
			Exec(con, "SET GLOBAL acl_quack_debug_heartbeats_ignored = false");
			Exec(con, "RESET GLOBAL acl_quack_heartbeat_max");
			Check(idle->HasError() && idle->GetError().find("lease ran out") != std::string::npos,
			      "a silent one is closed after the node's: " +
			          (idle->HasError() ? idle->GetError() : std::string("answered")));
			con.Query("DETACH long_silence");
		});

		Scenario("a session that ended takes its connection and its statement with it (spec 269)", [&] {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "ATTACH 'quack:localhost:31975' AS killed (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto one = con.Query("SELECT unnest(json_extract_string(acl_sessions(), '$[*].id'))");
			Check(!one->HasError(), one->HasError() ? one->GetError() : "listed");
			Check(one->RowCount() == 1, "one session: " + std::to_string(one->RowCount()));
			auto id = one->Collection().GetValue(0, 0).ToString();
			// the statement is held before it runs, its client waiting for it
			Exec(con, "SET GLOBAL acl_quack_debug_statement_delay_ms = 8000");
			std::string error;
			auto began = std::chrono::steady_clock::now();
			std::thread reader([&] {
				Connection reading(db);
				auto result = reading.Query("SELECT count(*) FROM killed.main.orders");
				error = result->HasError() ? result->GetError() : "it read";
			});
			std::this_thread::sleep_for(std::chrono::milliseconds(1000));
			Exec(con, "SELECT acl_session_kill('" + id + "')");
			reader.join();
			Exec(con, "SET GLOBAL acl_quack_debug_statement_delay_ms = 0");
			auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - began);
			Check(error.find("session has ended") != std::string::npos, "the statement ends: " + error);
			std::cout << "    answered after " << took.count() << " ms\n";
			auto after = con.Query("SELECT count(*) FROM killed.main.orders");
			Check(after->HasError() && after->GetError().find("not known on this node") != std::string::npos,
			      "the connection is gone: " + (after->HasError() ? after->GetError() : std::string("it read")));
			auto loads = con.Query("SELECT acl_node_load()");
			Check(!loads->HasError() &&
			          loads->Collection().GetValue(0, 0).ToString().find("\"seated\":0") != std::string::npos,
			      "and its seat is free");
			con.Query("DETACH killed");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
		});

		Scenario("one principal does not take the last seats (spec 269)", [&] {
			Exec(con, "SET GLOBAL acl_quack_client_depth = 128"); // 1024 / 128: 8 seats, 6 of them anybody's
			idx_t seated = 0;
			std::string refusal;
			for (; seated < 8; seated++) {
				auto name = "share_" + std::to_string(seated);
				auto attached = con.Query("ATTACH 'quack:localhost:31975' AS " + name + " (TYPE quack, TOKEN '" +
				                          std::string(TOKEN) + "')");
				if (attached->HasError()) {
					refusal = attached->GetError();
					break;
				}
			}
			Check(seated == 6, "one principal's: " + std::to_string(seated) + " " + refusal);
			auto other = con.Query("ATTACH 'quack:localhost:31975' AS share_other (TYPE quack, TOKEN '" +
			                       std::string(OBSERVER_TOKEN) + "')");
			Check(!other->HasError(),
			      "another one gets in: " + (other->HasError() ? other->GetError() : std::string()));
			con.Query("DETACH share_other");
			for (idx_t i = 0; i < seated; i++) {
				Exec(con, "DETACH share_" + std::to_string(i));
			}
			Exec(con, "RESET GLOBAL acl_quack_client_depth");
		});

		Scenario("a client the door does not know has little of it (spec 269)", [&] {
			auto post = [&](const std::string &path, const std::string &body, const char *type) {
				duckdb_httplib::Client client("localhost", 31975);
				auto response = client.Post(path, body, type);
				return response ? std::to_string(response->status) + " " + response->body : std::string("no response");
			};
			auto large = std::string(32 << 20, 'x');
			auto said = post("/quack", large, "application/vnd.duckdb");
			Check(said == "no response" || said.find("no quack message") != std::string::npos,
			      "a large body that is no message: " + said.substr(0, 200));
			said = post("/acl/token", "grant_type=password&username=a&password=" + large,
			            "application/x-www-form-urlencoded");
			Check(said == "no response" || said.compare(0, 3, "400") == 0 || said.compare(0, 3, "404") == 0,
			      "a large sign-in form: " + said.substr(0, 200));
			said = post("/nothing", large, "text/plain");
			Check(said == "no response" || said.compare(0, 3, "404") == 0, "a large body to nowhere: " + said);
			auto answer = duckdb::acl::oidc::HttpGet("http://localhost:31975/.well-known/quack-auth");
			Check(answer.Ok(), "the door serves on");
		});

		Scenario("a connection nobody is known on waits 10 s for a request (spec 269)", [&] {
			// one says nothing, one a byte a second; a client at work is silent for as long and keeps its own
			Exec(con, "ATTACH 'quack:localhost:31975' AS at_work (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto ended = [&](bool drips) {
				auto script = std::string("python3 -c \"import socket,time,sys\n"
				                          "s=socket.create_connection(('localhost',31975));t=time.time()\n"
				                          "s.settimeout(1)\n"
				                          "while time.time()-t<25:\n"
				                          "  try:\n") +
				              (drips ? "    s.sendall(b'P')\n" : "") +
				              "    if s.recv(1)==b'': break\n"
				              "  except socket.timeout: pass\n"
				              "  except OSError: break\n"
				              "print(int(time.time()-t))\"";
				return std::atoi(Shell(script).c_str());
			};
			int silent = 0, dripping = 0;
			std::thread first([&] { silent = ended(false); });
			std::thread second([&] { dripping = ended(true); });
			first.join();
			second.join();
			Check(silent >= 8 && silent <= 14, "the silent one: " + std::to_string(silent) + " s");
			Check(dripping >= 8 && dripping <= 14, "the slow one: " + std::to_string(dripping) + " s");
			auto rows = con.Query("SELECT count(*) FROM at_work.main.orders");
			CheckOk(*rows, "the client at work");
			Exec(con, "DETACH at_work");
		});

		Scenario("an address has few connections nobody is known on, when so set (spec 280)", [&] {
			auto token = std::string(TOKEN);
			// five connections at once, each then asks for the door's document and stays: how many are answered
			auto answered = [&] {
				return std::atoi(
				    Shell("python3 -c \"import socket\n"
				          "s=[socket.create_connection(('localhost',31975),10) for _ in range(5)]\n"
				          "def ask(c):\n"
				          "  try:\n"
				          "    c.sendall(b'GET /.well-known/quack-auth HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n')\n"
				          "    return c.recv(4)==b'HTTP'\n"
				          "  except OSError: return False\n"
				          "print(sum([ask(c) for c in s]))\"")
				        .c_str());
			};
			auto many = answered();
			Check(many == 5, "no limit unless set: " + std::to_string(many));
			Exec(con, "SET GLOBAL acl_max_unidentified_per_address = 2");
			// those before are gone when the door read their end
			int few = 0;
			Check(Eventually([&] { return (few = answered()) == 2; }), "two of five: " + std::to_string(few));
			// clients that signed in are no strangers, however many
			for (int i = 0; i < 4; i++) {
				auto name = "known_" + std::to_string(i);
				Check(Eventually([&] {
					      return !con.Query("ATTACH 'quack:localhost:31975' AS " + name + " (TYPE quack, TOKEN '" +
					                        token + "')")
					                  ->HasError();
				      }),
				      "client " + std::to_string(i) + " gets in");
			}
			for (int i = 0; i < 4; i++) {
				auto rows = con.Query("SELECT count(*) FROM known_" + std::to_string(i) + ".main.orders");
				CheckOk(*rows, "and works");
				Exec(con, "DETACH known_" + std::to_string(i));
			}
			Exec(con, "RESET GLOBAL acl_max_unidentified_per_address");
		});

		Scenario("a batch's memory is the database's allocator's (spec 244)", [&] {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			// generated rows: nothing else frees much through the database's allocator while they are read
			Exec(con,
			     "CREATE OR REPLACE VIEW wide_rows AS SELECT hash(i) AS g, hash(i + 1) AS h FROM range(12000000) t(i)");
			Exec(con, "ACL ADMIN CREATE OR REPLACE VIRTUAL TABLE c.wide_rows AS memory.main.wide_rows");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			Exec(con, "ATTACH 'quack:localhost:31975' AS batches (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto &blocks = BlockAllocator::Get(*db.instance);
			auto before = blocks.GetEstimatedUnflushedMemory();
			auto rows = con.Query("SELECT g, h FROM batches.main.wide_rows");
			if (CheckOk(*rows, "the read answers")) {
				// the rows themselves are read: an aggregate would run on the node
				Check(rows->RowCount() == 12000000, "...with every row");
			}
			Exec(con, "DETACH batches");
			// 192 MB of rows left in batches: duckdb must know that much was freed, to return it to the system in time
			auto freed = blocks.GetEstimatedUnflushedMemory() - before;
			Check(freed > 150ULL * 1024 * 1024, "duckdb counts the freed batches: " + std::to_string(freed) + " bytes");
		});

		Scenario("a read whose statement fails half way ends with its error (spec 244)", [&] {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			// a streaming window numbers the rows on one thread: the failure comes after the batches before it
			Exec(con, "CREATE OR REPLACE VIEW failing_rows AS SELECT i, CASE WHEN n = 3500000 THEN error('half way') "
			          "ELSE hash(i) END AS h FROM (SELECT i, row_number() OVER () AS n FROM range(4000000) t(i))");
			Exec(con, "ACL ADMIN CREATE OR REPLACE VIRTUAL TABLE c.failing_rows AS memory.main.failing_rows");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			// small batches: many FETCHes above the window are held behind the one the failure leaves without a batch
			Exec(con, "SET GLOBAL acl_quack_target_batch_bytes = 262144");
			Exec(con, "SET GLOBAL acl_quack_fetch_window_max = 2");
			// and a small stream buffer: the statement goes on at the client's pace, so it fails while the client reads
			Exec(con, "SET GLOBAL acl_quack_fetch_producer_buffer_bytes = 1048576");
			for (int run = 0; run < 3; run++) {
				auto alias = "failing_" + std::to_string(run);
				Exec(con, "ATTACH 'quack:localhost:31975' AS " + alias + " (TYPE quack, TOKEN '" + std::string(TOKEN) +
				              "')");
				auto started = std::chrono::steady_clock::now();
				auto rows = con.Query("SELECT i, h FROM " + alias + ".main.failing_rows");
				auto took = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
				Check(rows->HasError() && rows->GetError().find("half way") != std::string::npos,
				      "the client is told why: " + (rows->HasError() ? rows->GetError() : std::string("answered")));
				Check(took < 10, "...at once, not at its timeout: " + std::to_string(took) + " s");
				con.Query("DETACH " + alias);
			}
			Exec(con, "RESET GLOBAL acl_quack_fetch_producer_buffer_bytes");
			Exec(con, "RESET GLOBAL acl_quack_fetch_window_max");
			Exec(con, "RESET GLOBAL acl_quack_target_batch_bytes");
		});

		Scenario("a bulk load's batches wait in the pool (spec 245)", [&] {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "CREATE OR REPLACE TABLE load_rows (i BIGINT, s VARCHAR, l BIGINT[])");
			Exec(con, "ACL ADMIN CREATE OR REPLACE VIRTUAL TABLE c.load_rows AS memory.main.load_rows");
			Exec(con, "ACL ADMIN GRANT TABLE c.load_rows TO ROLE analyst CAPS '{\"select\": true, \"insert\": true, "
			          "\"ingest\": true}'");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			// a table of the client's own: an INSERT from generated rows would run whole on the node
			Exec(con, "CREATE OR REPLACE TABLE sent_rows AS SELECT i, 'a string that is no inlined one ' || i AS s, "
			          "CASE WHEN i % 3 = 0 THEN NULL ELSE [i, i + 1] END AS l FROM range(2000000) t(i)");
			Exec(con, "ATTACH 'quack:localhost:31975' AS loading (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			Connection watcher(db);
			auto counted = [&]() {
				auto rows =
				    watcher.Query("SELECT memory_usage_bytes::BIGINT FROM duckdb_memory() WHERE tag = 'EXTENSION'");
				return rows->HasError() ? int64_t(-1) : rows->Collection().GetValue(0, 0).GetValue<int64_t>();
			};
			auto before = counted();
			std::atomic<bool> loaded {false};
			std::atomic<int64_t> most {0};
			std::thread watching([&] {
				while (!loaded) {
					most = MaxValue<int64_t>(most, counted());
				}
			});
			auto wrote = con.Query("INSERT INTO loading.main.load_rows FROM sent_rows");
			loaded = true;
			watching.join();
			if (CheckOk(*wrote, "the load goes through")) {
				Check(most > before + 1024 * 1024, "the pool counts what waits: " + std::to_string(most) + " bytes");
				Check(counted() < before + 1024 * 1024, "...and gets it back: " + std::to_string(counted()) +
				                                            " bytes, " + std::to_string(before) + " before");
			}
			auto wrong =
			    con.Query("SELECT count(*)::BIGINT FROM (FROM memory.main.load_rows EXCEPT ALL FROM sent_rows)");
			auto all = con.Query("SELECT count(*)::BIGINT FROM memory.main.load_rows");
			if (CheckOk(*wrong, "the rows compare") && CheckOk(*all, "the rows count")) {
				Check(wrong->Collection().GetValue(0, 0).GetValue<int64_t>() == 0 &&
				          all->Collection().GetValue(0, 0).GetValue<int64_t>() == 2000000,
				      "every row landed as it was sent");
			}
			// no room at all: the batches wait and go in one by one, the one the INSERT reads next first
			// (a batch that arrives as the next one goes in over the room at once, "forced": how many meet is timing)
			auto parked = [&]() {
				auto rows = con.Query("SELECT json_extract(l, '$.streams.parked')::BIGINT + "
				                      "json_extract(l, '$.streams.forced')::BIGINT FROM (SELECT acl_node_load() AS l)");
				return rows->HasError() ? int64_t(-1) : rows->Collection().GetValue(0, 0).GetValue<int64_t>();
			};
			auto parked_before = parked();
			Exec(con, "TRUNCATE memory.main.load_rows");
			Exec(con, "SET GLOBAL acl_node_stream_budget = 1");
			auto squeezed = con.Query("INSERT INTO loading.main.load_rows FROM sent_rows");
			Exec(con, "RESET GLOBAL acl_node_stream_budget");
			auto squeezed_rows = con.Query("SELECT count(*)::BIGINT, sum(i)::BIGINT FROM memory.main.load_rows");
			if (CheckOk(*squeezed, "a load without room goes through") && CheckOk(*squeezed_rows, "its rows count")) {
				Check(squeezed_rows->Collection().GetValue(0, 0).GetValue<int64_t>() == 2000000 &&
				          squeezed_rows->Collection().GetValue(1, 0).GetValue<int64_t>() == 1999999000000,
				      "...with every row");
				Check(parked_before >= 0 && parked() > parked_before,
				      "...and its batches found none: " + std::to_string(parked() - parked_before));
			}
			Exec(con, "DETACH loading");
		});

		Scenario("a batch through the door answers as native quack: its first statement with rows (spec 150)", [&] {
			Exec(con, "ATTACH 'quack:localhost:31975' AS batch (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			// one PREPARE carries the whole text, under the session's one prefix
			auto rows = con.Query("FROM batch.query('SELECT 42::BIGINT AS a; SELECT count(*)::BIGINT FROM orders')");
			if (CheckOk(*rows, "the batch answers")) {
				Check(rows->Collection().GetValue(0, 0).GetValue<int64_t>() == 42,
				      "...with its first statement's rows, as a native quack server does");
			}
			// every statement of it is decided before any runs: one the principal may not run refuses the batch
			auto refused = con.Query("FROM batch.query('SELECT 1; SELECT acl_session_count()')");
			Check(refused->HasError(), "a statement the principal may not run refuses the whole batch");
			Exec(con, "DETACH batch");
		});

		Scenario("a DDL's catalog record answers nothing of the batch (spec 151)", [&] {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "CREATE SCHEMA made");
			// an expansion records what a principal makes in it - the record follows the DDL
			Exec(con, "ACL ADMIN CREATE VIRTUAL SCHEMA c.made FROM memory.made");
			Exec(con, "ACL ADMIN GRANT SCHEMA c.made TO ROLE analyst WITH (select, create, drop)");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			Exec(con, "ATTACH 'quack:localhost:31975' AS ddl (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			// the record was a SELECT, the batch's first result: it answered `true` under its call as the column
			auto rows = con.Query("FROM ddl.query('CREATE TABLE made.t(i INTEGER); SELECT 42::BIGINT AS a')");
			if (CheckOk(*rows, "the batch answers")) {
				Check(rows->GetNames().size() == 1 && rows->GetNames()[0].GetIdentifierName() == "a" &&
				          rows->RowCount() == 1 && rows->Collection().GetValue(0, 0).GetValue<int64_t>() == 42,
				      "...with the SELECT's rows, as a native quack server answers CREATE; SELECT");
			}
			// alone, a DDL answers what a native one does: Success, no row - not the view's rewritten body
			auto alone = con.Query("FROM ddl.query('CREATE VIEW made.v AS SELECT id FROM orders')");
			if (CheckOk(*alone, "a CREATE VIEW alone answers")) {
				auto &names = alone->GetNames();
				Check(names.size() == 1 && names[0].GetIdentifierName() == "Success" && alone->RowCount() == 0,
				      "...Success and no row (" + (names.empty() ? string("none") : names[0].GetIdentifierName()) +
				          ")");
			}
			// a USE's record too: the batch answers its SELECT
			auto used = con.Query("FROM ddl.query('USE c; SELECT 7::BIGINT AS b')");
			if (CheckOk(*used, "USE; SELECT answers")) {
				Check(used->RowCount() == 1 && used->Collection().GetValue(0, 0).GetValue<int64_t>() == 7,
				      "...with the SELECT's rows");
			}
			auto read = con.Query("FROM ddl.query('SELECT count(*)::BIGINT FROM made.v')");
			if (CheckOk(*read, "the view reads")) {
				Check(read->Collection().GetValue(0, 0).GetValue<int64_t>() == 2, "...the author's acme slice");
			}
			CheckOk(*con.Query("FROM ddl.query('DROP VIEW made.v; DROP TABLE made.t')"), "cleanup");
			Exec(con, "DETACH ddl");
		});

		Scenario("GET /metrics is opt-in and renders what acl_metrics() answers (spec 069)", [&] {
			auto off = GetObserved("/metrics", OBSERVER_TOKEN);
			Check(off.status == 404,
			      "off by default: 404, like a route that is not there (" + std::to_string(off.status) + ")");
			Exec(con, "SET GLOBAL acl_metrics_endpoint = true");
			auto on = GetObserved("/metrics", OBSERVER_TOKEN);
			Check(on.status == 200, "on: the Prometheus text answers an observer: " + on.error);
			Check(on.body.find("# TYPE acl_sessions_live gauge\n") != std::string::npos,
			      "...with a TYPE line per metric");
			// the client's ATTACH above opened a session at this door: the counter names the door, and
			// the text carries the same value acl_metrics() answers
			auto opened = con.Query("SELECT value FROM acl_metrics() WHERE name = 'acl.sessions.opened' AND "
			                        "attributes = '{\"door\":\"quack\"}'");
			if (CheckOk(*opened, "acl_metrics() has the sessions the door opened") && opened->RowCount() == 1) {
				auto line =
				    "acl_sessions_opened{door=\"quack\"} " + opened->Collection().GetValue(0, 0).ToString() + "\n";
				Check(on.body.find(line) != std::string::npos, "...and the endpoint renders the same row: " + line);
			}
			Check(on.body.find("acl_decisions{") != std::string::npos, "...and the decisions the client's reads were");
			// never a session handle, a subject or an object name: the attribute sets are bounded
			Check(on.body.find("subject=") == std::string::npos && on.body.find("object=") == std::string::npos &&
			          on.body.find("role=") == std::string::npos,
			      "no principal, object or role label anywhere in the text");
			Exec(con, "SET GLOBAL acl_metrics_endpoint = false");
			auto again = GetObserved("/metrics", OBSERVER_TOKEN);
			Check(again.status == 404, "off again: 404 - the setting is read per request");
		});

		Scenario("the load report and /metrics answer only the observe scope (spec 097)", [&] {
			Exec(con, "SET GLOBAL acl_metrics_endpoint = true");
			for (auto path : {"/metrics", "/.well-known/acl-node"}) {
				auto p = std::string(path);
				auto none = GetObserved(p, "");
				Check(none.status == 401 && none.www_authenticate == "Bearer" && none.body == "unauthorized\n",
				      p + ": no token is 401 with WWW-Authenticate: Bearer, and says no more (" +
				          std::to_string(none.status) + " " + none.body + ")");
				auto bad = GetObserved(p, "not-a-jwt");
				Check(bad.status == 401,
				      p + ": a token that does not verify is 401 (" + std::to_string(bad.status) + ")");
				auto analyst = GetObserved(p, TOKEN);
				Check(analyst.status == 403 && analyst.body == "forbidden\n",
				      p + ": a principal without observe is 403 (" + std::to_string(analyst.status) + ")");
				auto catalog_manager = GetObserved(p, CATALOG_MANAGER_TOKEN);
				Check(catalog_manager.status == 403, p + ": a catalog-scoped manage does not read the node's report (" +
				                                         std::to_string(catalog_manager.status) + ")");
				Check(GetObserved(p, OBSERVER_TOKEN).status == 200, p + ": observe reads it");
				Check(GetObserved(p, MANAGER_TOKEN).status == 200, p + ": an unrestricted manage implies observe");
				Check(GetObserved(p, PASSTHROUGH_TOKEN).status == 200, p + ": passthrough implies observe");
			}
			// the operator's opt-out: anyone who reaches the port, and the report says which mode is in force
			Check(GetObserved("/.well-known/acl-node", OBSERVER_TOKEN).body.find("\"observe\":\"token\"") !=
			          std::string::npos,
			      "the report says the token mode is in force");
			Exec(con, "SET GLOBAL acl_observe_unauthenticated = true");
			auto open = GetObserved("/.well-known/acl-node", "");
			Check(open.status == 200 && open.body.find("\"observe\":\"open\"") != std::string::npos,
			      "acl_observe_unauthenticated opens both routes without a token: " + std::to_string(open.status));
			Check(GetObserved("/metrics", "").status == 200, ".../metrics too");
			Exec(con, "SET GLOBAL acl_observe_unauthenticated = false");
			Check(GetObserved("/metrics", "").status == 401, "closed again: 401 - read per request");
			// reads are counted, refusals are recorded and counted - by surface and result, never a principal;
			// the counters are the audit worker's, so drain it first
			Exec(con, "SELECT acl_audit_flush()");
			auto counted = con.Query("SELECT count(*) FROM acl_metrics() WHERE name = 'acl.door.observe' AND "
			                         "attributes LIKE '%\"result\":\"allowed\"%'");
			if (CheckOk(*counted, "acl.door.observe is a counter")) {
				Check(counted->Collection().GetValue(0, 0).GetValue<int64_t>() >= 2,
				      "...with allowed reads of both surfaces");
			}
			auto refused = con.Query("SELECT count(*) FROM acl_metrics() WHERE name = 'acl.door.observe' AND "
			                         "attributes LIKE '%\"result\":\"capability\"%'");
			if (CheckOk(*refused, "...and the refusals")) {
				Check(refused->Collection().GetValue(0, 0).GetValue<int64_t>() >= 1,
				      "...a refusal without the scope counted as capability");
			}
			Exec(con, "SET GLOBAL acl_metrics_endpoint = false");
		});

		Scenario("GET /.well-known/acl-node is the load report, behind the /metrics switch (spec 079)", [&] {
			auto off = GetObserved("/.well-known/acl-node", OBSERVER_TOKEN);
			Check(off.status == 404, "off with acl_metrics_endpoint: 404 (" + std::to_string(off.status) + ")");
			Exec(con, "SET GLOBAL acl_metrics_endpoint = true");
			auto on = GetObserved("/.well-known/acl-node", OBSERVER_TOKEN);
			Check(on.status == 200, "on: the report answers: " + on.error);
			Check(on.body.find("\"uri\":\"quack:localhost:31975\"") != std::string::npos &&
			          on.body.find("\"seats\":16") != std::string::npos,
			      "it names this door and its seats (1024 / 64): " + on.body);
			// the same document acl_node_load() answers, never an identity
			auto sql = con.Query("SELECT acl_node_load()");
			if (CheckOk(*sql, "acl_node_load() answers")) {
				// spec 175: the memory numbers move between two reads (the buffer pool is live), and so does the
				// demand's average (spec 247) - compared apart
				auto steady = [](const std::string &json) {
					auto rest = std::regex_replace(json, std::regex("\"memory\":\\{[^}]*\\}"), "\"memory\":{}");
					return std::regex_replace(rest, std::regex("\"demand_percent\":[0-9]+"), "\"demand_percent\":0");
				};
				Check(steady(sql->Collection().GetValue(0, 0).ToString()) == steady(on.body),
				      "the route and the function are one document");
				Check(on.body.find("\"memory\":{\"used\":") != std::string::npos, "the route carries the memory");
			}
			Check(on.body.find("analyst") == std::string::npos && on.body.find("\"sub") == std::string::npos,
			      "no role or subject in it");
			Exec(con, "SET GLOBAL acl_metrics_endpoint = false");
		});

		Scenario("a draining node refuses new clients while the established one finishes (spec 066)", [&] {
			Exec(con, "ATTACH 'quack:localhost:31975' AS before (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto rows = con.Query("SELECT count(*)::BIGINT FROM before.main.orders");
			CheckOk(*rows, "a client is seated before the drain");
			Exec(con, "SELECT acl_drain()");
			rows = con.Query("SELECT count(*)::BIGINT FROM before.main.orders");
			if (CheckOk(*rows, "...and its connection still answers during the drain")) {
				Check(rows->Collection().GetValue(0, 0).GetValue<int64_t>() == 2, "...the same acme slice");
			}
			// the discovery route is the LB's take-me-out signal
			auto wk = duckdb::acl::oidc::HttpGet("http://localhost:31975/.well-known/quack-auth");
			Check(wk.status == 503 && wk.body == "draining",
			      "the well-known answers 503 `draining`: " + std::to_string(wk.status) + " " + wk.body);
			// a fresh connection - the same valid tokens that seated `before` - is refused now
			auto during =
			    con.Query("ATTACH 'quack:localhost:31975' AS during (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto refused = during->HasError();
			if (!refused) {
				auto probe = con.Query("SELECT count(*) FROM during.main.orders");
				refused = probe->HasError();
				Exec(con, "DETACH during");
			}
			Check(refused, "a new client is refused during the drain");
			Exec(con, "SELECT acl_resume()");
			Exec(con, "ATTACH 'quack:localhost:31975' AS after (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			rows = con.Query("SELECT count(*)::BIGINT FROM after.main.orders");
			CheckOk(*rows, "after acl_resume a new client is seated again");
			Exec(con, "DETACH after");
			Exec(con, "DETACH before");
		});

		Scenario("the node's label names the connection and rides a cookie (spec 134)", [&] {
			// the Set-Cookie a bare POST /quack answers with ("" = none); the handler sets it before the
			// message is read, so even a refusal of an empty body carries it
			auto set_cookie = [](const std::string &cookie) {
				duckdb_httplib::Client client("localhost", 31975);
				duckdb_httplib::Headers headers;
				if (!cookie.empty()) {
					headers.emplace("Cookie", cookie);
				}
				auto response = client.Post("/quack", headers, std::string(), "application/vnd.duckdb");
				return response ? response->get_header_value("Set-Cookie") : std::string("<no response>");
			};
			Check(set_cookie("").empty(), "without a label, no cookie: '" + set_cookie("") + "'");
			Exec(con, "SET GLOBAL acl_node_label = 'node-134'");
			auto expected = std::string("acl_node=node-134; HttpOnly; Path=/; SameSite=Strict");
			Check(set_cookie("") == expected, "a request without the cookie gets it: '" + set_cookie("") + "'");
			Check(set_cookie("acl_node=node-134").empty(), "...one carrying it gets none");
			Check(set_cookie("a=1; acl_node=other-node") == expected, "...another node's is replaced");

			// the id quack mints is <label>.<random>: every message of the connection carries it (quack's
			// own debug log names the id each request rode, by the label and a hash - spec 273)
			Exec(con, "CALL enable_logging('Quack', level = 'debug')");
			Exec(con, "ATTACH 'quack:localhost:31975' AS labelled (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto rows = con.Query("SELECT count(*)::BIGINT FROM labelled.main.orders");
			if (CheckOk(*rows, "a labelled connection reads")) {
				Check(rows->Collection().GetValue(0, 0).GetValue<int64_t>() == 2, "...its own slice");
			}
			// spec 279: an error of duckdb's quotes the statement
			for (auto text : {"SELECT * FRM orders WHERE tenant = quoted_7", "SELECT quoted_7 FROM orders"}) {
				Check(con.Query("SELECT * FROM labelled.query('" + std::string(text) + "')")->HasError(), text);
			}
			auto quoted =
			    con.Query("SELECT count(*) FILTER (WHERE message ILIKE '%LINE 1%' OR message ILIKE '%FRM%'), "
			              "count(*) FILTER (WHERE message LIKE '%did not parse%') FROM duckdb_logs WHERE type "
			              "= 'Quack' AND message NOT LIKE '%client_address'': NULL%'");
			if (CheckOk(*quoted, "the log of errors")) {
				Check(quoted->Collection().GetValue(0, 0).GetValue<int64_t>() == 0, "no statement stands in an error");
				Check(quoted->Collection().GetValue(1, 0).GetValue<int64_t>() > 0, "... which is still told");
			}
			auto named = con.Query("SELECT count(*) FILTER (WHERE regexp_matches(message, "
			                       "'quack_connection_id'': node-134\\.#[0-9a-f]{16}[,}]')), count(*) FILTER "
			                       "(WHERE message LIKE '%PREPARE_REQUEST%') FROM duckdb_logs WHERE type = 'Quack' AND "
			                       "message NOT LIKE '%client_address'': NULL%'");
			auto told = con.Query("SELECT count(*) FROM duckdb_logs WHERE type = 'Quack' AND message NOT LIKE "
			                      "'%client_address'': NULL%' AND (regexp_matches(message, "
			                      "'node-134\\.[0-9A-Fa-f]{32}') OR message ILIKE '%labelled.main.orders%' OR message "
			                      "ILIKE '%SELECT %')");
			if (CheckOk(*told, "the log, read again")) {
				Check(told->Collection().GetValue(0, 0).GetValue<int64_t>() == 0,
				      "the log holds no connection's id and no statement's text (spec 273)");
			}
			if (CheckOk(*named, "quack's log is readable")) {
				Check(named->Collection().GetValue(0, 0).GetValue<int64_t>() > 0 &&
				          named->Collection().GetValue(0, 0).GetValue<int64_t>() >=
				              named->Collection().GetValue(1, 0).GetValue<int64_t>(),
				      "every statement rode an id that starts with the label: " +
				          named->Collection().GetValue(0, 0).ToString() + " labelled of " +
				          named->Collection().GetValue(1, 0).ToString() + " prepares");
			}
			Exec(con, "CALL disable_logging()");

			// the longest label still fits quack's SEND_DATA header: a streamed write goes through
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "ACL ADMIN GRANT TABLE c.orders TO ROLE analyst CAPS '{\"select\": true, \"insert\": true, "
			          "\"ingest\": true}' RLS 'tenant = acl_claim(''tenant'')' COLUMNS 'id,tenant'");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			Exec(con, "SET GLOBAL acl_node_label = '" + std::string(63, 'a') + "'");
			Exec(con, "ATTACH 'quack:localhost:31975' AS longest (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			Exec(con, "CREATE TABLE label_rows AS SELECT 10 AS id, 'acme' AS tenant");
			auto wrote = con.Query("INSERT INTO longest.main.orders SELECT * FROM label_rows");
			CheckOk(*wrote, "a streamed write under a 63-character label");
			auto landed = con.Query("SELECT count(*)::BIGINT FROM memory.main.orders WHERE id = 10");
			if (CheckOk(*landed, "the row is readable")) {
				Check(landed->Collection().GetValue(0, 0).GetValue<int64_t>() == 1, "...and it landed");
			}

			Exec(con, "DETACH labelled");
			Exec(con, "DETACH longest");
			Exec(con, "DELETE FROM memory.main.orders WHERE id = 10");
			Exec(con, "DROP TABLE label_rows");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "ACL ADMIN GRANT TABLE c.orders TO ROLE analyst CAPS '{\"select\": true}' "
			          "RLS 'tenant = acl_claim(''tenant'')' COLUMNS 'id,tenant'");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			Exec(con, "SET GLOBAL acl_node_label = ''");
			Check(set_cookie("").empty(), "the label unset again: no cookie");
		});

		// spec 135: quack authenticates only at CONNECT, so a node that does not know a connection id cannot seat it -
		// the door says so in words a client can act on (connect again), where quack said "Invalid connection id".
		// A door that restarts forgets every connection, which is the case of a client re-placed on another node.
		Scenario("spec 135: an unknown connection is told to connect again", [&] {
			Exec(con, "ATTACH 'quack:localhost:31975' AS moving (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto before = con.Query("SELECT count(*)::BIGINT FROM moving.main.orders");
			CheckOk(*before, "the connection reads while the node knows it");
			Exec(con, "SELECT acl_quack_stop('quack:localhost:31975')");
			Exec(con, "SET GLOBAL acl_default_doors = 'flight,quack'");
			Exec(con, "SELECT acl_quack_serve('quack:localhost:31975', 'server-token')");
			auto after = con.Query("SELECT count(*)::BIGINT FROM moving.main.orders");
			Check(after->HasError() &&
			          after->GetError().find("acl: this connection is not known on this node - connect again") !=
			              std::string::npos,
			      "a connection the node no longer knows is told to connect again: " +
			          (after->HasError() ? after->GetError() : std::string("it read")));
			con.Query("DETACH moving"); // its DISCONNECT names an id the node does not know: answered, whatever it says
			Exec(con, "ATTACH 'quack:localhost:31975' AS moved (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto again = con.Query("SELECT count(*)::BIGINT FROM moved.main.orders");
			CheckOk(*again, "connecting again reads");
			Exec(con, "DETACH moved");
		});

		Scenario("two advertised issuers make an ISSUER-less secret ask for one", [&] {
			auto ambiguous = con.Query("CREATE SECRET amb (TYPE quack, PROVIDER oidc, SCOPE "
			                           "'quack:localhost:31975', CLIENT_ID 'cli', FLOW 'device')");
			Check(ambiguous->HasError() && ambiguous->GetError().find("2 issuers") != std::string::npos,
			      "the ambiguity is refused with a count: " + ambiguous->GetError());
		});

		Scenario("spec 273: a flow that sends a password names its issuer itself", [&] {
			for (auto flow : {"FLOW 'password', USERNAME 'analyst', PASSWORD 'pw'",
			                  "FLOW 'client_credentials', CLIENT_SECRET 's'", "FLOW 'device', CLIENT_SECRET 's'"}) {
				auto told = con.Query("CREATE SECRET told (TYPE quack, PROVIDER oidc, SCOPE 'quack:localhost:31975', "
				                      "CLIENT_ID 'cli', " +
				                      std::string(flow) + ")");
				Check(told->HasError() && told->GetError().find("not the door's to say") != std::string::npos,
				      std::string(flow) + ": " + (told->HasError() ? told->GetError() : std::string("it minted")));
			}
		});

		Scenario("with one issuer left, discovery fills ISSUER by itself", [&] {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "ACL ADMIN DROP ISSUER 'test/idp/s'");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			// this IdP has no device flow: what is judged is that it was the one asked
			auto asked = con.Query("CREATE SECRET disc (TYPE quack, PROVIDER oidc, SCOPE "
			                       "'quack:localhost:31975', CLIENT_ID 'cli', FLOW 'device')");
			Check(asked->HasError() && asked->GetError().find("device") != std::string::npos &&
			          asked->GetError().find("ISSUER") == std::string::npos,
			      "the ISSUER-less secret goes to the door's issuer: " +
			          (asked->HasError() ? asked->GetError() : std::string("it minted")));
		});

		// LAST on this door: it breaks the policy source under it on purpose
		Scenario("a source that stops answering is 'Authentication failed', never its own text", [&] {
			// Since quack f4328c5 the server hands a failed callback's error back to the client, and a
			// policy source fails with a message that can name a DSN or a catalog. SessionOpen catches
			// its own (spec 040 addendum): the client learns the refusal, the operator learns the
			// reason. This is the client's half of it - what actually crosses the wire.
			Exec(con, "SET GLOBAL acl_audit_level='all'");
			Exec(con, "SET GLOBAL acl_version_check_interval=0");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "SET GLOBAL acl_policy_max_staleness=0"); // spec 272: refused at once
			// renamed away rather than dropped: the scenarios after this one share the store
			Exec(con, "ALTER TABLE store.acl.meta RENAME TO meta_gone");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			auto refused =
			    con.Query("ATTACH 'quack:localhost:31975' AS broken (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			Check(refused->HasError(), "the client's ATTACH is refused");
			auto text = refused->HasError() ? refused->GetError() : std::string();
			Check(text.find("Authentication failed") != std::string::npos, "...with the flat refusal: " + text);
			Check(text.find("meta") == std::string::npos && text.find("acl catalog") == std::string::npos &&
			          text.find("Catalog Error") == std::string::npos,
			      "...and nothing of what the source said: " + text);
			Exec(con, "SELECT acl_audit_flush()");
			auto event = con.Query("SELECT count(*)::BIGINT FROM acl_audit_events() WHERE kind = 'session' AND "
			                       "detail = 'refused' AND door = 'quack' AND reason_code = 'source_error'");
			if (CheckOk(*event, "the audit is asked for the reason")) {
				Check(event->Collection().GetValue(0, 0).GetValue<int64_t>() >= 1,
				      "...and carries it where every refusal at this seam goes: session refused, source_error");
			}
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "ALTER TABLE store.acl.meta_gone RENAME TO meta");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			Exec(con, "SET GLOBAL acl_version_check_interval=1000");
			// the door itself is proven healthy again by the scenarios below, which serve from this
			// same store (the token's issuer was dropped above, so re-attaching here would refuse for
			// a different reason and prove nothing)
		});

		Exec(con, "SELECT acl_quack_stop('quack:localhost:31975')");

		Scenario("the TLS server serves the same discovery over https", [&] {
			auto tmpdir = std::string(getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
			auto cert = tmpdir + "/aclembed-cert.pem";
			auto key = tmpdir + "/aclembed-key.pem";
			Shell("openssl req -x509 -newkey rsa:2048 -keyout '" + key + "' -out '" + cert +
			      "' -days 2 -nodes -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null");
			if (!FileExists(cert) || !FileExists(key)) {
				std::cout << "  skip: no openssl to mint a throwaway cert\n";
				return;
			}
			if (Shell("command -v curl 2>/dev/null").empty()) {
				std::cout << "  skip: no curl to probe the https server\n";
				std::remove(cert.c_str());
				std::remove(key.c_str());
				return;
			}
			Exec(con, "SET GLOBAL acl_default_doors = 'flight,quack'");
			auto served = con.Query("SELECT acl_quack_serve('quack:localhost:31976', 'server-token', '" + cert +
			                        "', '" + key + "')");
			if (served->HasError()) {
				// a build without OpenSSL serves cleartext only, and says so
				Check(served->GetError().find("OpenSSL") != std::string::npos,
				      "TLS on a non-TLS build is a named refusal: " + served->GetError());
				std::remove(cert.c_str());
				std::remove(key.c_str());
				return;
			}
			auto body = Shell("curl -sk https://localhost:31976/.well-known/quack-auth");
			Check(body.find("\"issuers\"") != std::string::npos, "https discovery answers: " + body);
			auto clear = Shell("curl -s -m 3 http://localhost:31976/.well-known/quack-auth");
			Check(clear.find("\"issuers\"") == std::string::npos, "...and cleartext on the same port does not");
			Exec(con, "SELECT acl_quack_stop('quack:localhost:31976')");
			std::remove(cert.c_str());
			std::remove(key.c_str());
		});

		Scenario("mode := 'plain' is a bare server: no discovery route, still acl-gated", [&] {
			// an earlier scenario dropped the token's issuer; re-add it so the client can authenticate
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "SET GLOBAL acl_jwks_locations = 'test/idp/'");
			Exec(con, "SELECT acl_define_issuer('test/idp/s', '{\"url\": \"test/idp/s\", \"client\": {\"audiences\": "
			          "[\"api://acl-test\"], \"roles_from\": [\"roles\"], \"attributes\": {\"tid\": \"tenant\"}}}')");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			Exec(con, "SET GLOBAL acl_default_doors = 'flight,quack'");
			Exec(con, "SELECT acl_quack_serve('quack:localhost:31978', 'server-token', 'plain')");
			auto disc = duckdb::acl::oidc::HttpGet("http://localhost:31978/.well-known/quack-auth");
			// the route is not registered in plain mode, so discovery does not carry the issuers list
			Check(!disc.Ok() || disc.body.find("\"issuers\"") == std::string::npos,
			      "plain mode does not advertise discovery: " + disc.body);
			Exec(con, "ATTACH 'quack:localhost:31978' AS bare (TYPE quack, TOKEN '" + std::string(TOKEN) + "')");
			auto rows = con.Query("SELECT count(*)::BIGINT FROM bare.main.orders");
			if (CheckOk(*rows, "a client still ATTACHes to the bare server")) {
				Check(rows->Collection().GetValue(0, 0).GetValue<int64_t>() == 2,
				      "...and the acl gate still applies (acme slice)");
			}
			Exec(con, "DETACH bare");
			Exec(con, "SELECT acl_quack_stop('quack:localhost:31978')");
		});

		Scenario("the server is self-contained: serves with no httpfs and no force_mbedtls_unsafe", [&] {
			// acl registers its own OpenSSL-backed crypto module at serve time, so the RNG works without
			// httpfs and without the unsafe mbedtls flag (whose RNG is a non-crypto PRNG anyway).
			DBConfig cfg;
			cfg.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
			DuckDB bare(nullptr, &cfg);
			Connection bc(bare);
			Exec(bc, "LOAD '" + extension + "'");
			SetupFixture(bc, /* no httpfs */ "", "");
			Exec(bc, "SET GLOBAL acl_default_doors = 'flight,quack'");
			auto served = bc.Query("SELECT acl_quack_serve('quack:localhost:31979', 'server-token')");
			bool ok = !served->HasError();
			// A build with OpenSSL (the flight build) registers acl's own RNG util, so serve succeeds. A
			// build without it (ACL_NO_FLIGHT - the PR CI's linux job) has no such util, so serve is
			// legitimately refused for want of a crypto module. Both are correct; only the flag matters.
			bool refused_no_crypto =
			    served->HasError() && served->GetError().find("crypto module") != std::string::npos;
			Check(ok || refused_no_crypto, "serve without httpfs succeeds (OpenSSL build), or is refused for want of a "
			                               "crypto module (non-OpenSSL build): " +
			                                   (served->HasError() ? served->GetError() : "ok"));
			if (ok) {
				Exec(bc, "SELECT acl_quack_stop('quack:localhost:31979')");
			}
		});

		Scenario("a new instance reclaims a leaked server of a dead one (spec 062 review, kept in 063)", [&] {
			{
				DBConfig cfg;
				cfg.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
				DuckDB dying(nullptr, &cfg);
				Connection dc(dying);
				Exec(dc, "LOAD '" + extension + "'");
				Exec(dc, "LOAD '" + quack_ext + "'");
				SetupFixture(dc, httpfs_ext, "");
				Exec(dc, "SET GLOBAL acl_default_doors = 'flight,quack'");
				Exec(dc, "SELECT acl_quack_serve('quack:localhost:31977', 'server-token')");
				// no acl_quack_stop: the instance is destroyed here, leaking its embedded server
			}
			DBConfig cfg;
			cfg.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
			DuckDB fresh(nullptr, &cfg);
			Connection fc(fresh);
			Exec(fc, "LOAD '" + extension + "'");
			Exec(fc, "LOAD '" + quack_ext + "'");
			SetupFixture(fc, httpfs_ext, "");
			auto reserved = fc.Query("SELECT acl_quack_serve('quack:localhost:31977', 'server-token')");
			Check(!reserved->HasError(), "the same address serves again - the dead instance's server was reclaimed: " +
			                                 (reserved->HasError() ? reserved->GetError() : ""));
			Exec(fc, "SELECT acl_quack_stop('quack:localhost:31977')");
		});

		idp.Stop();
	});
}
