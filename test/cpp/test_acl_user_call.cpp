// Spec 207: a call in the user's context.
//
// A virtual table function an administrator defines with acl_user_call runs its text on a connection of acl's, bound
// to the reader's session and marked the user's context. A fake secrets storage stands for tresor acting for sessions:
// it answers a lookup with the user's token only where the connection is marked the user's context. An httplib server
// serves one file to that token only. So the file is read through the call, and refused to the same principal reading
// it directly on the session's own connection.
#include "acl_test_util.hpp"
#include "acl_connection.hpp"

#include "duckdb.hpp"
#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/main/connection_manager.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/main/secret/secret_storage.hpp"

#include "httplib.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <mutex>
#include <thread>
#include <unistd.h>

using namespace duckdb;
using namespace acl_test;

namespace {

//! Serves `/x.parquet` to "Authorization: Bearer good" only
struct GuardedFileServer {
	duckdb_httplib::Server server;
	std::thread thread;
	int port = 0;
	std::string body;
	std::atomic<int> refused {0};

	std::string Url(const std::string &name = "x.parquet") const {
		return "http://127.0.0.1:" + std::to_string(port) + "/" + name;
	}
	void Start(const std::string &file) {
		std::ifstream in(file, std::ios::binary);
		body.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
		server.Get("/x.parquet", [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			if (req.get_header_value("Authorization") != "Bearer good") {
				refused++;
				res.status = 401;
				return;
			}
			res.set_header("ETag", "\"v1\"");
			res.set_header("Last-Modified", "Wed, 09 Dec 2026 10:00:00 GMT");
			res.set_content(body, "application/octet-stream");
		});
		port = server.bind_to_any_port("127.0.0.1");
		thread = std::thread([this] { server.listen_after_bind(); });
		server.wait_until_ready();
	}
	~GuardedFileServer() {
		server.stop();
		if (thread.joinable()) {
			thread.join();
		}
	}
};

//! What each lookup saw on its connection: the session's id and whether it was the user's context
std::mutex lookups_lock;
std::vector<std::string> lookups;

std::vector<std::string> TakeLookups() {
	std::lock_guard<std::mutex> guard(lookups_lock);
	auto out = lookups;
	lookups.clear();
	return out;
}

//! The user's secrets: a lookup is answered only in the user's context, as a service acting for sessions would
class UsersSecrets : public CatalogSetSecretStorage {
public:
	explicit UsersSecrets(DatabaseInstance &db) : CatalogSetSecretStorage(db, "users", 40) {
		secrets = make_uniq<CatalogSet>(Catalog::GetSystemCatalog(db));
		persistent = false;
	}
	SecretMatch LookupSecret(const string &path, const string &type,
	                         optional_ptr<CatalogTransaction> transaction) override {
		bool user = false;
		std::string seen = type + " ";
		if (transaction && transaction->context) {
			string why;
			auto connection = acl::AclConnection::Reach(*transaction->context, why);
			acl::AclSessionView view;
			if (connection && connection->Current(view)) {
				user = view.user_context;
				seen += (user ? "user:" : "session:") + view.session_id;
			} else {
				seen += "node";
			}
		}
		{
			std::lock_guard<std::mutex> guard(lookups_lock);
			lookups.push_back(seen);
		}
		if (!user) {
			return SecretMatch();
		}
		return CatalogSetSecretStorage::LookupSecret(path, type, transaction);
	}

protected:
	void WriteSecret(const BaseSecret &, OnCreateConflict) override {
	}
	void RemoveSecret(const string &, OnEntryNotFound) override {
	}
};

std::string One(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "ERROR: " + result->GetError();
	}
	return result->RowCount() ? result->Collection().GetValue(0, 0).ToString() : "";
}

bool Has(const std::string &text, const std::string &part) {
	return text.find(part) != std::string::npos;
}

// iss test/idp/s, aud api://acl-test, sub u, roles [analyst], exp 2100 (test/idp's key)
const char *const TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUiLCJyb2xlcyI6WyJhbmFseXN0Il0sInRpZCI6ImFjbWUifQ.C"
    "2rTehH2D3jptrk0TWAepMNA5XjhgHBCEYVr1NzJm7xa7ygxGtgCV9NpejZV3FFT2ex7QaC5xaoFHy59n5VbOw8I9t5_5qUvGkbDu"
    "SvyEYCLBlzdSczLOn7Su7k9rSIsMVvmbamtp_IhgyF1_ct0e1hm03Q2Vrm509omfcDvs9W8AyV9aPHUWui8bC-7hzw__gyiiZsRH"
    "8PEqZr3JqSPL5FdHp54d7YdGkgMZAR-TkB68NhjvcEmIaNG4Dr2ncL78Brj21nwtTIo3HbeNmhKzUbEp0uwH_-XkV2kxkKQXc2Ty"
    "sjble9-G50jiFYfciBfmh6rGkct3o-XcVwdC3YV1A";

} // namespace

int main() {
	return RunMain("a call in the user's context (spec 207)", [&] {
		DuckDB db(nullptr);
		Connection setup(db);
		// the file is read over HTTP: a build without httpfs linked (CI's macOS job, the distribution build) has
		// nothing to read it with - the linux job, built with httpfs, runs the scenario
		if (setup.Query("LOAD httpfs")->HasError()) {
			std::cout << "  note: no httpfs in this build, skipped\n";
			return;
		}
		char directory[] = "/tmp/acl-user-call-XXXXXX";
		if (!Check(mkdtemp(directory) != nullptr, "a directory of the test's own")) {
			return;
		}
		const std::string file = std::string(directory) + "/x.parquet";
		Exec(setup, "LOAD core_functions");
		Exec(setup, "COPY (SELECT range AS id FROM range(100000)) TO '" + file + "' (FORMAT parquet)");
		GuardedFileServer server;
		server.Start(file);
		const std::string sum = "4999950000";

		Exec(setup, "SET GLOBAL http_retries = 1");
		Exec(setup, "SELECT count(*) FROM duckdb_secrets()");
		SecretManager::Get(*db.instance).LoadSecretStorage(make_uniq<UsersSecrets>(*db.instance));
		Exec(setup, "CREATE SECRET users_token IN users (TYPE http, BEARER_TOKEN 'good')");
		Exec(setup, "ATTACH ':memory:' AS store");
		Exec(setup, "SELECT acl_use_db('store','acl',true)");
		Exec(setup, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(setup, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		Exec(setup, "ACL ADMIN CREATE ROLE analyst");
		Exec(setup, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN");
		Exec(setup, "SELECT acl_grant_function_category('analyst', 'readers')");
		Exec(setup,
		     "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.files(path VARCHAR) RETURNS TABLE (id BIGINT) AS SELECT * "
		     "FROM acl_user_call('SELECT * FROM read_parquet($1)', acl_arg(1))");
		Exec(setup, "SET GLOBAL acl_jwks_locations = 'test/idp/'");
		Exec(setup, "SELECT acl_define_issuer('test/idp/s', '{\"url\": \"test/idp/s\", \"client\": {\"audiences\": "
		            "[\"api://acl-test\"], \"roles_from\": [\"roles\"]}}')");

		Connection con(db);
		auto handle = One(con, "SELECT acl_session_open('" + std::string(TOKEN) + "')");
		Check(handle.rfind("ERROR", 0) != 0, "a session: " + handle);
		auto under = [&](const std::string &sql) {
			return One(con, One(con, "SELECT acl_session_sql('" + handle + "', '" +
			                             StringUtil::Replace(sql, "'", "''") + "')"));
		};
		auto connections = [&]() {
			return ConnectionManager::Get(*db.instance).GetConnectionCount();
		};
		const std::string via_call = "SELECT sum(id) FROM c.files('" + server.Url() + "')";

		auto baseline = connections();

		Scenario(
		    "through the call the user's secret reads the file; on the session's connection the node's cannot", [&] {
			    TakeLookups();
			    Check(under(via_call) == sum, "the call reads the file with the user's token: " + under(via_call));
			    bool user = false;
			    for (auto &seen : TakeLookups()) {
				    user = user || Has(seen, "user:");
			    }
			    Check(user, "a lookup was made in the user's context");
			    auto direct = under("SELECT sum(id) FROM read_parquet('" + server.Url() + "')");
			    Check(Has(direct, "401"), "the same principal reading directly gets the server's 401: " + direct);
			    bool node_side = true;
			    for (auto &seen : TakeLookups()) {
				    node_side = node_side && !Has(seen, "user:");
			    }
			    Check(node_side, "the direct read's lookups are not the user's context");
			    Check(connections() == baseline, "the call's connections are gone: " + std::to_string(connections()) +
			                                         " for " + std::to_string(baseline));
		    });

		Scenario("a call's connection never outlives the call", [&] {
			Check(Has(under("SELECT id FROM c.files('" + server.Url() + "') LIMIT 3"), ""), "a LIMIT");
			Check(connections() == baseline, "after a LIMIT");
			auto missing = under("SELECT * FROM c.files('" + server.Url("none.parquet") + "')");
			Check(Has(missing, "ERROR"), "a call that fails: " + missing);
			Check(connections() == baseline, "after an error");
			auto prepared = con.Prepare(One(con, "SELECT acl_session_sql('" + handle + "', '" +
			                                         StringUtil::Replace(via_call, "'", "''") + "')"));
			Check(!prepared->HasError(), "a prepared call: " + (prepared->HasError() ? prepared->GetError() : ""));
			if (!prepared->HasError()) {
				auto first = prepared->Execute();
				auto second = prepared->Execute();
				Check(!first->HasError() && !second->HasError(), "executed twice");
				first.reset();
				second.reset();
				Check(connections() == baseline, "a prepared statement keeps no call connection between executions");
			}
			prepared.reset();
			Check(connections() == baseline, "after the prepared statement is dropped");
		});

		Scenario("the call's values: a file with its own metadata is refused", [&] {
			Exec(setup,
			     "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.files_s(f STRUCT(filename VARCHAR, file_size UBIGINT, "
			     "etag VARCHAR, last_modified TIMESTAMP, validate_external_file_cache BOOLEAN)) RETURNS TABLE (id "
			     "BIGINT) AS SELECT * FROM acl_user_call('SELECT * FROM read_parquet([$1])', acl_arg(1))");
			// a cast is spliced into the template as written, so the call gets a STRUCT value (a struct literal is a
			// call of struct_pack, evaluated beside the call, which duckdb refuses itself as a lateral parameter)
			auto answer = under("SELECT sum(id) FROM c.files_s(CAST('{filename: ''" + server.Url() +
			                    "'', file_size: 10, etag: x, last_modified: 2000-01-01, validate_external_file_cache: "
			                    "false}' AS STRUCT(filename VARCHAR, file_size UBIGINT, etag VARCHAR, last_modified "
			                    "TIMESTAMP, validate_external_file_cache BOOLEAN)))");
			Check(Has(answer, "its own metadata"), "refused: " + answer);
			Check(connections() == baseline, "after a refused call");
		});

		Scenario("the scalar form: per row (LATERAL), in order, across chunks", [&] {
			Exec(setup, "ACL ADMIN CREATE VIRTUAL SCALAR c.up(x VARCHAR) RETURNS VARCHAR AS "
			            "acl_user_call_scalar('SELECT upper($1) || ''!''', acl_arg(1))");
			auto small = under("SELECT string_agg(c.up(v), ',' ORDER BY i) FROM (VALUES (1, 'a'), (2, 'b'), (3, NULL)) "
			                   "t(i, v)");
			Check(small == "A!,B!", "each row's value, NULL passing through: " + small);
			auto many = under("SELECT count(*) FILTER (WHERE c.up(CAST(range AS VARCHAR)) = CAST(range AS VARCHAR) || "
			                  "'!') FROM range(10000)");
			Check(many == "10000", "10000 rows, five chunks, each row its own answer: " + many);
			Check(connections() == baseline, "after the scalar calls");
		});

		Scenario("a principal cannot write the call itself; calls do not nest", [&] {
			auto direct = under("SELECT * FROM acl_user_call('SELECT 1 AS x')");
			Check(Has(direct, "ERROR"), "a principal's own acl_user_call refused: " + direct);
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.outer_f(path VARCHAR) RETURNS TABLE (id BIGINT) AS "
			            "SELECT * FROM acl_user_call('SELECT * FROM c.files($1)', acl_arg(1))");
			auto nested = under("SELECT count(*) FROM c.outer_f('" + server.Url() + "')");
			Check(Has(nested, "do not nest"), "a call reading an object defined with a call is refused: " + nested);
			Check(connections() == baseline, "after a nested call refused");
		});

		Scenario("part 2: a grant AS USER routes the principal's own reads into the call", [&] {
			Exec(setup, "ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE analyst AS USER");
			Exec(setup, "ACL ADMIN GRANT FUNCTION upper SCALAR TO ROLE analyst AS USER");
			Check(under("SELECT sum(id) FROM read_parquet('" + server.Url() + "')") == sum,
			      "read_parquet under AS USER reads with the user's token");
			Check(under("SELECT sum(id) FROM '" + server.Url() + "'") == sum,
			      "a file named in FROM is the reader it stands for, routed too");
			auto local = under("SELECT count(*) FROM read_parquet('" + file + "')");
			Check(Has(local, "remote files only"), "a path on the node is refused in the user's context: " + local);
			Check(under(via_call) == sum, "an administrator's call reading read_parquet inside: not routed again");
			auto scalar = under("SELECT upper('a') || upper('b')");
			Check(scalar == "AB", "a scalar granted AS USER runs as its call: " + scalar);
			Check(connections() == baseline, "after the routed calls");
			Exec(setup, "ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE analyst");
			Exec(setup, "ACL ADMIN REVOKE FUNCTION upper SCALAR FROM ROLE analyst");
			auto plain = under("SELECT sum(id) FROM read_parquet('" + server.Url() + "')");
			Check(Has(plain, "401"), "granted plainly again: the node's secrets, the server's 401: " + plain);
		});

		Scenario("a session that ends interrupts its running call", [&] {
			// a long call: three billion rows hashed inside the call, nothing matching
			std::string text = "SELECT range AS id FROM range(300000000) WHERE md5(CAST(range AS VARCHAR)) = 'x'";
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.long_f() RETURNS TABLE (id BIGINT) AS SELECT * FROM "
			            "acl_user_call('" +
			                StringUtil::Replace(text, "'", "''") + "')");
			std::string killed;
			std::thread kill([&] {
				std::this_thread::sleep_for(std::chrono::milliseconds(400));
				Connection admin(db);
				killed = One(admin, "SELECT acl_session_kill(json_extract_string(acl_sessions(), '$[0].id'))");
			});
			auto started = std::chrono::steady_clock::now();
			auto answer = under("SELECT count(*) FROM c.long_f()");
			auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started)
			              .count();
			kill.join();
			Check(Has(answer, "ERROR") && !Has(answer, "Binder Error") && ms < 5000,
			      "the call ended with the session: " + std::to_string(ms) + " ms, " + answer.substr(0, 160) +
			          " (killed: " + killed + ")");
			Check(connections() == baseline, "after the session ended");
		});

		Scenario("a gateway's per-statement prefix carries no session: refused", [&] {
			auto answer = One(con, "ACL ROLE \"analyst\" " + via_call);
			Check(Has(answer, "needs a session"), "refused: " + answer);
		});
	});
}
