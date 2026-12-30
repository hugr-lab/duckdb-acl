// Spec 207: a call in the user's context.
//
// A virtual table function an administrator defines with acl_user_call runs its text on a connection of acl's, bound
// to the reader's session and marked the user's context. A fake secrets storage stands for tresor acting for sessions:
// it answers a lookup with the user's token only where the connection is marked the user's context. An httplib server
// serves one file to that token only. So the file is read through the call, and refused to the same principal reading
// it directly on the session's own connection. Spec 212: what the call's connection carries from the session's, and a
// user context script run there before the call. Spec 228: a bucket a user may list and not read - every file opened by
// a mask is asked of the server, whatever the listing said of it and whatever another reader left in the node's caches.
#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "acl_binding.hpp"
#include "acl_connection.hpp"
#include "acl_user_call.hpp"

#include "duckdb.hpp"
#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/main/connection_manager.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/main/secret/secret_storage.hpp"

#include "httplib.hpp"

#include <algorithm>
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

//! Serves `/x.parquet` to "Authorization: Bearer good" only, and the bucket `lake` as S3 does: the key READER lists and
//! reads `d/a.parquet` and `d/f.parquet`, LISTER lists both and reads the first only
struct GuardedFileServer {
	duckdb_httplib::Server server;
	std::thread thread;
	int port = 0;
	std::string body;
	std::atomic<int> refused {0};
	std::mutex lake_lock;
	std::vector<std::string> lake; // "<key> LIST|HEAD|GET" of every request for the listing or `d/f.parquet`

	std::vector<std::string> TakeLake() {
		std::lock_guard<std::mutex> guard(lake_lock);
		return std::move(lake);
	}
	void ServeLake(const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
		auto authorization = req.get_header_value("Authorization");
		bool reader = authorization.find("Credential=READER/") != std::string::npos;
		bool lister = authorization.find("Credential=LISTER/") != std::string::npos;
		bool listing = req.has_param("list-type");
		bool open_to_both = req.path.find("a.parquet") != std::string::npos;
		if (!open_to_both) {
			std::lock_guard<std::mutex> guard(lake_lock);
			lake.push_back(std::string(reader   ? "READER"
			                           : lister ? "LISTER"
			                                    : "nobody") +
			               " " + (listing ? "LIST" : req.method));
		}
		if (!reader && !(lister && (listing || open_to_both))) {
			res.status = 403;
			return;
		}
		if (listing) {
			std::string files;
			for (auto name : {"a", "f"}) {
				files += "<Contents><Key>d/" + std::string(name) +
				         ".parquet</Key><LastModified>2026-12-09T10:00:00.000Z</LastModified><ETag>&quot;v1&quot;"
				         "</ETag><Size>" +
				         std::to_string(body.size()) + "</Size></Contents>";
			}
			res.set_content(
			    "<?xml version=\"1.0\"?><ListBucketResult><Name>lake</Name><IsTruncated>false</IsTruncated>" + files +
			        "</ListBucketResult>",
			    "application/xml");
			return;
		}
		res.set_header("ETag", "\"v1\"");
		res.set_header("Last-Modified", "Wed, 09 Dec 2026 10:00:00 GMT");
		res.set_content(body, "application/octet-stream");
	}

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
		server.Get(R"(/lake(/.*)?)",
		           [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) { ServeLake(req, res); });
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
				seen += (user ? "user:" : "session:") + view.session_id + " cid:" + view.correlation_id;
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

//! spec 270: the type `test_shape` answers with, decided where it is bound - as the columns of a file are
std::atomic<bool> wide_shape {false};

unique_ptr<FunctionData> ShapeBind(BindScalarFunctionInput &input) {
	input.GetBoundFunction().SetReturnType(LogicalType::DECIMAL(wide_shape ? 38 : 4, 1));
	return nullptr;
}

void Shape(DataChunk &args, ExpressionState &, Vector &result) {
	for (idx_t i = 0; i < args.size(); i++) {
		result.SetValue(i, Value::DOUBLE(1.5).DefaultCastAs(result.GetType()));
	}
}

std::atomic<bool> call_begun {false};

void CallBegun(DataChunk &args, ExpressionState &, Vector &result) {
	call_begun = true;
	result.Reference(args.data[0]);
}

//! spec 270: the environment of a node names credentials, which httpfs takes as it loads: a call's connection has them
//! empty. A path whose extension the connection was made without (azure: not in this build) is refused before it is
//! opened
void CredentialsOfTheNode() {
	setenv("AWS_ACCESS_KEY_ID", "node-key", 1);
	setenv("AWS_SECRET_ACCESS_KEY", "node-secret", 1);
	DuckDB db(nullptr);
	Connection setup(db);
	for (auto sql : {"LOAD core_functions", "ATTACH ':memory:' AS store", "SELECT acl_use_db('store','acl',true)",
	                 "SET GLOBAL acl_allow_anonymous_admin=true", "ACL ADMIN CREATE VIRTUAL CATALOG c",
	                 "ACL ADMIN CREATE ROLE analyst", "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN",
	                 "SELECT acl_grant_function_category('analyst', 'environment')",
	                 "SET GLOBAL autoinstall_known_extensions = false",
	                 "ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE analyst AS USER",
	                 "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.key_f() RETURNS TABLE (s VARCHAR) AS SELECT * FROM "
	                 "acl_user_call('SELECT current_setting(''s3_access_key_id'') AS s')",
	                 "SET GLOBAL acl_jwks_locations = 'test/idp/'",
	                 "SELECT acl_define_issuer('test/idp/s', '{\"url\": \"test/idp/s\", \"client\": {\"audiences\": "
	                 "[\"api://acl-test\"], \"roles_from\": [\"roles\"]}}')"}) {
		Exec(setup, sql);
	}
	Connection con(db);
	auto handle = One(con, "SELECT acl_session_open('" + std::string(TOKEN) + "')");
	auto seen = One(con, One(con, "SELECT acl_session_sql('" + handle + "', 'SELECT s FROM c.key_f()')"));
	Check(seen.empty(), "the call sees no key of the node's: " + seen);
	auto node = One(setup, "SELECT current_setting('s3_access_key_id')");
	Check(node == "node-key", "...which the node has: " + node);
	auto late = One(
	    con, One(con, "SELECT acl_session_sql('" + handle + "', 'SELECT * FROM read_text(''azure://box/x.txt'')')"));
	Check(Has(late, "the extension azure") && Has(late, "is not loaded on this node"),
	      "a path of an extension that is not there: " + late);
	unsetenv("AWS_ACCESS_KEY_ID");
	unsetenv("AWS_SECRET_ACCESS_KEY");
}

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
		Scenario("spec 270: the credentials an extension takes from the node are held off", CredentialsOfTheNode);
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
			    auto text = One(con, "SELECT acl_session_sql('" + handle + "', 'SELECT * FROM read_parquet(''" +
			                             server.Url() + "'')')");
			    auto extra = con.Query(text)->GetErrorObject().ExtraInfo();
			    Check(extra.size() == 1 && extra.count("status_code"),
			          "and of the server's answer nothing else, neither its body nor its headers");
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

		Scenario("spec 270: AS USER opens no file of the node, however it is named", [&] {
			const std::string text = std::string(directory) + "/note.txt";
			Exec(setup, "COPY (SELECT 'of the node') TO '" + text + "' (FORMAT csv, HEADER false)");
			// each form reads the file under a plain grant: what refuses it below is the grant's AS USER
			const std::vector<std::string> forms {
			    "SELECT content FROM read_text('" + text + "')",
			    "SELECT content FROM read_text(['" + text + "'])",
			    "SELECT content FROM read_text(CAST('" + text + "' AS ENUM('" + text + "')))",
			    "SELECT content FROM read_text([{'filename': '" + text + "'}])",
			    "SELECT content FROM read_text([{'FILENAME': '" + text + "'}])",
			    "SELECT content FROM read_text([{'FileName': '" + text + "', 'x': 1}])",
			    "SELECT content FROM c.text_f('" + text + "')",
			    "SELECT content FROM c.text_joined('" + text.substr(1) + "')",
			    "SELECT content FROM c.text_mask('" + std::string(directory) + "/no*')",
			};
			Exec(setup,
			     "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.text_f(path VARCHAR) RETURNS TABLE (content VARCHAR) "
			     "AS SELECT * FROM acl_user_call('SELECT content FROM read_text($1)', acl_arg(1))");
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.text_joined(path VARCHAR) RETURNS TABLE (content "
			            "VARCHAR) AS SELECT * FROM acl_user_call('SELECT content FROM read_text(''/'' || $1)', "
			            "acl_arg(1))");
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.text_mask(path VARCHAR) RETURNS TABLE (content "
			            "VARCHAR) AS SELECT * FROM acl_user_call('SELECT content FROM read_text($1)', acl_arg(1))");
			for (auto &form : forms) {
				auto plain = under(form);
				Check(Has(plain, "of the node"), "a plain grant reads it: " + form + ": " + plain);
			}
			Exec(setup, "ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE analyst AS USER");
			for (auto &form : forms) {
				auto refused = under(form);
				Check(Has(refused, "remote files only"), "AS USER refuses it: " + form + ": " + refused);
			}
			Check(under(via_call) == sum, "a remote file is read as before");
			auto cached = under("SELECT count(*) FROM read_parquet([{'FILENAME': '" + server.Url() +
			                    "', 'VALIDATE_EXTERNAL_FILE_CACHE': false}])");
			Check(Has(cached, "its own metadata"), "a file's own metadata in capitals is refused too: " + cached);
			Exec(setup, "ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE analyst");
			Check(connections() == baseline, "after the refused reads");
		});

		Scenario("spec 270: a result of other types than the statement was planned with is refused", [&] {
			ScalarFunction shape("test_shape", {LogicalType::VARCHAR}, LogicalType::ANY, Shape, ShapeBind);
			shape.SetVolatile();
			ExtensionLoader(*db.instance, "test").RegisterFunction(shape);
			Exec(setup, "ACL ADMIN GRANT FUNCTION test_shape SCALAR TO ROLE analyst");
			Exec(setup,
			     "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.shape_f() RETURNS TABLE (d DECIMAL(4,1)) AS SELECT * "
			     "FROM acl_user_call('SELECT test_shape(''x'') AS d FROM range(3)')");
			Exec(setup, "ACL ADMIN CREATE VIRTUAL SCALAR c.shape_s(x VARCHAR) RETURNS DECIMAL AS "
			            "acl_user_call_scalar('SELECT test_shape($1)', acl_arg(1))");
			for (std::string query : {"SELECT d FROM c.shape_f()", "SELECT c.shape_s('x') AS d"}) {
				wide_shape = false;
				auto prepared = con.Prepare(One(con, "SELECT acl_session_sql('" + handle + "', '" +
				                                         StringUtil::Replace(query, "'", "''") + "')"));
				Check(!prepared->HasError(), "planned: " + (prepared->HasError() ? prepared->GetError() : query));
				if (prepared->HasError()) {
					continue;
				}
				auto same = prepared->Execute();
				Check(!same->HasError() && same->Collection().GetValue(0, 0).ToString() == "1.5",
				      "the same types: " + (same->HasError() ? same->GetError() : query));
				same.reset();
				wide_shape = true;
				auto other = prepared->Execute();
				Check(other->HasError() && Has(other->GetError(), "changed its columns' types"),
				      "another type is refused: " +
				          (other->HasError() ? other->GetError() : other->Collection().GetValue(0, 0).ToString()));
			}
			wide_shape = false;
			Check(connections() == baseline, "after the refused results");
		});

		Scenario("spec 270: the calls open at once are bounded", [&] {
			acl::UserCallRegistry calls;
			std::vector<idx_t> held;
			while (auto id = calls.Add("s", "one", 16)) {
				held.push_back(id);
			}
			Check(held.size() == 12, "one principal alone holds three quarters: " + std::to_string(held.size()));
			Check(calls.Add("t", "two", 16) != 0, "...and another still gets one");
			calls.Remove(held.back());
			calls.Remove(held.front());
			Check(calls.Add("s", "one", 16) != 0, "one that ended makes room");
			Check(calls.Add("s", "one", 0) != 0, "0 is no bound");

			const std::string two = "SELECT count(*) FROM (SELECT * FROM c.files('" + server.Url() +
			                        "') UNION ALL SELECT * FROM c.files('" + server.Url() + "'))";
			Check(under(two) == "200000", "two calls in one statement: " + under(two));
			Exec(setup, "SET GLOBAL acl_max_user_calls = 1");
			Check(under(via_call) == sum, "one call at a time still runs");
			auto refused = under(two);
			Check(Has(refused, "acl_max_user_calls"), "two at once are refused, not waited for: " + refused);
			Check(under(via_call) == sum, "...and what the refused statement held is given back");
			Exec(setup, "RESET GLOBAL acl_max_user_calls");
			Check(connections() == baseline, "after the refused statement");
		});

		Scenario("spec 212 A: the call's connection carries the session's state - a fixed list", [&] {
			Exec(setup, "SELECT acl_grant_function_category('analyst', 'environment')");
			Exec(setup,
			     "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.state_f() RETURNS TABLE (s VARCHAR) AS SELECT * FROM "
			     "acl_user_call('SELECT concat_ws(''|'', current_setting(''operator_memory_limit''), "
			     "getvariable(''acl_t''), current_setting(''TimeZone''), current_setting(''acl_correlation_id''), "
			     "coalesce(current_setting(''s3_region''), ''unset''), "
			     "current_setting(''enable_http_metadata_cache'')) AS s')");
			std::string region;
			{
				Connection fresh(db); // what a connection of the node reads: never the session's value
				region = One(fresh, "SELECT coalesce(current_setting('s3_region'), 'unset')");
			}
			Exec(con, "SET operator_memory_limit = '123MB'");
			Exec(con, "SET VARIABLE acl_t = 'v1'");
			Exec(con, "SET TimeZone = 'Asia/Tokyo'");
			Exec(con, "SET acl_correlation_id = 'corr-212'");
			Exec(con, "SET s3_region = 'zz-session'"); // a local setting off the list: never carried
			auto budget = One(con, "SELECT current_setting('operator_memory_limit')");
			auto seen = under("SELECT s FROM c.state_f()");
			Check(seen == budget + "|v1|Asia/Tokyo|corr-212|" + region + "|false",
			      "the budget, a variable, TimeZone and the correlation id reach the call; s3_region (off the list) "
			      "does not, and the metadata cache stays off: " +
			          seen + " (budget " + budget + ", node region " + region + ")");
			Check(connections() == baseline, "after the carried call");
			// the lineage context is carried: the call's statement is the lineage run of what the call reads, under the
			// client's job
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.lin_f() RETURNS TABLE (j VARCHAR) AS SELECT * FROM "
			            "acl_user_call('SELECT coalesce(current_setting(''acl_lineage_job''), '''') AS j')");
			Exec(con, "SET acl_lineage_job = 'job-212'");
			auto job = under("SELECT '[' || j || ']' FROM c.lin_f()");
			Check(job == "[job-212]", "acl_lineage_job reaches the call: " + job);
			Exec(con, "RESET acl_lineage_job");
			// ...nor does the session's declared parent reach it: the client's statement is the one lineage run
			Exec(setup, "SET GLOBAL acl_lineage_namespace = 'acl://test'");
			Exec(setup, "SET GLOBAL acl_lineage_level = 'on'");
			auto runs = [&]() {
				Exec(setup, "SELECT acl_lineage_flush()");
				return std::stoi(
				    One(setup, "SELECT count(*) FROM acl_lineage_events() WHERE event_type = 'RUN_COMPLETE'"));
			};
			auto set_parent =
			    under("SET acl_lineage_parent = 'airflow/daily_load/01929e3a-0000-7000-8000-000000000001'");
			Exec(setup, "CREATE TABLE memory.main.lt AS SELECT 1 AS id");
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE c.lt AS memory.main.lt");
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.lt_f() RETURNS TABLE (id INTEGER) AS SELECT * FROM "
			            "acl_user_call('SELECT id FROM c.lt')");
			auto direct_before = runs();
			auto direct = under("SELECT count(*) FROM c.lt");
			auto direct_runs = runs() - direct_before;
			auto before_runs = runs();
			auto read = under("SELECT count(*) FROM c.lt_f()");
			auto delta = runs() - before_runs;
			Check(read == "1" && delta == direct_runs,
			      "a read through a call names what the call reads in as many lineage runs as the same read made "
			      "directly (the client's statement reads a table function, which no run names): " +
			          std::to_string(delta) + " for " + std::to_string(direct_runs) + " (" + read + ", " + direct +
			          ", " + set_parent + ")");
			under("RESET acl_lineage_parent");
			Exec(setup, "SET GLOBAL acl_lineage_level = 'off'");
		});

		Scenario(
		    "spec 212 B: a user context script - after the carried state, before the call, in the user's "
		    "context",
		    [&] {
			    Exec(setup, "CREATE TABLE call_runs(i INTEGER)");
			    Exec(setup, "ACL ADMIN ALTER ROLE analyst SET USER CONTEXT SCRIPT 'SET operator_memory_limit = "
			                "''55MB''; SET VARIABLE acl_t = ''from-script''; SET SESSION enable_http_metadata_cache "
			                "= true; INSERT INTO memory.main.call_runs VALUES (1)'");
			    Exec(con, "SET operator_memory_limit = '55MB'");
			    auto budget = One(con, "SELECT current_setting('operator_memory_limit')");
			    Exec(con, "SET operator_memory_limit = '123MB'");
			    auto seen = under("SELECT s FROM c.state_f()");
			    Check(Has(seen, budget + "|from-script|") && Has(seen, "|false"),
			          "the script's budget and variable win over the carried ones; the cache it turned on is "
			          "held off again: " +
			              seen);
			    auto runs = One(setup, "SELECT count(*) FROM call_runs");
			    Check(std::stoi(runs) >= 2, "a table call runs it at bind and at execution: " + runs);
			    Exec(setup, "DELETE FROM call_runs");
			    auto scalar = under("SELECT string_agg(c.up(v), ',' ORDER BY i) FROM (VALUES (1, 'a'), (2, 'b')) "
			                        "t(i, v)");
			    Check(scalar == "A!,B!", "a scalar call under the script: " + scalar);
			    runs = One(setup, "SELECT count(*) FROM call_runs");
			    Check(std::stoi(runs) >= 2, "a scalar call runs it at bind and on its worker: " + runs);
			    Check(connections() == baseline, "after the scripted calls");

			    // the script's statements see the session as the user's: the fake storage answers there only
			    Exec(setup, "ACL ADMIN ALTER ROLE analyst SET USER CONTEXT SCRIPT 'SELECT count(*) FROM "
			                "read_parquet(''" +
			                    server.Url() + "'')'");
			    TakeLookups();
			    seen = under("SELECT s FROM c.state_f()");
			    bool user = false;
			    bool linked = false;
			    for (auto &lookup : TakeLookups()) {
				    user = user || Has(lookup, "user:");
				    linked = linked || (Has(lookup, "user:") && Has(lookup, "cid:corr-212"));
			    }
			    Check(!Has(seen, "ERROR") && user,
			          "a script reading with the user's secret runs (a call that reads no file): " + seen);
			    Check(linked, "...its lookups carry the client statement's correlation id");

			    Exec(setup, "SET GLOBAL acl_audit_level = 'all'");
			    Exec(setup, "ACL ADMIN ALTER ROLE analyst SET USER CONTEXT SCRIPT 'SELECT error(''boom-212'')'");
			    auto metric = [&](const std::string &name) {
				    return One(setup, "SELECT coalesce(sum(value), 0) FROM acl_metrics() WHERE name = '" + name + "'");
			    };
			    auto closed = metric("acl.sessions.closed");
			    auto refused = metric("acl.sessions.refused");
			    auto failed = under("SELECT s FROM c.state_f()");
			    Check(Has(failed, "the call's script failed (Invalid Input)") && !Has(failed, "boom-212"),
			          "FAIL CALL fails the statement with the class only: " + failed);
			    Check(metric("acl.user_calls.refused") != "0" && metric("acl.user_calls.scripts_ran") != "0",
			          "a call's scripts are counted as a call's: refused " + metric("acl.user_calls.refused") +
			              ", ran " + metric("acl.user_calls.scripts_ran"));
			    Check(metric("acl.sessions.closed") == closed && metric("acl.sessions.refused") == refused,
			          "...never as a session closed or refused");
			    Check(connections() == baseline, "after a call whose script failed");
			    Exec(setup, "SELECT acl_audit_flush()");
			    auto event = One(setup, "SELECT reason_code || ' ' || reason FROM acl_audit_events() WHERE kind = "
			                            "'session' AND detail = 'call_refused' ORDER BY seq DESC LIMIT 1");
			    Check(Has(event, "call_script") && Has(event, "the user context script of role \"analyst\"") &&
			              !Has(event, "boom-212"),
			          "the audit names the script's owner, never its text nor its message: " + event);

			    Exec(setup, "ACL ADMIN ALTER ROLE analyst SET USER CONTEXT SCRIPT 'SELECT error(''boom-212'')' ON "
			                "ERROR CONTINUE");
			    seen = under("SELECT s FROM c.state_f()");
			    Check(!Has(seen, "ERROR"), "CONTINUE: the call runs: " + seen);
			    Exec(setup, "SELECT acl_audit_flush()");
			    event = One(setup, "SELECT count(*) FROM acl_audit_events() WHERE kind = 'session' AND detail = "
			                       "'call_script_failed'");
			    Check(event != "0", "...and the failure is audited: " + event);
			    Exec(setup, "ACL ADMIN ALTER ROLE analyst DROP USER CONTEXT SCRIPT");
			    Exec(setup, "RESET GLOBAL acl_audit_level");
		    });

		Scenario("spec 228: a file opened by a mask is asked of the server with the user's credentials", [&] {
			auto act_with = [&](const std::string &key) {
				Exec(setup, "CREATE OR REPLACE SECRET lake IN users (TYPE s3, KEY_ID '" + key +
				                "', SECRET 'x', REGION 'us-east-1', ENDPOINT '127.0.0.1:" +
				                std::to_string(server.port) + "', URL_STYLE 'path', USE_SSL false)");
			};
			auto count = [&](const std::vector<std::string> &seen, const std::string &what) {
				return std::count(seen.begin(), seen.end(), what);
			};
			const std::string by_mask = "SELECT sum(id) FROM read_parquet('s3://lake/d/*.parquet')";
			const std::string by_path = "SELECT sum(id) FROM read_parquet('s3://lake/d/f.parquet')";
			const std::string rows = "SELECT count(*) FROM read_parquet('s3://lake/d/*.parquet')";
			const std::string bytes = "SELECT sum(octet_length(content)) FROM read_blob('s3://lake/d/*.parquet')";
			const std::string both = "9999900000";
			Exec(setup, "ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE analyst AS USER");
			act_with("LISTER");
			auto cold = under(by_mask);
			Check(Has(cold, "403"), "nothing cached: the user may list and not read: " + cold);
			// a file's columns, and a count an administrator's text makes: duckdb can answer both at the bind
			const std::string shape = "DESCRIBE SELECT * FROM read_parquet('s3://lake/d/f.parquet')";
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.rows_f(path VARCHAR) RETURNS TABLE (n BIGINT) AS "
			            "SELECT * FROM acl_user_call('SELECT count(*) AS n FROM read_parquet($1)', acl_arg(1))");
			const std::string counted = "SELECT n FROM c.rows_f('s3://lake/d/*.parquet')";
			auto refused_lister = [&](const std::string &when) {
				for (auto &query : {by_mask, by_path, rows, bytes, shape, counted}) {
					auto answer = under(query);
					Check(Has(answer, "ERROR") && Has(answer, "403"), when + ": " + query + ": " + answer);
				}
			};

			act_with("READER");
			Check(under(by_mask) == both, "the user who may read both files does");
			Check(!Has(under(bytes), "ERROR"), "...and their bytes");
			server.TakeLake();
			Check(under(by_mask) == both, "...and again");
			auto again = server.TakeLake();
			Check(count(again, "READER HEAD") > 0 && count(again, "READER GET") == 0,
			      "the second read asks the server for the file and takes its bytes from the node's cache: " +
			          std::to_string(count(again, "READER HEAD")) + " HEAD, " +
			          std::to_string(count(again, "READER GET")) + " GET");
			act_with("LISTER");
			refused_lister("the bytes cached by another reader");

			// the node's settings that answer without asking, set for the whole node
			Exec(setup, "SET GLOBAL parquet_metadata_cache = true");
			Exec(setup, "SET GLOBAL validate_external_file_cache = 'NO_VALIDATION'");
			Exec(setup, "SET GLOBAL enable_http_metadata_cache = true");
			// the node's own read fills them: a secret of the node's, for this read only
			Exec(setup, "CREATE SECRET node_lake (TYPE s3, KEY_ID 'READER', SECRET 'x', REGION 'us-east-1', ENDPOINT "
			            "'127.0.0.1:" +
			                std::to_string(server.port) + "', URL_STYLE 'path', USE_SSL false)");
			Check(One(setup, by_mask) == both, "the node reads the files itself");
			server.TakeLake();
			Check(One(setup, by_mask) == both, "...and again");
			auto node = server.TakeLake();
			Check(count(node, "READER HEAD") + count(node, "READER GET") == 0,
			      "the node's own reads are as they were: no request for the file");
			Exec(setup, "DROP SECRET node_lake");
			refused_lister("the node's metadata caches on, its validation off");
			Exec(setup, "RESET GLOBAL parquet_metadata_cache");
			Exec(setup, "RESET GLOBAL validate_external_file_cache");
			Exec(setup, "RESET GLOBAL enable_http_metadata_cache");
			Exec(setup, "DROP SECRET lake");
			Exec(setup, "ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE analyst");
			Check(connections() == baseline, "after the reads of the bucket");
		});

		Scenario("spec 228: the azure settings that carry the node's access are empty in a call", [&] {
			// no azure in this build: its settings, as the extension registers them
			auto &config = DBConfig::GetConfig(*db.instance);
			std::vector<std::string> names {"azure_storage_connection_string", "azure_credential_chain",
			                                "azure_account_name", "azure_http_proxy"};
			std::string text;
			for (auto &name : names) {
				config.AddExtensionOption(Identifier(name), "", LogicalType::VARCHAR, Value());
				Exec(setup, "SET GLOBAL " + name + " = 'node'");
				text += (text.empty() ? "" : ", ") + ("current_setting(''" + name + "'')");
			}
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.azure_f() RETURNS TABLE (s VARCHAR) AS SELECT * "
			            "FROM acl_user_call('SELECT concat_ws(''|'', " +
			                text + ") AS s')");
			auto seen = under("SELECT s FROM c.azure_f()");
			Check(seen == "|||node", "the credentials are empty, the proxy stays: " + seen);
		});

		ExtensionLoader(*db.instance, "test")
		    .RegisterFunction(ScalarFunction("test_begun", {LogicalType::BIGINT}, LogicalType::BIGINT, CallBegun));

		Scenario("spec 270: a user context script's statement needs its session", [&] {
			Connection call(db);
			acl::BindUserCall(*call.context, handle, "flight");
			acl::DoorInternalScope script(*call.context);
			Check(One(call, "SELECT system.main.test_begun(1)") == "1", "the session lives: it runs");
			Exec(setup,
			     "SELECT acl_session_kill(unnest(regexp_extract_all(acl_sessions(), '\"id\":\"([^\"]+)\"', 1)))");
			call_begun = false;
			auto answer = One(call, "SELECT system.main.test_begun(1)");
			Check(Has(answer, "the session ended") && !call_begun, "it ended: refused, nothing ran: " + answer);
			handle = One(con, "SELECT acl_session_open('" + std::string(TOKEN) + "')");
		});

		Scenario("a session that ends interrupts its running call", [&] {
			// a call that says when it has begun, and has far more to do than the kill needs
			call_begun = false;
			std::string text = "SELECT range AS id FROM range(3000000000) WHERE md5(CAST(system.main.test_begun(range) "
			                   "AS VARCHAR)) = 'x'";
			Exec(setup, "ACL ADMIN GRANT FUNCTION test_begun SCALAR TO ROLE analyst AS USER");
			Exec(setup, "ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.long_f() RETURNS TABLE (id BIGINT) AS SELECT * FROM "
			            "acl_user_call('" +
			                StringUtil::Replace(text, "'", "''") + "')");
			std::atomic<bool> over {false};
			std::string killed;
			std::thread kill([&] {
				Eventually([&] { return call_begun || over; });
				Connection admin(db);
				killed = One(admin, "SELECT acl_session_kill(json_extract_string(acl_sessions(), '$[0].id'))");
			});
			auto answer = under("SELECT count(*) FROM c.long_f()");
			over = true;
			kill.join();
			Check(call_begun && Has(answer, "ERROR") && !Has(answer, "Binder Error"),
			      "the call ended with the session: " + answer.substr(0, 160) + " (killed: " + killed + ")");
			Check(connections() == baseline, "after the session ended");
		});

		Scenario("a gateway's per-statement prefix carries no session: refused", [&] {
			auto answer = One(con, "ACL ROLE \"analyst\" " + via_call);
			Check(Has(answer, "needs a session"), "refused: " + answer);
		});
	});
}
