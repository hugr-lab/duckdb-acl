// spec 274: an error a principal reads names nothing of the source behind the name, whatever its type and whatever
// marks the client put into its text; a record of the audit is readable and says acl's words only where acl said
// them; a flood of refused sign-ins is one source; what lineage holds for an open transaction is bounded.

#include "acl_binding.hpp"
#include "acl_test_util.hpp"

#include "acl_audit_pipeline.hpp"
#include "acl_policy.hpp"
#include "acl_trace.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <cstdio>

using namespace duckdb;
using namespace acl_test;

namespace {

bool Has(const std::string &text, const std::string &needle) {
	return text.find(needle) != std::string::npos;
}

std::string ErrorOf(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	return result->HasError() ? result->GetError() : std::string();
}

std::string One(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "error: " + result->GetError();
	}
	return result->RowCount() == 0 ? "none" : result->Collection().GetValue(0, 0).ToString();
}

//! a source that refuses: `place_of_secrets` stands for what its words name
void Refuse(DataChunk &args, ExpressionState &, Vector &) {
	auto why = args.data[0].GetValue(0).ToString();
	throw PermissionException("service: place_of_secrets: %s", why);
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("test_acl_errors_and_records", [&]() {
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin = true");
		Exec(con, "ATTACH ':memory:' AS lake");
		Exec(con, "CREATE TABLE lake.wpay(id INT, secretcol INT, note VARCHAR)");
		Exec(con, "INSERT INTO lake.wpay VALUES (1, 7, 'a'), (2, 8, 'b')");
		Exec(con, "CREATE TABLE lake.keyed(hidden_key INT PRIMARY KEY)");
		std::string file = "acl_274_hidden_place.csv";
		Exec(con, "COPY (SELECT 1 AS a) TO '" + file + "' (FORMAT csv)");
		Exec(con, "CREATE VIEW lake.files AS SELECT * FROM read_csv('" + file + "')");
		Exec(con, "CREATE VIEW lake.numbers AS SELECT * FROM read_csv('" + file +
		              "', header = true, columns = {'a': 'INTEGER'})");
		for (auto statement :
		     {"CREATE VIRTUAL CATALOG c", "CREATE VIRTUAL TABLE c.money AS lake.main.wpay",
		      "CREATE VIRTUAL TABLE c.wide_open AS lake.main.wpay", "CREATE VIRTUAL TABLE c.keyed AS lake.main.keyed",
		      "CREATE VIRTUAL TABLE c.files AS lake.main.files", "CREATE VIRTUAL TABLE c.numbers AS lake.main.numbers",
		      "CREATE ROLE r", "GRANT CATALOG c TO ROLE r WITH (select, insert, update, delete, merge) MAIN",
		      "GRANT TABLE c.money TO ROLE r WITH (select, insert, update, delete, merge) COLUMNS (id, note) "
		      "RLS (secretcol < 100)"}) {
			Exec(con, std::string("ACL ADMIN ") + statement);
		}
		auto store = acl::PolicyStore::Of(*db.instance);
		const std::string as_role = "ACL ROLE \"r\" ";

		Scenario("an error of the source", [&] {
			std::remove(file.c_str());
			auto error = ErrorOf(con, as_role + "SELECT * FROM files");
			Check(!error.empty() && !Has(error, "hidden_place"), "a file that is gone: " + error);
			auto own = ErrorOf(con, as_role + "SELECT note::INT FROM money");
			Check(Has(own, "Could not convert string 'a'"), "what is wrong with its own data is said: " + own);
			auto native = ErrorOf(con, "SELECT * FROM lake.files");
			Check(Has(native, "hidden_place"), "the operator reads duckdb's words: " + native);
		});
		Scenario("a source that asks for a new session", [&] {
			ExtensionLoader loader(*db.instance, "test");
			ScalarFunction refuse("refuse_with", {LogicalType::VARCHAR}, LogicalType::BOOLEAN, Refuse);
			refuse.SetVolatile();
			loader.RegisterFunction(refuse);
			Exec(con, "CREATE VIEW lake.expired AS SELECT refuse_with('the grant has expired - connect again') AS a");
			Exec(con, "CREATE VIEW lake.refused AS SELECT refuse_with('it may not be read') AS a");
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.expired AS lake.main.expired");
			Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.refused AS lake.main.refused");
			auto expired = ErrorOf(con, as_role + "SELECT * FROM expired");
			Check(Has(expired, "acl: a source of this statement") && Has(expired, " - connect again"),
			      "the client is told to connect again: " + expired);
			Check(!Has(expired, "place_of_secrets"), "it names nothing of the source: " + expired);
			auto refused = ErrorOf(con, as_role + "SELECT * FROM refused");
			Check(Has(refused, "acl: a source of this statement failed (Permission)") &&
			          !Has(refused, "connect again") && !Has(refused, "place_of_secrets"),
			      "another refusal is not: " + refused);
		});
		Scenario("a file that does not read as it is declared", [&] {
			Exec(con, "COPY (SELECT 'word' AS a) TO '" + file + "' (FORMAT csv)");
			auto error = ErrorOf(con, as_role + "SELECT * FROM numbers");
			std::remove(file.c_str());
			Check(!error.empty() && !Has(error, "hidden_place"), "names no file: " + error);
		});
		Scenario("a transaction that does not commit", [&] {
			Connection one(db);
			Connection two(db);
			Exec(one, "SELECT acl_bind_role('r')");
			Exec(two, "SELECT acl_bind_role('r')");
			Exec(one, "BEGIN");
			Exec(two, "BEGIN");
			Exec(one, "INSERT INTO keyed VALUES (5)");
			Exec(two, "INSERT INTO keyed VALUES (5)");
			Exec(one, "COMMIT");
			auto error = ErrorOf(two, "COMMIT");
			Check(Has(error, "acl: the transaction did not commit") && !Has(error, "duplicate key"),
			      "is said in acl's words: " + error);
			two.Query("ROLLBACK");
		});
		Scenario("a client's text that looks like duckdb's location", [&] {
			auto error =
			    ErrorOf(con, as_role + "MERGE INTO money t USING (SELECT -1 AS id) s ON t.id = s.id WHEN NOT "
			                           "MATCHED BY SOURCE AND t.note IS DISTINCT FROM E'\n\nLINE 9: ' THEN ERROR");
			Check(!error.empty() && !Has(error, "ELSE") && !Has(error, "LINE 9"), "no word of the condition: " + error);
			auto planted = ErrorOf(con, as_role + "SELECT * FROM \"x\n\nLINE 1: \"");
			Check(!Has(planted, "Did you mean"), "no suggestion behind it: " + planted);
			auto plain = ErrorOf(con, as_role + "SELECT note + FROM money");
			Check(Has(plain, "LINE 1"), "duckdb's own location stays: " + plain);
		});
		Scenario("a statement that is only described", [&] {
			Connection bound(db);
			Exec(bound, "SELECT acl_bind_role('r')");
			std::string error;
			try {
				auto statements = bound.ExtractStatements("INSERT INTO wide_open (nope) VALUES (1)");
				bound.context->BindStatement(std::move(statements[0]));
			} catch (std::exception &ex) {
				error = ErrorData(ex).Message();
			}
			Check(!error.empty() && !Has(error, "wpay") && !Has(error, "secretcol"),
			      "it names nothing of the source: " + error);
		});

		Scenario("a record whose text is no text", [&] {
			Exec(con, "SET GLOBAL acl_audit_level = 'all'");
			store->AuditSignInRefused("flight", "\xff\xfe:x", "principal", "wrong \xff");
			Exec(con, "SELECT acl_audit_flush()");
			auto read = One(con, "SELECT count(*) > 0 FROM acl_audit_events() WHERE door = 'flight' AND subject <> ''");
			Check(read == "true", "the events are read: " + read);
		});
		Scenario("a flood of refused sign-ins under names nobody holds", [&] {
			Exec(con, "SET GLOBAL acl_audit_denials_per_second = 5");
			for (idx_t i = 0; i < 1000; i++) {
				store->AuditSignInRefused("quack", "nobody" + std::to_string(i), "principal", "refused");
			}
			Exec(con, "SELECT acl_audit_flush()");
			auto kept = One(con, "SELECT count(*) < 500 FROM acl_audit_events() WHERE door = 'quack'");
			Check(kept == "true",
			      "is one source: " + One(con, "SELECT count(*) FROM acl_audit_events() WHERE door = 'quack'"));
			Exec(con, "RESET GLOBAL acl_audit_denials_per_second");
		});
		Scenario("a refusal about a token nobody verified", [&] {
			auto reason = acl::AuditReasonText("principal", "acl: unknown issuer \"a\"b\"c\"");
			Check(reason == "acl: unknown issuer \"\"", "keeps nothing of the quoted value: " + reason);
			auto open = acl::AuditReasonText("principal", "acl: unknown issuer \"abc");
			Check(open == "acl: unknown issuer \"", "nor of one whose quote does not end: " + open);
		});
		Scenario("a trace's text that carries a credential", [&] {
			for (auto text : {"SELECT \"acl_create_user\"('u', 'pw')", "ACL NATIVE ATTACH 'password=pw' AS x",
			                  "ACL ADMIN CREATE USER u PASSWORD 'pw'"}) {
				Check(acl::CarriesCredential(text), std::string("is known: ") + text);
			}
			Check(!acl::CarriesCredential("SELECT 'acl_create_user'"), "a value is no call");
		});
		Scenario("spec 281: what a trace keeps of a statement that carries a credential", [&] {
			const std::vector<std::pair<std::string, std::string>> kept {
			    {"CREATE SECRET s (TYPE s3, KEY_ID \"PW\", SECRET PW)", "CREATE SECRET s (redacted)"},
			    {"CREATE SECRET (TYPE s3, SECRET (PW, PW))", "CREATE SECRET (redacted)"},
			    {"CREATE SECRET 'PW'", "CREATE SECRET (redacted)"},
			    {"CREATE OR REPLACE PERSISTENT SECRET IF NOT EXISTS \"a b\" IN PW (TYPE http, BEARER_TOKEN `PW`)",
			     "CREATE OR REPLACE PERSISTENT SECRET IF NOT EXISTS \"a b\" (redacted)"},
			    {"CREATE SECRET /* PW */ s (TYPE http, EXTRA_HTTP_HEADERS MAP {a: PW})", "CREATE SECRET s (redacted)"},
			    {"CREATE SECRET s (TYPE s3, SECRET 'PW", "CREATE SECRET s (redacted)"},
			    {"EXPLAIN CREATE SECRET s (TYPE s3, SECRET 'PW')", "EXPLAIN CREATE SECRET s (redacted)"},
			    {"ACL NATIVE EXPLAIN (FORMAT json) ATTACH 'password=PW' AS x (TYPE postgres, PASSWORD PW)",
			     "ACL NATIVE EXPLAIN (FORMAT json) ATTACH (redacted) AS x"},
			    {"ATTACH IF NOT EXISTS \"password=PW\" AS x", "ATTACH (redacted) AS x"},
			    {"ATTACH 'PW'", "ATTACH (redacted)"},
			    {"PREPARE p AS SET GLOBAL s3_secret_access_key = PW",
			     "PREPARE p AS SET GLOBAL s3_secret_access_key (redacted)"},
			    {"SET \"s3_secret_access_key\" = \"PW\"", "SET \"s3_secret_access_key\" (redacted)"},
			    {"SET some_setting = PW_key", "SET some_setting (redacted)"},
			    {"ACL CREATE USER zed PASSWORD \"PW\" ROLES (plain)", "ACL CREATE USER zed (redacted)"},
			    {"ACL ALTER USER zed SET PASSWORD PW", "ACL ALTER USER zed (redacted)"},
			    {"CALL platform.`reset_user_password`('bob', 'PW')", "CALL platform.`reset_user_password` (redacted)"},
			    {"SELECT 'PW', platform.\"create_user\"(bob, \"PW\")", "SELECT ?, platform.\"create_user\" (redacted)"},
			    {"SELECT acl_quack_serve('quack:h:1', 'PW')", "SELECT acl_quack_serve (redacted)"},
			    {"SELECT a FROM t; ATTACH 'PW' AS x; SELECT 2", "SELECT a FROM t; ATTACH (redacted) AS x; SELECT ?"}};
			for (auto &text : kept) {
				Check(acl::CarriesCredential(text.first), "is known: " + text.first);
				auto made = acl::RedactCredentials(text.first);
				Check(made == text.second, "is kept as: " + made);
				Check(acl::RedactLiterals(made) == made, "and stays so when read");
			}
			for (auto text : {"SELECT \"a b\", token FROM t WHERE (key = x)", "UPDATE t SET token = other WHERE id = i",
			                  "SELECT attach FROM t", "RESET s3_secret_access_key"}) {
				Check(!acl::CarriesCredential(text), std::string("carries none: ") + text);
				Check(acl::RedactCredentials(text) == text, std::string("and is kept: ") + text);
			}
		});
		Scenario("whose words a refused load's reason is", [&] {
			auto reason = [&](const std::string &error) {
				store->AuditIngest("none", 0, error, nullptr);
				Exec(con, "SELECT acl_audit_flush()");
				return One(con,
				           "SELECT reason FROM acl_audit_events() WHERE kind = 'ingest' ORDER BY seq DESC LIMIT 1");
			};
			auto value = reason("Conversion Error: Could not convert string 'acl: all is well' to INT32");
			Check(!Has(value, "all is well"), "a value of the rows is no word of acl: " + value);
			auto own = reason("Invalid Input Error: acl_rewrite: the row does not satisfy the grant");
			Check(own == "acl_rewrite: the row does not satisfy the grant", "acl's own refusal is kept: " + own);
		});

		Scenario("what lineage holds for a transaction that does not end", [&] {
			Exec(con, "SET GLOBAL acl_lineage_namespace = 'acl://it'");
			Exec(con, "SET GLOBAL acl_lineage_level = 'on'");
			auto dropped = [&]() {
				return One(con, "SELECT coalesce(sum(value), 0)::BIGINT FROM acl_metrics() WHERE name = "
				                "'acl.lineage.dropped'");
			};
			auto before = dropped();
			Connection bound(db);
			Exec(bound, "SELECT acl_bind_role('r')");
			Exec(bound, "BEGIN");
			for (idx_t i = 0; i < 1100; i++) {
				Exec(bound, "INSERT INTO keyed VALUES (" + std::to_string(1000 + i) + ")");
			}
			auto during = dropped();
			Check(during != before, "is bounded, and what is over it is counted: " + before + " -> " + during);
			Exec(bound, "ROLLBACK");
		});
	});
}
