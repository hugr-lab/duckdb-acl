// spec 222: a client traces its own statements - the executions. A traced session's statement leaves its record when it
// has run (AclProfileState::QueryEnd): the client's text, the outcome and the error it was told, the timings, the rows,
// the parameters it takes (never their values); with `explain` too the plan and the per-object profile in virtual
// names, a scan of what the client did not name as `policy`. A PREPARE is no execution: each of its executions is.
// The refusals, the switch and the readers are test/sql/acl_trace.test's.
#include "acl_test_util.hpp"

#include <string>

using namespace duckdb;
using namespace acl_test;

namespace {

const char *BOB =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0."
    "eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBpOi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6ImJvYiIsInJvbGVzIjpbInRyYW"
    "NlciJdfQ.QjTzKbHmGKlRipaquTF5aiK_eu_teHutPXGd5WAcieCsi3XrVJz9h8JSqsIWwOh680At_4TeLxRSZXo_8eWhnuWJT8-"
    "7WFqaYy4oIZtB7mMQlV3X4kBGavdolngkRhaBVBY1JdQ5LuipW-4kghhySHz76zWmd6rZetIvLikbTGSw93aDZvX3NVl4qlDDDATlTihlftsLk--"
    "NylKOOU6DFxMxCvR6fzMlnlofIxPRsRC-MXMpQAoP3GHR-imt-Yx-wg1-2ZqgkU3aLkeZP-Az34jdec7yu7cUP-ChFsA5S-AJAd0HoowOLI-"
    "G9hufOANAvL_bV2Zqjdwu8VtJLpHG9A";
const char *EVE =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0."
    "eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBpOi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6ImV2ZSIsInJvbGVzIjpbImV4cG"
    "xhaW5lciJdfQ.ZHVFBjjb_J1tBIobufsqYmOLlYFu-Jqah46hDHl5vOQKpPaJtlGQtiWWbqYCQhYnlzuvxF5lJmUZXcGoP_k78m1nJl_"
    "6jCNO2zTzuismeBbmWrxRF71HQHL4keCr6lopvYaB1T2wkTkBYjPMteb_TUAmp3r_ppU9BRiNtH11tELL_M4U1yJ-"
    "TjCUEPCT2lRWytOa9FG1jLXCFTG1JVQHEpc3N-oRlxyDVIM6kRv_2AtZXCJ_TGjZH76ukfSv_bGcJzn0LtE-eTEyIDZ_6UOlihlepbP_"
    "ep43bvjSNwUW1jkuS7fZ_m7DKJtYpU1R2gai5NQCCmK-lmdMuJhW3ZzasA";

std::string One(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "ERROR: " + result->GetError();
	}
	if (result->Collection().Count() == 0) {
		return "(none)";
	}
	auto value = result->Collection().GetValue(0, 0);
	return value.IsNull() ? "NULL" : value.ToString();
}

std::string Handle(Connection &con, const std::string &token) {
	return One(con, "SELECT acl_session_open('" + token + "')");
}

} // namespace

int main(int argc, char *argv[]) {
	return RunMain("spec 222: a traced session's executions", [] {
		DBConfig config;
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD acl");
		Exec(con, "SET GLOBAL acl_jwks_locations = 'test/idp/'");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "ATTACH ':memory:' AS phys");
		Exec(con, "CREATE TABLE phys.main.orders(id INTEGER, tenant VARCHAR, amount INTEGER)");
		Exec(con, "INSERT INTO phys.main.orders SELECT i, CASE WHEN i % 2 = 0 THEN 'acme' ELSE 'globex' END, i * 10 "
		          "FROM range(100) t(i)");
		Exec(con, "CREATE TABLE phys.main.tenants(name VARCHAR)");
		Exec(con, "INSERT INTO phys.main.tenants VALUES ('acme')");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS phys.main.orders");
		Exec(con, "ACL ADMIN CREATE ROLE tracer");
		Exec(con, "ACL ADMIN CREATE ROLE explainer");
		Exec(con, "ACL ADMIN CREATE ROLE watcher");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE tracer WITH (select, trace) MAIN");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE explainer WITH (select, trace, explain) MAIN");
		Exec(con, "ACL ADMIN GRANT TABLE c.orders TO ROLE explainer WITH (select) RLS 'tenant IN (SELECT name FROM "
		          "phys.main.tenants)'");
		Exec(con, "ACL ADMIN GRANT ADMIN observe TO ROLE watcher");
		Exec(con, "ACL ADMIN CREATE ISSUER 'test/idp/s' AUDIENCES ('api://acl-test') ROLE CLAIM 'roles'");

		auto bob = Handle(con, BOB);
		auto eve = Handle(con, EVE);
		if (!Check(bob.size() > 16 && eve.size() > 16, "the sessions open")) {
			return;
		}
		auto as = [](const std::string &handle, const std::string &sql) {
			return "ACL SESSION '" + handle + "' " + sql;
		};
		auto records = [&](const std::string &handle, const std::string &what) {
			return One(con, as(handle, "SELECT " + what + " FROM platform.traces"));
		};

		Scenario("trace alone: what the client sees for itself", [&] {
			Check(One(con, as(bob, "SET SESSION TRACE FOR 5 MINUTES")) == "true", "bob's session is traced");
			auto ran = con.Query(as(bob, "SELECT count(*) AS n FROM c.orders WHERE amount > 10"));
			CheckOk(*ran, "a read runs");
			auto failed = con.Query(as(bob, "SELECT CAST('not a number' AS INTEGER) FROM c.orders"));
			Check(failed->HasError(), "a failure of duckdb's own fails");
			Check(records(bob, "count(*)") == "2",
			      "two records - the reads of them are none: " + records(bob, "count(*)"));
			Check(records(bob, "string_agg(outcome, ',' ORDER BY seq)") == "ok,error", "in order, ok then error");
			Check(records(bob, "text") != "(none)" &&
			          One(con, as(bob, "SELECT text FROM platform.traces WHERE outcome = 'ok'")) ==
			              "SELECT count(*) AS n FROM c.orders WHERE amount > 10",
			      "the text as the client wrote it, never the prefix");
			Check(One(con, as(bob, "SELECT rows_out FROM platform.traces WHERE outcome = 'ok'")) == "1",
			      "the rows the client received");
			Check(One(con, as(bob, "SELECT bool_and(exec_us >= 0 AND decide_us >= 0) FROM platform.traces")) == "true",
			      "the decision's time and the execution's");
			auto error = One(con, as(bob, "SELECT error FROM platform.traces WHERE outcome = 'error'"));
			Check(error.find("Could not convert") != std::string::npos, "the error the client was told: " + error);
			Check(One(con, as(bob, "SELECT bool_or(explained) OR bool_or(plan IS NOT NULL) OR "
			                       "bool_or(rows_scanned IS NOT NULL) FROM platform.traces")) == "false",
			      "no plan, no rows scanned - those are explain's");
		});

		Scenario("a prepared statement: each execution, never the PREPARE", [&] {
			auto prepared = con.Prepare(as(bob, "SELECT count(*) FROM c.orders WHERE amount > $1"));
			if (!CheckOk(*prepared, "it prepares")) {
				return;
			}
			auto first = prepared->Execute(Value::INTEGER(100));
			CheckOk(*first, "first execution");
			auto second = prepared->Execute(Value::INTEGER(500));
			CheckOk(*second, "second execution");
			Check(One(con, as(bob, "SELECT count(*) FROM platform.traces WHERE text LIKE '%$1%'")) == "2",
			      "two executions, two records: " +
			          One(con, as(bob, "SELECT count(*) FROM platform.traces WHERE text LIKE '%$1%'")));
			Check(One(con, as(bob, "SELECT min(params) FROM platform.traces WHERE text LIKE '%$1%'")) == "1",
			      "the parameters it takes - a count, never a value");
		});

		Scenario("explain too: the plan in virtual names", [&] {
			Check(One(con, as(eve, "SET SESSION TRACE")) == "true", "eve's session is traced");
			CheckOk(*con.Query(as(eve, "SELECT sum(amount) FROM c.orders WHERE id < 50")), "a read runs");
			Check(records(eve, "explained") == "true", "explained");
			auto plan = records(eve, "plan");
			auto profile = records(eve, "objects_profile");
			Check(plan.find("\"object\":\"c.orders\"") != std::string::npos, "the scan named by its object: " + plan);
			Check(plan.find("\"object\":\"policy\"") != std::string::npos,
			      "the row policy's own read unnamed: " + plan);
			Check(profile.find("\"object\":\"c.orders\"") != std::string::npos, "the per-object profile: " + profile);
			auto everything = plan + profile + records(eve, "text");
			Check(everything.find("phys") == std::string::npos && everything.find("tenants") == std::string::npos &&
			          everything.find("acme") == std::string::npos,
			      "no physical name, no policy text or literal");
			Check(records(eve, "rows_scanned >= rows_out") == "true", "the rows it scanned");
		});

		Scenario("observe: literals as ?", [&] {
			auto text = One(con, "ACL ROLE \"watcher\" SELECT text FROM platform.traces WHERE outcome = 'ok' AND "
			                     "text LIKE '%AS n%'");
			Check(text == "SELECT count(*) AS n FROM c.orders WHERE amount > ?", "the literal replaced: " + text);
			auto error = One(con, "ACL ROLE \"watcher\" SELECT error FROM platform.traces WHERE outcome = 'error'");
			Check(error == "Conversion", "an error by its class: " + error);
		});

		Scenario("no longer traced: nothing more is recorded", [&] {
			One(con, as(bob, "RESET SESSION TRACE"));
			CheckOk(*con.Query(as(bob, "SELECT 1 AS later FROM c.orders LIMIT 1")), "a read runs");
			Check(One(con, as(bob, "SELECT count(*) FROM platform.traces WHERE text LIKE '%later%'")) == "0",
			      "it left no record");
		});
	});
}
