// A session is a handle a door exchanges a token for once (spec 040), and the handle is minted at
// runtime - so the one property that matters most, "ACL SESSION '<handle>' answers exactly as
// ACL TOKEN '<jwt>' does", cannot be written in sqllogictest: the prefix is text scanned before the
// parser runs, and no test file can splice a value into it. Hence a standalone binary.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include <chrono>
#include <thread>

using namespace duckdb;
using namespace acl_test;

namespace {

//! An HS256 token for the issuer the fixture defines: roles ["analyst"], tid=acme, exp in 2100.
const char *const TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUiLCJyb2xlcyI6WyJhbmFseXN0Il0sInRpZCI6ImFjbWUifQ.C"
    "2rTehH2D3jptrk0TWAepMNA5XjhgHBCEYVr1NzJm7xa7ygxGtgCV9NpejZV3FFT2ex7QaC5xaoFHy59n5VbOw8I9t5_5qUvGkbDu"
    "SvyEYCLBlzdSczLOn7Su7k9rSIsMVvmbamtp_IhgyF1_ct0e1hm03Q2Vrm509omfcDvs9W8AyV9aPHUWui8bC-7hzw__gyiiZsRH"
    "8PEqZr3JqSPL5FdHp54d7YdGkgMZAR-TkB68NhjvcEmIaNG4Dr2ncL78Brj21nwtTIo3HbeNmhKzUbEp0uwH_-XkV2kxkKQXc2Ty"
    "sjble9-G50jiFYfciBfmh6rGkct3o-XcVwdC3YV1A";

//! The handle a door would hold, or "" when the token did not verify
std::string OpenSession(Connection &con, const std::string &token) {
	auto result = con.Query("SELECT acl_session_open('" + token + "')");
	if (result->HasError() || result->RowCount() == 0) {
		return std::string();
	}
	auto value = result->Collection().GetValue(0, 0);
	return value.IsNull() ? std::string() : value.ToString();
}

//! The heart of it: the same statement, once behind the token and once behind the handle, has to
//! answer identically - claims-driven RLS included, since the claims travel in the session.
void SessionAnswersAsTheTokenDoes(Connection &con) {
	auto handle = OpenSession(con, TOKEN);
	if (!Check(!handle.empty(), "a verified token opens a session")) {
		return;
	}
	auto by_token = con.Query(std::string("ACL TOKEN '") + TOKEN + "' SELECT id FROM orders ORDER BY id");
	if (CheckOk(*by_token, "the token form runs")) {
		CheckColumn(*by_token, {1, 2}, "token: tenant=acme sees ids 1,2");
	}
	auto by_session = con.Query("ACL SESSION '" + handle + "' SELECT id FROM orders ORDER BY id");
	if (CheckOk(*by_session, "the session form runs")) {
		CheckColumn(*by_session, {1, 2}, "session: the same rows, so the claim travelled with it");
	}
}

//! What a door actually calls: acl_session_sql composes the statement, and running its output is the
//! query. If these two ever disagree, every door built on the contract is wrong at once.
void ComposedSqlIsTheQuery(Connection &con) {
	auto handle = OpenSession(con, TOKEN);
	if (!Check(!handle.empty(), "session opens for the composition check")) {
		return;
	}
	auto composed = con.Query("SELECT acl_session_sql('" + handle + "', 'SELECT id FROM orders ORDER BY id')");
	if (!CheckOk(*composed, "acl_session_sql composes")) {
		return;
	}
	auto sql = composed->Collection().GetValue(0, 0);
	if (!Check(!sql.IsNull(), "a live session composes rather than refusing")) {
		return;
	}
	auto result = con.Query(sql.ToString());
	if (CheckOk(*result, "the composed statement runs")) {
		CheckColumn(*result, {1, 2}, "composed: the door's own path gives the principal's rows");
	}
}

//! A closed session stops working immediately, and the composition refuses rather than producing a
//! statement that would fail later.
void ClosingEndsIt(Connection &con) {
	auto handle = OpenSession(con, TOKEN);
	if (!Check(!handle.empty(), "session opens for the close check")) {
		return;
	}
	Exec(con, "SELECT acl_session_close('" + handle + "')");
	auto composed = con.Query("SELECT acl_session_sql('" + handle + "', 'SELECT 1')");
	if (CheckOk(*composed, "acl_session_sql answers for a closed handle")) {
		Check(composed->Collection().GetValue(0, 0).IsNull(), "a closed session composes nothing");
	}
	auto result = con.Query("ACL SESSION '" + handle + "' SELECT id FROM orders");
	Check(result->HasError(), "a closed handle is refused by the prefix too");
}

//! Why a NULL (spec 054): a client that gets nothing from acl_session_sql learns whether to reopen
//! with the same token or fetch a fresh one. The reason is read-only, so it survives the NULL that
//! prompts it, and a live session reports "live".
std::string ReasonOf(Connection &con, const std::string &handle) {
	auto result = con.Query("SELECT acl_session_reason('" + handle + "')");
	if (result->HasError() || result->RowCount() == 0 || result->Collection().GetValue(0, 0).IsNull()) {
		return std::string();
	}
	return result->Collection().GetValue(0, 0).ToString();
}

void SessionEndReason(Connection &con) {
	// unknown: a handle no session ever had
	Check(ReasonOf(con, "nosuchhandle") == "unknown", "an unknown handle reads as unknown");

	auto handle = OpenSession(con, TOKEN);
	if (!Check(!handle.empty(), "session opens for the reason check")) {
		return;
	}
	Check(ReasonOf(con, handle) == "live", "a fresh session reads as live");

	// idle: swept for inactivity - the reason must survive the NULL that acl_session_sql returns, so
	// the two calls in sequence (compose -> reason) both see the dead session, not one erasing it
	Exec(con, "SET GLOBAL acl_session_idle_timeout=1");
	std::this_thread::sleep_for(std::chrono::milliseconds(2200));
	auto composed = con.Query("SELECT acl_session_sql('" + handle + "', 'SELECT 1')");
	if (CheckOk(*composed, "acl_session_sql answers for an idle handle")) {
		Check(composed->Collection().GetValue(0, 0).IsNull(), "an idle session composes nothing");
	}
	Check(ReasonOf(con, handle) == "idle", "and the reason after the NULL is idle, not unknown");
	Exec(con, "SET GLOBAL acl_session_idle_timeout=900");

	// closed: indistinguishable from never-existed by design (no tombstone), so it reads as unknown
	auto fresh = OpenSession(con, TOKEN);
	Exec(con, "SELECT acl_session_close('" + fresh + "')");
	Check(ReasonOf(con, fresh) == "unknown", "a closed session reads as unknown (reopen with the same token)");
}

//! Sessions are per-instance state, like the store itself: two databases in one process never see
//! each other's handles.
void InstancesDoNotShareSessions(Connection &first, const std::string &extension) {
	auto handle = OpenSession(first, TOKEN);
	if (!Check(!handle.empty(), "session opens in the first instance")) {
		return;
	}
	DuckDB other(nullptr);
	Connection con(other);
	Exec(con, "LOAD '" + extension + "'");
	auto composed = con.Query("SELECT acl_session_sql('" + handle + "', 'SELECT 1')");
	if (CheckOk(*composed, "the other instance answers")) {
		Check(composed->Collection().GetValue(0, 0).IsNull(), "another instance does not know this handle");
	}
}

//! The ops surface (spec 050): acl_sessions() lists the live sessions by a NON-secret id, and
//! acl_session_kill(id) ends one. Both are the door's - a principal is refused.
void OpsSurfaceListsAndKills(Connection &con) {
	auto open = con.Query("SELECT acl_session_open('opstok')");
	if (!Check(!open->HasError() && !open->Collection().GetValue(0, 0).IsNull(), "a session opens for the ops test")) {
		return;
	}
	auto listed = con.Query("SELECT acl_sessions()");
	if (!CheckOk(*listed, "acl_sessions() answers")) {
		return;
	}
	auto json = listed->Collection().GetValue(0, 0).ToString();
	Check(json.find("\"analyst\"") != std::string::npos, "the listing carries the principal's role");
	Check(json.find("opstok") == std::string::npos, "the listing never carries the handle");
	// pull the non-secret ops id out of the JSON and kill by it
	auto key = json.find("\"id\":\"");
	if (!Check(key != std::string::npos, "the listing carries an ops id")) {
		return;
	}
	auto start = key + 6;
	auto end = json.find('"', start);
	auto id = json.substr(start, end - start);
	auto killed = con.Query("SELECT acl_session_kill('" + id + "')");
	if (CheckOk(*killed, "acl_session_kill runs")) {
		Check(killed->Collection().GetValue(0, 0).GetValue<bool>(), "it reports the session was found");
	}
	auto again = con.Query("SELECT acl_session_kill('" + id + "')");
	Check(!again->HasError() && !again->Collection().GetValue(0, 0).GetValue<bool>(),
	      "killing a gone session is false, not an error");
	// a principal may not see or end sessions - the acl_ gate denies the whole surface
	auto denied = con.Query("ACL ROLE \"analyst\" SELECT acl_sessions()");
	Check(denied->HasError(), "a principal is refused the ops listing");
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	DBConfig config;
	config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
	DuckDB db(nullptr, &config);
	Connection con(db);
	Exec(con, "LOAD '" + extension + "'");
	Exec(con, "ATTACH ':memory:' AS store");
	Exec(con, "ATTACH ':memory:' AS phys");
	Exec(con, "CREATE TABLE phys.main.orders(id INTEGER, tenant VARCHAR)");
	Exec(con, "INSERT INTO phys.main.orders VALUES (1,'acme'),(2,'acme'),(3,'globex')");
	Exec(con, "SELECT acl_use_db('store','acl',true)");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
	Exec(con, "SET GLOBAL acl_jwks_locations = 'test/idp/'");
	Exec(con, "SELECT acl_define_issuer('test/idp/s', '{\"url\": \"test/idp/s\", \"client\": {\"audiences\": "
	          "[\"api://acl-test\"], \"roles_from\": [\"roles\"], \"attributes\": {\"tid\": \"tenant\"}}}')");
	Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
	Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS phys.main.orders "
	          "RLS 'tenant = acl_claim(''tenant'')'");
	Exec(con, "ACL ADMIN CREATE ROLE analyst");
	Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst MAIN");

	Scenario("session-answers-as-the-token", [&]() { SessionAnswersAsTheTokenDoes(con); });
	Scenario("composed-sql-is-the-query", [&]() { ComposedSqlIsTheQuery(con); });
	Scenario("closing-ends-it", [&]() { ClosingEndsIt(con); });
	Scenario("instances-do-not-share-sessions", [&]() { InstancesDoNotShareSessions(con, extension); });
	Scenario("role-default-claims-reach-the-session", [&]() {
		// A role that carries the tenant as a DEFAULT claim, and a token that names the role but
		// carries no tenant claim at all: the prefix path merges the default (VerifyPrincipal), and
		// the session must answer identically - it replays what SessionOpen stored, so a merge the
		// session path skipped made the same token return NOTHING through a door (RLS on an absent
		// claim bakes NULL, fail-closed) while the gateway returned the slice. The 2026-09-03 review.
		Exec(con, "ACL ADMIN CREATE ROLE defaulted CLAIMS (tenant = 'acme')");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE defaulted MAIN");
		const std::string no_tid =
		    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
		    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6ImQiLCJyb2xlcyI6WyJkZWZhdWx0ZWQiXX0.HsheMejWlDHBYH6v"
		    "sSbL8n9Q5o1JBFoG1vChQqCsBc4UYFQIbGkuWGOrOwpvB1zSqRHvWGVX_45N903CMdkQC_xB9HyjcGMZl3jNUBsShX-uiyOyCw3U"
		    "y286WwiiqBJPwXD4E4x0tDxzUQwNa9L3D3Mc6t-Il_-TiwFnDoDEe9SLBPQHBx17AoCUOH6QdyvxdwwJOqKMiZ60OkTUb8lTGIWJ"
		    "acoYBNCtjf5ZrV_EBEU2ylYM-lD5WSqsj_IG7FMx-Ej2poabmrVLUsoeTxluGRNFA7ztT1vaUtnyQbZlahLVVVD4SYRKjiM2N_8P"
		    "eRetvA-g_tgeupcJQBCNsuIm5A";
		auto by_token = con.Query("ACL TOKEN '" + no_tid + "' SELECT count(*)::BIGINT FROM orders");
		auto handle = OpenSession(con, no_tid);
		Check(!handle.empty(), "the claim-less token opens a session");
		auto by_session = con.Query("ACL SESSION '" + handle + "' SELECT count(*)::BIGINT FROM orders");
		if (CheckOk(*by_token, "the prefix path answers") && CheckOk(*by_session, "the session path answers")) {
			auto prefix_rows = by_token->Collection().GetValue(0, 0).GetValue<int64_t>();
			auto session_rows = by_session->Collection().GetValue(0, 0).GetValue<int64_t>();
			Check(prefix_rows == 2,
			      "the prefix path sees the role's default slice (acme): " + std::to_string(prefix_rows));
			Check(session_rows == prefix_rows,
			      "...and the session sees the SAME slice: " + std::to_string(session_rows));
		}
		Exec(con, "SELECT acl_session_close('" + handle + "')");
	});

	Scenario("a session may set its own rendering settings (spec 068)", [&]() {
		// icu carries TimeZone/Calendar; the test binary links it (extension_config.cmake)
		auto icu = con.Query("LOAD icu");
		if (icu->HasError()) {
			std::cout << "  skip: no icu in this build (" << icu->GetError() << ")\n";
			return;
		}
		auto handle = OpenSession(con, TOKEN);
		if (!Check(!handle.empty(), "a session opens for the settings check")) {
			return;
		}
		auto prefix = "ACL SESSION '" + handle + "' ";
		auto render = [&]() {
			auto shown = con.Query(prefix + "SELECT '2026-01-01 00:00:00+00'::TIMESTAMPTZ::VARCHAR");
			return shown->HasError() ? "ERROR: " + shown->GetError() : shown->Collection().GetValue(0, 0).ToString();
		};
		auto set = con.Query(prefix + "SET TimeZone = 'Asia/Tokyo'");
		if (CheckOk(*set, "the session sets its time zone")) {
			auto tokyo = render();
			Check(tokyo.find("09:00:00+09") != std::string::npos, "...and renders a TIMESTAMPTZ in it: " + tokyo);
		}
		auto reset = con.Query(prefix + "RESET TimeZone");
		if (CheckOk(*reset, "the session resets it")) {
			auto after = render();
			Check(after.find("+09") == std::string::npos, "...and the zone is the server's again: " + after);
		}
		// the same session may not reach outside the list, nor the node
		auto other = con.Query(prefix + "SET threads = 1");
		Check(other->HasError() && other->GetError().find("not permitted under ACL") != std::string::npos,
		      "a setting outside the list is refused on a session too");
		// the memory budget is the node's (the owner, 2026-12-13): a session script or the operator sets it, never
		// the principal - its own session neither raises it, lowers it, nor resets what a script set
		for (auto memory : {"SET operator_memory_limit = '64GB'", "SET SESSION operator_memory_limit = '1MB'",
		                    "RESET operator_memory_limit", "PRAGMA operator_memory_limit = '64GB'"}) {
			auto refused = con.Query(prefix + memory);
			Check(refused->HasError() && refused->GetError().find("not permitted under ACL") != std::string::npos,
			      std::string("the session may not set its memory budget: ") + memory +
			          (refused->HasError() ? " - " + refused->GetError() : " - admitted"));
		}
		auto global = con.Query(prefix + "SET GLOBAL TimeZone = 'Asia/Tokyo'");
		Check(global->HasError() && global->GetError().find("SET GLOBAL") != std::string::npos,
		      "GLOBAL is refused on a session too");
		auto computed = con.Query(prefix + "SET TimeZone = (SELECT 'Asia/Tokyo')");
		Check(computed->HasError(), "a non-constant value is refused");
		// the trace settings (spec 069) are on the same list: a session names its own request, and
		// the door composes it into the prefix from that very connection
		auto trace = con.Query(prefix + "SET acl_correlation_id = 'req-from-session'");
		if (CheckOk(*trace, "a session sets its correlation id")) {
			// composed from ANOTHER connection: the value lives on the session's record, not only on
			// the connection that SET it - quack evaluates the composition on a connection of the
			// server's (the 2026-09-04 review)
			Connection other(db);
			auto composed = other.Query("SELECT acl_session_sql('" + handle + "', 'SELECT 1')");
			auto text = composed->HasError() ? "ERROR: " + composed->GetError()
			                                 : composed->Collection().GetValue(0, 0).ToString();
			Check(text.find("TRACE 'req-from-session' SELECT 1") != std::string::npos,
			      "...and the composed prefix carries it, from any connection: " + text);
			Exec(con, prefix + "RESET acl_correlation_id");
			auto reset = other.Query("SELECT acl_session_sql('" + handle + "', 'SELECT 1')");
			auto after =
			    reset->HasError() ? "ERROR: " + reset->GetError() : reset->Collection().GetValue(0, 0).ToString();
			Check(after.find("TRACE") == std::string::npos, "...and a RESET clears it: " + after);
		}
		Exec(con, "SELECT acl_session_close('" + handle + "')");
	});
	Scenario("a hand-composed drain call is the session's own to admit, and nothing without a server", [&]() {
		// Since quack f4328c5 the drain of a streamed insert is a statement the client composes (spec
		// 042 addendum): under a session the call is exempted by its stream id and retargeted to the
		// door's own function. On a session that is not a quack server's - a plain connection here,
		// a Flight session in production - the ACL admits it and the function's bind refuses it: no
		// quack session state, no stream, nothing dereferenced. A gateway's prefix gets no exemption.
		// a writable target: c.orders carries RLS and is a read-only projection, which would refuse
		// the write before the call is ever looked at
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.raw AS phys.main.orders");
		// a drain into a table is a bulk load: ingest on top of insert (spec 173)
		Exec(con, "ACL ADMIN GRANT TABLE c.raw TO ROLE analyst CAPS '{\"select\": true, \"insert\": true, "
		          "\"merge\": true, \"ingest\": true}'");
		auto handle = OpenSession(con, TOKEN);
		if (!Check(!handle.empty(), "a session opens for the drain check")) {
			return;
		}
		auto drain = "INSERT INTO c.raw (id, tenant) SELECT * FROM scan_data_from_quack_client('handmade', "
		             "NULL::STRUCT(id INTEGER, tenant VARCHAR), ordered := true)";
		auto over_session = con.Query("ACL SESSION '" + handle + "' " + drain);
		Check(over_session->HasError() &&
		          over_session->GetError().find("internal function driven by the quack server") != std::string::npos,
		      "over a session the ACL admits the call (retargeted) and the bind refuses it: " +
		          (over_session->HasError() ? over_session->GetError() : "no error"));
		// spec 267: the drain skips the gate, so it holds what the quack client writes and nothing that would be judged
		for (auto written : {"'handmade', NULL::STRUCT(id INTEGER, tenant VARCHAR), ordered := (SELECT true)",
		                     "'handmade', NULL::STRUCT(id INTEGER, tenant VARCHAR), ordered := getenv('HOME') IS NULL",
		                     "'handmade', (SELECT NULL::STRUCT(id INTEGER, tenant VARCHAR)), ordered := true",
		                     "'handmade', NULL::STRUCT(id INTEGER, tenant VARCHAR), other := true",
		                     "'handmade', getenv('HOME')::STRUCT(id INTEGER, tenant VARCHAR)"}) {
			auto held = con.Query("ACL SESSION '" + handle +
			                      "' INSERT INTO c.raw (id, tenant) SELECT * FROM scan_data_from_quack_client(" +
			                      written + ")");
			Check(held->HasError() && held->GetError().find("by the call its client writes") != std::string::npos,
			      std::string("a drain with ") + written + ": " + (held->HasError() ? held->GetError() : "no error"));
		}
		auto typed = con.Query("ACL SESSION '" + handle +
		                       "' INSERT INTO c.raw (id, tenant) SELECT * FROM scan_data_from_quack_client('handmade', "
		                       "NULL::STRUCT(id INTEGER, tenant phys.main.label), ordered := true)");
		Check(typed->HasError() && typed->GetError().find("only the system catalog's types") != std::string::npos,
		      "a drain of a user type: " + (typed->HasError() ? typed->GetError() : "no error"));
		// spec 173's review: the stream drains only into an INSERT's own source - a drain read in the INSERT's WITH, a
		// MERGE's source or a CTAS judges no target's ingest. Spec 194: the stream's id is read on the AST from the one
		// INSERT's direct source only, so such a statement carries no stream at all and the gate refuses the call
		auto in_cte = con.Query("ACL SESSION '" + handle +
		                        "' WITH s AS (SELECT * FROM scan_data_from_quack_client('handmade', "
		                        "NULL::STRUCT(id INTEGER, tenant VARCHAR), ordered := true)) "
		                        "INSERT INTO c.raw (id, tenant) SELECT * FROM s");
		Check(in_cte->HasError() && in_cte->GetError().find("table function \"scan_data_from_quack_client\" is not "
		                                                    "allowed") != std::string::npos,
		      "a drain in the INSERT's WITH is refused: " + (in_cte->HasError() ? in_cte->GetError() : "no error"));
		auto in_merge = con.Query("ACL SESSION '" + handle +
		                          "' MERGE INTO c.raw USING (SELECT * FROM scan_data_from_quack_client('handmade', "
		                          "NULL::STRUCT(id INTEGER, tenant VARCHAR), ordered := true)) AS s ON c.raw.id = s.id "
		                          "WHEN NOT MATCHED THEN INSERT (id, tenant) VALUES (s.id, s.tenant)");
		Check(in_merge->HasError() && in_merge->GetError().find("table function \"scan_data_from_quack_client\" is not "
		                                                        "allowed") != std::string::npos,
		      "a drain as a MERGE's source is refused: " + (in_merge->HasError() ? in_merge->GetError() : "no error"));
		// the INSERT's source carries the stream; a second read of it elsewhere in the statement drains nothing
		auto in_returning = con.Query(
		    "ACL SESSION '" + handle +
		    "' INSERT INTO c.raw (id, tenant) SELECT * FROM scan_data_from_quack_client('handmade', "
		    "NULL::STRUCT(id INTEGER, tenant VARCHAR), ordered := true) RETURNING (SELECT count(*) FROM "
		    "scan_data_from_quack_client('handmade', NULL::STRUCT(id INTEGER, tenant VARCHAR), ordered := true))");
		Check(in_returning->HasError() &&
		          in_returning->GetError().find("drains only into the source of an INSERT") != std::string::npos,
		      "a second read of the stream outside the INSERT's source is refused: " +
		          (in_returning->HasError() ? in_returning->GetError() : "no error"));
		auto over_role = con.Query(std::string("ACL ROLE \"analyst\" ") + drain);
		Check(over_role->HasError() &&
		          over_role->GetError().find("table function \"scan_data_from_quack_client\" is not allowed") !=
		              std::string::npos,
		      "over a gateway prefix the function stays denied by the gate: " +
		          (over_role->HasError() ? over_role->GetError() : "no error"));
		// no exemption without a string-constant id: the text names no candidate, the gate denies the
		// call like any other denylisted function
		auto no_id = con.Query("ACL SESSION '" + handle +
		                       "' INSERT INTO c.raw (id, tenant) SELECT * FROM scan_data_from_quack_client(NULL, "
		                       "NULL::STRUCT(id INTEGER, tenant VARCHAR), ordered := true)");
		Check(no_id->HasError() &&
		          no_id->GetError().find("table function \"scan_data_from_quack_client\" is not allowed") !=
		              std::string::npos,
		      "a drain call whose id is not a string constant gets no exemption: " +
		          (no_id->HasError() ? no_id->GetError() : "no error"));
		// a literal that merely mentions the function is a literal, nothing more
		auto literal = con.Query("ACL SESSION '" + handle + "' SELECT 'scan_data_from_quack_client(x)' AS s");
		Check(!literal->HasError(), "a literal naming the function is not a drain and not a refusal: " +
		                                (literal->HasError() ? literal->GetError() : "ok"));
		Exec(con, "SELECT acl_session_close('" + handle + "')");
	});
	Scenario("management and native SQL over a session are the session's scope, exactly (plan 2.2)", [&]() {
		// What a door's client writes after the principal is what a gateway's client writes after
		// the prefix: `ACL <management>` and `ACL NATIVE <sql>` (spec 009). The door composes
		// `ACL SESSION '<h>' ` in front and nothing else, so the same gates decide - the session's
		// principal, its scope resolved per statement (a grant made after the session opened counts),
		// and never the door's own rights. Pinned here because no test ever drove the admin path
		// through a session, and it is the most privileged path a door carries.
		auto handle = OpenSession(con, TOKEN);
		if (!Check(!handle.empty(), "a session opens for the admin-path check")) {
			return;
		}
		auto prefix = "ACL SESSION '" + handle + "' ";
		auto refused_with = [&](const string &sql, const string &needle, const string &what) {
			auto result = con.Query(prefix + sql);
			Check(result->HasError() && result->GetError().find(needle) != std::string::npos,
			      what + ": " + (result->HasError() ? result->GetError() : "it passed"));
		};
		// no scope: neither management nor native, and the refusal names the scope
		refused_with("ACL CREATE ROLE made_over_session", "no ACL administration scope",
		             "a session without a scope may not administer");
		refused_with("ACL NATIVE SELECT acl_drain_status()", "no ACL administration scope", "...nor run native SQL");
		// manage: management yes, native no, admin grants no (never self-escalating)
		Exec(con, "SELECT acl_grant_admin('analyst', 'manage')");
		auto made = con.Query(prefix + "ACL CREATE ROLE made_over_session");
		if (CheckOk(*made, "a manage scope administers over a session")) {
			auto rows = con.Query("SELECT count(*)::BIGINT FROM store.acl.roles WHERE \"role\" = 'made_over_session'");
			Check(!rows->HasError() && rows->Collection().GetValue(0, 0).GetValue<int64_t>() == 1,
			      "...and the policy write landed in the catalog");
		}
		refused_with("ACL NATIVE SELECT acl_drain_status()", "requires a passthrough scope",
		             "a manage scope is refused native SQL");
		refused_with("ACL GRANT ADMIN passthrough TO ROLE analyst", "requires a passthrough scope",
		             "a manage scope cannot grant itself passthrough");
		auto still_manage = con.Query(prefix + "ACL NATIVE SELECT 1");
		Check(still_manage->HasError(), "...and it is still not passthrough afterwards");
		// passthrough: native SQL runs - including the node's own control functions. That is the
		// operator path over a door (spec 066 made acl_drain reachable this way on purpose): a
		// passthrough scope is god mode by definition, and a door adds no authority it lacked.
		Exec(con, "SELECT acl_revoke_admin('analyst')");
		Exec(con, "SELECT acl_grant_admin('analyst', 'passthrough')");
		auto native = con.Query(prefix + "ACL NATIVE SELECT acl_drain_status()");
		if (CheckOk(*native, "a passthrough scope runs native SQL over a session")) {
			Check(native->Collection().GetValue(0, 0).ToString() == "serving",
			      "...including the node's control surface");
		}
		// the virtual context is unchanged by the scope: the same session still reads its slice
		auto slice = con.Query(prefix + "SELECT count(*)::BIGINT FROM orders");
		Check(!slice->HasError() && slice->Collection().GetValue(0, 0).GetValue<int64_t>() == 2,
		      "the virtual context still confines the passthrough principal's ordinary statements");
		Exec(con, "SELECT acl_revoke_admin('analyst')");
		Exec(con, "ACL ADMIN DROP ROLE made_over_session");
		Exec(con, "SELECT acl_session_close('" + handle + "')");
	});
	Scenario("spec 117: the platform catalog and the bare grammar over a session", [&]() {
		// a door's client writes management as in any DBMS - no `ACL` marker - and reads the platform
		// catalog; the session is the client's own, so USE is its to choose - but never platform
		auto handle = OpenSession(con, TOKEN);
		if (!Check(!handle.empty(), "a session opens for the platform check")) {
			return;
		}
		auto prefix = "ACL SESSION '" + handle + "' ";
		auto refused_with = [&](const string &sql, const string &needle, const string &what) {
			auto result = con.Query(prefix + sql);
			Check(result->HasError() && result->GetError().find(needle) != std::string::npos,
			      what + ": " + (result->HasError() ? result->GetError() : "it passed"));
		};
		refused_with("CREATE ROLE bare_over_session", "no ACL administration scope",
		             "without a bundle the bare form is refused like the marked one");
		refused_with("SELECT * FROM platform.roles", "no access to object \"platform.roles\"",
		             "...and the platform catalog does not exist for it");
		Exec(con, "SELECT acl_grant_admin('analyst', 'policy')");
		auto bare = con.Query(prefix + "CREATE ROLE bare_over_session");
		CheckOk(*bare, "the policy bundle administers over a session without the ACL marker");
		auto call = con.Query(prefix + "SELECT platform.create_role('called_over_session')");
		CheckOk(*call, "...and through a top-level platform call");
		auto listed = con.Query(prefix + "SELECT count(*)::BIGINT FROM platform.roles WHERE role IN "
		                                 "('bare_over_session', 'called_over_session')");
		Check(!listed->HasError() && listed->Collection().GetValue(0, 0).GetValue<int64_t>() == 2,
		      "...and reads both back from platform.roles");
		refused_with("CREATE ROLE mixed_over_session; SELECT 1", "covers one statement",
		             "a text of two is refused over a session too");
		refused_with("USE platform", "platform is the system catalog of administration",
		             "USE platform is refused - a session's default catalog is a data catalog");
		auto use = con.Query(prefix + "USE c");
		CheckOk(*use, "...while USE of a data catalog it holds works");
		Exec(con, "SELECT acl_revoke_admin('analyst')");
		Exec(con, "ACL ADMIN DROP ROLE bare_over_session");
		Exec(con, "ACL ADMIN DROP ROLE called_over_session");
		Exec(con, "SELECT acl_session_close('" + handle + "')");
	});
	Exec(con, "SELECT acl_define_token('opstok','analyst','tenant=acme')");
	Scenario("ops-surface-lists-and-kills", [&]() { OpsSurfaceListsAndKills(con); });
	Scenario("session-end-reason", [&]() { SessionEndReason(con); });

	std::cout << (failures == 0 ? "PASS" : "FAIL") << "\n";
	return failures == 0 ? 0 : 1;
}
