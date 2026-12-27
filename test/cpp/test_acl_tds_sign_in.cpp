// spec 250: what the TDS door is told about a refused sign-in (tsql's contract, `TdsSignIn`). A front seats the client
// on another node by OTHER_GROUP and NO_ROOM, so each has to mean one thing; and both come after the login was
// checked, so a wrong password never learns which groups a login has. The node's group is a trait of the platform
// part's (PolicyStore::NodeTraits::node_group), set by hand here. What the client gets on the wire is
// test/e2e/tds/run.sh's.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include "acl_policy.hpp"
#include "duckdb/common/file_system.hpp"
#include "tds_platform.hpp"

using namespace duckdb;
using namespace acl_test;
using namespace duckdb::tsql::door;

namespace {

struct Answer {
	TdsSignIn said;
	vector<string> groups;
	string why;
	shared_ptr<TdsPlatformSession> session;
};

Answer SignIn(TdsPlatform &platform, const string &login, const string &password) {
	const string database, application, address = "127.0.0.1";
	TdsPlatformLogin asked {TdsCredentialKind::PASSWORD,
	                        login,
	                        password,
	                        database,
	                        application,
	                        address,
	                        std::chrono::steady_clock::now() + std::chrono::seconds(30)};
	Answer out;
	out.said = platform.Open(asked, out.session, out.groups, out.why);
	return out;
}

void CheckRefused(const Answer &answer, TdsSignIn expected, const vector<string> &groups, const string &what) {
	Check(answer.said == expected && answer.groups == groups && !answer.session,
	      what + " (said " + std::to_string(static_cast<int>(answer.said)) + ", groups " +
	          StringUtil::Join(answer.groups, "|") + ": " + answer.why + ")");
}

} // namespace

int main(int argc, char *argv[]) {
	return RunMain("spec 250: why a TDS sign-in was refused", [] {
		DBConfig config;
		DuckDB db(nullptr, &config);
		Connection con(db);
		// a native user's password is a persistent secret: not in the home of who runs this
		const string secrets = "build/test_acl_tds_sign_in.secrets";
		auto &files = FileSystem::GetFileSystem(*db.instance);
		if (files.DirectoryExists(secrets)) {
			files.RemoveDirectory(secrets);
		}
		Exec(con, "SET secret_directory='" + secrets + "'");
		Exec(con, "LOAD acl");
		auto door = con.Query("SELECT 1 FROM duckdb_functions() WHERE function_name = 'acl_tds_serve'");
		if (door->HasError() || door->RowCount() == 0) {
			std::cout << "  skipped: this build has no TDS door\n";
			return;
		}
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store','acl',true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		ExecEach(con, "ACL ADMIN ",
		         "CREATE RESOURCE GROUP \"eu north\" WITH (max_sessions 5);"
		         "CREATE RESOURCE GROUP sales WITH (max_sessions 5);"
		         "CREATE RESOURCE GROUP small WITH (max_sessions 1);"
		         "CREATE ROLE seller; CREATE ROLE clerk; CREATE ROLE stranger;"
		         "GRANT RESOURCE GROUP sales TO ROLE seller;"
		         "GRANT RESOURCE GROUP \"eu north\" TO ROLE seller;"
		         "GRANT RESOURCE GROUP small TO ROLE clerk;"
		         "GRANT RESOURCE GROUP sales TO ROLE stranger;"
		         "ALTER ROLE seller SET DOORS (tds); ALTER ROLE clerk SET DOORS (tds);"
		         "ALTER ROLE stranger SET DOORS (flight);"
		         "CREATE USER ann PASSWORD 'ann-pw' ROLES (seller);"
		         "CREATE USER bob PASSWORD 'bob-pw' ROLES (clerk);"
		         "CREATE USER eve PASSWORD 'eve-pw' ROLES (stranger)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
		auto store = acl::PolicyStore::Of(*db.instance);
		string why;
		auto registry = TdsPlatformRegistry::Reach(db.instance->GetObjectCache(), why);
		auto platform = registry ? registry->Platform() : nullptr;
		if (!Check(store && platform, "acl registered itself with the door: " + why)) {
			return;
		}

		string group = "small";
		store->node_traits.node_group = [&] {
			return group;
		};
		Scenario("a client of another group is told its groups, once it proved who it is", [&] {
			CheckRefused(SignIn(*platform, "ann", "ann-pw"), TdsSignIn::OTHER_GROUP, {"eu north", "sales"},
			             "the groups of the login, as they are named");
			CheckRefused(SignIn(*platform, "ann", "wrong"), TdsSignIn::REFUSED, {}, "a wrong password names no group");
			CheckRefused(SignIn(*platform, "nobody", "ann-pw"), TdsSignIn::REFUSED, {}, "nor does an unknown login");
			CheckRefused(SignIn(*platform, "eve", "eve-pw"), TdsSignIn::REFUSED, {},
			             "nor one whose roles may not use the door");
		});
		Scenario("a node of a group nobody defined refuses, whatever it is", [&] {
			group = "nosuch";
			auto answer = SignIn(*platform, "ann", "ann-pw");
			Check(answer.said != TdsSignIn::OPEN && answer.said != TdsSignIn::NO_ROOM, "not seated: " + answer.why);
			group = "small";
		});
		Scenario("a full group and a full node have no room", [&] {
			auto held = SignIn(*platform, "bob", "bob-pw");
			Check(held.said == TdsSignIn::OPEN && held.session, "the first is seated: " + held.why);
			CheckRefused(SignIn(*platform, "bob", "bob-pw"), TdsSignIn::NO_ROOM, {}, "the group's own cap");
			CheckRefused(SignIn(*platform, "bob", "wrong"), TdsSignIn::REFUSED, {},
			             "a wrong password says nothing of it");
			group = "sales";
			Exec(con, "SET GLOBAL acl_max_sessions=1");
			CheckRefused(SignIn(*platform, "ann", "ann-pw"), TdsSignIn::NO_ROOM, {}, "the node's cap");
			Exec(con, "SET GLOBAL acl_max_sessions=0");
			auto seated = SignIn(*platform, "ann", "ann-pw");
			Check(seated.said == TdsSignIn::OPEN && seated.session, "seated when there is room: " + seated.why);
			if (held.session) {
				held.session->Close(TdsSessionEnd::CLIENT);
			}
			if (seated.session) {
				seated.session->Close(TdsSessionEnd::CLIENT);
			}
		});
		Scenario("a draining node is passing, not full", [&] {
			Exec(con, "SELECT acl_drain()");
			CheckRefused(SignIn(*platform, "ann", "ann-pw"), TdsSignIn::BUSY, {}, "busy");
		});
		files.RemoveDirectory(secrets);
	});
}
