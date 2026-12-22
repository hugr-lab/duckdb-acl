// A session's renewed token reaches the session observers (spec 229; duckdb-ext-common spec 025).
//
//   - the notifier (compiled in): renewals in the order of their turns, a close after them, a caller that waits
//     for a renewal another one announces, an observer that throws;
//   - through the Flight door, with test/e2e/flight/renewed_client.py as the client: a newer token is announced
//     once, before any call that carries it runs its statement; the same token, an older one and a lapsed one are
//     not; another principal's token is another session.
// Build + run via `GEN=ninja make test-cpp`. The door's part is skipped without a Flight door, pyarrow or openssl.

#include "acl_session_hooks.hpp"
#include "acl_test_util.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/parser/parsed_data/create_scalar_function_info.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <map>
#include <thread>

using namespace duckdb;
using namespace duckdb::acl;
using namespace acl_test;

namespace {

struct Heard {
	std::string kind; // open / renewed / close
	std::string session_id;
	SessionOpenInfo info;
	std::string token;
};

class Recorder : public SessionObserver {
public:
	void OnSessionOpen(const SessionOpenInfo &info, const string &access_token) override {
		Add("open", info.session_id, info, access_token);
	}
	void OnSessionRenewed(const SessionOpenInfo &info, const string &access_token) override {
		std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms)); // a call that did not wait would be seen
		Add("renewed", info.session_id, info, access_token);
		if (throws) {
			throw std::runtime_error("an observer that fails");
		}
	}
	void OnSessionClose(const string &session_id, const string &) override {
		Add("close", session_id, SessionOpenInfo(), string());
	}
	std::vector<Heard> Events() {
		std::lock_guard<std::mutex> guard(lock);
		return events;
	}
	int64_t Renewals() {
		int64_t count = 0;
		for (auto &event : Events()) {
			count += event.kind == "renewed" ? 1 : 0;
		}
		return count;
	}
	//! "open renewed close": the kinds heard, in order
	std::string Kinds(const std::string &session_id) {
		std::string out;
		for (auto &event : Events()) {
			if (event.session_id == session_id) {
				out += (out.empty() ? "" : " ") + event.kind;
			}
		}
		return out;
	}
	std::atomic<int> delay_ms {0};
	std::atomic<bool> throws {false};

private:
	void Add(const char *kind, const string &session_id, const SessionOpenInfo &info, const string &token) {
		std::lock_guard<std::mutex> guard(lock);
		events.push_back({kind, session_id, info, token});
	}
	std::mutex lock;
	std::vector<Heard> events;
};

shared_ptr<Recorder> door_observer;

void RenewalsHeard(DataChunk &args, ExpressionState &, Vector &result) {
	result.Reference(Value::BIGINT(door_observer->Renewals()), count_t(MaxValue<idx_t>(args.size(), 1)));
}

//! A command's lines, `<step> <answer>`
std::map<std::string, std::string> Steps(const std::string &command) {
	std::map<std::string, std::string> out;
	auto pipe = popen(command.c_str(), "r");
	if (!pipe) {
		return out;
	}
	char line[1024];
	while (fgets(line, sizeof(line), pipe)) {
		std::string text(line);
		text.erase(text.find_last_not_of("\r\n") + 1);
		auto space = text.find(' ');
		if (space != std::string::npos) {
			out[text.substr(0, space)] = text.substr(space + 1);
		}
	}
	pclose(pipe);
	return out;
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("a session's renewed token (spec 229)", [&] {
		Scenario("the notifier: renewals by their turns, then the close", [&] {
			SessionNotifier notifier;
			auto hooks = make_shared_ptr<AclSessionHooks>();
			auto observer = make_shared_ptr<Recorder>();
			hooks->AddObserver(observer);
			notifier.Attach(hooks);
			SessionOpenInfo info;
			info.session_id = "s";
			notifier.BeginOpen("s");
			notifier.Opened(info, "t0");

			observer->delay_ms = 100;
			auto first = notifier.BeginRenewal("s");
			auto second = notifier.BeginRenewal("s");
			notifier.QueueClose("s", "client");
			std::thread late([&] { notifier.Renewed(info, "t2", second); });
			std::this_thread::sleep_for(std::chrono::milliseconds(50));
			notifier.Flush();
			Check(observer->Kinds("s") == "open", "the second turn and the close wait for the first");
			std::thread early([&] { notifier.Renewed(info, "t1", first); });
			notifier.AwaitRenewals("s");
			auto heard = observer->Renewals();
			Check(heard == 2, "a caller that awaits goes on after both (" + std::to_string(heard) + ")");
			late.join();
			early.join();
			Check(observer->Kinds("s") == "open renewed renewed close", "in order: " + observer->Kinds("s"));
			auto events = observer->Events();
			Check(events.size() == 4 && events[1].token == "t1" && events[2].token == "t2", "each with its own token");
			notifier.AwaitRenewals("s"); // nothing is announced: returns at once

			observer->throws = true;
			notifier.Renewed(info, "t3", notifier.BeginRenewal("s"));
			Check(notifier.Failures() == 1, "an observer that throws is counted, and the call goes on");
		});

		Scenario("through the Flight door", [&] {
			DBConfig config;
			config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
			DuckDB db(nullptr, &config);
			Connection con(db);
			Exec(con, "LOAD '" + extension + "'");
			auto door = con.Query("SELECT count(*) FROM duckdb_functions() WHERE function_name = 'acl_flight_serve'");
			if (door->Collection().GetValue(0, 0).GetValue<int64_t>() == 0 ||
			    std::system("python3 -c 'import pyarrow.flight' 2>/dev/null && openssl version >/dev/null") != 0) {
				std::cout << "  note: no Flight door, pyarrow or openssl here, skipped\n";
				return;
			}
			door_observer = make_shared_ptr<Recorder>();
			door_observer->delay_ms = 150;
			string why;
			AclSessionHooks::Reach(db.instance->GetObjectCache(), why)->AddObserver(door_observer);
			ScalarFunction renewals("renewals", {}, LogicalType::BIGINT, RenewalsHeard);
			renewals.SetStability(FunctionStability::VOLATILE);
			CreateScalarFunctionInfo function(renewals);
			con.BeginTransaction();
			Catalog::GetSystemCatalog(*con.context).CreateFunction(*con.context, function);
			con.Commit();
			Exec(con, "ATTACH ':memory:' AS store");
			Exec(con, "SELECT acl_use_db('store','acl',true)");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "SET GLOBAL acl_jwks_locations = 'test/idp/'");
			Exec(con, "SELECT acl_define_issuer('test/idp/s', '{\"url\": \"test/idp/s\", \"client\": {\"audiences\": "
			          "[\"api://acl-test\"], \"roles_from\": [\"roles\"], \"attributes\": {\"tid\": \"tenant\"}}}')");
			Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
			Exec(con, "ACL ADMIN CREATE ROLE analyst");
			Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst MAIN");
			Exec(con, "SELECT acl_grant_function('', 'system.main.renewals')");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			Exec(con, "SELECT acl_flight_serve('grpc://localhost:31617')");

			auto steps = Steps("python3 test/e2e/flight/renewed_client.py grpc://localhost:31617 test/idp/s");
			Check(steps["same"] == "0", "the opening token again: nothing (" + steps["same"] + ")");
			Check(steps["newer"] == "1", "a newer one: heard before its call's statement (" + steps["newer"] + ")");
			Check(steps["again"] == "1", "the same newer one again: nothing more (" + steps["again"] + ")");
			Check(steps["older"] == "1", "one older than the last: nothing (" + steps["older"] + ")");
			Check(steps["together"] == "2 2 2 2 2 2",
			      "six calls with one newer token: one renewal, heard before each (" + steps["together"] + ")");
			Check(steps["lapsed"] == "2",
			      "a lapsed token: the session answers, nothing is told (" + steps["lapsed"] + ")");
			Check(steps["another"] == "2", "another principal's: no renewal (" + steps["another"] + ")");

			std::string session;
			for (auto &event : door_observer->Events()) {
				if (event.kind != "renewed") {
					continue;
				}
				session = event.session_id;
				Check(event.info.principal.subject == "u" && event.info.door == "flight" &&
				          event.info.token_issuer == "test/idp/s" && event.info.opened_at > 0 && !event.token.empty(),
				      "the session's principal, door and open time, the token's issuer");
			}
			Check(door_observer->Kinds(session) == "open renewed renewed close",
			      "one session, closed by the other principal's: " + door_observer->Kinds(session));
			auto events = door_observer->Events();
			std::vector<int64_t> ends;
			for (auto &event : events) {
				if (event.session_id == session && event.kind != "close") {
					ends.push_back(event.info.expires_at);
				}
			}
			Check(ends.size() == 3 && ends[1] == ends[0] + 100 && ends[2] == ends[0] + 200, "each token's own exp");
			Exec(con, "SELECT acl_flight_stop('grpc://localhost:31617')");
			door_observer.reset();
		});
	});
}
