// The line producing quack statements wait in (spec 080; since spec 187 for room in the pool): a statement
// that finds no room waits by priority then arrival and is refused - with the reason - when the wait runs
// out. The line itself (header-only) under threads, with a stand-in for the room (bytes held against a
// budget, as the door's AclQuackStreamRoom judges them), then the door: one heavy statement holds the only
// room, a second client is told why it cannot run, and runs once it can.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include "acl_stream_budget.hpp"

#include <atomic>
#include <functional>
#include <fstream>
#include <thread>
#include <vector>

using namespace duckdb;
using namespace duckdb::acl;
using namespace acl_test;

namespace {

using ms = std::chrono::milliseconds;

const char *const TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUiLCJyb2xlcyI6WyJhbmFseXN0Il0sInRpZCI6ImFjbWUifQ.C"
    "2rTehH2D3jptrk0TWAepMNA5XjhgHBCEYVr1NzJm7xa7ygxGtgCV9NpejZV3FFT2ex7QaC5xaoFHy59n5VbOw8I9t5_5qUvGkbDu"
    "SvyEYCLBlzdSczLOn7Su7k9rSIsMVvmbamtp_IhgyF1_ct0e1hm03Q2Vrm509omfcDvs9W8AyV9aPHUWui8bC-7hzw__gyiiZsRH"
    "8PEqZr3JqSPL5FdHp54d7YdGkgMZAR-TkB68NhjvcEmIaNG4Dr2ncL78Brj21nwtTIo3HbeNmhKzUbEp0uwH_-XkV2kxkKQXc2Ty"
    "sjble9-G50jiFYfciBfmh6rGkct3o-XcVwdC3YV1A";

//! The room the door judges, stood in for: what the producing statements hold against a budget
struct Room {
	std::atomic<idx_t> held {0};
	idx_t total = 10;
};

bool Acquire(StreamBudget &budget, Room &room, idx_t bytes, ms wait, int64_t priority = 0,
             const std::function<bool()> &interrupted = nullptr, bool *was = nullptr) {
	bool interrupted_now = false;
	auto fits = [&room, bytes](idx_t, idx_t) {
		return room.total == 0 || room.held + bytes <= room.total;
	};
	if (!budget.Acquire(fits, wait, interrupted, interrupted_now, priority)) {
		if (was) {
			*was = interrupted_now;
		}
		return false;
	}
	room.held += bytes;
	return true;
}

void Release(StreamBudget &budget, Room &room, idx_t bytes) {
	room.held -= bytes;
	budget.Release();
}

bool FileExists(const std::string &path) {
	std::ifstream file(path);
	return file.good();
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("the node's stream budget (spec 080)", [&] {
		Scenario("a lone stream bigger than the room runs; no budget admits everything", [] {
			StreamBudget budget;
			Room room;
			Check(Acquire(budget, room, 100, ms(0)), "admitted with nothing else producing - it must run eventually");
			Check(!Acquire(budget, room, 1, ms(0)), "and while it holds the room, the next one is not");
			Release(budget, room, 100);
			StreamBudget none;
			Room open;
			open.total = 0;
			Check(Acquire(none, open, 100, ms(0)) && Acquire(none, open, 100, ms(0)),
			      "no budget: everything is admitted");
		});

		Scenario("a statement waits for room and runs when it frees", [] {
			StreamBudget budget;
			Room room;
			Acquire(budget, room, 8, ms(0));
			auto started = std::chrono::steady_clock::now();
			std::atomic<bool> got {false};
			std::thread waiter([&] { got = Acquire(budget, room, 5, ms(3000)); });
			std::this_thread::sleep_for(ms(200));
			Check(budget.Now().queued == 1, "it waits in the queue");
			Release(budget, room, 8);
			waiter.join();
			auto waited = std::chrono::duration_cast<ms>(std::chrono::steady_clock::now() - started).count();
			Check(got && waited >= 180 && waited < 2000,
			      "admitted once the room freed (" + std::to_string(waited) + " ms)");
			Check(budget.Now().producing == 1, "and it produces");
		});

		Scenario("room that frees elsewhere is seen: the line polls it", [] {
			StreamBudget budget;
			Room room;
			Acquire(budget, room, 8, ms(0));
			std::atomic<bool> got {false};
			std::thread waiter([&] { got = Acquire(budget, room, 5, ms(3000)); });
			std::this_thread::sleep_for(ms(150));
			room.held -= 8; // a stream's batches freed - the line is not told, as the pool does not tell it
			waiter.join();
			Check(got, "admitted once the bytes were freed, though nothing released a place in the line");
		});

		Scenario("a wait that runs out is refused and counted; an interrupted one is not counted", [] {
			StreamBudget budget;
			Room room;
			Acquire(budget, room, 8, ms(0));
			Check(!Acquire(budget, room, 5, ms(150)), "refused after its wait");
			Check(budget.Now().refused == 1 && budget.Now().queued == 0, "counted, and out of the queue");
			bool interrupted = false;
			Check(!Acquire(
			          budget, room, 5, ms(3000), 0, [] { return true; }, &interrupted) &&
			          interrupted,
			      "a client that went away stops waiting at once");
			Check(budget.Now().refused == 1, "not a refusal of the node's: the client left");
		});

		Scenario("arrival order: a small statement behind a big one does not jump the queue", [] {
			StreamBudget budget;
			Room room;
			Acquire(budget, room, 8, ms(0));
			std::vector<std::string> order;
			std::mutex order_lock;
			std::thread big([&] {
				if (Acquire(budget, room, 5, ms(3000))) {
					std::lock_guard<std::mutex> guard(order_lock);
					order.emplace_back("big");
				}
			});
			std::this_thread::sleep_for(ms(100));
			std::thread small([&] {
				// 8 + 1 fits now, but the big one arrived first
				if (Acquire(budget, room, 1, ms(3000))) {
					std::lock_guard<std::mutex> guard(order_lock);
					order.emplace_back("small");
				}
			});
			std::this_thread::sleep_for(ms(200));
			Check(order.empty(), "neither ran while the first holds the room - the small one did not jump");
			Release(budget, room, 8);
			big.join();
			small.join();
			// once the room frees both fit (5 + 1) and are admitted in queue order, but which thread records
			// itself first is a race of its own (a CI flake, 2026-09-23) - so only that both ran
			Check(order.size() == 2, "both ran once the room freed");
		});

		Scenario("a statement that gives up in the middle of the queue does not block the ones behind it", [] {
			StreamBudget budget;
			Room room;
			Acquire(budget, room, 8, ms(0));
			std::thread quitter([&] { Acquire(budget, room, 5, ms(100)); });
			std::this_thread::sleep_for(ms(20));
			std::atomic<bool> got {false};
			std::thread patient([&] { got = Acquire(budget, room, 5, ms(3000)); });
			quitter.join(); // gave up at 100 ms, still behind the holder
			std::this_thread::sleep_for(ms(100));
			Release(budget, room, 8);
			patient.join();
			Check(got, "the one behind the quitter got the room");
		});

		Scenario("priority: a higher-priority statement is served before an earlier, lower one (spec 085)", [] {
			StreamBudget budget;
			Room room;
			Acquire(budget, room, 8, ms(0));
			std::vector<std::string> order;
			std::mutex order_lock;
			auto waiter = [&](const char *name, int64_t priority) {
				// 6 each: after the first is admitted the second no longer fits until it releases, so the recorded
				// order is the queue's
				if (Acquire(budget, room, 6, ms(3000), priority)) {
					{
						std::lock_guard<std::mutex> guard(order_lock);
						order.emplace_back(name);
					}
					std::this_thread::sleep_for(ms(50));
					Release(budget, room, 6);
				}
			};
			std::thread low([&] { waiter("low", 0); });
			std::this_thread::sleep_for(ms(100));
			std::thread high([&] { waiter("high", 10); });
			std::this_thread::sleep_for(ms(100));
			Release(budget, room, 8);
			low.join();
			high.join();
			Check(order.size() == 2 && order[0] == "high", "the later, higher one went first");
		});

		Scenario("aging: a statement that waited long enough overtakes a higher priority (spec 085)", [] {
			StreamBudget budget;
			budget.age_step = ms(100); // one level per 100 ms here; 5 s on a node
			Room room;
			Acquire(budget, room, 8, ms(0));
			std::vector<std::string> order;
			std::mutex order_lock;
			auto waiter = [&](const char *name, int64_t priority) {
				if (Acquire(budget, room, 6, ms(5000), priority)) {
					{
						std::lock_guard<std::mutex> guard(order_lock);
						order.emplace_back(name);
					}
					std::this_thread::sleep_for(ms(50));
					Release(budget, room, 6);
				}
			};
			std::thread old_low([&] { waiter("old", 0); });
			std::this_thread::sleep_for(ms(700)); // aged 7 levels
			std::thread fresh_high([&] { waiter("fresh", 3); });
			std::this_thread::sleep_for(ms(50));
			Release(budget, room, 8);
			old_low.join();
			fresh_high.join();
			Check(order.size() == 2 && order[0] == "old",
			      "the long waiter went first: " + (order.empty() ? std::string("none") : order[0]));
		});

		Scenario("a statement the room fitted is admitted, whatever the room says a moment later", [] {
			// the room is the door's view of what the producing statements hold; one admitted just before may
			// count its bytes after this statement was judged to fit. Judged once: a second look at a room that
			// changed refused a statement that had fitted, its wait not over (the aging scenario's flake)
			StreamBudget budget;
			bool interrupted = false;
			Check(budget.Acquire(nullptr, ms(0), nullptr, interrupted), "the first is admitted");
			int asked = 0;
			auto changes = [&asked](idx_t, idx_t) {
				return asked++ == 0;
			};
			Check(budget.Acquire(changes, ms(0), nullptr, interrupted), "the second fitted, so it is admitted");
			Check(asked == 1, "and the room was asked once: " + std::to_string(asked));
			Check(budget.Now().refused == 0, "nothing was refused");
		});

		Scenario("promises: the producing statements' promises are added up and given back (spec 246)", [] {
			StreamBudget budget;
			bool interrupted = false;
			auto take = [&](idx_t promise) {
				auto fits = [promise](idx_t, idx_t promised) {
					return promised + promise <= 10;
				};
				return budget.Acquire(fits, ms(0), nullptr, interrupted, 0, promise);
			};
			Check(take(6), "6 of 10");
			Check(!take(6), "another 6 does not fit");
			Check(take(4), "4 does: each counts its own");
			Check(budget.Now().promised == 10, "a refused one promised nothing");
			budget.Release(6);
			Check(budget.Now().promised == 4 && budget.Now().producing == 1, "the first gave its 6 back");
			Check(take(6), "so the 6 fits now");
		});

		Scenario("a Flight read shares the promises and not the batches' count (spec 246)", [] {
			StreamBudget budget;
			bool interrupted = false;
			idx_t told = 99;
			auto take = [&](idx_t promise, bool batches) {
				auto fits = [&told, promise](idx_t producing, idx_t promised) {
					told = producing;
					return promised + promise <= 10;
				};
				return budget.Acquire(fits, ms(0), nullptr, interrupted, 0, promise, batches);
			};
			Check(take(7, false), "a read alone runs");
			Check(budget.Now().reading == 1 && budget.Now().producing == 0, "it is no quack statement");
			Check(!take(7, true), "a quack statement waits for the read's memory");
			Check(told == 0, "and is not told of it as a producer of batches");
			Check(take(3, true), "one that fits runs beside it");
			Check(!take(3, false), "and a read waits for both");
			budget.Release(7, false);
			Check(budget.Now().reading == 0 && budget.Now().producing == 1 && budget.Now().promised == 3,
			      "the read gave its own back");
		});

		Scenario("demand: the average of what is promised and asked, a wait between two looks included (spec 246)", [] {
			StreamBudget budget;
			budget.demand_window = ms(200);
			bool interrupted = false;
			auto fits = [](idx_t, idx_t promised) {
				return promised + 8 <= 10;
			};
			Check(budget.Now().demand == 0 && budget.Now().head_promise == 0, "an idle node asks nothing");
			Check(budget.Acquire(fits, ms(0), nullptr, interrupted, 0, 8), "the first runs");
			std::thread waiter([&] {
				bool stopped = false;
				budget.Acquire(fits, ms(600), nullptr, stopped, 0, 8);
			});
			std::this_thread::sleep_for(ms(300));
			Check(budget.Now().head_promise == 8, "the line says what its head asks");
			waiter.join();
			auto now = budget.Now();
			Check(now.queued == 0, "nobody waits at this look");
			Check(now.demand > 10 && now.demand <= 16,
			      "and the demand still shows more than the pool: " + std::to_string(now.demand));
			budget.Release(8);
			std::this_thread::sleep_for(ms(1500));
			Check(budget.Now().demand == 0, "it fades once nothing is asked");
		});

		// --- the door ------------------------------------------------------------------------------
		auto quack_ext = std::string("build/release/extension/quack/quack.duckdb_extension");
		auto httpfs_ext = std::string("build/release/extension/httpfs/httpfs.duckdb_extension");
		if (!FileExists(quack_ext) || !FileExists(httpfs_ext)) {
			std::cout << "  note: no quack build, the door leg is skipped\n";
			return;
		}
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		Exec(con, "LOAD '" + httpfs_ext + "'");
		Exec(con, "LOAD '" + quack_ext + "'");
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store','acl',true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "SET GLOBAL acl_jwks_locations = 'test/idp/'");
		Exec(con, "SELECT acl_define_issuer('test/idp/s', '{\"url\": \"test/idp/s\", \"client\": {\"audiences\": "
		          "[\"api://acl-test\"], \"roles_from\": [\"roles\"], \"attributes\": {\"tid\": \"tenant\"}}}')");
		Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
		// the view's SQL is the administrator's: its work runs on the server, holding the reservation
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.heavy AS SELECT sum(length(md5(md5(md5(i::VARCHAR))))) AS h "
		          "FROM range(15000000) t(i)");
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.light AS SELECT 42 AS answer");
		Exec(con, "ACL ADMIN CREATE ROLE analyst");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
		// room for exactly one producing statement, and a short wait
		Exec(con, "SET GLOBAL acl_node_stream_budget = 1");
		Exec(con, "SET GLOBAL acl_stream_queue_timeout = 1");
		Exec(con, "SELECT acl_quack_serve('quack:localhost:31598', 'budget-server-token')");
		auto through = [&](const std::string &view) {
			return std::string("SELECT * FROM quack_query('quack:localhost:31598', 'SELECT * FROM ") + view +
			       "', token := '" + TOKEN + "')";
		};

		Scenario("the door: a statement that finds the budget full is told why, and runs once it frees", [&] {
			std::atomic<bool> heavy_ok {false};
			std::thread heavy([&] {
				Connection holder(db);
				auto result = holder.Query(through("heavy"));
				heavy_ok = !result->HasError();
			});
			std::this_thread::sleep_for(ms(400));
			Connection second(db);
			auto refused = second.Query(through("light"));
			Check(refused->HasError() && refused->GetError().find("no room for another stream") != std::string::npos,
			      "refused with the reason: " + (refused->HasError() ? refused->GetError() : "it ran"));
			heavy.join();
			Check(heavy_ok, "the holder finished");
			auto after = second.Query(through("light"));
			Check(!after->HasError() && after->RowCount() == 1 &&
			          after->Collection().GetValue(0, 0).GetValue<int32_t>() == 42,
			      "the same statement runs once the room is free");
			auto load = con.Query("SELECT acl_node_load()::VARCHAR");
			if (CheckOk(*load, "acl_node_load answers")) {
				auto json = load->Collection().GetValue(0, 0).ToString();
				Check(json.find("\"refused\":1") != std::string::npos &&
				          json.find("\"producing\":0") != std::string::npos,
				      "the report counts the refusal and nothing producing now: " + json);
			}
		});
		// spec 246: the limit a role's session script sets is what its statements are promised. The budget has room for
		// both statements: only the promises can hold the second back
		Exec(con, "RESET GLOBAL acl_node_stream_budget");
		Exec(con, "SET memory_limit = '4GB'");
		struct Beside {
			std::string error;
			std::string load;
		};
		auto beside_a_heavy_one = [&](const std::string &script) {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "ACL ADMIN ALTER ROLE analyst " + script);
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			std::atomic<bool> heavy_ok {false};
			std::thread heavy([&] {
				Connection holder(db);
				heavy_ok = !holder.Query(through("heavy"))->HasError();
			});
			std::this_thread::sleep_for(ms(400));
			Beside seen;
			// the report first: the heavy statement alone is in it
			seen.load = con.Query("SELECT acl_node_load()::VARCHAR")->Collection().GetValue(0, 0).ToString();
			Connection second(db);
			auto result = second.Query(through("light"));
			seen.error = result->HasError() ? result->GetError() : std::string();
			heavy.join();
			Check(heavy_ok, "the holder finished");
			return seen;
		};
		Scenario("the door: a role's operator_memory_limit is promised to each of its statements (spec 246)", [&] {
			auto big = beside_a_heavy_one("SET SESSION SCRIPT 'SET operator_memory_limit = ''3GB'''");
			Check(big.load.find("\"producing\":1,\"promised_bytes\":3000000000") != std::string::npos,
			      "the report shows the promise: " + big.load);
			Check(big.error.find("no room for another stream") != std::string::npos &&
			          big.error.find("operator_memory_limit") != std::string::npos,
			      "3 GB beside 3 GB of 4: it waits and is told why: " + big.error);
			auto small = beside_a_heavy_one("SET SESSION SCRIPT 'SET operator_memory_limit = ''1GB'''");
			Check(small.error.empty(), "1 GB beside 1 GB: both run: " + small.error);
			auto none = beside_a_heavy_one("DROP SESSION SCRIPT");
			Check(none.error.empty() && none.load.find("\"producing\":1,\"promised_bytes\":0") != std::string::npos,
			      "no limit: no promise, as before: " + none.error + none.load);
		});
		Exec(con, "SELECT acl_quack_stop('quack:localhost:31598')");
	});
}
