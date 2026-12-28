// The line producing quack statements wait in (spec 080; since spec 187 for room in the pool): a statement
// that finds no room waits by priority then arrival and is refused - with the reason - when the wait runs
// out. The line itself (header-only) under threads, with a stand-in for the room (bytes held against a
// budget, as the door's AclQuackStreamRoom judges them), then the door: one heavy statement holds the only
// room, a second client is told why it cannot run, and runs once it can.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include "acl_stream_budget.hpp"

#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/storage/buffer_manager.hpp"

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
	auto fits = [&room, bytes](idx_t) {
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
			auto changes = [&asked](idx_t) {
				return asked++ == 0;
			};
			Check(budget.Acquire(changes, ms(0), nullptr, interrupted), "the second fitted, so it is admitted");
			Check(asked == 1, "and the room was asked once: " + std::to_string(asked));
			Check(budget.Now().refused == 0, "nothing was refused");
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
		Exec(con, "SET GLOBAL acl_default_doors = 'flight,quack'");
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
			auto metric = [&](const std::string &name, const std::string &attributes) {
				auto value = con.Query("SELECT coalesce(sum(value), 0)::BIGINT FROM acl_metrics() WHERE name = '" +
				                       name + "' AND attributes LIKE '%" + attributes + "%'");
				return value->HasError() ? -1 : value->Collection().GetValue(0, 0).GetValue<int64_t>();
			};
			Check(metric("acl.streams.queue_passed", "refused") == 1, "the line's counter says one was refused");
			Check(metric("acl.streams.queue_passed", "at_once") >= 2, "... and that the others found room");
			auto waited = metric("acl.streams.queue_wait_us", "stream");
			Check(waited >= 900000 && waited < 3000000,
			      "... and how long the refused one waited: " + std::to_string(waited));
		});
		Scenario("the door: a statement cancelled in the line spoils none of its connection's next ones", [&] {
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 20");
			Connection client(db);
			Exec(client, std::string("ATTACH 'quack:localhost:31598' AS remote (TYPE quack, TOKEN '") + TOKEN + "')");
			auto light = "SELECT * FROM remote.query('SELECT * FROM light')";
			Check(!client.Query(light)->HasError(), "the connection works");
			auto beside_heavy = [&](const std::function<void()> &run) {
				std::thread heavy([&] {
					Connection holder(db);
					holder.Query(through("heavy"));
				});
				std::this_thread::sleep_for(ms(300));
				run();
				heavy.join();
			};
			std::string cancelled;
			beside_heavy([&] {
				std::thread waits([&] {
					auto result = client.Query(light);
					cancelled = result->HasError() ? result->GetError() : "it ran";
				});
				std::this_thread::sleep_for(ms(300));
				client.Interrupt();
				waits.join();
			});
			Check(cancelled.find("nterrupt") != std::string::npos, "it waited and was cancelled: " + cancelled);
			// it waits too: only a statement in the line looks whether it was cancelled
			beside_heavy([&] {
				auto after = client.Query(light);
				Check(!after->HasError(),
				      "the next one waits and answers: " + (after->HasError() ? after->GetError() : ""));
			});
			// a refused statement's client cancels it as well, when it is over
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 0");
			beside_heavy([&] {
				auto refused = client.Query(light);
				Check(refused->HasError() && refused->GetError().find("no room") != std::string::npos,
				      "refused: " + (refused->HasError() ? refused->GetError() : "it ran"));
				Exec(con, "SET GLOBAL acl_stream_queue_timeout = 20");
				auto after = client.Query(light);
				Check(!after->HasError(),
				      "the one after a refusal too: " + (after->HasError() ? after->GetError() : ""));
			});
			Exec(client, "DETACH remote");
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 1");
		});
		// spec 247: what a resource group's session script sets is what its statements ask
		Exec(con, "RESET GLOBAL acl_node_stream_budget");
		Exec(con, "SET memory_limit = '4GB'");
		Exec(con, "SET threads = 4");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.sorted AS SELECT md5(md5(md5(md5(i::VARCHAR)))) AS h "
		          "FROM range(6000000) t(i) ORDER BY h LIMIT 3000000 OFFSET 2999990");
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.wide AS SELECT i, md5(i::VARCHAR) AS h FROM range(20000000) t(i)");
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.narrow AS SELECT i FROM range(2000000) t(i)");
		Exec(con, "ACL ADMIN CREATE RESOURCE GROUP readers");
		Exec(con, "ACL ADMIN GRANT RESOURCE GROUP readers TO ROLE analyst");
		auto script = [&](const std::string &sql) {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "ACL ADMIN ALTER RESOURCE GROUP readers SET SESSION SCRIPT '" + sql + "'");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
		};
		auto says = [&](const std::string &key) -> int64_t {
			auto json = con.Query("SELECT acl_node_load()::VARCHAR")->Collection().GetValue(0, 0).ToString();
			auto at = json.find("\"" + key + "\":");
			return at == std::string::npos ? -1 : std::stoll(json.substr(at + key.size() + 3));
		};
		auto error_of = [&](const std::string &view) {
			Connection client(db);
			auto result = client.Query(through(view));
			return result->HasError() ? result->GetError() : std::string();
		};
		Scenario("the door: a computation waits for the limits of others, a read and a small one do not", [&] {
			script("SET operator_memory_limit = ''3GB''");
			std::atomic<bool> done {false};
			std::string first;
			std::thread computing([&] {
				first = error_of("sorted");
				done = true;
			});
			for (int i = 0; i < 100 && says("promised_bytes") != 3000000000; i++) {
				std::this_thread::sleep_for(ms(20));
			}
			Check(says("promised_bytes") == 3000000000 && says("reading") == 0, "its limit is what it asks");
			auto small = error_of("light");
			Check(small.empty() && !done, "one that asks nothing passes it: " + small);
			auto second = error_of("sorted");
			Check(done || (second.find("no room for another stream") != std::string::npos &&
			               second.find("to compute") != std::string::npos),
			      "3 GB beside 3 GB of 4 waits and is told why: " + second);
			computing.join();
			Check(first.empty(), "the first finished: " + first);
			Check(says("promised_bytes") == 0, "and gave its place back");
		});
		Scenario("the door: reads keep to the group's share, and a forgotten one gives way", [&] {
			// 4 threads: 400 MB a read, of a tenth of the pool
			script("SET acl_read_buffers_per_thread = ''100MB''; SET acl_read_max_percent = 10");
			Exec(con, "SET GLOBAL acl_flight_stream_idle = 0");
			Connection reader(db);
			auto held = make_uniq<QueryResultStream<>>(reader.Submit(through("wide")));
			auto rows = held->Fetch();
			Check(rows && rows->size() > 0, "the first rows came");
			Check(says("reading") == 1 && says("promised_bytes") == 400000000, "it asks for four threads");
			auto waited = error_of("narrow");
			Check(waited.find("no room for another stream") != std::string::npos &&
			          waited.find("to read") != std::string::npos,
			      "a second read waits: " + waited);
			Check(error_of("heavy").empty(), "a computation does not");
			script("SET acl_read_max_percent = 50");
			Check(error_of("narrow").empty(), "nor a read of a group that may have more");
			script("SET acl_read_max_percent = 10");
			Exec(con, "SET GLOBAL acl_flight_stream_idle = 2");
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 20");
			auto after = error_of("narrow");
			Check(after.empty(), "the read nobody takes gave way: " + after);
			while ((rows = held->Fetch()) && rows->size() > 0) {
			}
			Check(held->HasError() && held->GetError().find("another statement needed its memory") != std::string::npos,
			      "and its client is told: " + (held->HasError() ? held->GetError() : std::string("no error")));
			held.reset();
		});
		Scenario("the door: a statement starts beside a stream when others fill the pool (spec 254)", [&] {
			script("SET acl_read_buffers_per_thread = ''0''");
			Exec(con, "SET GLOBAL acl_node_stream_budget = 200000000");
			// connected before the pool is full: a client that comes then is another line's to refuse
			Connection client(db);
			Exec(client, std::string("ATTACH 'quack:localhost:31598' AS remote (TYPE quack, TOKEN '") + TOKEN + "')");
			auto light = "SELECT * FROM remote.query('SELECT * FROM light')";
			Check(!client.Query(light)->HasError(), "the connection works");
			Connection reader(db);
			auto held = make_uniq<QueryResultStream<>>(reader.Submit(through("wide")));
			auto rows = held->Fetch();
			Check(rows && rows->size() > 0, "a stream is open");
			std::this_thread::sleep_for(ms(500));
			Check(says("producing") == 1, "and produces still: its batches wait for the streams' share");
			// what a computation holds and cannot spill
			auto &buffers = BufferManager::GetBufferManager(*db.instance);
			vector<idx_t> taken;
			for (idx_t step = idx_t(1) << 30; step >= (idx_t(1) << 20);) {
				try {
					buffers.ReserveMemory(step);
					taken.push_back(step);
				} catch (std::exception &) {
					step /= 2;
				}
			}
			// no wait: the stream beside it may end by itself when the pool is full
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 0");
			auto served = client.Query(light);
			auto small = served->HasError() ? served->GetError() : std::string();
			for (auto bytes : taken) {
				buffers.FreeReservedMemory(bytes);
			}
			Check(small.empty(), "it is served: " + small);
			held.reset();
			Exec(client, "DETACH remote");
			Exec(con, "RESET GLOBAL acl_node_stream_budget");
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 20");
		});
		Exec(con, "SELECT acl_quack_stop('quack:localhost:31598')");
	});
}
