// The line producing quack statements wait in (spec 080; since spec 187 for room in the pool): a statement
// that finds no room waits by priority then arrival and is refused - with the reason - when the wait runs
// out. The line itself (header-only) under threads, with a stand-in for the room (bytes held against a
// budget, as the door's AclQuackStreamRoom judges them), then the door: one heavy statement holds the only
// room, a second client is told why it cannot run, and runs once it can.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_clock.hpp"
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

//! The line with a clock the scenario moves and a stand-in for the room: the bytes the producing statements hold
//! against a budget
struct Line {
	TestClock clock;
	StreamBudget budget;
	std::atomic<idx_t> held {0};
	idx_t total = 10;

	Line() {
		budget.clock = clock.Source();
	}
	//! `on_wait` is called at each look of a statement that waits, and says whether its client went away
	bool Acquire(idx_t bytes, ms wait = ms(0), int64_t priority = 0, const std::function<bool()> &on_wait = nullptr,
	             bool *was_interrupted = nullptr) {
		bool interrupted = false;
		auto fits = [this, bytes](idx_t) {
			return total == 0 || held + bytes <= total;
		};
		auto admitted = budget.Acquire(fits, wait, on_wait, interrupted, priority);
		if (was_interrupted) {
			*was_interrupted = interrupted;
		}
		// counted only now, as the door does: whoever is admitted meanwhile did not see these bytes. A scenario about
		// the order must not judge by them (OneAtATime)
		held += admitted ? bytes : 0;
		return admitted;
	}
	void Release(idx_t bytes) {
		held -= bytes;
		budget.Release();
	}
	//! Until so many wait
	bool Queued(idx_t count) {
		return Eventually([&] { return budget.Now().queued == count; });
	}
};

//! Statements that run one at a time and write their names down while they do: the order is the line's, whatever the
//! threads do
struct OneAtATime {
	Line &line;
	std::vector<std::string> order {};
	std::vector<std::thread> threads {};

	//! Returns when it waits, behind those before it
	void Add(const std::string &name, int64_t priority) {
		threads.emplace_back([this, name, priority] {
			bool interrupted = false;
			if (line.budget.Acquire([](idx_t) { return false; }, ms(3000), nullptr, interrupted, priority)) {
				order.push_back(name);
				line.budget.Release();
			}
		});
		Check(line.Queued(threads.size()), name + " waits");
	}
	std::string Order() {
		std::string text;
		for (auto &thread : threads) {
			thread.join();
		}
		for (auto &name : order) {
			text += (text.empty() ? "" : ", ") + name;
		}
		return text;
	}
};

bool FileExists(const std::string &path) {
	std::ifstream file(path);
	return file.good();
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("the node's stream budget (spec 080)", [&] {
		Scenario("a lone stream bigger than the room runs; no budget admits everything", [] {
			Line line;
			Check(line.Acquire(100), "admitted with nothing else producing - it must run eventually");
			Check(!line.Acquire(1), "and while it holds the room, the next one is not");
			line.Release(100);
			Line open;
			open.total = 0;
			Check(open.Acquire(100) && open.Acquire(100), "no budget: everything is admitted");
		});

		Scenario("a statement waits for room and runs when it frees", [] {
			Line line;
			line.Acquire(8);
			std::atomic<bool> got {false};
			std::thread waiter([&] { got = line.Acquire(5, ms(3000)); });
			Check(line.Queued(1) && !got, "it waits in the queue");
			line.Release(8);
			waiter.join();
			Check(got, "admitted once the room freed");
			Check(line.budget.Now().producing == 1, "and it produces");
		});

		Scenario("room that frees elsewhere is seen: the line polls it", [] {
			Line line;
			line.Acquire(8);
			std::atomic<bool> got {false};
			std::thread waiter([&] { got = line.Acquire(5, ms(3000)); });
			Check(line.Queued(1), "it waits");
			line.held -= 8; // a stream's batches freed - the line is not told, as the pool does not tell it
			waiter.join();
			Check(got, "admitted once the bytes were freed, though nothing released a place in the line");
		});

		Scenario("a wait that runs out is refused and counted; an interrupted one is not counted", [] {
			Line line;
			line.Acquire(8);
			int looks = 0;
			Check(!line.Acquire(5, ms(150), 0,
			                    [&] {
				                    line.clock.Advance(ms(50));
				                    looks++;
				                    return false;
			                    }),
			      "refused after its wait");
			Check(looks == 3, "and not before it: " + std::to_string(looks));
			Check(line.budget.Now().refused == 1 && line.budget.Now().queued == 0, "counted, and out of the queue");
			bool interrupted = false;
			Check(!line.Acquire(
			          5, ms(3000), 0, [] { return true; }, &interrupted) &&
			          interrupted,
			      "a client that went away stops waiting at once");
			Check(line.budget.Now().refused == 1, "not a refusal of the node's: the client left");
		});

		Scenario("arrival order: a small statement behind a big one does not jump the queue", [] {
			Line line;
			line.Acquire(8);
			std::atomic<bool> big {false}, small {false};
			std::atomic<int> looks {0};
			std::thread first([&] { big = line.Acquire(5, ms(3000)); });
			Check(line.Queued(1), "the big one waits");
			// 8 + 1 fits now, but the big one arrived first
			std::thread second([&] {
				small = line.Acquire(1, ms(3000), 0, [&] {
					looks++;
					return false;
				});
			});
			Check(Eventually([&] { return looks >= 2; }), "the small one looked twice");
			Check(!big && !small, "neither ran while the first holds the room - the small one did not jump");
			line.Release(8);
			first.join();
			second.join();
			Check(big && small, "both ran once the room freed");
		});

		Scenario("a statement that gives up in the middle of the queue does not block the ones behind it", [] {
			Line line;
			line.Acquire(8);
			std::atomic<bool> gave_up {false}, got {false};
			std::thread quitter([&] { gave_up = !line.Acquire(5, ms(100)); });
			Check(line.Queued(1), "one waits");
			std::thread patient([&] { got = line.Acquire(5, ms(3000)); });
			Check(line.Queued(2), "another behind it");
			line.clock.Advance(ms(100));
			quitter.join();
			Check(gave_up && !got && line.Queued(1), "the first gave up, the holder still there");
			line.Release(8);
			patient.join();
			Check(got, "the one behind the quitter got the room");
		});

		Scenario("priority: a higher-priority statement is served before an earlier, lower one (spec 085)", [] {
			Line line;
			line.Acquire(8);
			OneAtATime waiting {line};
			waiting.Add("low", 0);
			waiting.Add("high", 10);
			line.Release(8);
			auto order = waiting.Order();
			Check(order == "high, low", "the later, higher one went first: " + order);
		});

		Scenario("aging: a statement that waited long enough overtakes a higher priority (spec 085)", [] {
			Line line;
			line.budget.age_step = ms(100); // one level per 100 ms here; 5 s on a node
			line.Acquire(8);
			OneAtATime waiting {line};
			waiting.Add("old", 0);
			line.clock.Advance(ms(300));
			waiting.Add("level", 3);     // as high by now, but later
			line.clock.Advance(ms(400)); // the old one aged 7 levels, this one 4
			waiting.Add("fresh", 8);
			line.Release(8);
			auto order = waiting.Order();
			Check(order == "fresh, old, level", "by what they waited: " + order);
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
		// more rows than any share of the streams here holds: whoever reads some and stops keeps it producing
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.wide AS SELECT i, md5(i::VARCHAR) AS h FROM range(20000000) t(i)");
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.heavy AS SELECT sum(length(md5(i::VARCHAR))) AS h "
		          "FROM range(1000000) t(i)");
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

		auto says = [&](const std::string &key) -> int64_t {
			auto json = con.Query("SELECT acl_node_load()::VARCHAR")->Collection().GetValue(0, 0).ToString();
			auto at = json.find("\"" + key + "\":");
			return at == std::string::npos ? -1 : std::stoll(json.substr(at + key.size() + 3));
		};
		//! A statement that produces for as long as the scenario wants: its client took the first rows and no more
		struct Holder {
			Connection client;
			unique_ptr<QueryResultStream<>> rows;

			Holder(DuckDB &db, const std::string &sql) : client(db) {
				rows = make_uniq<QueryResultStream<>>(client.Submit(sql));
				auto first = rows->Fetch();
				Check(first && first->size() > 0, "the first rows came");
			}
			//! The rest of them; what ended it, if it was an error
			std::string Drain() {
				for (auto more = rows->Fetch(); more && more->size() > 0; more = rows->Fetch()) {
				}
				return rows->HasError() ? rows->GetError() : std::string();
			}
		};
		// the node counts a statement for a moment after its client has the answer: its numbers are waited for too
		auto idle = [&] {
			return Eventually([&] { return says("producing") == 0; });
		};

		Scenario("the door: a statement that finds the budget full is told why, and runs once it frees", [&] {
			Connection second(db);
			{
				Holder holder(db, through("wide"));
				auto refused = second.Query(through("light"));
				Check(refused->HasError() &&
				          refused->GetError().find("no room for another stream") != std::string::npos,
				      "refused with the reason: " + (refused->HasError() ? refused->GetError() : "it ran"));
			}
			Check(idle(), "the holder is gone");
			auto after = second.Query(through("light"));
			Check(!after->HasError() && after->RowCount() == 1 &&
			          after->Collection().GetValue(0, 0).GetValue<int32_t>() == 42,
			      "the same statement runs once the room is free");
			Check(idle(), "and ends");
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
			Check(waited >= 1000000, "... and how long the refused one waited: " + std::to_string(waited));
		});
		Scenario("the door: a statement cancelled in the line spoils none of its connection's next ones", [&] {
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 600"); // no wait here ends by itself
			Connection client(db);
			Exec(client, std::string("ATTACH 'quack:localhost:31598' AS remote (TYPE quack, TOKEN '") + TOKEN + "')");
			auto light = "SELECT * FROM remote.query('SELECT * FROM light')";
			auto error = [&] {
				auto result = client.Query(light);
				return result->HasError() ? result->GetError() : std::string();
			};
			Check(error().empty(), "the connection works");
			//! What the client's statement answers when `then` happens while it stands in the line
			auto in_line = [&](const std::function<void()> &then) {
				std::string answer;
				std::thread waits([&] { answer = error(); });
				Check(Eventually([&] { return says("queued") == 1; }), "it stands in the line");
				then();
				waits.join();
				return answer;
			};
			auto holder = make_uniq<Holder>(db, through("wide"));
			// quack's client hears of its cancel when the node answers: the line has to move for that
			auto cancelled = in_line([&] {
				client.Interrupt();
				holder.reset();
			});
			Check(cancelled.find("nterrupt") != std::string::npos, "it waited and was cancelled: " + cancelled);
			// it waits too: only a statement in the line looks whether it was cancelled
			Check(idle(), "nothing runs");
			holder = make_uniq<Holder>(db, through("wide"));
			auto after = in_line([&] { holder.reset(); });
			Check(after.empty(), "the next one waits and answers: " + after);
			// a refused statement's client cancels it as well, when it is over
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 0");
			Check(idle(), "nothing runs");
			holder = make_uniq<Holder>(db, through("wide"));
			auto refused = error();
			Check(refused.find("no room") != std::string::npos, "refused: " + refused);
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 600");
			after = in_line([&] { holder.reset(); });
			Check(after.empty(), "the one after a refusal too: " + after);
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
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.narrow AS SELECT i FROM range(2000000) t(i)");
		Exec(con, "ACL ADMIN CREATE RESOURCE GROUP readers");
		Exec(con, "ACL ADMIN GRANT RESOURCE GROUP readers TO ROLE analyst");
		auto script = [&](const std::string &sql) {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
			Exec(con, "ACL ADMIN ALTER RESOURCE GROUP readers SET SESSION SCRIPT '" + sql + "'");
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
		};
		auto error_of = [&](const std::string &view) {
			Connection client(db);
			auto result = client.Query(through(view));
			return result->HasError() ? result->GetError() : std::string();
		};
		Scenario("the door: a computation waits for the limits of others, a read and a small one do not", [&] {
			script("SET operator_memory_limit = ''3GB''");
			// a share far smaller than the sorted rows, with room for one more: the sort produces until they are read
			Exec(con, "SET GLOBAL acl_quack_target_batch_bytes = 1000000");
			Exec(con, "SET GLOBAL acl_node_stream_budget = " + std::to_string(2 * says("admit_bytes")));
			Holder computing(db, through("sorted"));
			Check(Eventually([&] { return says("promised_bytes") == 3000000000 && says("reading") == 0; }),
			      "its limit is what it asks");
			auto small = error_of("light");
			Check(small.empty(), "one that asks nothing passes it: " + small);
			auto second = error_of("sorted");
			Check(second.find("no room for another stream") != std::string::npos &&
			          second.find("to compute") != std::string::npos,
			      "3 GB beside 3 GB of 4 waits and is told why: " + second);
			Check(Eventually([&] { return says("producing") == 1; }), "the first is there all along");
			auto first = computing.Drain();
			Check(first.empty(), "the first finished: " + first);
			Check(Eventually([&] { return says("promised_bytes") == 0; }), "and gave its place back");
			Exec(con, "RESET GLOBAL acl_node_stream_budget");
			Exec(con, "RESET GLOBAL acl_quack_target_batch_bytes");
		});
		Scenario("the door: reads keep to the group's share, and a forgotten one gives way", [&] {
			// 4 threads: 400 MB a read, of a tenth of the pool; counted as asked all along, however long this takes
			const std::string starting = "; SET acl_read_warmup = 3600";
			script("SET acl_read_buffers_per_thread = ''100MB''; SET acl_read_max_percent = 10" + starting);
			Exec(con, "SET GLOBAL acl_flight_stream_idle = 0");
			Holder held(db, through("wide"));
			Check(Eventually([&] { return says("reading") == 1 && says("promised_bytes") == 400000000; }),
			      "it asks for four threads");
			auto waited = error_of("narrow");
			Check(waited.find("no room for another stream") != std::string::npos &&
			          waited.find("to read") != std::string::npos,
			      "a second read waits: " + waited);
			Check(error_of("heavy").empty(), "a computation does not");
			script("SET acl_read_max_percent = 50" + starting);
			Check(error_of("narrow").empty(), "nor a read of a group that may have more");
			script("SET acl_read_max_percent = 10" + starting);
			Exec(con, "SET GLOBAL acl_flight_stream_idle = 2");
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 600");
			auto after = error_of("narrow");
			Check(after.empty(), "the read nobody takes gave way: " + after);
			auto told = held.Drain();
			Check(told.find("another statement needed its memory") != std::string::npos,
			      "and its client is told: " + told);
		});
		Scenario("the door: a statement starts beside a stream when others fill the pool (spec 254)", [&] {
			script("SET acl_read_buffers_per_thread = ''0''");
			Exec(con, "SET GLOBAL acl_node_stream_budget = 200000000");
			// connected before the pool is full: a client that comes then is another line's to refuse
			Connection client(db);
			Exec(client, std::string("ATTACH 'quack:localhost:31598' AS remote (TYPE quack, TOKEN '") + TOKEN + "')");
			auto light = "SELECT * FROM remote.query('SELECT * FROM light')";
			Check(!client.Query(light)->HasError(), "the connection works");
			auto parked = says("parked");
			auto held = make_uniq<Holder>(db, through("wide"));
			Check(Eventually([&] { return says("parked") > parked && says("producing") == 1; }),
			      "it produces still: its batches wait for the streams' share");
			// what a computation holds and cannot spill; the pool has less left than a stream is judged by, and enough
			// for the few pages the small one needs
			auto &buffers = BufferManager::GetBufferManager(*db.instance);
			auto left = idx_t(says("admit_bytes")) / 2;
			buffers.ReserveMemory(left);
			vector<idx_t> taken;
			for (idx_t step = idx_t(1) << 30; step >= (idx_t(1) << 20);) {
				try {
					buffers.ReserveMemory(step);
					taken.push_back(step);
				} catch (std::exception &) {
					step /= 2;
				}
			}
			buffers.FreeReservedMemory(left);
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
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 600");
		});
		Exec(con, "SELECT acl_quack_stop('quack:localhost:31598')");
	});
}
