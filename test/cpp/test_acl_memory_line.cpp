// specs 247 and 248: the line statements wait in for memory - reads for each other, within a limit that moves with the
// free memory, computations for the operator_memory_limit of other computations only
#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"

#include "acl_memory_ask.hpp"

#include "duckdb/execution/operator/helper/physical_result_collector.hpp"
#include "duckdb/execution/physical_plan_generator.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/prepared_statement_data.hpp"

#include <atomic>
#include <mutex>
#include <thread>
#include <vector>

using namespace duckdb;
using namespace duckdb::acl;
using namespace acl_test;
using ms = std::chrono::milliseconds;

namespace {

MemoryAsk Read(idx_t bytes, idx_t compute = 0) {
	MemoryAsk ask;
	ask.read = bytes;
	ask.compute = compute;
	return ask;
}
//! One that can use this many threads, each asking as much
MemoryAsk Threads(idx_t threads, idx_t each) {
	auto ask = Read(threads * each);
	ask.threads = threads;
	return ask;
}
MemoryAsk Compute(idx_t bytes) {
	return Read(0, bytes);
}

struct Node {
	//! moved by the scenario alone: a wait lasts until what ends it, however slow the machine is
	TestClock clock;
	//! at each look of a statement that waits
	std::function<void()> on_wait;
	MemoryLine line;
	MemoryRoom room;
	idx_t free_percent;
	idx_t max_percent;
	//! an hour: a scenario's reads count as they asked, unless it says otherwise
	ms warmup {3600 * 1000};
	std::mutex lock;
	std::vector<MemoryAsk> running;

	explicit Node(idx_t limit, idx_t free_percent = 25, idx_t max_percent = 25)
	    : free_percent(free_percent), max_percent(max_percent) {
		room.limit = limit;
		line.clock = clock.Source();
	}
	bool Take(MemoryAsk ask, ms wait = ms(0), int64_t priority = 0) {
		bool interrupted = false;
		ask.free_percent = free_percent;
		ask.max_percent = max_percent;
		ask.warmup = warmup;
		if (!line.Acquire(
		        ask, [this] { return room; }, clock.Now() + wait,
		        [this] {
			        if (on_wait) {
				        on_wait();
			        }
			        return false;
		        },
		        interrupted, priority)) {
			return false;
		}
		std::lock_guard<std::mutex> guard(lock);
		running.push_back(ask);
		return true;
	}
	//! The first that asked this ends
	void End(const MemoryAsk &like) {
		MemoryAsk ended;
		{
			std::lock_guard<std::mutex> guard(lock);
			for (auto it = running.begin(); it != running.end(); ++it) {
				if (it->read == like.read && it->compute == like.compute) {
					ended = *it;
					running.erase(it);
					break;
				}
			}
		}
		Check(ended.Any(), "such a statement runs");
		line.Release(ended);
	}
	MemoryLine::Snapshot Now() {
		return line.Now(room);
	}
	//! Until so many wait
	bool Queued(idx_t count) {
		return Eventually([&] { return Now().queued == count; });
	}
	bool Stuck() {
		return line.Stuck([this] { return room; });
	}
};

} // namespace

int main() {
	return RunMain("the line for memory (spec 247)", [] {
		Scenario("the reads together keep to their share of the pool", [] {
			Node node(8000);
			int taken = 0;
			while (node.Take(Read(400))) {
				taken++;
			}
			Check(taken == 5, "a quarter of 8000 is five reads of 400: " + std::to_string(taken));
			Check(node.Now().read_bytes == 2000 && node.Now().refused == 1, "one was refused");
			node.End(Read(400));
			Check(node.Take(Read(400)), "one that ends makes room for the next");
		});

		Scenario("the limit moves with the free memory", [] {
			Node node(8000);
			node.room.working = 6000;
			Check(node.Take(Read(400)) && node.Take(Read(400)), "there is room");
			node.room.working = 6900;
			Check(!node.Take(Read(400)), "of the free 1100 the two that start take 800");
			node.room.working = 1000;
			Check(node.Take(Read(400)), "the computations gave memory back");
		});

		Scenario("a read starts with one thread's memory and is given more by what is left (spec 254)", [] {
			// the measured case: a pool of 7000, 8 threads, 95 each: 760 asked by every read, and three were its share
			Node node(7000);
			auto given = [&] {
				return node.running.back().threads;
			};
			bool taken = node.Take(Threads(8, 95)); // not in the check: its text may be made first, before one runs
			Check(taken && given() == 8, "a read alone gets all: " + std::to_string(given()));
			idx_t reads = 1, all = 8;
			while (node.Take(Threads(8, 95))) {
				Check(given() >= 1 && given() < 8, "beside others fewer: " + std::to_string(given()));
				all += given();
				reads++;
			}
			Check(reads >= 8 && all * 95 <= 1750,
			      std::to_string(reads) + " reads, " + std::to_string(all) + " threads");
			Check(node.Now().read_bytes == all * 95, "they count for the threads they have");
			for (auto running = node.running; !running.empty(); running.pop_back()) {
				node.End(running.back());
			}
			Check(node.Now().read_bytes == 0 && node.Take(Threads(8, 95)) && given() == 8, "alone again: all");
		});

		Scenario("computations at work leave a read a thread, and its own limit stays promised (spec 254)", [] {
			Node node(7000);
			for (int i = 0; i < 6; i++) {
				Check(node.Take(Compute(512)), "a sort");
			}
			node.room.working = 6500;
			auto given = [&] {
				return node.running.back().threads;
			};
			bool taken = node.Take(Threads(8, 95));
			Check(taken && given() == 5, "500 are free: " + std::to_string(given()));
			Node full(1000);
			Check(full.Take(Compute(900)), "a sort");
			auto both = Threads(8, 95);
			both.compute = 200;
			Check(!full.Take(both), "a join waits for its limit");
			Check(full.Take(Threads(8, 95)) && full.running.back().threads == 1, "a read has the 100 left: one thread");
			Node none(0);
			Check(none.Take(Threads(8, 95)) && none.running.back().threads == 8, "no memory_limit: all");
		});

		Scenario("what reads were promised counts before they hold it", [] {
			Node node(4000, 25, 100);
			int taken = 0;
			while (node.Take(Read(400))) {
				taken++;
			}
			Check(taken == 10, "though nothing is at work yet: " + std::to_string(taken));
		});

		Scenario("a read that has warmed up counts for what is at work, at most what it asked", [] {
			// the measured case: a pool of 4600, reads that ask 381 and hold a fifth of it
			Node node(4600);
			node.warmup = ms(100);
			Check(node.Take(Read(381)) && node.Take(Read(381)) && node.Take(Read(381)), "three start at once");
			node.room.working = 270;
			Check(!node.Take(Read(381)), "a fourth would pass the share as they asked");
			node.on_wait = [&node] {
				node.clock.Advance(ms(50));
			};
			Check(node.Take(Read(381), ms(2000)), "and starts once they count for what they hold");
			node.clock.Advance(ms(150));
			Check(node.Now().read_bytes == 270 && node.Now().reading == 4, "270, all four together");
			node.room.working = 4000;
			Check(node.Now().read_bytes == 4 * 381, "never more than they asked, whoever holds the rest");
			Check(!node.Take(Read(381)), "and that is the share");
		});

		Scenario("reads that hold all they asked leave no more room than before", [] {
			Node node(1000);
			node.warmup = ms(0);
			Check(node.Take(Read(200)), "a read");
			node.room.working = 200;
			Check(!node.Take(Read(200)), "a second would pass a quarter of the pool");
			node.room.working = 0;
			Check(node.Take(Read(200)), "nothing at work: it starts");
		});

		Scenario("a computation's limit counts all along", [] {
			Node node(1000);
			node.warmup = ms(0);
			Check(node.Take(Compute(700)) && !node.Take(Compute(400)), "it may still grow to it");
			Check(node.Now().compute_bytes == 700 && !node.Take(Read(100, 400)), "whatever is at work");
		});

		Scenario("the percentages are the session's: one group's reads may have more of the pool", [] {
			Node node(4000, 25, 10);
			Check(node.Take(Read(400)) && !node.Take(Read(400)), "a tenth of the pool is one read");
			node.max_percent = 50;
			Check(node.Take(Read(400)), "a session with a half of it starts beside it");
		});

		Scenario("a read alone runs, whatever the room", [] {
			Node node(1000);
			node.room.working = 1000;
			Check(node.Take(Read(1000)), "the first");
			node.line.demand_window = ms(1);
			node.clock.Advance(ms(50));
			Check(node.Now().demand_percent == 100, "and is a demand of 100, four times its room as it asks");
			Check(!node.Take(Read(10)), "not a second");
		});

		Scenario("a statement that must not wait is counted, whether or not it fits", [] {
			Node node(4000);
			auto first = Read(1000);
			Check(node.Take(first) && !node.Take(Read(100)), "the reads' share is taken");
			auto beside = Read(300);
			beside.warmup = node.warmup;
			beside.max_percent = node.max_percent;
			beside.free_percent = node.free_percent;
			Check(!node.line.Join(beside, [&node] { return node.room; }), "it is told it does not fit (spec 273)");
			auto small = Read(0);
			small.compute = 10;
			Check(node.line.Join(small, [&node] { return node.room; }), "one that fits is told so");
			node.line.Release(small);
			Check(node.Now().read_bytes == 1300 && node.Now().reading == 2, "it runs, and counts");
			node.End(first);
			Check(!node.Take(Read(800)), "others wait for its memory");
			node.line.Release(beside);
			Check(node.Now().reading == 0 && node.Take(Read(800)), "until it ends");
			// spec 254: nor does it take every thread for that
			Node busy(4000);
			auto waits_for = Read(500);
			Check(busy.Take(waits_for), "a read");
			auto join = [&busy](MemoryAsk ask) {
				ask.free_percent = busy.free_percent;
				ask.max_percent = busy.max_percent;
				ask.warmup = busy.warmup;
				busy.line.Join(ask, [&busy] { return busy.room; });
				return ask;
			};
			auto joined = join(Threads(8, 50));
			Check(joined.threads == 2 && busy.Now().read_bytes == 600, "a quarter of the 500 left: two threads of 50");
			busy.line.Release(joined);
			Check(join(Threads(8, 500)).threads == 1, "one at least");
		});

		Scenario("computations: only their limits hold them, and a read never does", [] {
			Node node(4000);
			Check(node.Take(Read(1000)), "a read");
			node.room.working = 4000;
			Check(node.Take(Compute(3000)), "a computation runs in a full pool: duckdb spills");
			Check(!node.Take(Compute(1200)), "a second whose limit does not fit beside them waits");
			node.End(Compute(3000));
			Check(node.Take(Compute(3000)) && node.Now().compute_bytes == 3000, "its place is given on");
			Node beside(4000, 100, 100);
			Check(beside.Take(Compute(3000)) && beside.Take(Read(500)), "a read beside a computation's limit");
			Check(!beside.Take(Read(600)), "all of them within the pool");
		});

		Scenario("a read that waits holds no computation back", [] {
			Node node(1000);
			Check(node.Take(Read(250)), "the reads' share is taken");
			std::atomic<bool> ran {false};
			std::thread reader([&] { ran = node.Take(Read(250), ms(1500)); });
			Check(Eventually([&] { return node.Stuck(); }), "a read waits");
			Check(node.Take(Compute(300)), "a computation passes it at once");
			node.End(Read(250));
			reader.join();
			Check(ran && !node.Stuck(), "and the read runs when its room is there");
		});

		Scenario("a read that waits for a small share holds back none with a larger", [] {
			Node node(1000, 100, 25);
			Check(node.Take(Read(250)), "the small share is taken");
			std::thread small([&] { node.Take(Read(250), ms(600)); });
			Check(node.Queued(1), "another waits for it");
			MemoryAsk large = Read(250);
			large.max_percent = 60;
			bool interrupted = false;
			Check(node.line.Acquire(
			          large, [&] { return node.room; }, node.clock.Now(), nullptr, interrupted),
			      "it passes the one that waits");
			node.clock.Advance(ms(600));
			small.join();
		});

		Scenario("a kind's order: priority, then arrival", [] {
			Node node(1000);
			Check(node.Take(Read(250)), "the share is taken");
			std::atomic<int> order {0}, low {0}, high {0};
			std::thread first([&] {
				if (node.Take(Read(250), ms(3000))) {
					low = ++order;
					node.End(Read(250));
				}
			});
			Check(node.Queued(1), "the first waits");
			std::thread second([&] {
				if (node.Take(Read(250), ms(3000), 5)) {
					high = ++order;
					node.End(Read(250));
				}
			});
			Check(node.Queued(2), "the second behind it");
			node.End(Read(250));
			first.join();
			second.join();
			Check(high == 1 && low == 2, "the later one of a higher priority went first");
		});

		Scenario("demand: what is taken and asked, not what is forgotten", [] {
			Node node(1000);
			node.line.demand_window = ms(1);
			Check(node.Now().demand_percent == 0, "an idle node asks nothing");
			Check(node.Take(Read(250)), "a read");
			node.clock.Advance(ms(50));
			Check(node.Now().demand_percent == 100, "its client takes the rows: the whole share");
			node.line.SetForgotten(node.running[0], true);
			node.clock.Advance(ms(50));
			Check(node.Now().demand_percent == 0 && node.Now().read_bytes == 250, "forgotten: held, and no demand");
			std::thread waiter([&] { node.Take(Read(200), ms(400)); });
			Check(node.Queued(1), "another waits");
			node.clock.Advance(ms(150));
			Check(node.Now().demand_percent == 80, "one that waits is");
			node.clock.Advance(ms(250));
			waiter.join();
			node.End(Read(250));
			node.clock.Advance(ms(50));
			Check(node.Now().demand_percent == 0 && node.Now().reading == 0, "all given back");
		});

		Scenario("demand: a read that has warmed up is asked for as much as it holds", [] {
			Node node(1000);
			node.line.demand_window = ms(1);
			node.warmup = ms(200);
			Check(node.Take(Read(250)), "a read");
			node.room.working = 50;
			node.clock.Advance(ms(50));
			Check(node.Now().demand_percent == 100, "it starts: the share");
			node.clock.Advance(ms(250));
			node.Now();
			node.clock.Advance(ms(50));
			Check(node.Now().demand_percent == 20, "a fifth of it: " + std::to_string(node.Now().demand_percent));
		});

		Scenario("no memory_limit: nothing waits", [] {
			Node node(0);
			Check(node.Take(Read(1 << 30)) && node.Take(Read(1 << 30)) && node.Take(Compute(1 << 30)), "all run");
		});

		DuckDB db(nullptr);
		Connection con(db);
		auto run = [&](const std::string &sql) {
			auto result = con.Query(sql);
			Check(!result->HasError(), sql + ": " + (result->HasError() ? result->GetError() : ""));
		};
		run("SET threads = 4");
		run("CREATE TABLE big AS SELECT i AS id, i % 1000 AS k FROM range(1000000) t(i)");
		run("CREATE TABLE two AS SELECT i AS id, i % 1000 AS k FROM range(200000) t(i)");
		run("CREATE TABLE small AS SELECT i AS k FROM range(1000) t(i)");
		run("SET acl_read_buffers_per_thread = '10MB'");
		auto asks = [&](const std::string &sql) {
			MemoryAsk seen;
			ClientConfig::GetConfig(*con.context).get_result_collector = [&](ClientContext &context,
			                                                                 PreparedStatementData &data) {
				seen = MemoryAskOf(context, data.physical_plan->Root());
				return PhysicalResultCollector::GetResultCollector(context, data);
			};
			auto result = con.Query(sql);
			ClientConfig::GetConfig(*con.context).get_result_collector = nullptr;
			Check(!result->HasError(), sql + ": " + (result->HasError() ? result->GetError() : ""));
			return seen;
		};
		get_result_collector_t hook;
		auto same = [](QueryResult &a, QueryResult &b) {
			return a.Equals(b);
		};
		auto expect = [&](const std::string &sql, idx_t read_mb, idx_t compute_mb) {
			auto seen = asks(sql);
			Check(seen.read == read_mb * 1000000 && seen.compute == compute_mb * 1000000,
			      sql + " asks " + std::to_string(seen.read) + " and " + std::to_string(seen.compute));
		};

		Scenario("a plan's read: the scan whose rows go out as they are taken", [&] {
			expect("SELECT * FROM big", 40, 0);
			expect("SELECT id + 1 FROM big WHERE k = 3", 40, 0);
			expect("SELECT * FROM two", 20, 0);
			expect("SELECT * FROM two UNION ALL SELECT * FROM big", 40, 0);
			expect("SELECT * FROM small", 0, 0);
			expect("SELECT 1", 0, 0);
			expect("SELECT * FROM big JOIN small USING (k)", 40, 0);
			expect("WITH m AS MATERIALIZED (SELECT * FROM small) SELECT * FROM big, m WHERE big.k = m.k AND big.id < 9",
			       40, 0);
			run("PREPARE p AS SELECT * FROM big WHERE id > $1");
			expect("EXECUTE p(5)", 40, 0);
		});

		Scenario("a plan's read runs with the threads it was given (spec 254)", [&] {
			run("SET preserve_insertion_order = true");
			run("PRAGMA enable_profiling = 'no_output'"); // the execution profile walks the plan too
			for (auto threads : {1, 2, 4}) {
				ClientConfig::GetConfig(*con.context).get_result_collector = [&](ClientContext &context,
				                                                                 PreparedStatementData &data) {
					LimitReadThreads(*data.physical_plan, threads, 4);
					LimitReadThreads(*data.physical_plan, threads, 4); // a plan that runs again
					return PhysicalResultCollector::GetResultCollector(context, data);
				};
				for (std::string sql :
				     {"SELECT * FROM big", "SELECT id, k FROM big JOIN small USING (k)",
				      "SELECT * FROM big UNION ALL SELECT * FROM two", "SELECT * FROM big LIMIT 700000",
				      "WITH m AS MATERIALIZED (SELECT * FROM two) SELECT m.id, m.k FROM m UNION ALL SELECT * FROM m"}) {
					auto limited = con.Query("SELECT count(*), sum(id) FROM big"); // the hook on a plan that is no read
					Check(!limited->HasError(), "a computation runs");
					auto result = con.Query(sql);
					if (!CheckOk(*result, sql)) {
						continue;
					}
					ClientConfig::GetConfig(*con.context).get_result_collector.swap(hook);
					auto plain = con.Query(sql);
					ClientConfig::GetConfig(*con.context).get_result_collector.swap(hook);
					// a join gives its rows in no order of its own
					Check(sql.find("JOIN") == std::string::npos ? same(*plain, *result)
					                                            : plain->RowCount() == result->RowCount(),
					      sql + ": the same rows in the same order with " + std::to_string(threads));
				}
				ClientConfig::GetConfig(*con.context).get_result_collector = nullptr;
			}
			run("PRAGMA disable_profiling");
		});

		Scenario("a plan that computes first is no read", [&] {
			expect("SELECT * FROM big ORDER BY k, id", 0, 0);
			expect("SELECT k, count(*) FROM big GROUP BY k", 0, 0);
			expect("SELECT count(*) FROM big", 0, 0);
			expect("SELECT * FROM big ORDER BY id LIMIT 10", 0, 0);
			expect("SELECT id, row_number() OVER (PARTITION BY k ORDER BY id) FROM big", 0, 0);
			expect("CREATE OR REPLACE TABLE copied AS SELECT * FROM big", 0, 0);
		});

		Scenario("operator_memory_limit is asked by what computes, and by no read", [&] {
			run("SET operator_memory_limit = '100MB'");
			expect("SELECT * FROM big", 40, 0);
			expect("SELECT * FROM big ORDER BY k, id", 0, 100);
			expect("SELECT k::VARCHAR, count(*) FROM big GROUP BY ALL", 0, 100);
			expect("SELECT * FROM big JOIN two USING (id)", 40, 100);
			expect("CREATE OR REPLACE TABLE copied AS SELECT * FROM big ORDER BY k", 0, 100);
			run("RESET operator_memory_limit");
		});

		Scenario("the setting: a session's own over the node's, 0 for none, a size or an error", [&] {
			run("SET GLOBAL acl_read_buffers_per_thread = '20MB'");
			expect("SELECT * FROM big", 40, 0);
			run("RESET acl_read_buffers_per_thread");
			run("SET GLOBAL acl_read_max_percent = 30");
			Check(asks("SELECT * FROM big").max_percent == 30 && asks("SELECT * FROM big").free_percent == 25,
			      "the node's percentages");
			run("SET acl_read_max_percent = 60");
			run("SET acl_read_free_percent = 5");
			Check(asks("SELECT * FROM big").max_percent == 60 && asks("SELECT * FROM big").free_percent == 5,
			      "and a session's own");
			Check(asks("SELECT * FROM big").warmup == ms(5000), "the default");
			run("SET acl_read_warmup = 2");
			Check(asks("SELECT * FROM big").warmup == ms(2000), "a session's own warm-up");
			run("SET acl_read_buffers_per_thread = '0'");
			expect("SELECT * FROM big", 0, 0);
			for (auto &bad : {"SET acl_read_buffers_per_thread = 'much'", "SET acl_read_buffers_per_thread = NULL",
			                  "SET GLOBAL acl_read_free_percent = 101", "SET GLOBAL acl_read_max_percent = 101",
			                  "SET GLOBAL acl_read_warmup = NULL", "SET GLOBAL acl_read_warmup = 86401",
			                  "SET acl_operator_memory_limit = 'much'", "SET acl_operator_memory_limit = NULL"}) {
				Check(con.Query(bad)->HasError(), std::string(bad) + " is refused");
			}
		});
	});
}
