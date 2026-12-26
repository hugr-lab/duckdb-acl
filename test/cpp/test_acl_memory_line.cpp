// spec 247: the line statements wait in for memory - reads for each other, within a limit that moves with the free
// memory, computations for the operator_memory_limit of other computations only
#include "acl_test_util.hpp"

#include "acl_memory_ask.hpp"

#include "duckdb/execution/operator/helper/physical_result_collector.hpp"
#include "duckdb/execution/physical_plan_generator.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/prepared_statement_data.hpp"

#include <atomic>
#include <thread>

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
MemoryAsk Compute(idx_t bytes) {
	return Read(0, bytes);
}

//! A read of 250 in a pool of 1000, as the line filled it in
MemoryAsk Forgotten() {
	auto ask = Read(250);
	ask.percent = 100;
	return ask;
}

struct Node {
	MemoryLine line;
	MemoryRoom room;
	idx_t free_percent;
	idx_t max_percent;

	explicit Node(idx_t limit, idx_t free_percent = 25, idx_t max_percent = 25)
	    : free_percent(free_percent), max_percent(max_percent) {
		room.limit = limit;
	}
	bool Take(MemoryAsk ask, ms wait = ms(0), int64_t priority = 0) {
		bool interrupted = false;
		ask.free_percent = free_percent;
		ask.max_percent = max_percent;
		return line.Acquire(
		    ask, [this] { return room; }, std::chrono::steady_clock::now() + wait, nullptr, interrupted, priority);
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
			Check(node.line.Now().read_bytes == 2000 && node.line.Now().refused == 1, "one was refused");
			node.line.Release(Read(400), false);
			Check(node.Take(Read(400)), "one that ends makes room for the next");
		});

		Scenario("the limit moves with the free memory", [] {
			Node node(8000);
			node.room.working = 6000;
			Check(node.Take(Read(400)) && node.Take(Read(400)), "a quarter of the free 2000 is 500");
			node.room.working = 6800;
			Check(!node.Take(Read(400)), "a quarter of 1200 is not enough");
			node.room.working = 1000;
			Check(node.Take(Read(400)), "the computations gave memory back");
		});

		Scenario("what reads were promised counts before they hold it", [] {
			Node node(4000, 25, 100);
			int taken = 0;
			while (node.Take(Read(400))) {
				taken++;
			}
			Check(taken == 7, "though nothing is at work yet: " + std::to_string(taken));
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
			std::this_thread::sleep_for(ms(50));
			Check(node.line.Now().demand_percent == 100, "and is a demand of 100, four times its room as it asks");
			Check(!node.Take(Read(10)), "not a second");
		});

		Scenario("computations: only their limits hold them, and a read never does", [] {
			Node node(4000);
			Check(node.Take(Read(1000)), "a read");
			node.room.working = 4000;
			Check(node.Take(Compute(3000)), "a computation runs in a full pool: duckdb spills");
			Check(!node.Take(Compute(1200)), "a second whose limit does not fit beside them waits");
			node.line.Release(Compute(3000), false);
			Check(node.Take(Compute(3000)) && node.line.Now().compute_bytes == 3000, "its place is given on");
			Node beside(4000, 100, 100);
			Check(beside.Take(Compute(3000)) && beside.Take(Read(500)), "a read beside a computation's limit");
			Check(!beside.Take(Read(600)), "all of them within the pool");
		});

		Scenario("a read that waits holds no computation back", [] {
			Node node(1000);
			Check(node.Take(Read(250)), "the reads' share is taken");
			std::atomic<bool> ran {false};
			std::thread reader([&] { ran = node.Take(Read(250), ms(1500)); });
			std::this_thread::sleep_for(ms(200));
			Check(node.Stuck(), "a read waits");
			Check(node.Take(Compute(300)), "a computation passes it at once");
			node.line.Release(Read(250), false);
			reader.join();
			Check(ran && !node.Stuck(), "and the read runs when its room is there");
		});

		Scenario("a read that waits for a small share holds back none with a larger", [] {
			Node node(1000, 100, 25);
			Check(node.Take(Read(250)), "the small share is taken");
			std::thread small([&] { node.Take(Read(250), ms(600)); });
			std::this_thread::sleep_for(ms(200));
			MemoryAsk large = Read(250);
			large.max_percent = 60;
			bool interrupted = false;
			Check(node.line.Acquire(
			          large, [&] { return node.room; }, std::chrono::steady_clock::now(), nullptr, interrupted),
			      "it passes the one that waits");
			small.join();
		});

		Scenario("a kind's order: priority, then arrival", [] {
			Node node(1000);
			Check(node.Take(Read(250)), "the share is taken");
			std::atomic<int> order {0}, low {0}, high {0};
			std::thread first([&] {
				if (node.Take(Read(250), ms(3000))) {
					low = ++order;
					node.line.Release(Read(250), false);
				}
			});
			std::this_thread::sleep_for(ms(150));
			std::thread second([&] {
				if (node.Take(Read(250), ms(3000), 5)) {
					high = ++order;
					std::this_thread::sleep_for(ms(50));
					node.line.Release(Read(250), false);
				}
			});
			std::this_thread::sleep_for(ms(150));
			node.line.Release(Read(250), false);
			first.join();
			second.join();
			Check(high == 1 && low == 2, "the later one of a higher priority went first");
		});

		Scenario("demand: what is taken and asked, not what is forgotten", [] {
			Node node(1000);
			node.line.demand_window = ms(1);
			Check(node.line.Now().demand_percent == 0, "an idle node asks nothing");
			Check(node.Take(Read(250)), "a read");
			std::this_thread::sleep_for(ms(50));
			Check(node.line.Now().demand_percent == 100, "its client takes the rows: the whole share");
			node.line.SetForgotten(Forgotten(), true);
			std::this_thread::sleep_for(ms(50));
			Check(node.line.Now().demand_percent == 0 && node.line.Now().read_bytes == 250,
			      "forgotten: held, and no demand");
			std::thread waiter([&] { node.Take(Read(200), ms(400)); });
			std::this_thread::sleep_for(ms(150));
			Check(node.line.Now().demand_percent == 80, "one that waits is");
			waiter.join();
			node.line.Release(Forgotten(), true);
			std::this_thread::sleep_for(ms(50));
			Check(node.line.Now().demand_percent == 0 && node.line.Now().reading == 0, "all given back");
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
			run("SET acl_read_buffers_per_thread = '0'");
			expect("SELECT * FROM big", 0, 0);
			for (auto &bad : {"SET acl_read_buffers_per_thread = 'much'", "SET acl_read_buffers_per_thread = NULL",
			                  "SET GLOBAL acl_read_free_percent = 101", "SET GLOBAL acl_read_max_percent = 101"}) {
				Check(con.Query(bad)->HasError(), std::string(bad) + " is refused");
			}
		});
	});
}
