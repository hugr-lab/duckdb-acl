// A quack stream's batches inside duckdb's buffer pool (spec 187): a sealed batch takes its bytes from the
// pool before it is published, gives them back when its memory is freed, and a batch the pool refuses parks
// its producer - except the batch its stream's client waits for next, which always gets in. The decision
// (header-only) first, then the door: several clients read big results through a small budget and all of
// them finish, with every byte back in the pool afterwards.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"

#include "acl_stream_pool.hpp"

#include <atomic>
#include <fstream>
#include <thread>
#include <vector>

using namespace duckdb;
using namespace duckdb::acl;
using namespace acl_test;

namespace {

const char *const TOKEN =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBp"
    "Oi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUiLCJyb2xlcyI6WyJhbmFseXN0Il0sInRpZCI6ImFjbWUifQ.C"
    "2rTehH2D3jptrk0TWAepMNA5XjhgHBCEYVr1NzJm7xa7ygxGtgCV9NpejZV3FFT2ex7QaC5xaoFHy59n5VbOw8I9t5_5qUvGkbDu"
    "SvyEYCLBlzdSczLOn7Su7k9rSIsMVvmbamtp_IhgyF1_ct0e1hm03Q2Vrm509omfcDvs9W8AyV9aPHUWui8bC-7hzw__gyiiZsRH"
    "8PEqZr3JqSPL5FdHp54d7YdGkgMZAR-TkB68NhjvcEmIaNG4Dr2ncL78Brj21nwtTIo3HbeNmhKzUbEp0uwH_-XkV2kxkKQXc2Ty"
    "sjble9-G50jiFYfciBfmh6rGkct3o-XcVwdC3YV1A";

//! A pool stand-in: `room` bytes it gives, what it was asked to force
struct FakePool {
	idx_t room = 0;
	idx_t forced = 0;
	std::function<bool(idx_t)> Reserve() {
		return [this](idx_t n) {
			if (n > room) {
				return false;
			}
			room -= n;
			return true;
		};
	}
	std::function<void(idx_t)> Force() {
		return [this](idx_t n) {
			forced += n;
		};
	}
};

bool FileExists(const std::string &path) {
	std::ifstream file(path);
	return file.good();
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("a quack stream's batches in the buffer pool (spec 187)", [&] {
		using Admit = StreamPool::Admit;

		Scenario("a batch the pool has room for is reserved and counted; a retry is not counted twice", [] {
			StreamPool pool;
			StreamPool::Stream stream;
			FakePool fake;
			fake.room = 100;
			Check(pool.Decide(stream, 1, 40, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::RESERVED, "reserved");
			Check(pool.Decide(stream, 1, 40, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::AGAIN,
			      "the same batch again (the stream buffer said full) is admitted before");
			Check(pool.Now().held == 40 && fake.room == 60, "counted once: " + std::to_string(pool.Now().held));
			Check(!pool.Pressed(stream), "room: not pressed");
			pool.Freed(stream, 1, 40);
			Check(pool.Now().held == 0 && stream.pending.empty(), "dropped from the buffer unpopped: nothing held");
		});

		Scenario("no room: a batch behind a pending one parks; the one the client waits for gets in", [] {
			StreamPool pool;
			StreamPool::Stream stream;
			FakePool fake;
			fake.room = 50;
			Check(pool.Decide(stream, 2, 40, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::RESERVED,
			      "batch 2 (produced first, in parallel) reserved");
			Check(pool.Decide(stream, 3, 40, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::PARKED,
			      "batch 3: no room, and batch 2 waits for its client before it - parked");
			Check(pool.Decide(stream, 1, 40, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::FORCED,
			      "batch 1: no room, but the client waits for it and nothing was sent - it gets in");
			Check(fake.forced == 40 && pool.Now().forced == 1 && pool.Now().parked == 1,
			      "forced into the account, parked counted");
			Check(pool.Pressed(stream), "the stream is marked: a cache keeping its payloads lets them go");
		});

		Scenario("spec 269: a load's client numbers its batches - sent backwards, few get in before their turn", [] {
			StreamPool pool;
			StreamPool::Stream stream;
			FakePool fake;
			auto decide = [&](idx_t index) {
				return pool.Decide(stream, index, 40, 0, fake.Reserve(), fake.Force(), nullptr, false, true);
			};
			idx_t in = 0;
			for (idx_t index = 1000; index > 1; index--) {
				in += decide(index) == Admit::FORCED ? 1 : 0;
			}
			Check(in == StreamPool::LOAD_AHEAD, "in: " + std::to_string(in));
			Check(decide(1) == Admit::FORCED, "the one the statement waits for gets in");
			pool.Popped(stream, 1);
			Check(decide(3) == Admit::PARKED, "3 is not the next");
			Check(decide(2) == Admit::FORCED, "2 is");
			// taken out of order, as a scan without an order takes them
			pool.Popped(stream, 1000);
			pool.Popped(stream, 2);
			Check(decide(3) == Admit::FORCED, "3 now");
		});

		Scenario("a stream short of room is told so until a batch of it finds room again", [] {
			StreamPool pool;
			StreamPool::Stream stream;
			FakePool fake;
			Check(pool.Decide(stream, 1, 40, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::FORCED, "1 in");
			Check(pool.ShortOfRoom(stream), "short of room: its window keeps one batch");
			pool.Popped(stream, 1);
			Check(pool.Decide(stream, 2, 40, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::FORCED,
			      "1 sent: 2 is the head now, whatever was sent - the window bounds what the client holds");
			fake.room = 100;
			pool.Popped(stream, 2);
			Check(pool.Decide(stream, 3, 40, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::RESERVED &&
			          !pool.ShortOfRoom(stream) && pool.Pressed(stream),
			      "room again: no longer short; still marked pressed for a cache");
			pool.Freed(stream, 1, 40);
			pool.Freed(stream, 2, 40);
			pool.Freed(stream, 3, 40);
			Check(pool.Now().held == 0, "all freed");
		});

		Scenario("the budget bounds what the streams hold together, whatever room the pool has", [] {
			StreamPool pool;
			StreamPool::Stream a;
			StreamPool::Stream b;
			FakePool fake;
			fake.room = 1000;
			Check(pool.Decide(a, 1, 60, 100, fake.Reserve(), fake.Force(), nullptr) == Admit::RESERVED, "a: in budget");
			Check(pool.Decide(a, 2, 60, 100, fake.Reserve(), fake.Force(), nullptr) == Admit::PARKED,
			      "a's next is past the budget and 1 waits before it: parked");
			Check(pool.Decide(b, 1, 60, 100, fake.Reserve(), fake.Force(), nullptr) == Admit::FORCED,
			      "b holds nothing: its first gets in past the budget - every stream makes progress");
			Check(pool.Now().held == 120, "held 120 of a budget of 100: one batch past it per stream at most");
		});

		Scenario("a parked producer is woken by a pop and by a free", [] {
			StreamPool pool;
			StreamPool::Stream stream;
			FakePool fake;
			auto signal = make_shared_ptr<InterruptDoneSignalState>();
			InterruptState interrupt {weak_ptr<InterruptDoneSignalState>(signal)};
			Check(pool.Decide(stream, 1, 10, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::FORCED, "head in");
			Check(pool.Decide(stream, 2, 10, 0, fake.Reserve(), fake.Force(), interrupt) == Admit::PARKED,
			      "parked with its interrupt");
			std::atomic<bool> woken {false};
			std::thread waiter([&] {
				signal->Await();
				woken = true;
			});
			std::this_thread::sleep_for(std::chrono::milliseconds(50));
			Check(!woken, "nothing wakes it before the pop");
			pool.Popped(stream, 1);
			waiter.join();
			Check(woken, "the pop of the batch before it woke the parked producer");
			Check(pool.Decide(stream, 2, 10, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::FORCED,
			      "after the pop, the retry gets in as the head");
			auto again = make_shared_ptr<InterruptDoneSignalState>();
			InterruptState second {weak_ptr<InterruptDoneSignalState>(again)};
			Check(pool.Decide(stream, 3, 10, 0, fake.Reserve(), fake.Force(), second) == Admit::PARKED,
			      "3 waits behind 2");
			std::thread freed([&] { again->Await(); });
			pool.Freed(stream, 1, 10);
			freed.join(); // returns only once the free woke it
			// a state that cannot be called back is skipped, never thrown out of a free (a destructor)
			StreamPool::Stream other;
			pool.Decide(other, 1, 10, 0, fake.Reserve(), fake.Force(), nullptr);
			InterruptState none;
			Check(pool.Decide(other, 2, 10, 0, fake.Reserve(), fake.Force(), none) == Admit::PARKED, "parked again");
			pool.Freed(other, 1, 10);
			pool.Freed(stream, 2, 10);
			Check(pool.Now().held == 0 && stream.pending.empty(), "all freed");
		});

		Scenario("a parked producer's retry wakes nobody: no room was made (spec 230)", [] {
			StreamPool pool;
			StreamPool::Stream stream;
			FakePool fake;
			auto signal = make_shared_ptr<InterruptDoneSignalState>();
			InterruptState interrupt {weak_ptr<InterruptDoneSignalState>(signal)};
			Check(pool.Decide(stream, 1, 10, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::FORCED, "head in");
			Check(pool.Decide(stream, 2, 10, 0, fake.Reserve(), fake.Force(), interrupt) == Admit::PARKED, "2 parks");
			pool.Grow(10); // batch 3's build
			std::atomic<bool> woken {false};
			std::thread waiter([&] {
				signal->Await();
				woken = true;
			});
			pool.StepAside(10);
			Check(pool.Decide(stream, 3, 10, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::PARKED, "3 parks");
			pool.Grow(10);
			std::this_thread::sleep_for(std::chrono::milliseconds(100));
			Check(!woken, "3's try did not wake 2");
			Check(pool.Now().held == 20, "3's build counted as before its try");
			pool.Close(stream);
			waiter.join();
			Check(pool.Decide(stream, 2, 10, 0, fake.Reserve(), fake.Force(), nullptr) == Admit::CLOSED,
			      "the abort woke 2, and nothing parks on a closed stream");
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
		Exec(con, "ACL ADMIN CREATE VIRTUAL VIEW c.big AS SELECT i, md5(i::VARCHAR) AS h FROM range(2000000) t(i)");
		Exec(con, "CREATE TABLE stored AS SELECT i, md5(i::VARCHAR) AS h FROM range(2000000) t(i)");
		Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.stored AS memory.main.stored");
		Exec(con, "ACL ADMIN CREATE ROLE analyst");
		Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
		// small batches, and room in the budget for none: each waits (parked) or, the one its client waits for, goes in
		// over it (forced). With room for a few, clients that keep up on a slow runner never ran out of it
		Exec(con, "SET GLOBAL acl_quack_target_batch_bytes = 262144");
		Exec(con, "SET GLOBAL acl_node_stream_budget = 1");
		Exec(con, "SET GLOBAL acl_default_doors = 'flight,quack'");
		Exec(con, "SELECT acl_quack_serve('quack:localhost:31599', 'pool-server-token')");

		Scenario("the door: clients reading past the budget all finish, and every byte goes back", [&] {
			const int clients = 4;
			std::vector<std::thread> threads;
			std::atomic<int> right {0};
			std::vector<std::string> errors(clients);
			for (int c = 0; c < clients; c++) {
				threads.emplace_back([&, c] {
					Connection reader(db);
					auto result = reader.Query("SELECT count(*), sum(i) FROM quack_query('quack:localhost:31599', "
					                           "'SELECT * FROM big', token := '" +
					                           std::string(TOKEN) + "')");
					if (result->HasError()) {
						errors[c] = result->GetError();
						return;
					}
					auto count = result->Collection().GetValue(0, 0).GetValue<int64_t>();
					auto sum = result->Collection().GetValue(1, 0).ToString();
					if (count == 2000000 && sum == "1999999000000") {
						right++;
					} else {
						errors[c] = "count " + std::to_string(count) + ", sum " + sum;
					}
				});
			}
			for (auto &thread : threads) {
				thread.join();
			}
			std::string seen;
			for (auto &error : errors) {
				seen += error.empty() ? "" : error + "; ";
			}
			Check(right == clients, "every client read the whole result: " + seen);
			auto load = con.Query("SELECT acl_node_load()::VARCHAR");
			if (CheckOk(*load, "acl_node_load answers")) {
				auto json = load->Collection().GetValue(0, 0).ToString();
				Check(json.find("\"held_bytes\":0,") != std::string::npos,
				      "no stream holds anything once they ended: " + json);
				// parked or forced is the runner's timing; parking itself is judged without it by the scenarios above
				auto number = [&](const std::string &key) -> int64_t {
					auto at = json.find("\"" + key + "\":");
					return at == std::string::npos ? -1 : std::stoll(json.substr(at + key.size() + 3));
				};
				Check(number("parked") > 0 || number("forced") > 0, "and the budget had no room on the way: " + json);
			}
			// spec 190: the tag also counts what the registries and the audit keep - the streams' share is the rest
			Exec(con, "SELECT acl_audit_flush()");
			auto extension_bytes =
			    con.Query("SELECT (SELECT memory_usage_bytes FROM duckdb_memory() WHERE tag = 'EXTENSION') - "
			              "(SELECT sum(value) FROM acl_metrics() WHERE name IN ('acl.audit.held_bytes', "
			              "'acl.registries.held_bytes'))::BIGINT");
			if (CheckOk(*extension_bytes, "duckdb_memory answers")) {
				Check(extension_bytes->RowCount() == 1 &&
				          extension_bytes->Collection().GetValue(0, 0).GetValue<int64_t>() == 0,
				      "the pool's EXTENSION account holds no stream's bytes: " +
				          (extension_bytes->RowCount() ? extension_bytes->Collection().GetValue(0, 0).ToString()
				                                       : std::string("no row")));
			}
		});

		Scenario("the door: a stream nobody reads waits still, and its abort ends it (spec 230)", [&] {
			auto number = [&](const std::string &key) -> int64_t {
				auto load = con.Query("SELECT acl_node_load()::VARCHAR");
				auto json = load->HasError() ? std::string() : load->Collection().GetValue(0, 0).ToString();
				auto at = json.find("\"" + key + "\":");
				return at == std::string::npos ? -1 : std::stoll(json.substr(at + key.size() + 3));
			};
			// room for several streams to produce at once, and far less than their results
			Exec(con, "SET GLOBAL acl_node_stream_budget = 33554432");
			// several streams: the producers of one wake the others' (one stream's single producer has nobody to wake)
			vector<unique_ptr<Connection>> readers;
			vector<unique_ptr<QueryResultStream<>>> streams;
			for (int r = 0; r < 4; r++) {
				readers.push_back(make_uniq<Connection>(db));
				streams.push_back(make_uniq<QueryResultStream<>>(readers.back()->Submit(
				    "SELECT i, h FROM quack_query('quack:localhost:31599', 'SELECT * FROM big', token := '" +
				    std::string(TOKEN) + "')")));
				auto first = streams.back()->Fetch();
				Check(first && first->size() > 0, "the first rows came");
			}
			// the readers stop here: the producers fill the budget and park
			Check(Eventually([&] { return number("parked") > 0; }), "the producers park");
			// filling the budget takes as long as it takes; once full, a second passes with hardly a try
			int64_t before = 0, after = 0;
			bool quiet = Eventually([&] {
				before = number("parked");
				std::this_thread::sleep_for(std::chrono::seconds(1));
				after = number("parked");
				return after - before < 1000;
			});
			// a producer parks again only when a batch left: some thousands here, tens of thousands when they wake each
			// other
			Check(before > 0 && before < 15000,
			      "the producers parked, each try for room made: " + std::to_string(before));
			Check(quiet, "and wait without retrying: " + std::to_string(before) + " -> " + std::to_string(after) +
			                 " in a second");
			for (auto &reader : readers) {
				reader->Interrupt();
			}
			for (auto &stream : streams) {
				stream->Close();
			}
			streams.clear();
			int64_t held = -1;
			Eventually([&] { return (held = number("held_bytes")) == 0; });
			Check(held == 0, "the abandoned stream gave its bytes back: " + std::to_string(held));
		});
		Scenario("the door: a silent client's unread result is released, a slow one's is not (spec 230)", [&] {
			auto held = [&]() -> int64_t {
				auto load = con.Query("SELECT acl_node_load()::VARCHAR");
				auto json = load->HasError() ? std::string() : load->Collection().GetValue(0, 0).ToString();
				auto at = json.find("\"held_bytes\":");
				return at == std::string::npos ? -1 : std::stoll(json.substr(at + 13));
			};
			Exec(con, "SET GLOBAL acl_quack_unread_silence_max = 1");
			// the client asked for 6 s of its own: a heartbeat every 2 s, and it is not gone before 6 s without one
			Exec(con, "ATTACH 'quack:localhost:31599' AS paused (TYPE quack, TOKEN '" + std::string(TOKEN) +
			              "', HEARTBEAT_TIMEOUT 6)");
			Connection reading(db);
			QueryResultStream<> stream(reading.Submit("SELECT i, h FROM paused.main.big"));
			auto first = stream.Fetch();
			Check(first && first->size() > 0, "the first rows came");
			std::this_thread::sleep_for(std::chrono::seconds(9)); // longer than any bound, its heartbeats arriving
			Check(held() > 0, "a client that only reads slowly keeps its result: " + std::to_string(held()));
			// the client is gone: nothing of it arrives, and nobody else comes to the door
			Exec(con, "SET GLOBAL acl_quack_debug_heartbeats_ignored = true");
			auto silent_at = std::chrono::steady_clock::now();
			int64_t left = -1;
			Eventually([&] { return (left = held()) == 0; });
			// 6 s after its last heartbeat, which came within the 2 s before
			auto silent = std::chrono::duration<double>(std::chrono::steady_clock::now() - silent_at).count();
			Check(silent > 2,
			      "not before the client's own timeout, whatever the bound: " + std::to_string(silent) + " s");
			Check(left == 0, "a silent client's result is released: " + std::to_string(left));
			auto counted = con.Query("SELECT value::BIGINT FROM acl_metrics() WHERE name = 'acl.streams.released'");
			if (CheckOk(*counted, "acl_metrics answers")) {
				Check(counted->RowCount() == 1 && counted->Collection().GetValue(0, 0).GetValue<int64_t>() == 1,
				      "and counted");
			}
			std::this_thread::sleep_for(std::chrono::seconds(7)); // past its own timeout again: the connection stays
			Exec(con, "SET GLOBAL acl_quack_debug_heartbeats_ignored = false");
			// it comes back: that result is over, with the reason - its connection is not
			std::string error;
			try {
				while (auto chunk = stream.Fetch()) {
					if (chunk->size() == 0) {
						break;
					}
				}
				if (stream.HasError()) {
					error = stream.GetError();
				}
			} catch (std::exception &ex) {
				error = ex.what();
			}
			Check(error.find("the client was silent for 6 s") != std::string::npos, "and says why: " + error);
			auto again = con.Query("SELECT count(*)::BIGINT FROM paused.main.big");
			if (CheckOk(*again, "the same connection answers the next statement")) {
				Check(again->Collection().GetValue(0, 0).GetValue<int64_t>() > 0, "with its rows");
			}
			Exec(con, "RESET GLOBAL acl_quack_unread_silence_max");
			con.Query("DETACH paused");
		});
		Scenario("the door: a read refused for memory leaves the client's transaction alive (spec 253)", [&] {
			// far less than the open read's result: it is still at work when the second one comes
			Exec(con, "SET GLOBAL acl_node_stream_budget = 33554432");
			Exec(con, "SET GLOBAL acl_read_max_percent = 1");
			Exec(con, "SET GLOBAL acl_stream_queue_timeout = 1");
			for (auto name : {"holder", "writer"}) {
				Exec(con, "ATTACH 'quack:localhost:31599' AS " + std::string(name) + " (TYPE quack, TOKEN '" +
				              std::string(TOKEN) + "')");
			}
			auto remote = [&](const std::string &sql) {
				return con.Query("SELECT * FROM quack_query_by_name('writer', '" + sql + "')");
			};
			Connection reading(db);
			{
				QueryResultStream<> held(reading.Submit("SELECT i, h FROM holder.main.stored"));
				auto first = held.Fetch();
				Check(first && first->size() > 0, "a read is open");
				CheckOk(*remote("BEGIN"), "a transaction begins");
				auto refused = remote("SELECT * FROM stored");
				Check(refused->HasError() &&
				          refused->GetError().find("no room for another stream") != std::string::npos,
				      "a second read is refused: " + (refused->HasError() ? refused->GetError() : "it ran"));
				CheckOk(*remote("SELECT 1"), "the transaction's next statement runs");
				CheckOk(*remote("COMMIT"), "and it commits");
				CheckOk(*remote("BEGIN"), "another one begins");
				Check(remote("SELECT * FROM stored")->HasError(), "a read is refused in it");
				Check(remote("SELECT * FROM nowhere")->HasError(), "then a statement fails by itself");
				Check(remote("SELECT 1")->HasError(), "which ends the transaction as ever: only a refusal does not");
				CheckOk(*remote("ROLLBACK"), "rolled back");
			}
			Exec(con, "RESET GLOBAL acl_read_max_percent");
			Exec(con, "RESET GLOBAL acl_stream_queue_timeout");
			con.Query("DETACH holder");
			con.Query("DETACH writer");
		});
		Exec(con, "SELECT acl_quack_stop('quack:localhost:31599')");
	});
}
