// What a node short of memory does (spec 259): when the pool's limit goes down, by how much, how low, and when it comes
// back; when statements end, in which order, and that neither is taken from once that gives nothing back.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include "acl_memory_guard.hpp"

using namespace acl_test;
using duckdb::acl::MemoryGuard;
using duckdb::acl::MemoryPlaces;
using duckdb::acl::NodeMemory;
using std::chrono::milliseconds;

static constexpr uint64_t MB = 1ULL << 20;

//! A node of 10 GiB with a reserve of 1.5: the line is at 8704 MB, statements end from 9472 MB
static NodeMemory Node(uint64_t used, uint64_t pool_used, uint64_t pool_limit, uint64_t cache = 0) {
	NodeMemory now;
	now.limit = 10240 * MB;
	now.reserve = 1536 * MB;
	now.used = used * MB;
	now.pool_set = 6656 * MB;
	now.pool_limit = pool_limit * MB;
	now.pool_used = pool_used * MB;
	now.pool_cache = cache * MB;
	return now;
}

int main(int argc, char *argv[]) {
	return RunMain("a node short of memory (spec 259)", [&] {
		auto at = MemoryGuard::Clock::now();
		{
			MemoryGuard guard;
			auto step = guard.Look(Node(6000, 4000, 6656), at);
			Check(step.pool_limit == 0 && !step.closed && !step.give_back && !step.end_statement, "room: nothing");
			NodeMemory free = Node(9000, 4000, 6656);
			free.limit = 0;
			step = guard.Look(free, at);
			Check(step.pool_limit == 0 && !step.closed && !step.end_statement, "no container's limit: nothing");
		}
		{
			// 3 GiB beside the pool: the pool may have 8704 - 3072 = 5632
			MemoryGuard guard;
			auto step = guard.Look(Node(7072, 4000, 6656), at);
			Check(step.pool_limit == 5632 * MB, "the limit goes to what fits");
			Check(!step.closed && !step.end_statement, "before the line is reached");
			// a look that sees the pool moved and the container not yet moves nothing
			MemoryGuard twice;
			twice.Look(Node(6000, 4500, 6656), at);
			step = twice.Look(Node(7500, 4000, 6656), at + milliseconds(250));
			Check(step.pool_limit == 0, "one look is not believed");
			step = twice.Look(Node(7500, 4000, 6656), at + milliseconds(500));
			Check(step.pool_limit == (8704 - 3500) * MB, "two are");
			// a little too much goes down by a step
			MemoryGuard little;
			step = little.Look(Node(6060, 4000, 6656), at);
			Check(step.pool_limit == (6656 - 256) * MB, "by 256 MB at least");
			MemoryGuard deep;
			step = deep.Look(Node(9000, 500, 6656), at);
			Check(step.pool_limit == 1664 * MB, "a quarter is the floor");
			step = deep.Look(Node(9000, 500, 1664), at + milliseconds(250));
			Check(step.pool_limit == 0, "and nothing goes under it");
		}
		{
			// closed by what is held less the cache duckdb drops, as the load report judges
			MemoryGuard guard;
			Check(guard.Look(Node(8800, 6000, 5000), at).closed, "past the line nobody new");
			Check(!guard.Look(Node(8800, 6000, 5000, 1000), at).closed, "a cache is no shortage");
		}
		{
			// freed pages are asked back past the line, each five seconds
			MemoryGuard guard;
			Check(guard.Look(Node(8800, 6000, 5000), at).give_back, "past the line");
			Check(!guard.Look(Node(8800, 6000, 5000), at + milliseconds(4900)).give_back, "not at each look");
			Check(guard.Look(Node(8800, 6000, 5000), at + milliseconds(5000)).give_back, "again after five seconds");
			Check(!guard.Look(Node(8000, 6000, 6656), at + milliseconds(20000)).give_back, "never with room");
			// ... and while the limit is lowered: what an idle allocator keeps would hold it down
			Check(guard.Look(Node(8000, 6000, 5000), at + milliseconds(30000)).give_back, "with a lowered limit too");
			Check(!guard.Look(Node(8000, 6000, 5000), at + milliseconds(34900)).give_back, "no more often");
		}
		{
			// back up after ten seconds of room, by what had room all along
			MemoryGuard guard;
			Check(guard.Look(Node(5000, 3000, 4000), at).pool_limit == 0, "room is waited for");
			guard.Look(Node(5500, 3000, 4000), at + milliseconds(5000));
			guard.Look(Node(5500, 3000, 4000), at + milliseconds(5250)); // 2500 beside it: 6204 fits
			auto step = guard.Look(Node(5000, 3000, 4000), at + milliseconds(10000));
			Check(step.pool_limit == 6204 * MB, "to what fitted at its worst");
			MemoryGuard broken;
			broken.Look(Node(5000, 3000, 4000), at);
			broken.Look(Node(8000, 3000, 4000), at + milliseconds(5000));
			broken.Look(Node(8000, 3000, 4000), at + milliseconds(5250)); // 5000 beside it: no room
			broken.Look(Node(5000, 3000, 3704), at + milliseconds(6000));
			step = broken.Look(Node(5000, 3000, 3704), at + milliseconds(10250));
			Check(step.pool_limit == 0, "a rush in between starts the wait anew");
			Check(broken.Look(Node(5000, 3000, 3704), at + milliseconds(16250)).pool_limit == 6656 * MB, "all of it");
		}
		{
			// the pool gives and the container does not get: with room left the limit goes no lower
			MemoryGuard guard;
			auto step = guard.Look(Node(8600, 5000, 5400), at);
			Check(step.pool_limit == 5104 * MB, "down");
			guard.Lowered(8600 * MB, 5000 * MB, at);
			guard.Look(Node(8600, 4600, 5104), at + milliseconds(2750));
			step = guard.Look(Node(8600, 4600, 5104), at + milliseconds(3000));
			Check(step.pool_limit == 0, "400 MB given, none came back");
			step = guard.Look(Node(8600, 4600, 5104), at + milliseconds(8000));
			Check(step.pool_limit == 0 && !guard.Stuck(), "nor later");
			// past the line it does: what took the memory may be another that grows
			step = guard.Look(Node(9000, 4600, 5104), at + milliseconds(9000));
			Check(step.pool_limit == (8704 - 4000) * MB && guard.Stuck(), "past the line it goes on");
			// it did come back: further down
			MemoryGuard helps;
			helps.Look(Node(9000, 5000, 5000), at);
			helps.Lowered(9000 * MB, 5000 * MB, at);
			step = helps.Look(Node(8800, 4600, 4704), at + milliseconds(3000));
			step = helps.Look(Node(8800, 4600, 4704), at + milliseconds(3250));
			Check(step.pool_limit > 0 && !helps.Stuck(), "200 of 400 came back");
			// pinned: statements' turn, though the limit should go down
			MemoryGuard pinned;
			step = pinned.Look(Node(9600, 5000, 5000), at);
			Check(step.pool_limit > 0 && !step.end_statement, "the pool first");
			pinned.Pinned(at);
			step = pinned.Look(Node(9600, 5000, 5000), at + milliseconds(250));
			Check(step.pool_limit == 0 && step.end_statement, "then a statement");
		}
		{
			// one statement each half second while it helps; two for nothing are the last
			MemoryGuard guard;
			auto node = [](uint64_t used) {
				return Node(used, 1000, 1664);
			};
			Check(!guard.Look(node(9400), at).end_statement, "below the second line none ends");
			Check(guard.Look(node(9900), at).end_statement, "past it one does");
			guard.Ended(9900 * MB, at);
			Check(!guard.Look(node(9900), at + milliseconds(250)).end_statement, "half a second for it");
			Check(guard.Look(node(9800), at + milliseconds(500)).end_statement, "it helped, not enough: the next");
			guard.Ended(9800 * MB, at + milliseconds(500));
			Check(guard.Look(node(9800), at + milliseconds(1000)).end_statement, "it did not: one more");
			guard.Ended(9800 * MB, at + milliseconds(1000));
			Check(!guard.Look(node(9800), at + milliseconds(1500)).end_statement, "two for nothing: it gets time");
			Check(guard.Look(node(9800), at + milliseconds(4000)).end_statement && guard.Stuck(),
			      "one in three seconds");
			guard.Ended(9800 * MB, at + milliseconds(4000));
			Check(!guard.Look(node(9900), at + milliseconds(6900)).end_statement, "no sooner");
			Check(guard.Look(node(9900), at + milliseconds(7000)).end_statement, "and the next");
			guard.Look(node(8000), at + milliseconds(9250));
			Check(!guard.Stuck(), "there was room again");
			MemoryGuard late;
			late.Look(node(9900), at);
			late.Ended(9900 * MB, at);
			late.Ended(9900 * MB, at + milliseconds(500));
			Check(late.Look(node(9700), at + milliseconds(2000)).end_statement, "it came back late: the next");
		}
		{
			MemoryPlaces places;
			std::string order;
			auto add = [&](const char *name, bool writes) {
				MemoryPlaces::Statement statement;
				statement.writes = writes;
				statement.end = [&order, name]() -> duckdb::shared_ptr<void> {
					order += name;
					return nullptr;
				};
				return places.Add(std::move(statement));
			};
			Check(!places.EndOne(), "nobody runs");
			add("a", false);
			add("b", false);
			add("w", true);
			auto over = add("x", false);
			add("c", false);
			places.Remove(over);
			Check(!places.EndOne(), "the guard has not looked at them yet");
			places.Look();
			Check(!places.EndOne(), "they may be over by its next look");
			add("n", false);
			places.Look();
			while (places.EndOne()) {
			}
			Check(order == "cbaw", "the last to start first, a write last, a new one not yet, each once: " + order);
			places.Look();
			while (places.EndOne()) {
			}
			Check(order == "cbawn", "the new one at the look after: " + order);
		}
	});
}
