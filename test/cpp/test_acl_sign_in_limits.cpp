// A password is checked in a few threads of the node's own (spec 192), whoever asks: a check fills 19 MiB, and glibc
// keeps what a thread filled for that thread - a hundred connections that tried to sign in left a gigabyte behind on
// Linux. Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include "acl_share.hpp"
#include "acl_sign_in_limits.hpp"
#include "acl_stranger_count.hpp"

#include <atomic>
#include <set>

using namespace duckdb;
using namespace acl_test;
using duckdb::acl::SignInLimits;

int main() {
	return RunMain("spec 192: the threads that check a password", [] {
		Scenario("many callers, few threads", [] {
			SignInLimits limits;
			std::mutex lock;
			std::set<std::thread::id> ids;
			std::atomic<int> now {0}, most {0}, ran {0}, refused {0};
			std::vector<std::thread> callers;
			for (int i = 0; i < 64; i++) {
				callers.emplace_back([&] {
					auto began = limits.Run([&] {
						auto at_once = ++now;
						for (auto seen = most.load(); seen < at_once && !most.compare_exchange_weak(seen, at_once);) {
						}
						{
							std::lock_guard<std::mutex> guard(lock);
							ids.insert(std::this_thread::get_id());
						}
						std::this_thread::sleep_for(std::chrono::milliseconds(5));
						ran++;
						now--;
					});
					refused += began ? 0 : 1;
				});
			}
			for (auto &caller : callers) {
				caller.join();
			}
			Check(ran == 64 && refused == 0, "every check ran: " + std::to_string(ran));
			Check(ids.size() <= idx_t(SignInLimits::CHECKS), "in " + std::to_string(ids.size()) + " threads");
			Check(most > 1, "several at once: " + std::to_string(most));
		});

		Scenario("an address is counted as the network a host is given (spec 279)", [] {
			auto of = [](const char *address) {
				return SignInLimits::NetworkOf(address);
			};
			Check(of("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64" && of("2001:DB8:0001:2::9") == "2001:db8:1:2::/64",
			      "an IPv6 address by its /64: " + of("2001:DB8:0001:2::9"));
			Check(of("%5B2001:db8:1:2::9%5D") == "2001:db8:1:2::/64" && of("[2001:db8:1:2::9]") == "2001:db8:1:2::/64",
			      "as a door writes a peer");
			Check(of("fe80::1%en0") == of("fe80::2"), "a link's zone is no part of it");
			Check(of("2001:db8:1:3::9") != of("2001:db8:1:2::9"), "another network is another");
			Check(of("::1") != of("::2") && of("[::1]") == of("::1"), "the host itself is one address");
			Check(of("10.0.0.1") == "10.0.0.1" && of("::ffff:10.0.0.1") != of("::ffff:10.0.0.2"), "IPv4 as it is");
			Check(of("::ffff:a00:1") != of("::ffff:a00:2"), "in hexadecimal too");
			Check(of("") == "" && of("a:b") == "a:b" && of("1::2::3") == "1::2::3" && of("host") == "host",
			      "what is no address is itself");
			SignInLimits limits;
			for (int i = 0; i < SignInLimits::FAILURES; i++) {
				auto from = "2001:db8:1:2::" + std::to_string(i + 1);
				Check(limits.Begin("ann", from, 100, 0) == SignInLimits::Admission::ADMITTED, "a guess is judged");
				limits.End("ann", from, 100, SignInLimits::Outcome::FAILED);
			}
			Check(limits.Begin("ann", "2001:db8:1:2::99", 100, 0) == SignInLimits::Admission::THROTTLED,
			      "one host's many addresses are one");
			Check(limits.Begin("ann", "2001:db8:1:3::1", 100, 0) == SignInLimits::Admission::ADMITTED,
			      "another host is not kept out");
			limits.End("ann", "2001:db8:1:3::1", 100, SignInLimits::Outcome::MATCHED);
		});

		Scenario("a caller that cannot wait is told so, and its check never runs", [] {
			SignInLimits limits;
			std::atomic<bool> go {false}, late {false};
			std::atomic<int> began {0};
			std::vector<std::thread> callers;
			for (int i = 0; i < SignInLimits::CHECKS; i++) {
				callers.emplace_back([&] {
					limits.Run([&] {
						began++;
						while (!go) {
							std::this_thread::sleep_for(std::chrono::milliseconds(1));
						}
					});
				});
			}
			while (began < SignInLimits::CHECKS) {
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
			}
			Check(!limits.Run([&] { late = true; }, 20), "refused when none came free");
			go = true;
			for (auto &caller : callers) {
				caller.join();
			}
			bool ran = false;
			Check(limits.Run([&] { ran = true; }) && ran, "the next one runs");
			Check(!late, "the refused one did not");
		});

		Scenario("an error of a check is its caller's", [] {
			SignInLimits limits;
			string said;
			try {
				limits.Run([] { throw std::runtime_error("no memory"); });
			} catch (std::exception &ex) {
				said = ex.what();
			}
			Check(said == "no memory", "said: " + said);
			bool ran = false;
			Check(limits.Run([&] { ran = true; }) && ran, "the thread goes on");
		});

		using Admission = SignInLimits::Admission;
		using Outcome = SignInLimits::Outcome;
		auto fail = [](SignInLimits &limits, const string &address, int64_t now) {
			auto admitted = limits.Begin("ann", address, now, 0) == Admission::ADMITTED;
			if (admitted) {
				limits.End("ann", address, now, Outcome::FAILED);
			}
			return admitted;
		};

		Scenario("spec 269: failures from one address keep out that address", [&] {
			SignInLimits limits;
			for (int i = 0; i < SignInLimits::FAILURES; i++) {
				Check(fail(limits, "a", 100), "failure " + std::to_string(i));
			}
			Check(limits.Begin("ann", "a", 101, 0) == Admission::THROTTLED, "a is refused");
			Check(limits.Begin("ann", "b", 101, 0) == Admission::ADMITTED, "b is not");
			limits.End("ann", "b", 101, Outcome::MATCHED);
			Check(limits.Begin("ann", "a", 102, 0) == Admission::THROTTLED, "b's success is not a's");
			Check(limits.Begin("ann", "a", 100 + SignInLimits::WINDOW_SECONDS, 0) == Admission::ADMITTED,
			      "the window ends");
		});

		Scenario("spec 273: many logins tried once do not make it forget one that is refused", [&] {
			SignInLimits limits;
			for (int i = 0; i < SignInLimits::FAILURES; i++) {
				fail(limits, "a", 100);
			}
			Check(limits.Begin("ann", "a", 101, 0) == Admission::THROTTLED, "ann is refused");
			for (int i = 0; i < 12000; i++) {
				auto login = "login" + std::to_string(i);
				if (limits.Begin(login, "b" + std::to_string(i), 101, 0) == Admission::ADMITTED) {
					limits.End(login, "b" + std::to_string(i), 101, Outcome::FAILED);
				}
			}
			Check(limits.Begin("ann", "a", 102, 0) == Admission::THROTTLED, "ann is still refused");
			Check(SignInLimits::KeyOf("Ann") == SignInLimits::KeyOf("aNN"), "a login is counted in any case");
			Check(SignInLimits::KeyOf(std::string(100000, 'x')).size() < 64, "and what is kept of it is small");
		});

		Scenario("spec 269: many addresses are one login", [&] {
			SignInLimits limits;
			int admitted = 0;
			for (int i = 0; i < SignInLimits::LOGIN_FAILURES * 2; i++) {
				admitted += fail(limits, std::to_string(i), 100) ? 1 : 0;
			}
			Check(admitted == SignInLimits::LOGIN_FAILURES, "admitted: " + std::to_string(admitted));
		});

		Scenario("spec 269: attempts at once count as attempts one by one", [&] {
			SignInLimits limits;
			std::atomic<int> judged {0}, refused {0};
			std::vector<std::thread> callers;
			for (int i = 0; i < 40; i++) {
				callers.emplace_back([&] {
					if (limits.Begin("ann", "a", 100, 5000) != Admission::ADMITTED) {
						refused++;
						return;
					}
					judged++;
					std::this_thread::sleep_for(std::chrono::milliseconds(20));
					limits.End("ann", "a", 100, Outcome::FAILED);
				});
			}
			for (auto &caller : callers) {
				caller.join();
			}
			Check(judged == SignInLimits::FAILURES, "judged: " + std::to_string(judged));
			Check(refused == 40 - SignInLimits::FAILURES, "refused: " + std::to_string(refused));
		});

		Scenario("spec 269: one user's many connections at once all sign in", [&] {
			SignInLimits limits;
			std::atomic<int> in {0};
			std::vector<std::thread> callers;
			for (int i = 0; i < 40; i++) {
				callers.emplace_back([&] {
					if (limits.Begin("ann", "a", 100, 5000) == Admission::ADMITTED) {
						in++;
						limits.End("ann", "a", 100, Outcome::MATCHED);
					}
				});
			}
			for (auto &caller : callers) {
				caller.join();
			}
			Check(in == 40, "in: " + std::to_string(in));
		});

		Scenario("spec 269: an attempt nobody judged is no failure, and one that cannot wait is told so", [&] {
			SignInLimits limits;
			for (int i = 0; i < SignInLimits::FAILURES; i++) {
				Check(limits.Begin("ann", "a", 100, 0) == Admission::ADMITTED, "under way");
			}
			Check(limits.Begin("ann", "a", 100, 10) == Admission::BUSY, "no room to wait");
			for (int i = 0; i < SignInLimits::FAILURES; i++) {
				limits.End("ann", "a", 100, Outcome::NOT_JUDGED);
			}
			Check(limits.Begin("ann", "a", 100, 0) == Admission::ADMITTED, "none of them counts");
		});

		Scenario("spec 269: the last quarter is for those who hold little", [] {
			using duckdb::acl::PastOwnShare;
			for (idx_t cap : {16, 32, 1024}) {
				idx_t one = 0;
				while (one < cap && !PastOwnShare(cap, one, one)) {
					one++;
				}
				Check(one == cap - cap / 4, "one principal alone takes " + std::to_string(one));
				Check(!PastOwnShare(cap, one, 0), "another one gets in");
				Check(!PastOwnShare(cap, cap / 2, cap / 2), "a node with room asks nobody");
			}
			Check(!PastOwnShare(3, 2, 2), "no share of a cap this small");
		});

		Scenario("spec 280: clients of one address nobody is known on", [] {
			using duckdb::acl::StrangerCount;
			auto count = duckdb::make_shared_ptr<StrangerCount>();
			StrangerCount::Place first, second, third, other, free;
			Check(count->Take(first, "192.0.2.1", 2) && count->Take(second, "192.0.2.1", 2), "two of an address");
			Check(!count->Take(third, "192.0.2.1", 2), "not a third");
			Check(count->Take(other, "192.0.2.2", 2), "another address has its own");
			Check(count->Take(free, "192.0.2.1", 0), "no limit, no count");
			second.Leave(); // known now
			second.Leave();
			Check(count->Take(third, "192.0.2.1", 2), "a place is free once");
			{
				StrangerCount::Place fourth;
				Check(!count->Take(fourth, "192.0.2.1", 2), "and only once");
			}
			{
				StrangerCount::Place moved;
				moved.TakeOver(first);
				first.Leave();
				Check(!count->Take(second, "192.0.2.1", 2), "a place taken over is still held");
			}
			Check(count->Take(second, "192.0.2.1", 2), "and goes with its holder");
			StrangerCount::Place v6, v6_too;
			Check(count->Take(v6, "2001:db8::1", 1) && !count->Take(v6_too, "2001:db8::2", 1), "a /64 is one address");
			Check(count->Tells() && !count->Tells(), "the audit hears one of many");
		});
	});
}
