//===----------------------------------------------------------------------===//
// acl_sign_in_limits.hpp — what signing in by a password may cost a node (spec 192)
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/mutex.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/vector.hpp"

#include <condition_variable>
#include <deque>
#include <exception>
#include <functional>
#include <mutex>
#include <thread>
#include <unordered_map>

namespace duckdb {
namespace acl {

//! The limits on signing in (spec 192), one per node: failures per login within a window, and how many argon2id checks
//! run at once. The checks run in threads of its own: a check fills 19 MiB, which glibc keeps for the thread that did -
//! a door has a thread per connection, and whoever tries to sign in would leave that much in each
class SignInLimits {
public:
	static constexpr int64_t WINDOW_SECONDS = 300;
	static constexpr int FAILURES = 5;
	static constexpr idx_t MAX_KEYS = 10000;
	static constexpr int CHECKS = 4;
	static constexpr int64_t CHECK_WAIT_MS = 10000;

	~SignInLimits();

	//! spec 269: the failures of a login from everywhere; a door in front of which clients share an address counts them
	//! all by FAILURES
	static constexpr int LOGIN_FAILURES = 50;

	enum class Admission : uint8_t { ADMITTED, THROTTLED, BUSY };
	enum class Outcome : uint8_t { MATCHED, FAILED, NOT_JUDGED };

	//! An attempt at `login` from `address`, counted from here to its End: with those under way it is one of FAILURES
	//! (or LOGIN_FAILURES) in a window. Where only attempts under way stand before it, it waits for them - they may be
	//! right - up to `wait_ms`, else BUSY
	Admission Begin(const string &login, const string &address, int64_t now, int64_t wait_ms = CHECK_WAIT_MS);
	//! Every ADMITTED attempt ends here
	void End(const string &login, const string &address, int64_t now, Outcome outcome);
	//! ... with this gone
	struct Attempt {
		SignInLimits &limits;
		const string login, address;
		const int64_t now;
		Outcome outcome = Outcome::NOT_JUDGED;
		~Attempt() {
			limits.End(login, address, now, outcome);
		}
	};
	//! What a login is counted by: in any case, and what is kept of a client's text is small
	static string KeyOf(const string &login);
	//! spec 279: what an address is counted by: IPv6 by its /64, the least a host is given
	static string NetworkOf(const string &address);
	static constexpr const char *THROTTLED_TEXT = "acl: too many failed sign-ins - try again later";
	//! Runs `check` in one of the CHECKS threads and waits for its end; false when none began it within `wait_ms`
	bool Run(const std::function<void()> &check, int64_t wait_ms = CHECK_WAIT_MS);

private:
	struct Window {
		int64_t start = 0;
		int failures = 0;
		int under_way = 0;
	};
	//! The window of `key` as of `now`: one that ended begins again
	Window &WindowOf(const string &key, int64_t now);
	void EndLocked(const string &key, int64_t now, bool failed);

	std::mutex lock;
	std::condition_variable ended;
	std::unordered_map<string, Window> windows;

	struct Check {
		const std::function<void()> *run = nullptr;
		bool begun = false, done = false;
		std::exception_ptr error;
	};
	void Work();

	std::mutex checks_lock;
	std::condition_variable asked, answered;
	std::deque<Check *> waiting;
	std::vector<std::thread> threads; // begun as they are needed
	idx_t idle = 0;
	bool stopping = false;
};

} // namespace acl
} // namespace duckdb
