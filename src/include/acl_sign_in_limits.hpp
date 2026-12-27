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

	//! Whether `key` may try now: fewer than FAILURES failures inside its window
	bool Allowed(const string &key, int64_t now);
	void Failed(const string &key, int64_t now);
	void Forget(const string &key);
	//! Runs `check` in one of the CHECKS threads and waits for its end; false when none began it within `wait_ms`
	bool Run(const std::function<void()> &check, int64_t wait_ms = CHECK_WAIT_MS);

private:
	struct Window {
		int64_t start = 0;
		int failures = 0;
	};
	mutex lock;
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
