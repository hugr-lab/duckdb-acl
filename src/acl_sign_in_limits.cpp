//===----------------------------------------------------------------------===//
// acl_sign_in_limits.cpp — see acl_sign_in_limits.hpp
//===----------------------------------------------------------------------===//

#include "acl_sign_in_limits.hpp"

#include <algorithm>
#include <chrono>
#include <system_error>

namespace duckdb {
namespace acl {

bool SignInLimits::Allowed(const string &key, int64_t now) {
	lock_guard<mutex> guard(lock);
	auto entry = windows.find(key);
	if (entry == windows.end()) {
		return true;
	}
	if (now - entry->second.start >= WINDOW_SECONDS) {
		windows.erase(entry);
		return true;
	}
	return entry->second.failures < FAILURES;
}

void SignInLimits::Failed(const string &key, int64_t now) {
	lock_guard<mutex> guard(lock);
	if (windows.size() >= MAX_KEYS && windows.find(key) == windows.end()) {
		// bounded: windows that ended go first; a map still full forgets its first entry
		for (auto entry = windows.begin(); entry != windows.end();) {
			entry = now - entry->second.start >= WINDOW_SECONDS ? windows.erase(entry) : std::next(entry);
		}
		if (windows.size() >= MAX_KEYS) {
			windows.erase(windows.begin());
		}
	}
	auto &window = windows[key];
	if (window.failures == 0 || now - window.start >= WINDOW_SECONDS) {
		window.start = now;
		window.failures = 0;
	}
	window.failures++;
}

void SignInLimits::Forget(const string &key) {
	lock_guard<mutex> guard(lock);
	windows.erase(key);
}

SignInLimits::~SignInLimits() {
	{
		std::lock_guard<std::mutex> guard(checks_lock);
		stopping = true;
	}
	asked.notify_all();
	for (auto &thread : threads) {
		thread.join();
	}
}

void SignInLimits::Work() {
	std::unique_lock<std::mutex> guard(checks_lock);
	while (true) {
		idle++;
		asked.wait(guard, [&] { return stopping || !waiting.empty(); });
		idle--;
		if (waiting.empty()) {
			return;
		}
		auto &check = *waiting.front();
		waiting.pop_front();
		check.begun = true;
		guard.unlock();
		try {
			(*check.run)();
		} catch (...) {
			check.error = std::current_exception();
		}
		guard.lock();
		check.done = true; // its caller may be gone from here on
		answered.notify_all();
	}
}

bool SignInLimits::Run(const std::function<void()> &run, int64_t wait_ms) {
	Check check;
	check.run = &run;
	std::unique_lock<std::mutex> guard(checks_lock);
	waiting.push_back(&check);
	if (waiting.size() > idle && threads.size() < idx_t(CHECKS)) {
		try {
			threads.emplace_back([this] { Work(); });
		} catch (std::system_error &) {
			// no thread to be had now: those that run take it, or the wait ends
		}
	}
	asked.notify_one();
	auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
	while (!check.done) {
		if (check.begun) {
			answered.wait(guard);
		} else if (answered.wait_until(guard, until) == std::cv_status::timeout && !check.begun) {
			waiting.erase(std::find(waiting.begin(), waiting.end(), &check));
			return false;
		}
	}
	if (check.error) {
		std::rethrow_exception(check.error);
	}
	return true;
}

} // namespace acl
} // namespace duckdb
