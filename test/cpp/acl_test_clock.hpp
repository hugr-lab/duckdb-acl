// What a test of something that waits needs instead of a pause: a clock that only the test moves, and a wait for the
// state it wants to see. A pause says nothing on a machine that is slow today; these two do not depend on it.

#pragma once

#include <atomic>
#include <chrono>
#include <functional>
#include <thread>

namespace acl_test {

//! Stands still until Advance; it outlives what it is given to
class TestClock {
public:
	using Clock = std::chrono::steady_clock;

	Clock::time_point Now() const {
		return start + std::chrono::milliseconds(passed.load());
	}
	void Advance(std::chrono::milliseconds step) {
		passed += step.count();
	}
	std::function<Clock::time_point()> Source() {
		return [this] {
			return Now();
		};
	}

private:
	const Clock::time_point start = Clock::now();
	std::atomic<int64_t> passed {0};
};

//! Wait until `state` holds. The minutes are for a state that never comes: no check may rest on them
inline bool Eventually(const std::function<bool()> &state) {
	auto given_up = std::chrono::steady_clock::now() + std::chrono::minutes(2);
	while (!state()) {
		if (std::chrono::steady_clock::now() > given_up) {
			return false;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	return true;
}

} // namespace acl_test
