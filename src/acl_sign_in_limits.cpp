//===----------------------------------------------------------------------===//
// acl_sign_in_limits.cpp — see acl_sign_in_limits.hpp
//===----------------------------------------------------------------------===//

#include "acl_sign_in_limits.hpp"
#include "acl_stranger_count.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/hash.hpp"

#include <algorithm>
#include <chrono>
#include <system_error>

namespace duckdb {
namespace acl {

namespace {

string AddressKey(const string &login, const string &address) {
	return login + "\x1f" + SignInLimits::NetworkOf(address);
}

//! The 16-bit groups of one side of an IPv6 address's `::`, in lower case without leading zeros
bool Groups(const string &text, vector<string> &out) {
	if (text.empty()) {
		return true;
	}
	for (auto &group : StringUtil::Split(text, ':')) {
		if (group.empty() || group.size() > 4 || group.find_first_not_of("0123456789abcdef") != string::npos) {
			return false;
		}
		auto digit = group.find_first_not_of('0');
		out.push_back(digit == string::npos ? "0" : group.substr(digit));
	}
	return true;
}

} // namespace

string SignInLimits::KeyOf(const string &login) {
	auto key = StringUtil::Lower(login);
	return key.size() > 256 ? std::to_string(Hash(key.c_str(), key.size())) : key;
}

string SignInLimits::NetworkOf(const string &address) {
	auto text = StringUtil::Lower(address);
	text = StringUtil::Replace(StringUtil::Replace(text, "%5b", ""), "%5d", ""); // as gRPC writes a peer
	text = StringUtil::Replace(StringUtil::Replace(text, "[", ""), "]", "");
	text = text.substr(0, text.find('%')); // a link's zone
	if (text.find(':') == string::npos || text.find('.') != string::npos) {
		return text; // IPv4, or one in IPv6's clothes (::ffff:10.0.0.1)
	}
	auto gap = text.find("::");
	vector<string> head, tail;
	if (!Groups(text.substr(0, gap), head) || (gap != string::npos && !Groups(text.substr(gap + 2), tail)) ||
	    head.size() + tail.size() > 8 || (gap == string::npos && head.size() != 8)) {
		return address;
	}
	while (head.size() + tail.size() < 8) {
		head.push_back("0");
	}
	head.insert(head.end(), tail.begin(), tail.end());
	if (head[0] == "0" && head[1] == "0" && head[2] == "0" && head[3] == "0") {
		return StringUtil::Join(head, ":"); // the host itself (::1), an IPv4 address in hexadecimal
	}
	head.resize(4);
	return StringUtil::Join(head, ":") + "::/64";
}

bool StrangerCount::Take(Place &place, const string &address, int64_t most) {
	if (most <= 0) {
		return true;
	}
	auto network = SignInLimits::NetworkOf(address);
	{
		lock_guard<mutex> guard(lock);
		auto &now = open[network];
		if (now >= most) {
			return false;
		}
		now++;
	}
	lock_guard<mutex> guard(place.lock);
	place.network = std::move(network);
	place.count = shared_from_this();
	return true;
}

void StrangerCount::Remove(const string &network) {
	lock_guard<mutex> guard(lock);
	auto entry = open.find(network);
	if (entry != open.end() && --entry->second <= 0) {
		open.erase(entry);
	}
}

bool StrangerCount::Tells() {
	lock_guard<mutex> guard(lock);
	auto now = std::chrono::steady_clock::now();
	if (told_once && now - told < std::chrono::seconds(1)) {
		return false;
	}
	told = now;
	told_once = true;
	return true;
}

SignInLimits::Window &SignInLimits::WindowOf(const string &key, int64_t now) {
	if (windows.size() >= MAX_KEYS && windows.find(key) == windows.end()) {
		// bounded: windows that ended go first; a map still full forgets the one with the fewest failures, the oldest
		// among equals (spec 273) - many names tried once must not make it forget a login that is refused
		for (auto entry = windows.begin(); entry != windows.end();) {
			auto over = entry->second.under_way == 0 && now - entry->second.start >= WINDOW_SECONDS;
			entry = over ? windows.erase(entry) : std::next(entry);
		}
		if (windows.size() >= MAX_KEYS) {
			auto least = windows.end();
			for (auto entry = windows.begin(); entry != windows.end(); ++entry) {
				auto &window = entry->second;
				if (window.under_way == 0 &&
				    (least == windows.end() || window.failures < least->second.failures ||
				     (window.failures == least->second.failures && window.start < least->second.start))) {
					least = entry;
				}
			}
			if (least != windows.end()) {
				windows.erase(least);
			}
		}
	}
	auto &window = windows[key];
	if (window.failures == 0 || now - window.start >= WINDOW_SECONDS) {
		window.start = now;
		window.failures = 0;
	}
	return window;
}

SignInLimits::Admission SignInLimits::Begin(const string &login, const string &address, int64_t now, int64_t wait_ms) {
	auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
	std::unique_lock<std::mutex> guard(lock);
	while (true) {
		// by key each time: the map may have changed while this waited, and making one window may drop another
		auto from_here = WindowOf(AddressKey(login, address), now);
		auto from_all = WindowOf(login, now);
		if (from_here.failures >= FAILURES || from_all.failures >= LOGIN_FAILURES) {
			return Admission::THROTTLED;
		}
		if (from_here.failures + from_here.under_way < FAILURES &&
		    from_all.failures + from_all.under_way < LOGIN_FAILURES) {
			windows[AddressKey(login, address)].under_way++;
			windows[login].under_way++;
			return Admission::ADMITTED;
		}
		if (ended.wait_until(guard, until) == std::cv_status::timeout) {
			return Admission::BUSY;
		}
	}
}

void SignInLimits::EndLocked(const string &key, int64_t now, bool failed) {
	auto &window = WindowOf(key, now);
	window.under_way -= window.under_way > 0 ? 1 : 0;
	window.failures += failed ? 1 : 0;
	if (window.failures == 0 && window.under_way == 0) {
		windows.erase(key);
	}
}

void SignInLimits::End(const string &login, const string &address, int64_t now, Outcome outcome) {
	{
		std::lock_guard<std::mutex> guard(lock);
		auto here = AddressKey(login, address);
		if (outcome == Outcome::MATCHED) {
			// whoever knows the password is forgiven what they mistyped - here: what others tried elsewhere stays
			WindowOf(here, now).failures = 0;
		}
		EndLocked(here, now, outcome == Outcome::FAILED);
		EndLocked(login, now, outcome == Outcome::FAILED);
	}
	ended.notify_all();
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
