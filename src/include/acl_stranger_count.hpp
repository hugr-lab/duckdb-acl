//===----------------------------------------------------------------------===//
// acl_stranger_count.hpp — how many clients of one address a door serves before it knows them (spec 280)
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/common.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/unordered_map.hpp"

#include <chrono>

namespace duckdb {
namespace acl {

//! One door's. Counts only while `acl_max_unidentified_per_address` is set
class StrangerCount : public enable_shared_from_this<StrangerCount> {
public:
	//! A client's place among those of its address, until it is known or gone
	class Place {
	public:
		Place() = default;
		~Place() {
			Leave();
		}
		Place(const Place &) = delete;
		Place &operator=(const Place &) = delete;
		//! The other's place is this one's from here on
		void TakeOver(Place &other) {
			lock_guard<mutex> guard(other.lock);
			network = std::move(other.network);
			count = std::move(other.count);
			other.count.reset();
		}
		void Leave() {
			shared_ptr<StrangerCount> from;
			{
				lock_guard<mutex> guard(lock);
				from = std::move(count);
				count.reset();
			}
			if (from) {
				from->Remove(network);
			}
		}

	private:
		friend class StrangerCount;
		mutex lock;
		shared_ptr<StrangerCount> count;
		string network;
	};

	//! False when `most` of the address's are there already; 0 = no limit
	bool Take(Place &place, const string &address, int64_t most);
	//! Whether a refusal is told to the audit: one a second, since who is refused decides how often
	bool Tells();

private:
	void Remove(const string &network);

	mutex lock;
	unordered_map<string, int64_t> open;
	std::chrono::steady_clock::time_point told;
	bool told_once = false;
};

} // namespace acl
} // namespace duckdb
