//===----------------------------------------------------------------------===//
// acl_share.hpp — one principal's share of what a node has a fixed number of (spec 269)
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/typedefs.hpp"

namespace duckdb {
namespace acl {

//! Whether what is left of `cap` is its last quarter
inline bool InLastQuarter(idx_t cap, idx_t held) {
	return held >= cap - cap / 4;
}

//! The last quarter goes to those who hold less than a quarter themselves. Below it nobody is limited: a service that
//! opens many sessions is one principal, and on a node with room it may
inline bool PastOwnShare(idx_t cap, idx_t held, idx_t own) {
	return cap >= 4 && InLastQuarter(cap, held) && own >= cap / 4;
}

} // namespace acl
} // namespace duckdb
