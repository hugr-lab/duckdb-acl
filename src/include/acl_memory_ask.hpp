//===----------------------------------------------------------------------===//
// acl_memory_ask.hpp — what a statement's plan asks of the memory (spec 247)
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_memory_line.hpp"

#include "duckdb/common/string.hpp"

namespace duckdb {
class ClientContext;
class PhysicalOperator;
class PhysicalPlan;

namespace acl {

//! What the settings are until an administrator says otherwise: on the node (SET GLOBAL), or for the sessions of a role
//! or a resource group (SET in its session script)
static constexpr const char *READ_BUFFERS_PER_THREAD_DEFAULT = "100MB";
static constexpr idx_t READ_FREE_PERCENT_DEFAULT = 25;
static constexpr idx_t READ_MAX_PERCENT_DEFAULT = 25;
static constexpr idx_t READ_WARMUP_SECONDS_DEFAULT = 5;
//! A day: past it a read counts for all it asked as long as it runs
static constexpr idx_t READ_WARMUP_SECONDS_MAX = 86400;

//! What a planned statement asks: a scan whose rows go out as the client takes them asks
//! acl_read_buffers_per_thread for each thread it can keep busy (a row group each; less than one asks nothing), a sort,
//! a join or an aggregation anywhere in the plan asks the session's operator_memory_limit
MemoryAsk MemoryAskOf(ClientContext &context, const PhysicalOperator &root);

//! Has the rows of a planned read scanned by at most `threads` of the `wanted` its plan can keep busy (spec 254).
//! Before its result's collector is made: that is put on the plan's root
void LimitReadThreads(PhysicalPlan &plan, idx_t threads, idx_t wanted);

//! acl_read_buffers_per_thread as written ('100MB'): its bytes, 0 for '' and '0'; throws on what is no size
idx_t ParseReadBuffers(const string &text);

} // namespace acl
} // namespace duckdb
