//===----------------------------------------------------------------------===//
// acl_memory_ask.cpp — what a statement's plan asks of the memory (spec 247)
//===----------------------------------------------------------------------===//

#include "acl_memory_ask.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/execution/operator/scan/physical_table_scan.hpp"
#include "duckdb/execution/physical_operator.hpp"
#include "duckdb/execution/physical_plan_generator.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/parallel/task_scheduler.hpp"
#include "duckdb/storage/buffer_manager.hpp"
#include "duckdb/storage/storage_info.hpp"

namespace duckdb {
namespace acl {

namespace {

//! The threads a scan can keep busy: one a row group. Less than a row group is no read worth counting
idx_t ScanThreads(ClientContext &context, const PhysicalTableScan &scan) {
	auto rows = scan.estimated_cardinality;
	if (scan.function.cardinality) {
		// the table's, not what the filters are guessed to leave: a scan reads what it filters
		auto known = scan.function.cardinality(context, scan.bind_data.get());
		if (known && known->has_estimated_cardinality) {
			rows = known->estimated_cardinality;
		}
	}
	return rows / DEFAULT_ROW_GROUP_SIZE + (rows > DEFAULT_ROW_GROUP_SIZE && rows % DEFAULT_ROW_GROUP_SIZE ? 1 : 0);
}

//! The threads of the scans whose rows reach the client as it takes them. An operator that takes its whole input first
//! ends them before the first row goes out; a join's build side is over by then, its probe side is not
idx_t StreamingScanThreads(ClientContext &context, const PhysicalOperator &op) {
	switch (op.type) {
	case PhysicalOperatorType::TABLE_SCAN:
		return ScanThreads(context, op.Cast<PhysicalTableScan>());
	case PhysicalOperatorType::HASH_JOIN:
	case PhysicalOperatorType::NESTED_LOOP_JOIN:
	case PhysicalOperatorType::BLOCKWISE_NL_JOIN:
	case PhysicalOperatorType::PIECEWISE_MERGE_JOIN:
	case PhysicalOperatorType::CROSS_PRODUCT:
	case PhysicalOperatorType::POSITIONAL_JOIN:
		return op.children.empty() ? 0 : StreamingScanThreads(context, op.children[0].get());
	case PhysicalOperatorType::CTE:
		return op.children.size() < 2 ? 0 : StreamingScanThreads(context, op.children[1].get());
	case PhysicalOperatorType::UNION:
		break;
	default:
		if (op.IsSink()) {
			return 0;
		}
	}
	idx_t threads = 0;
	for (auto &child : op.GetChildren()) {
		threads += StreamingScanThreads(context, child.get());
	}
	return threads;
}

//! What operator_memory_limit bounds: the operators that keep their input and spill it
bool Computes(const PhysicalOperator &op) {
	switch (op.type) {
	case PhysicalOperatorType::ORDER_BY:
	case PhysicalOperatorType::WINDOW:
	case PhysicalOperatorType::HASH_GROUP_BY:
	case PhysicalOperatorType::PARTITIONED_AGGREGATE:
	case PhysicalOperatorType::HASH_JOIN:
	case PhysicalOperatorType::PIECEWISE_MERGE_JOIN:
	case PhysicalOperatorType::IE_JOIN:
	case PhysicalOperatorType::ASOF_JOIN:
	case PhysicalOperatorType::LEFT_DELIM_JOIN:
	case PhysicalOperatorType::RIGHT_DELIM_JOIN:
		return true;
	default:
		break;
	}
	for (auto &child : op.GetChildren()) {
		if (Computes(child.get())) {
			return true;
		}
	}
	return false;
}

//! Changes data. An extension's own operator may (DuckLake's insert is one)
bool Writes(const PhysicalOperator &op) {
	switch (op.type) {
	case PhysicalOperatorType::INSERT:
	case PhysicalOperatorType::BATCH_INSERT:
	case PhysicalOperatorType::DELETE_OPERATOR:
	case PhysicalOperatorType::UPDATE:
	case PhysicalOperatorType::MERGE_INTO:
	case PhysicalOperatorType::CREATE_TABLE_AS:
	case PhysicalOperatorType::BATCH_CREATE_TABLE_AS:
	case PhysicalOperatorType::COPY_TO_FILE:
	case PhysicalOperatorType::BATCH_COPY_TO_FILE:
	case PhysicalOperatorType::EXTENSION:
		return true;
	default:
		break;
	}
	for (auto &child : op.GetChildren()) {
		if (Writes(child.get())) {
			return true;
		}
	}
	return false;
}

//! Passes the rows on; its pipeline runs with at most `threads`
class PhysicalThreadLimit : public PhysicalOperator {
public:
	static constexpr const PhysicalOperatorType TYPE = PhysicalOperatorType::EXTENSION;

	PhysicalThreadLimit(PhysicalPlan &plan, vector<LogicalType> types, idx_t estimated_cardinality)
	    : PhysicalOperator(plan, TYPE, std::move(types), estimated_cardinality) {
	}

	idx_t threads = 1;

	class State : public GlobalOperatorState {
	public:
		explicit State(idx_t threads) : threads(threads) {
		}
		idx_t MaxThreads(idx_t source_max_threads) override {
			return MinValue(source_max_threads, threads);
		}
		const idx_t threads;
	};

	string GetName() const override {
		return "ACL_THREADS";
	}
	unique_ptr<GlobalOperatorState> GetGlobalOperatorState(ClientContext &context) const override {
		return make_uniq<State>(threads);
	}
	OperatorResultType Execute(ExecutionContext &context, DataChunk &input, DataChunk &chunk,
	                           GlobalOperatorState &gstate, OperatorState &state) const override {
		chunk.Reference(input);
		return OperatorResultType::NEED_MORE_INPUT;
	}
	bool ParallelOperator() const override {
		return true;
	}
};

//! The session's own, else the node's
Value SessionSetting(ClientContext &context, const char *name, const Value &fallback) {
	Value value;
	return context.TryGetCurrentSetting(name, value) && !value.IsNull() ? value : fallback;
}

} // namespace

idx_t ParseReadBuffers(const string &text) {
	if (text.empty() || text == "0") {
		return 0;
	}
	auto bytes = DBConfig::ParseMemoryLimit(text);
	if (!bytes.IsValid()) {
		throw InvalidInputException("acl_read_buffers_per_thread is a size like '100MB' (0 = reads ask nothing)");
	}
	return bytes.GetIndex();
}

optional_idx OperatorLimitOf(const string &text, idx_t pool, idx_t threads) {
	if (text.empty() || text == "0") {
		return optional_idx();
	}
	if (StringUtil::CIEquals(text, "auto")) {
		return pool / MaxValue<idx_t>(threads, 1);
	}
	return DBConfig::ParseMemoryLimit(text);
}

bool NodeHasOperatorLimit(DatabaseInstance &db) {
	Value value;
	return db.TryGetCurrentSetting("acl_operator_memory_limit", value) && !value.IsNull() && !value.ToString().empty();
}

void ApplyOperatorLimit(ClientContext &context) {
	auto &limit = ClientConfig::GetConfig(context).operator_memory_limit;
	if (limit.IsValid()) {
		return;
	}
	limit = OperatorLimitOf(SessionSetting(context, "acl_operator_memory_limit", Value("")).ToString(),
	                        BufferManager::GetBufferManager(*context.db).GetMaxMemory(),
	                        NumericCast<idx_t>(TaskScheduler::GetScheduler(context).NumberOfThreads()));
}

MemoryAsk MemoryAskOf(ClientContext &context, const PhysicalOperator &root) {
	MemoryAsk ask;
	auto pool = BufferManager::GetBufferManager(*context.db).GetMaxMemory();
	// never more than the pool: the asks of all are added up
	auto per_thread = MinValue(
	    ParseReadBuffers(
	        SessionSetting(context, "acl_read_buffers_per_thread", Value(READ_BUFFERS_PER_THREAD_DEFAULT)).ToString()),
	    pool);
	if (per_thread > 0) {
		auto workers = NumericCast<idx_t>(TaskScheduler::GetScheduler(context).NumberOfThreads());
		auto threads = MinValue(StreamingScanThreads(context, root), workers);
		ask.threads = MaxValue<idx_t>(threads, 1);
		// a pool too small for all of them: what each may have of it
		ask.read = threads == 0 ? 0 : MinValue(per_thread, pool / threads) * threads;
	}
	ask.free_percent =
	    SessionSetting(context, "acl_read_free_percent", Value::UBIGINT(READ_FREE_PERCENT_DEFAULT)).GetValue<idx_t>();
	ask.max_percent =
	    SessionSetting(context, "acl_read_max_percent", Value::UBIGINT(READ_MAX_PERCENT_DEFAULT)).GetValue<idx_t>();
	ask.warmup = std::chrono::seconds(
	    SessionSetting(context, "acl_read_warmup", Value::UBIGINT(READ_WARMUP_SECONDS_DEFAULT)).GetValue<idx_t>());
	auto &limit = ClientConfig::GetConfig(context).operator_memory_limit;
	if (limit.IsValid() && Computes(root)) {
		ask.compute = MinValue(limit.GetIndex(), pool);
	}
	ask.writes = Writes(root);
	return ask;
}

void LimitReadThreads(PhysicalPlan &plan, idx_t threads, idx_t wanted) {
	auto &root = plan.Root();
	// a prepared statement keeps its plan: the last run's limit is in it
	auto known = dynamic_cast<PhysicalThreadLimit *>(&root);
	if (known) {
		known->threads = threads;
		return;
	}
	if (threads >= wanted) {
		return;
	}
	auto &limit = plan.Make<PhysicalThreadLimit>(root.types, root.estimated_cardinality).Cast<PhysicalThreadLimit>();
	limit.threads = threads;
	limit.children.push_back(root);
	plan.SetRoot(limit);
}

} // namespace acl
} // namespace duckdb
