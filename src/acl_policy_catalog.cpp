// The catalog-DB policy backend (spec 006): policy lives in an ATTACHed database, spoken to only in
// standard duckdb dialect (source agnostic). Virtual catalogs (shared object definitions) are
// separated from role grants; caches are keyed by acl.meta's policy_version, re-checked at most once
// per acl_version_check_interval ms. The selection logic lives in SQL: one resolve miss is one JOIN
// over role_catalogs/relations/role_object_caps (columns folded in as a list() aggregate), with the
// qualified-vs-main interpretation and the unique-main guard decided by the query - duckdb's engine
// does the work, base-table filters push down into the scanners. Every table carries a primary key
// (sources without rowids need one for DELETE/UPDATE). Reads open short-lived connections (a stored
// Connection would cycle DatabaseInstance -> config -> store -> connection).
//
// This translation unit is the security-critical read path: the backend's queries and caches, the
// resolution of a principal's names to policy, the function gate, the rights lookups - and the
// PolicyStore methods that delegate to them. The writers, the metadata listings and the validators
// are the other three units of the module (release plan 4.2).

#include "acl_result_rows.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_list_items.hpp"
#include "acl_versions.hpp"
#include "acl_platform.hpp"
#include "acl_types.hpp"
#include "acl_placement.hpp"
#include "acl_rewriter.hpp"
#include "acl_schema_sql.hpp"
#include "acl_token.hpp"
#include "duckdb/catalog/catalog.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/thread.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/expression/columnref_expression.hpp"
#include "duckdb/parser/expression/lambda_expression.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"

#include <random>

namespace duckdb {
namespace acl {
namespace acl_detail {

string CatalogBackend::Tbl(const char *table) {
	return Ident(db_name) + "." + Ident(schema) + "." + Ident(table);
}

shared_ptr<DatabaseInstance> CatalogBackend::Db() {
	auto instance = db.lock();
	if (!instance) {
		throw BinderException("acl catalog: database instance is gone");
	}
	return instance;
}

namespace {

//! spec 211: the store did not answer - the backend's text (its host, its tables, the SQL acl sent) is the operator's,
//! read in the audit's reason; the class is what a principal is told in its place (PolicyStoreRefusal)
[[noreturn]] void StoreFailed(const string &what, const ErrorData &error) {
	throw Exception({{POLICY_STORE_CLASS, Exception::ExceptionTypeToString(error.Type())}}, ExceptionType::BINDER,
	                "acl catalog: " + what + error.Message());
}

//! spec 219: a write the store refused because another writer committed the same row first - PostgreSQL's
//! serialization failure (REPEATABLE READ, postgres_scanner's default; it throws PostgreSQL's text, no SQLSTATE) and
//! deadlock, SQL Server's snapshot update conflict and deadlock victim, MySQL's deadlock, duckdb's own conflict
bool IsWriteConflict(const ErrorData &error) {
	auto text = StringUtil::Lower(error.Message());
	for (auto marker :
	     {"could not serialize access", "deadlock detected", "was deadlocked on", "due to update conflict",
	      "deadlock found when trying to get lock", "conflict on update", "conflict on tuple"}) {
		if (text.find(marker) != string::npos) {
			return true;
		}
	}
	return false;
}

//! spec 219: the pause before the next try - doubling from 10 ms to 400 ms, jittered ±50 % so two nodes that met once
//! do not meet again
std::chrono::milliseconds WritePause(idx_t attempt) {
	int64_t base = std::min<int64_t>(int64_t(10) << std::min<idx_t>(attempt - 1, 6), 400);
	std::random_device seed;
	std::uniform_int_distribution<int64_t> spread(base / 2, base + base / 2);
	return std::chrono::milliseconds(spread(seed));
}

//! spec 249: the longest pause before a read that found no memory is made again
constexpr std::chrono::milliseconds MEMORY_PAUSE_MAX(50);

//! spec 203: the backend whose reads this thread makes in one snapshot (InSnapshot), and that snapshot's connection -
//! pointers, as a thread_local must be (spec 088)
thread_local const CatalogBackend *snapshot_owner = nullptr;
thread_local Connection *snapshot_connection = nullptr;

//! spec 249: PolicyReadClock's - how deep in a read this thread is (a read inside one is not counted again)
thread_local int64_t read_count = 0;
thread_local int64_t read_us = 0;
thread_local int64_t read_depth = 0;

} // namespace

//! spec 260: the scanner of PostgreSQL reads a table of more than a thousand pages in ranges of ctid, side by side -
//! and a range is a scan of its pages, whatever else the query asks: ten relations by name read all 200,000. The policy
//! is asked for rows by their keys, so its own connections read a table in one statement, the store's index choosing;
//! the setting stays the connection's - a user's scan of a source is read as before
void CatalogBackend::ReadByIndex(Connection &con) {
	auto attached = DatabaseManager::Get(*con.context).GetDatabase(Identifier(db_name));
	if (attached && StringUtil::CIEquals(attached->GetCatalog().GetCatalogType(), "postgres")) {
		con.Query("SET SESSION pg_use_ctid_scan = false"); // a scanner without it reads as it does
	}
}

unique_ptr<QueryResult> CatalogBackend::Query(const string &sql) {
	if (snapshot_owner == this) {
		auto result = snapshot_connection->Query(sql);
		if (result->HasError()) {
			StoreFailed("query failed: ", result->GetErrorObject());
		}
		return result;
	}
	unique_ptr<QueryResult> out;
	WaitForMemory([&]() {
		auto instance = Db();
		Connection con(*instance);
		ReadByIndex(con);
		auto result = con.Query(sql);
		if (result->HasError()) {
			StoreFailed("query failed: ", result->GetErrorObject());
		}
		out = std::move(result);
	});
	return out;
}

CatalogBackend::ReadTimer::ReadTimer() : start(std::chrono::steady_clock::now()) {
	read_depth++;
}

CatalogBackend::ReadTimer::~ReadTimer() {
	if (--read_depth == 0) {
		read_count++;
		read_us +=
		    std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count();
	}
}

void CatalogBackend::WaitForMemory(const std::function<void()> &read) {
	if (snapshot_owner == this) {
		read(); // the transaction is the outer read's, which starts over
		return;
	}
	auto limit = std::chrono::milliseconds(SettingInt64("acl_policy_memory_wait", acl_detail::POLICY_MEMORY_WAIT_MS));
	ReadTimer timer;
	auto start = std::chrono::steady_clock::now();
	for (auto pause = std::chrono::milliseconds(1);; pause = std::min(pause * 2, MEMORY_PAUSE_MAX)) {
		try {
			read();
			return;
		} catch (std::exception &ex) {
			ErrorData error(ex);
			auto store_class = error.ExtraInfo().find(POLICY_STORE_CLASS);
			bool memory = error.Type() == ExceptionType::OUT_OF_MEMORY ||
			              (store_class != error.ExtraInfo().end() &&
			               store_class->second == Exception::ExceptionTypeToString(ExceptionType::OUT_OF_MEMORY));
			if (!memory || std::chrono::steady_clock::now() - start + pause > limit) {
				throw;
			}
		}
		if (on_cache_event) {
			on_cache_event("acl.policy.memory_waits", 1);
		}
		std::this_thread::sleep_for(pause);
	}
}

int64_t CatalogBackend::StoredVersion() {
	auto result = Query("SELECT \"value\" FROM " + Tbl("meta") + " WHERE \"key\" = 'policy_version'");
	if (result->RowCount() != 1) {
		return -1;
	}
	auto value = ResultRows(*result).GetValue(0, 0);
	return value.IsNull() ? -1 : value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
}

void CatalogBackend::InSnapshot(const std::function<void(int64_t version)> &body) {
	WaitForMemory([&]() { ReadTogether([&]() { body(StoredVersion()); }); });
}

void CatalogBackend::ReadTogether(const std::function<void()> &body) {
	if (snapshot_owner == this) {
		body(); // inside one already: the same transaction
		return;
	}
	auto instance = Db();
	Connection con(*instance);
	ReadByIndex(con);
	auto begin = con.Query("BEGIN TRANSACTION");
	if (begin->HasError()) {
		StoreFailed("", begin->GetErrorObject());
	}
	snapshot_owner = this;
	snapshot_connection = &con;
	auto end = [&]() {
		snapshot_owner = nullptr;
		snapshot_connection = nullptr;
		con.Query("ROLLBACK"); // it only read
	};
	try {
		body();
	} catch (...) {
		end();
		throw;
	}
	end();
}

void CatalogBackend::WriteWithReads(
    const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &, vector<string> &)> &body) {
	WriteWithReads(body, "policy_version", nullptr);
}

int64_t CatalogBackend::WriteWithReads(
    const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &, vector<string> &)> &body,
    const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &)> &after_writes,
    const vector<PolicyChange> *changes) {
	return WriteWithReads(body, "policy_version", nullptr, after_writes, changes);
}

int64_t CatalogBackend::WriteWithReads(
    const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &, vector<string> &)> &body,
    const char *version_key, const std::function<void(int64_t)> &before_commit,
    const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &)> &after_writes,
    const vector<PolicyChange> *changes) {
	if (function_mode) {
		throw BinderException("acl catalog: the function-driver policy source is read-only");
	}
	std::lock_guard<std::recursive_mutex> serial(write_lock); // spec 198
	auto instance = Db();
	Connection con(*instance);
	// spec 219: the version row first - a writer on another node waits here instead of losing at the end, and every
	// read below sees what it committed
	int64_t version = BeginWrite(con, version_key, true);
	auto rollback = [&]() {
		con.Query("ROLLBACK");
	};
	vector<string> statements;
	auto read = [&](const string &sql) {
		auto result = con.Query(sql);
		if (result->HasError()) {
			FailWrite("read", "query failed: ", result->GetErrorObject());
		}
		return result;
	};
	try {
		RequireWritableSchema(con);
		body(read, statements);
	} catch (...) {
		rollback();
		throw;
	}
	if (statements.empty() && (!changes || changes->empty()) && string(version_key) == "policy_version") {
		// spec 213 A: a policy write that wrote nothing (a rename of an object no record names) is no new version -
		// nothing for any node to adopt, no cache to drop; it answers the version as it stands (the one this
		// transaction's bump started from)
		rollback();
		return version - 1;
	}
	for (auto &sql : statements) {
		auto result = con.Query(sql);
		if (result->HasError()) {
			rollback();
			FailWrite("write", "write failed: ", result->GetErrorObject());
		}
	}
	if (after_writes) {
		try {
			after_writes(read);
		} catch (...) {
			rollback();
			throw;
		}
	}
	bool policy = string(version_key) == "policy_version";
	if (policy && changes && !changes->empty()) {
		// spec 213 C: what this version changed, in its own transaction - no reader sees the version without its rows,
		// nor rows without their version; the rows carry the version this transaction bumped to, so no two writers
		// claim one. Rows 1024 versions behind go in the same commit
		auto log = [&](const string &sql) {
			auto result = con.Query(sql);
			if (result->HasError()) {
				rollback();
				FailWrite("write", "write failed: ", result->GetErrorObject());
			}
		};
		for (auto &change : *changes) {
			log("INSERT INTO " + Tbl("policy_changes") + " (\"version\", \"kind\", \"vcat\", \"name\") VALUES (" +
			    std::to_string(version) + ", " + Lit(change.kind) + ", " + Lit(change.vcat) + ", " + Lit(change.vname) +
			    ")");
		}
		auto kept = SettingInt64("acl_policy_changes_kept", 1024);
		if (kept > 0) { // 0: the platform prunes (acl_prune_policy_changes)
			log("DELETE FROM " + Tbl("policy_changes") + " WHERE \"version\" <= " + std::to_string(version - kept));
			// spec 214: a node behind this has lost rows - it resets every attached source as well as flushing
			log("UPDATE " + Tbl("meta") + " SET \"value\" = CAST(greatest(CAST(\"value\" AS BIGINT), " +
			    std::to_string(version - kept) + ") AS VARCHAR) WHERE \"key\" = 'changes_pruned'");
		}
	}
	if (before_commit) {
		try {
			before_commit(version);
		} catch (...) {
			rollback();
			throw;
		}
	}
	auto commit = con.Query("COMMIT");
	if (commit->HasError()) {
		FailWrite("commit", "", commit->GetErrorObject());
	}
	// a policy write is audited whichever writer committed it (it was Write's alone - spec 120 found the gap)
	if (on_policy && policy) {
		on_policy("written", string());
	}
	if (on_written && policy) {
		on_written(version); // spec 213 D: the platform tells the other nodes - the version only
	}
	lock_guard<mutex> guard(lock);
	checked_once = false;
	must_answer = true;
	local_writes++;
	return version;
}

int64_t CatalogBackend::BeginWrite(Connection &con, const char *version_key, bool bump) {
	// spec 219: the transaction's first statement takes the version row - a bump, or (bump false) the row written as
	// it stands. Nothing of the write runs before it, so a conflict here (under REPEATABLE READ: a writer that
	// committed the row while this one waited for it) is tried again in a new transaction
	auto take = "UPDATE " + Tbl("meta") + " SET \"value\" = " +
	            (bump ? string("CAST(CAST(\"value\" AS BIGINT) + 1 AS VARCHAR)") : string("\"value\"")) +
	            " WHERE \"key\" = " + Lit(version_key);
	auto debug_conflicts = SettingInt64("acl_debug_policy_write_conflicts", 0);
	// spec 263: by time, not by tries - under steady writes from other nodes the tries of one write are lost in a
	// second. Counted from its first conflict: how long the other's transaction held the row before is not this write's
	auto limit = std::chrono::milliseconds(SettingInt64("acl_policy_write_wait", acl_detail::POLICY_WRITE_WAIT_MS));
	std::chrono::steady_clock::time_point first_conflict;
	for (idx_t attempt = 1;; attempt++) {
		auto begin = con.Query("BEGIN");
		if (begin->HasError()) {
			FailWrite("begin", "", begin->GetErrorObject());
		}
		ErrorData error;
		if (int64_t(attempt) <= debug_conflicts) {
			// a test's stand-in for another node's commit: the text PostgreSQL answers, the class postgres_scanner
			// gives
			error = ErrorData(ExceptionType::INVALID, "could not serialize access due to concurrent update "
			                                          "(acl_debug_policy_write_conflicts)");
		} else {
			auto taken = con.Query(take);
			if (!taken->HasError()) {
				auto now = con.Query("SELECT CAST(\"value\" AS BIGINT) FROM " + Tbl("meta") +
				                     " WHERE \"key\" = " + Lit(version_key));
				if (now->HasError() || now->RowCount() != 1) {
					con.Query("ROLLBACK");
					throw BinderException("acl catalog: the catalog has no %s - migrate it (schema/migrations)",
					                      version_key);
				}
				return now->Collection().GetValue(0, 0).GetValue<int64_t>();
			}
			error = taken->GetErrorObject();
		}
		con.Query("ROLLBACK");
		if (!IsWriteConflict(error)) {
			FailWrite("version", "version bump failed: ", error);
		}
		auto now = std::chrono::steady_clock::now();
		if (attempt == 1) {
			first_conflict = now;
		}
		auto pause = WritePause(attempt);
		if (now - first_conflict + pause > limit) {
			FailWrite("version", "version bump failed: ", error);
		}
		if (on_write_retry) {
			on_write_retry(version_key);
		}
		std::this_thread::sleep_for(pause);
	}
}

void CatalogBackend::FailWrite(const char *stage, const string &what, const ErrorData &error) {
	// spec 219: every write the store refused is counted and audited - its stage and class, whether another writer's
	// commit made it, never the store's text (it carries the SQL acl sent: policy values) - then refused as before
	if (on_write_failed) {
		on_write_failed(stage, Exception::ExceptionTypeToString(error.Type()), IsWriteConflict(error));
	}
	StoreFailed(what, error);
}

void CatalogBackend::Write(const vector<string> &statements) {
	if (function_mode) {
		throw BinderException("acl catalog: the function-driver policy source is read-only");
	}
	std::lock_guard<std::recursive_mutex> serial(write_lock); // spec 198
	auto instance = Db();
	Connection con(*instance);
	int64_t written_version = BeginWrite(con, "policy_version", true); // spec 219: the version row first
	try {
		RequireWritableSchema(con);
	} catch (...) {
		con.Query("ROLLBACK");
		throw;
	}
	for (auto &sql : statements) {
		auto result = con.Query(sql);
		if (result->HasError()) {
			con.Query("ROLLBACK");
			FailWrite("write", "write failed: ", result->GetErrorObject());
		}
	}
	auto commit = con.Query("COMMIT");
	if (commit->HasError()) {
		FailWrite("commit", "", commit->GetErrorObject());
	}
	if (on_policy) {
		on_policy("written", string());
	}
	if (on_written && written_version >= 0) {
		on_written(written_version); // spec 213 D (a version with no log row: every node flushes)
	}
	lock_guard<mutex> guard(lock);
	checked_once = false; // force a version re-read on the next resolve
	must_answer = true;
	local_writes++;
}

int64_t CatalogBackend::CheckIntervalMs() {
	Value value;
	if (Db()->TryGetCurrentSetting("acl_version_check_interval", value) && !value.IsNull()) {
		return value.GetValue<int64_t>();
	}
	return 1000;
}

int64_t CatalogBackend::CacheTtlMs() {
	auto seconds = SettingInt64("acl_policy_cache_ttl", 300);
	return seconds <= 0 ? -1 : seconds * 1000;
}

void CatalogBackend::SweepCaches() {
	auto db = this->db.lock(); // spec 221: the instance being torn down sweeps nothing (Db() throws)
	if (!db) {
		return;
	}
	auto &cache = db->GetObjectCache();
	if (auto registry = cache.Get<PoolCacheRegistry>(PoolCacheRegistry::ObjectType())) {
		// once a minute - or once a TTL, when that is shorter
		registry->Sweep(cache, 60 * 1000, [&]() { return CacheTtlMs(); });
	}
}

bool CatalogBackend::ServesUnanswered(std::chrono::steady_clock::time_point now) {
	auto since = SettingBool("acl_policy_notices", false) ? MaxValue(last_answered, notified_first) : last_answered;
	return !must_answer && now - since < std::chrono::seconds(SettingInt64("acl_policy_max_staleness", 60));
}

void CatalogBackend::EnsureFresh() {
	Refresh(false, nullptr);
}

void CatalogBackend::Refresh(bool at_once, const std::function<void()> &landed) {
	SweepCaches(); // spec 203: at most once a minute - a resolution is what every node does
	auto notices = SettingBool("acl_policy_notices", false);
	auto settle = std::chrono::milliseconds(notices ? SettingInt64("acl_policy_settle", POLICY_SETTLE_MS) : 0);
	bool must; // spec 272: this check's answer is needed - no statement goes on without it
	std::chrono::steady_clock::time_point asked;
	uint64_t writes; // this node's writes the check sees; one made meanwhile waits for the next check
	{
		lock_guard<mutex> guard(lock);
		auto now = clock();
		auto interval = std::chrono::milliseconds(CheckIntervalMs());
		must = at_once || must_answer;
		asked = now;
		writes = local_writes;
		bool overdue = unanswered.HasError() && !ServesUnanswered(now);
		if (overdue && !at_once && checked_once && now - last_check < interval) {
			// the store did not answer a moment ago: refused without asking it again for each statement
			NoteDenyReason(Reason::SOURCE_ERROR);
			unanswered.Throw(); // as it was: the doors know a store's failure by what it carries
		}
		if (checked_once && !at_once) {
			if (notices) {
				// spec 213 D: told, not polled - the store is read only for a notice past the adopted version, and at
				// most once per interval: the versions told meanwhile apply together (this node's own write reads at
				// once)
				if (!Behind() || now - last_check < interval) {
					return;
				}
				// spec 249: a series of writes is waited out - adopted once, not once a write - but never longer
				// than the interval after its first, the bound a revoke has always had
				if (!overdue && now - notified_last < settle && now - notified_first < interval) {
					return;
				}
			} else if (now - last_check < interval) {
				return;
			}
		}
		last_check = now;
		checked_once = true;
		suspected = false; // this check answers it; one told while it reads is asked again
	}
	int64_t adopted;
	{
		lock_guard<mutex> guard(lock);
		adopted = version;
	}
	int64_t current = -1;
	// spec 213 C: a version the log proves changed only objects - every version past the adopted one has rows, all
	// objects' (or, spec 214, sources') - drops only what those names shaped; anything else (a version with no row, too
	// many, an unreadable log, a function driver) is the full flush. Many writers at once (one batch per interval under
	// notices): up to TARGETED_MAX versions apply targeted - the writer keeps 1024 behind its own
	vector<PolicyChange> changes;
	bool read = false;     // the rows of (adopted, current] were read
	bool lost = false;     // spec 214: some of them were pruned - a source's reset among them, maybe
	bool targeted = false; // ... and they prove the versions changed objects and sources only
	auto read_changes = [&]() {
		if (adopted < 0 || current <= adopted) {
			return;
		}
		if (current - adopted > TARGETED_MAX) {
			lost = true; // too far behind to read the log on a statement's path: flush, and reset every source
			return;
		}
		try {
			targeted = ReadChanges(adopted, current, changes);
			// the watermark is read AFTER the rows: a prune between the two shows as lost, never as a quiet gap
			lost = adopted < PrunedThrough();
			read = !lost;
			targeted = targeted && read;
			for (auto &change : changes) {
				// acl's own entries for every name under it would have to go - the full flush (an explicit refresh's,
				// rare); its reset still runs
				targeted = targeted && !WholeSource(change);
			}
		} catch (std::exception &ex) {
			// spec 249: no memory is no unreadable log - the check starts over (WaitForMemory) instead of a full flush
			auto info = ErrorData(ex).ExtraInfo();
			auto store_class = info.find(POLICY_STORE_CLASS);
			if (store_class != info.end() &&
			    store_class->second == Exception::ExceptionTypeToString(ExceptionType::OUT_OF_MEMORY)) {
				throw;
			}
			lost = true;
			targeted = false;
			read = false;
		} catch (...) {
			lost = true;
			targeted = false;
			read = false;
		}
	};
	bool outside = false; // spec 272: the store answered, and its schema is not this build's to read
	try {
		if (function_mode) {
			auto result = Query("SELECT * FROM " + Slot("policy_version") + "()");
			if (result->RowCount() != 1) {
				throw BinderException("acl catalog: the policy_version source returned %lld rows, expected 1",
				                      result->RowCount());
			}
			current = result->Collection().GetValue(0, 0).GetValue<int64_t>();
		} else {
			// spec 233: one transaction of the store for all a check reads - over a network each is several round
			// trips, and the statement that finds a new version pays them
			InSnapshot([&](int64_t stored) {
				if (stored < 0) {
					throw BinderException("acl catalog: the store holds no policy_version");
				}
				current = stored;
				// spec 094: a catalog migrated under a running node - into its window (served, never
				// written) or out of it (refused, fail closed)
				auto stamp = Query("SELECT \"key\", \"value\" FROM " + Tbl("meta") +
				                   " WHERE \"key\" IN ('schema_version', 'min_reader_version')");
				int64_t stamped = -1, min_reader = -1;
				for (idx_t row = 0; row < stamp->RowCount(); row++) {
					auto key = stamp->Collection().GetValue(0, row).ToString();
					auto value = std::stoll(stamp->Collection().GetValue(1, row).ToString());
					(key == "schema_version" ? stamped : min_reader) = value;
				}
				outside = true;
				JudgeSchema(stamped, min_reader, "at a freshness check");
				outside = false;
				changes.clear(); // a check that starts over reads them again
				read_changes();
			});
		}
	} catch (std::exception &ex) {
		// the source did not answer: the node's counters see it (spec 069), and the rights held serve for a while (spec
		// 272) - past it, or where the answer is needed, the statement is refused (fail closed) and the refusal names
		// the source rather than the principal
		ErrorData error(ex);
		bool serves;
		{
			lock_guard<mutex> guard(lock);
			suspected = true; // not answered
			unanswered = error;
			must_answer = must_answer || outside;
			serves = !must && ServesUnanswered(clock());
		}
		if (on_policy) {
			on_policy("source_error", error.RawMessage());
		}
		if (serves) {
			return;
		}
		NoteDenyReason(Reason::SOURCE_ERROR);
		throw;
	}
	{
		lock_guard<mutex> guard(lock);
		last_answered = MaxValue(last_answered, asked);
		unanswered = ErrorData();
		must_answer = must_answer && writes != local_writes;
	}
	vector<PolicyChange> resets; // spec 214: the sources' rows this node runs a script for
	bool reset_every = false;
	CacheTags dropped;    // spec 249: what the adopted versions replaced
	bool precise = false; // spec 232: `changes` are all the adopted versions changed
	{
		lock_guard<mutex> guard(lock);
		if (current == version) {
			return;
		}
		if (version != adopted && current < version) {
			return; // spec 249: another check adopted a newer version while this one read - never back to an older
		}
		if (read) {
			for (auto &change : changes) {
				// past what the node holds now (another thread may have applied some), and not this node's own DDL's
				if (change.kind == "source" && change.version > version && !own_source_versions.count(change.version)) {
					resets.push_back(change);
				}
			}
		}
		reset_every = lost && version != -1; // a first load has no source cache to keep
		own_source_versions.erase(own_source_versions.begin(), own_source_versions.upper_bound(current));
		precise = targeted && version == adopted;
		if (precise) {
			bool objects = false;
			for (auto &change : changes) {
				if (change.kind == "role") {
					// spec 220: a role's grants - every key they shape carries the role's generation
					role_generations[change.vname]++;
					dropped.Role(change.vname);
					continue;
				}
				if (change.kind == "catalog") {
					// spec 220: anything in the catalog (its row, a schema, a refresh of all its objects): every name
					// of it, the names index and the listings
					catalog_generations[KeyFold(change.vcat)]++;
					names_generations[KeyFold(change.vcat)]++;
					changed_names.erase(KeyFold(change.vcat));
					catalogs_generation++;
					dropped.Catalog(KeyFold(change.vcat)).Names(KeyFold(change.vcat)).Catalogs();
					objects = true;
					continue;
				}
				if (change.kind == "function") {
					// spec 220: a virtual function (`vname` '' - any of the catalog's): every function resolution and
					// callable set, the names index and the listings
					functions_generation++;
					names_generations[KeyFold(change.vcat)]++;
					changed_names.erase(KeyFold(change.vcat));
					dropped.Functions().Names(KeyFold(change.vcat));
					objects = true;
					continue;
				}
				if (change.kind == "function_grants") {
					// spec 220: the function model (categories, members, grants) - read again; a role's grants move the
					// role (its role sets' decisions), every role's (`vname` '') every function's
					function_model.reset();
					function_model_drops++;
					if (change.vname.empty()) {
						functions_generation++;
						dropped.Functions();
					} else {
						role_generations[change.vname]++;
						dropped.Role(change.vname);
					}
					continue;
				}
				if (change.vname.empty()) {
					continue;
				}
				if (change.kind == "group") {
					// spec 231: a resource group's own row - only its scripts are kept (placement and the limits are
					// read at every open)
					group_generations[change.vname]++;
					dropped.Group(change.vname);
					continue;
				}
				if (change.kind == "object") {
					// spec 220: an object's name in its catalog - acl's own entries for the name there go ("not found"
					// too); a role set reading no such catalog keeps what it read
					catalog_name_generations[KeyFold(change.vcat) + "\x1f" + NameLeaf(change.vname)]++;
					// spec 249: the catalog's names index stays - this name alone leaves it
					auto &written = changed_names[KeyFold(change.vcat)];
					auto &changed = written[KeyFold(change.vname)];
					changed.version = MaxValue(changed.version, change.version);
					changed.names.insert(change.vname);
					dropped.NameIn(KeyFold(change.vcat), change.vname).Objects(KeyFold(change.vcat));
					if (written.size() > CHANGED_NAMES_MAX) {
						dropped.Names(KeyFold(change.vcat));
						names_generations[KeyFold(change.vcat)]++;
						changed_names.erase(KeyFold(change.vcat));
					}
					// spec 224 B: the order of the name's schema in its catalog, and the catalog's schemas
					string parent, leaf;
					if (NamePath::SplitLeaf(change.vname, parent, leaf)) {
						schema_generations[KeyFold(change.vcat) + "\x1f" +
						                   (parent.empty() ? string("main") : KeyFold(parent))]++;
						catalog_object_generations[KeyFold(change.vcat)]++;
						dropped.Schema(KeyFold(change.vcat), parent.empty() ? string("main") : KeyFold(parent));
					} else {
						catalog_generations[KeyFold(change.vcat)]++; // no key: which schema is unknown - all of them
						dropped.Catalog(KeyFold(change.vcat));
					}
					objects = true;
				} else {
					// a source's table (spec 214): every catalog over it - the leaf's own generation
					name_generations[NameLeaf(change.vname)]++;
					dropped.SourceName(change.vname);
				}
			}
			if (objects) {
				// the names index and the listings hold a virtual catalog's objects; a source's table under a live
				// alias is in neither (its catalog lists it) - a source-only version leaves them
				objects_generation++;
				dropped.AnyObject();
			}
			version = current;
			if (on_policy) {
				on_policy("reloaded", "objects"); // only what the named objects shaped was dropped
			}
		} else {
			if (version != -1 && on_policy) {
				on_policy("reloaded", string()); // a version this node had already adopted was replaced
			}
			version = current;
			dropped.Epoch(cache_epoch);
			cache_epoch = NewCacheEpoch(); // spec 189: the old version's entries are never read again
			name_generations.clear();      // spec 213: the new epoch's keys start over
			role_generations.clear();      // spec 220: the same
			group_generations.clear();     // spec 231: the same
			catalog_name_generations.clear();
			catalog_generations.clear();
			schema_generations.clear(); // spec 224 B: the same
			names_generations.clear();  // spec 249: the same
			changed_names.clear();
			catalog_object_generations.clear();
			functions_generation = 0;
			held_catalogs.clear();
			function_model.reset();
			function_model_drops++;
			identity_model.reset();
			fn_grants.clear();
			fn_grants_loaded.clear();
		}
	}
	DropCached(dropped); // spec 249: only dropped - a statement that asks reads it
	if (landed) {
		landed();
	}
	if (on_adopted) {
		on_adopted(precise ? changes : vector<PolicyChange>(), !precise);
	}
	if (!resets.empty() || reset_every) {
		RunSourceResets(resets, reset_every); // outside the lock: the scripts are SQL
	}
}

string CatalogBackend::NameLeaf(const string &vname) {
	// spec 213 C: a name's generation is its folded leaf's - a written name in any catalog, schema or USE ends in it
	try {
		string parent, leaf;
		NamePath::SplitLeaf(vname, parent, leaf);
		return KeyFold(leaf.empty() ? vname : leaf);
	} catch (...) {
		return KeyFold(vname);
	}
}

uint64_t CatalogBackend::NameGeneration(const string &vname) {
	auto leaf = NameLeaf(vname);
	lock_guard<mutex> guard(lock);
	auto found = name_generations.find(leaf);
	return found == name_generations.end() ? 0 : found->second;
}

uint64_t CatalogBackend::NameGeneration(const string &vcat, const string &vname) {
	return NameGeneration(vector<string> {KeyFold(vcat)}, vname);
}

uint64_t CatalogBackend::NameGeneration(const vector<string> &catalogs, const string &vname) {
	// spec 220: the sum - every part only grows within an epoch, so any change to one moves the key
	auto leaf = NameLeaf(vname);
	lock_guard<mutex> guard(lock);
	auto found = name_generations.find(leaf);
	uint64_t generation = found == name_generations.end() ? 0 : found->second;
	for (auto &catalog_fold : catalogs) {
		auto in_catalog = catalog_name_generations.find(catalog_fold + "\x1f" + leaf);
		if (in_catalog != catalog_name_generations.end()) {
			generation += in_catalog->second;
		}
		auto whole = catalog_generations.find(catalog_fold); // anything in the catalog: every name of it
		if (whole != catalog_generations.end()) {
			generation += whole->second;
		}
	}
	return generation;
}

bool CatalogBackend::ReadingCatalogs(const Principal &principal, const string &sig, const string &vname,
                                     vector<string> &out) {
	// spec 220: a relation answers only in a catalog one of the roles holds a grant on (RelationRowsFromChunks: JOIN
	// grants), and an alias the same; the object and schema grants' catalogs and the name's first part are added - a
	// wider set only drops more
	string head, rest;
	SplitName(vname, head, rest);
	out.clear();
	if (!head.empty() && !rest.empty()) {
		out.push_back(KeyFold(head));
	}
	if (function_mode) {
		return true; // a function driver adopts no version targeted (no change log): its generations stay 0
	}
	shared_ptr<const vector<string>> held;
	{
		lock_guard<mutex> guard(lock);
		auto found = held_catalogs.find(sig);
		if (found != held_catalogs.end()) {
			held = found->second;
		}
	}
	bool consistent = true;
	if (!held) {
		auto scope = AdoptedScope();
		auto roles = principal.roles; // sorted and distinct, as the chunks are asked for
		std::sort(roles.begin(), roles.end());
		roles.erase(std::unique(roles.begin(), roles.end()), roles.end());
		auto chunks = RoleChunks(roles, scope);
		std::set<string> folds;
		for (auto &chunk : chunks) {
			for (auto &grant : chunk->catalogs) {
				folds.insert(KeyFold(grant.vcat));
			}
			for (auto &schema : chunk->schemas) {
				folds.insert(KeyFold(schema.vcat));
			}
			for (auto &object : chunk->objects) {
				folds.insert(KeyFold(object.vcat));
			}
		}
		held = make_shared_ptr<const vector<string>>(folds.begin(), folds.end());
		consistent = scope.consistent;
		if (consistent) {
			lock_guard<mutex> guard(lock);
			if (cache_epoch != scope.epoch) {
				return false; // spec 272: the version was replaced whole meanwhile - the list is the old one's
			}
			if (held_catalogs.size() >= 4096) {
				held_catalogs.clear(); // bounded: entries of role sets whose generations moved are never read again
			}
			held_catalogs.emplace(sig, held);
		}
	}
	for (auto &catalog_fold : *held) {
		if (std::find(out.begin(), out.end(), catalog_fold) == out.end()) {
			out.push_back(catalog_fold);
		}
	}
	return consistent;
}

void CatalogBackend::Notice(int64_t version_told) {
	lock_guard<mutex> guard(lock);
	Told(version_told); // below 0 - "something changed": past the adopted version, whatever it is
}

void CatalogBackend::Told(int64_t version_told) {
	if (version_told >= 0 && version_told <= notified) {
		return;
	}
	auto now = clock();
	if (!Behind()) {
		notified_first = now;
	}
	notified_last = now;
	if (version_told < 0) {
		suspected = true;
	} else {
		notified = version_told;
	}
}

string CatalogBackend::CatalogsSig(const std::set<string> &catalog_folds) {
	string out;
	for (auto &catalog_fold : catalog_folds) {
		out += std::to_string(catalog_fold.size()) + ":" + catalog_fold + "@" +
		       std::to_string(CatalogObjectsGeneration(catalog_fold)) + ";";
	}
	return out;
}

uint64_t CatalogBackend::ObjectsGeneration() {
	lock_guard<mutex> guard(lock);
	return objects_generation;
}

uint64_t CatalogBackend::CatalogsGeneration() {
	lock_guard<mutex> guard(lock);
	return catalogs_generation;
}

CatalogBackend::CacheTags &CatalogBackend::CacheTags::NameIn(const string &catalog_fold, const string &vname) {
	return Add("name", catalog_fold + "\x1f" + NameLeaf(vname));
}

CatalogBackend::CacheTags &CatalogBackend::CacheTags::SourceName(const string &vname) {
	return Add("source", NameLeaf(vname));
}

CatalogBackend::CacheTags &CatalogBackend::CacheTags::Name(const vector<string> &catalog_folds, const string &vname) {
	for (auto &catalog_fold : catalog_folds) {
		NameIn(catalog_fold, vname).Catalog(catalog_fold);
	}
	return SourceName(vname);
}

void CatalogBackend::DropCached(const CacheTags &tags) {
	auto instance = db.lock();
	if (!instance || tags.tags.empty()) {
		return;
	}
	if (auto registry = instance->GetObjectCache().Get<PoolCacheRegistry>(PoolCacheRegistry::ObjectType())) {
		registry->DropTagged(tags.tags);
	}
}

uint64_t CatalogBackend::SchemaGeneration(const string &catalog_fold, const string &schema_fold) {
	lock_guard<mutex> guard(lock);
	uint64_t generation = 0;
	auto whole = catalog_generations.find(catalog_fold);
	if (whole != catalog_generations.end()) {
		generation += whole->second;
	}
	auto own = schema_generations.find(catalog_fold + "\x1f" + schema_fold);
	if (own != schema_generations.end()) {
		generation += own->second;
	}
	return generation;
}

uint64_t CatalogBackend::CatalogObjectsGeneration(const string &catalog_fold) {
	lock_guard<mutex> guard(lock);
	uint64_t generation = 0;
	auto whole = catalog_generations.find(catalog_fold);
	if (whole != catalog_generations.end()) {
		generation += whole->second;
	}
	auto objects = catalog_object_generations.find(catalog_fold);
	if (objects != catalog_object_generations.end()) {
		generation += objects->second;
	}
	return generation;
}

uint64_t CatalogBackend::GroupGeneration(const string &group) {
	lock_guard<mutex> guard(lock);
	auto found = group_generations.find(group);
	return found == group_generations.end() ? 0 : found->second;
}

uint64_t CatalogBackend::FunctionsGeneration() {
	lock_guard<mutex> guard(lock);
	return functions_generation;
}

int64_t CatalogBackend::PruneChanges(int64_t keep) {
	// spec 213: the log's rows older than the current version less `keep` - never the policy, never the version (no
	// node drops a cache for it). A row more than 1000 versions behind is read by nobody: a node that far behind takes
	// the full flush
	if (function_mode) {
		throw BinderException("acl catalog: the function-driver policy source keeps no change log");
	}
	if (keep < 0) {
		throw BinderException("acl_prune_policy_changes: keep is a number of versions, 0 or more");
	}
	std::lock_guard<std::recursive_mutex> serial(write_lock); // spec 198: one write at a time on this node
	auto instance = Db();
	Connection con(*instance);
	// spec 219: the version row taken as it stands (no new version) - the watermark row is the policy writers' too
	BeginWrite(con, "policy_version", false);
	auto run = [&](const string &sql) {
		auto result = con.Query(sql);
		if (result->HasError()) {
			con.Query("ROLLBACK");
			FailWrite("write", "write failed: ", result->GetErrorObject());
		}
		return result;
	};
	try {
		RequireWritableSchema(con); // a node inside the window serves and never writes (spec 094)
	} catch (...) {
		con.Query("ROLLBACK");
		throw;
	}
	auto through = "(SELECT CAST(\"value\" AS BIGINT) FROM " + Tbl("meta") + " WHERE \"key\" = 'policy_version') - " +
	               std::to_string(keep);
	auto result = run("DELETE FROM " + Tbl("policy_changes") + " WHERE \"version\" <= " + through);
	// spec 214: the watermark moves with the rows, in the same commit
	run("UPDATE " + Tbl("meta") + " SET \"value\" = CAST(greatest(CAST(\"value\" AS BIGINT), " + through +
	    ") AS VARCHAR) WHERE \"key\" = 'changes_pruned'");
	run("COMMIT");
	ResultRows rows(*result);
	return rows.Count() == 1 && !rows.GetValue(0, 0).IsNull() ? rows.GetValue(0, 0).GetValue<int64_t>() : 0;
}

int64_t CatalogBackend::PrunedThrough() {
	auto result = Query("SELECT CAST(\"value\" AS BIGINT) FROM " + Tbl("meta") + " WHERE \"key\" = 'changes_pruned'");
	ResultRows rows(*result);
	return rows.Count() == 1 && !rows.GetValue(0, 0).IsNull() ? rows.GetValue(0, 0).GetValue<int64_t>() : 0;
}

int64_t CatalogBackend::WriteSourceChanges(const vector<PolicyChange> &changes, bool own) {
	vector<PolicyChange> rows;
	for (auto &change : changes) {
		rows.push_back(change);
		rows.back().kind = "source";
	}
	// the version is noted as this node's own before the commit, so no apply of it - on any thread of this node - runs
	// a script for what the DDL's own passage reset already; a commit that fails takes the note back (another writer
	// may commit that version number)
	int64_t noted = -1;
	try {
		return WriteWithReads([](const std::function<unique_ptr<QueryResult>(const string &)> &, vector<string> &) {},
		                      "policy_version",
		                      [&](int64_t written) {
			                      if (own) {
				                      lock_guard<mutex> guard(lock);
				                      own_source_versions.insert(written);
				                      noted = written;
			                      }
		                      },
		                      nullptr, &rows);
	} catch (...) {
		if (noted >= 0) {
			lock_guard<mutex> guard(lock);
			own_source_versions.erase(noted);
		}
		throw;
	}
}

bool CatalogBackend::WholeSource(const PolicyChange &change) {
	if (change.kind != "source") {
		return false;
	}
	NamePath named;
	string why;
	return !NamePath::TryFromKey(change.vname, named, why) || named.Size() != 2;
}

bool CatalogBackend::ReadChanges(int64_t from, int64_t to, vector<PolicyChange> &out) {
	// read after the version: a row of a version up to `to` committed with it, so it is visible now whatever the
	// store's isolation; a row pruned past `from` is a gap - the full flush
	auto result = Query("SELECT \"version\", \"kind\", \"vcat\", \"name\" FROM " + Tbl("policy_changes") +
	                    " WHERE \"version\" > " + std::to_string(from) + " AND \"version\" <= " + std::to_string(to));
	ResultRows rows(*result);
	std::set<int64_t> versions;
	bool targetable = true;
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto kind = rows.GetValue(1, row);
		auto vcat = rows.GetValue(2, row);
		auto name = rows.GetValue(3, row);
		auto written = rows.GetValue(0, row).GetValue<int64_t>();
		versions.insert(written);
		auto kind_text = kind.IsNull() ? string() : kind.ToString();
		// spec 220: a role's grants (`name` the role, `vcat` the catalog they are on) and a catalog's own row (`vcat`)
		// are targetable too; a row of anything else is the full flush - the sources' rows still run (spec 214)
		bool known = kind_text == "object" || kind_text == "source" || kind_text == "role" || kind_text == "catalog" ||
		             kind_text == "function" || kind_text == "function_grants" || kind_text == "group";
		if (!known || vcat.IsNull() || name.IsNull() ||
		    ((kind_text == "role" || kind_text == "group") && name.ToString().empty()) ||
		    ((kind_text == "catalog" || kind_text == "function") && vcat.ToString().empty()) ||
		    (kind_text == "object" && (vcat.ToString().empty() || name.ToString().empty()))) {
			targetable = false;
			continue;
		}
		PolicyChange change;
		change.vcat = vcat.ToString();
		change.vname = name.ToString();
		change.kind = kind_text;
		change.version = written;
		out.push_back(std::move(change));
	}
	return targetable && NumericCast<int64_t>(versions.size()) == to - from;
}

string DefaultSourceReset(const string &type, const string &level) {
	if (type == "mssql") {
		if (level == "TABLE") {
			return "SELECT mssql_invalidate_cache(${database}, ${schema}, ${table})";
		}
		if (level == "SCHEMA") {
			return "SELECT mssql_invalidate_cache(${database}, ${schema})";
		}
		return "SELECT mssql_invalidate_cache(${database})";
	}
	if (type == "postgres") {
		// spec 216: postgres_scanner caches per attachment (every schema at once) and has nothing finer, so every level
		// clears that one attachment - postgres_query's clear_catalog_cache, at its scan's init. Not
		// postgres_clear_cache(): it clears every PostgreSQL attachment, the policy store's own included. The three
		// levels are one text, so a batch clears an attachment once. No pg_staleness_query_enabled: a pg_class round
		// trip per lookup, and a schema reloaded whole whenever autovacuum moves a row's xmin
		return "SELECT count(*) FROM postgres_query(${database}, 'SELECT 1', clear_catalog_cache := true)";
	}
	if (type == "mysql") {
		return "CALL mysql_clear_cache()";
	}
	return string(); // sqlite, ducklake, duckdb: per transaction / snapshot - nothing to reset
}

std::map<string, std::map<string, std::pair<string, string>>> CatalogBackend::SourceResetBindings() {
	std::map<string, std::map<string, std::pair<string, string>>> bound;
	auto bindings = Query("SELECT \"database\", \"level\", \"sql\" FROM " + Tbl("source_cache_reset"));
	ResultRows rows(*bindings);
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto database = rows.GetValue(0, row).ToString();
		bound[KeyFold(database)][StringUtil::Upper(rows.GetValue(1, row).ToString())] = {
		    database, rows.GetValue(2, row).IsNull() ? string() : rows.GetValue(2, row).ToString()};
	}
	return bound;
}

//! The placeholders of a source's reset script, filled in one pass: a name that reads like a placeholder is a name
//! (spec 264)
static string FillSourceReset(const string &script, const vector<std::pair<string, string>> &values) {
	string out;
	for (idx_t at = 0; at < script.size();) {
		bool filled = false;
		for (auto &value : values) {
			if (script.compare(at, value.first.size(), value.first) == 0) {
				out += value.second;
				at += value.first.size();
				filled = true;
				break;
			}
		}
		if (!filled) {
			out += script[at++];
		}
	}
	return out;
}

void CatalogBackend::RunSourceResets(const vector<PolicyChange> &rows, bool every_source) {
	static constexpr idx_t SCHEMA_TABLES = 32; // more tables of one schema in a batch: the schema's reset
	static constexpr idx_t SOURCE_SCHEMAS = 8; // more schemas of one source: the source's reset
	auto count = [&](const string &database, const string &level, const string &outcome) {
		if (on_source_reset) {
			on_source_reset(database, level, outcome);
		}
	};
	try {
		auto instance = Db();
		Connection con(*instance);
		// the catalogs this node has attached now - a lazy source not woken, one outside the group's set, have no
		// cache
		struct Attached {
			string name;
			string type;
		};
		std::map<string, Attached> attached;
		auto databases = con.Query("SELECT database_name, type FROM duckdb_databases() WHERE NOT internal");
		if (!databases->HasError()) {
			ResultRows listed(*databases);
			for (idx_t row = 0; row < listed.Count(); row++) {
				auto name = listed.GetValue(0, row).ToString();
				if (StringUtil::CIEquals(name, db_name)) {
					continue; // the policy store is no source
				}
				if (!listed.GetValue(1, row).IsNull() &&
				    StringUtil::CIEquals(listed.GetValue(1, row).ToString(), "tresor")) {
					continue; // a secrets service is no source either - what runs is what platform.source_cache_resets
					          // lists
				}
				attached[KeyFold(name)] = {name, listed.GetValue(1, row).IsNull() ? string()
				                                                                  : listed.GetValue(1, row).ToString()};
			}
		}
		// the catalogs' own bindings
		auto bound = SourceResetBindings();
		// fold the rows per source
		struct Plan {
			bool source = false;
			std::map<string, std::pair<bool, std::set<string>>> schemas; // schema -> (whole schema, tables)
		};
		std::map<string, Plan> plans;
		if (every_source) {
			for (auto &entry : attached) {
				plans[entry.first].source = true;
			}
		}
		for (auto &row : rows) {
			auto folded = KeyFold(row.vcat);
			if (!attached.count(folded)) {
				count(row.vcat, string(), "skipped"); // not attached here: nothing cached to reset
				continue;
			}
			auto &plan = plans[folded];
			vector<string> parts;
			if (!row.vname.empty()) {
				NamePath path;
				string error;
				if (!NamePath::TryFromKey(row.vname, path, error) || path.Size() == 0 || path.Size() > 2) {
					plan.source = true; // a name it cannot read: the whole source
					continue;
				}
				parts = path.Parts();
			}
			if (parts.empty()) {
				plan.source = true;
			} else if (parts.size() == 1) {
				plan.schemas[parts[0]].first = true;
			} else {
				plan.schemas[parts[0]].second.insert(parts[1]);
			}
		}
		std::set<string> ran; // a script whose text ran once in this batch (PostgreSQL's one clear) runs no more
		auto run = [&](const Attached &source, const string &level, const string &schema, const string &table) {
			string script;
			auto own = bound.find(KeyFold(source.name));
			if (own != bound.end() && own->second.count(level)) {
				script = own->second[level].second;
			} else {
				script = DefaultSourceReset(source.type, level);
			}
			StringUtil::Trim(script);
			if (script.empty() || StringUtil::CIEquals(script, "NONE")) {
				return;
			}
			// the names come from a principal's DDL: literals only, never spliced as text
			script = FillSourceReset(
			    script, {{"${database}", Lit(source.name)}, {"${schema}", Lit(schema)}, {"${table}", Lit(table)}});
			if (!ran.insert(script).second) {
				return;
			}
			auto result = con.Query(script);
			if (result->HasError()) {
				count(source.name, level, "failed");
				if (on_policy) {
					on_policy("source_reset_failed",
					          Exception::ExceptionTypeToString(result->GetErrorObject().Type())); // the class only
				}
				return;
			}
			count(source.name, level, "ok");
		};
		for (auto &entry : plans) {
			auto &plan = entry.second;
			auto &source = attached[entry.first];
			if (plan.source || plan.schemas.size() > SOURCE_SCHEMAS) {
				run(source, "SOURCE", string(), string());
				continue;
			}
			for (auto &schema : plan.schemas) {
				if (schema.second.first || schema.second.second.size() > SCHEMA_TABLES) {
					run(source, "SCHEMA", schema.first, string());
					continue;
				}
				for (auto &table : schema.second.second) {
					run(source, "TABLE", schema.first, table);
				}
			}
		}
	} catch (std::exception &ex) {
		count(string(), string(), "failed");
		if (on_policy) {
			on_policy("source_reset_failed", Exception::ExceptionTypeToString(ErrorData(ex).Type()));
		}
	}
}

string CatalogBackend::CacheKey(const string &key, uint64_t &epoch) {
	lock_guard<mutex> guard(lock);
	epoch = cache_epoch;
	return std::to_string(epoch) + "\x1f" + key;
}

string CatalogBackend::RoleSig(const Principal &principal) {
	auto roles = principal.roles;
	std::sort(roles.begin(), roles.end());
	return RoleSetSig(roles);
}

string CatalogBackend::RoleSetSig(const vector<string> &sorted_roles) {
	// spec 147 review: each role length-prefixed - joined by a separator, the role `a,b` and the role set {a, b}
	// were one key, and the caches keyed by it answered one principal with the other's policy. Spec 220: each with its
	// generation, so a version that changed one role's grants is read again by every role set holding it - and only
	// by those
	lock_guard<mutex> guard(lock);
	string sig;
	for (auto &role : sorted_roles) {
		sig += std::to_string(role.size()) + ":" + role;
		auto found = role_generations.find(role);
		if (found != role_generations.end()) {
			sig += "@" + std::to_string(found->second);
		}
		sig += ";";
	}
	return sig;
}

uint64_t CatalogBackend::RoleGeneration(const string &role) {
	lock_guard<mutex> guard(lock);
	auto found = role_generations.find(role);
	return found == role_generations.end() ? 0 : found->second;
}

bool CatalogBackend::HasSlot(const char *slot) {
	return slots.count(slot) > 0;
}

string CatalogBackend::Slot(const char *slot) {
	auto entry = slots.find(slot);
	if (entry == slots.end()) {
		throw BinderException("acl catalog: the function-driver map has no \"%s\" slot", slot);
	}
	return Ident(entry->second);
}

string CatalogBackend::ListLit(const vector<string> &values) {
	if (values.empty()) {
		return "CAST([] AS VARCHAR[])";
	}
	vector<string> quoted;
	for (auto &value : values) {
		quoted.push_back(Lit(value));
	}
	return "[" + StringUtil::Join(quoted, ", ") + "]";
}

vector<CatalogBackend::GrantRow> CatalogBackend::Grants(const vector<string> &roles) {
	vector<string> missing;
	uint64_t asked_at; // spec 205: a version adopted while the callback answered keeps nothing of it
	{
		lock_guard<mutex> guard(lock);
		asked_at = cache_epoch;
		for (auto &role : roles) {
			if (!fn_grants_loaded.count(role)) {
				missing.push_back(role);
			}
		}
	}
	if (!missing.empty()) {
		// positional contract: (role, vcat, is_main, caps)
		auto result = Query("SELECT * FROM " + Slot("role_catalogs") + "(" + ListLit(missing) + ")");
		ResultRows result_rows(*result);
		for (idx_t row = 0; row < result->RowCount(); row++) {
			auto vcat = result_rows.GetValue(1, row).ToString();
			if (IsPlatformCatalog(vcat)) {
				// spec 117: the name is the system catalog's - a source that answers it is refused (on every
				// read, nothing of it cached), never read as a virtual catalog nor as a grant on platform,
				// which only platform_grants holds
				throw BinderException("acl catalog: the policy source's role_catalogs answers a catalog named "
				                      "\"%s\" - the reserved system catalog of administration; rename it there",
				                      vcat);
			}
		}
		bool kept = false;
		{
			lock_guard<mutex> guard(lock);
			// spec 205: a version adopted while the callback answered cleared the cache - its rows are not the new
			// one's
			if (cache_epoch == asked_at) {
				std::set<string> mine; // the roles this call keeps - another thread may have kept one meanwhile
				for (auto &role : missing) {
					if (fn_grants_loaded.insert(role).second) {
						fn_grants[role];
						mine.insert(role);
					}
				}
				for (idx_t row = 0; row < result->RowCount(); row++) {
					GrantRow grant;
					grant.role = result_rows.GetValue(0, row).ToString();
					if (!mine.count(grant.role)) {
						continue;
					}
					grant.vcat = result_rows.GetValue(1, row).ToString();
					auto is_main = result_rows.GetValue(2, row);
					grant.is_main = !is_main.IsNull() && is_main.GetValue<bool>();
					auto caps = result_rows.GetValue(3, row);
					grant.caps = caps.IsNull() ? string() : caps.ToString();
					fn_grants[grant.role].push_back(grant);
				}
				kept = true;
			}
		}
		if (!kept) {
			return Grants(roles); // asked again, at the version now adopted
		}
	}
	lock_guard<mutex> guard(lock);
	vector<GrantRow> rows;
	for (auto &role : roles) {
		auto entry = fn_grants.find(role);
		if (entry == fn_grants.end()) {
			continue;
		}
		rows.insert(rows.end(), entry->second.begin(), entry->second.end());
	}
	return rows;
}

vector<string> CatalogBackend::GrantedCatalogs(const Principal &principal) {
	case_insensitive_set_t seen;
	vector<string> catalogs;
	for (auto &grant : Grants(principal.roles)) {
		if (!seen.count(grant.vcat)) {
			seen.insert(grant.vcat);
			catalogs.push_back(grant.vcat);
		}
	}
	return catalogs;
}

namespace {

//! spec 203: the catalogs of a role set's MAIN grants (one: its MAIN catalog - `unique_main`)
std::set<string> MainCatalogsOf(const vector<shared_ptr<const RoleChunk>> &chunks) {
	std::set<string> mains;
	for (auto &chunk : chunks) {
		for (auto &grant : chunk->catalogs) {
			if (grant.is_main) {
				mains.insert(grant.vcat);
			}
		}
	}
	return mains;
}

} // namespace

vector<string> CatalogBackend::HeldCatalogs(const Principal &principal) {
	vector<string> catalogs;
	if (principal.roles.empty()) {
		return catalogs;
	}
	EnsureFresh();
	auto by_sql = [&]() {
		vector<string> held;
		auto result = Query(GrantsCte(principal) + "SELECT DISTINCT \"vcat\" FROM grants ORDER BY 1");
		ResultRows rows(*result);
		for (idx_t row = 0; row < result->RowCount(); row++) {
			held.push_back(rows.GetValue(0, row).ToString());
		}
		return held;
	};
	vector<shared_ptr<const RoleChunk>> chunks;
	int64_t at;
	RoleSetChunks(principal, chunks, at);
	std::set<string> held; // DISTINCT, ORDER BY 1 (bytes)
	for (auto &chunk : chunks) {
		for (auto &grant : chunk->catalogs) {
			held.insert(grant.vcat);
		}
	}
	catalogs.assign(held.begin(), held.end());
	if (resolver_compare) {
		CompareText("the held catalogs", "a role set", StringUtil::Join(by_sql(), ","), StringUtil::Join(catalogs, ","),
		            at);
	}
	return catalogs;
}

string CatalogBackend::MainCatalog(const Principal &principal) {
	if (principal.roles.empty()) {
		return string();
	}
	EnsureFresh();
	auto by_sql = [&]() {
		auto result = Query(GrantsCte(principal) + "SELECT DISTINCT \"vcat\" FROM grants WHERE \"is_main\" = true AND "
		                                           "(SELECT unique_main FROM main_ok)");
		return result->RowCount() == 1 ? ResultRows(*result).GetValue(0, 0).ToString() : string();
	};
	vector<shared_ptr<const RoleChunk>> chunks;
	int64_t at;
	RoleSetChunks(principal, chunks, at);
	auto mains = MainCatalogsOf(chunks);
	auto main = mains.size() == 1 ? *mains.begin() : string();
	if (resolver_compare) {
		CompareText("the MAIN catalog", "a role set", by_sql(), main, at);
	}
	return main;
}

//! spec 278: rows of exactly these roles. The store may compare names in a collation of its own (an `IN` is pushed to
//! it as written), so the bytes are compared here as well: roles compare exactly
static string RoleIn(const vector<string> &roles) {
	string bytes;
	for (auto &role : roles) {
		bytes += (bytes.empty() ? "" : ", ") + string("system.main.encode(") + Lit(role) + ")";
	}
	return "\"role\" IN (" + LitList(roles) + ") AND system.main.encode(\"role\") IN (" + bytes + ")";
}

string CatalogBackend::GrantsCte(const Principal &principal) {
	string grants;
	if (!function_mode) {
		grants = "SELECT \"role\", \"vcat\", \"is_main\", \"caps\", \"rls\", \"columns\", \"rls_checked\" FROM " +
		         Tbl("role_catalogs") + " WHERE " + RoleIn(principal.roles);
	} else {
		string values;
		for (auto &grant : Grants(principal.roles)) {
			values += (values.empty() ? "" : ", ") + string("(") + Lit(grant.role) + ", " + Lit(grant.vcat) + ", " +
			          (grant.is_main ? "true" : "false") + ", " + Lit(grant.caps) + ")";
		}
		// the driver contract has no policy columns (a platform expresses policy in its own
		// callbacks), so function mode carries NULLs and composes to "no grant-level narrowing"
		grants = values.empty()
		             ? string("SELECT '' AS \"role\", '' AS \"vcat\", false AS \"is_main\", '' AS \"caps\","
		                      " NULL AS \"rls\", NULL AS \"columns\", NULL AS \"rls_checked\" WHERE false")
		             : "SELECT *, NULL AS \"rls\", NULL AS \"columns\", NULL AS \"rls_checked\" FROM (VALUES " +
		                   values + ") v(\"role\", \"vcat\", \"is_main\", \"caps\")";
	}
	return "WITH grants AS (" + grants +
	       "), main_ok AS (SELECT count(DISTINCT \"vcat\") = 1 AS unique_main FROM grants WHERE \"is_main\" = "
	       "true) ";
}

string CatalogBackend::RelationsSource(const Principal &principal, const vector<string> &names) {
	return function_mode ? Slot("relations") + "(" + ListLit(GrantedCatalogs(principal)) + ", " + ListLit(names) + ")"
	                     : Tbl("relations");
}

string CatalogBackend::ColumnsSource(const Principal &principal, const vector<string> &names) {
	return function_mode
	           ? Slot("relation_columns") + "(" + ListLit(GrantedCatalogs(principal)) + ", " + ListLit(names) + ")"
	           : Tbl("relation_columns");
}

string CatalogBackend::AliasesSource(const Principal &principal) {
	// the driver contract keeps its alias-shaped slot (a platform expresses aliases, not comments),
	// so table mode projects the schema table into the same three columns
	return function_mode ? Slot("schema_aliases") + "(" + ListLit(GrantedCatalogs(principal)) + ")"
	                     : "(SELECT \"vcat\", \"path\" AS \"alias_path\", \"phys_path\" FROM " + Tbl("schemas") +
	                           " WHERE \"phys_path\" IS NOT NULL)";
}

string CatalogBackend::FunctionsSource(const Principal &principal, const vector<string> &names) {
	return function_mode ? Slot("functions") + "(" + ListLit(GrantedCatalogs(principal)) + ", " + ListLit(names) + ")"
	                     : Tbl("functions");
}

bool CatalogBackend::FunctionMode() const {
	return function_mode;
}

string CatalogBackend::MetaValue(const char *key) {
	auto result = Query("SELECT \"value\" FROM " + Tbl("meta") + " WHERE \"key\" = " + Lit(key));
	return result->RowCount() == 0 || result->Collection().GetValue(0, 0).IsNull()
	           ? string()
	           : result->Collection().GetValue(0, 0).ToString();
}

bool CatalogBackend::HasObjectCaps() {
	return !function_mode || HasSlot("object_caps");
}

string CatalogBackend::ObjectCapsSource(const Principal &principal, const vector<string> &names) {
	return function_mode ? Slot("object_caps") + "(" + ListLit(principal.roles) + ", " +
	                           ListLit(GrantedCatalogs(principal)) + ", " + ListLit(names) + ")"
	                     : Tbl("role_object_caps");
}

string CatalogBackend::SchemaCapsExpr(const string &name_expr, const string &vcat_expr) {
	if (function_mode) {
		return string(); // the driver contract has no schema level
	}
	return "(SELECT nullif(trim(sc.\"caps\"), '') FROM " + Tbl("role_schemas") +
	       " sc WHERE sc.\"role\" = g.\"role\" AND sc.\"vcat\" = " + vcat_expr + " AND " +
	       KeyPrefixSql(name_expr, "sc.\"schema_path\"") + " ORDER BY length(sc.\"schema_path\") DESC LIMIT 1)";
}

string CatalogBackend::CapsExpr(const string &name_expr, const string &vcat_expr, bool object_level,
                                bool schema_level) {
	string caps = HasObjectCaps() && object_level ? "nullif(trim(oc.\"caps\"), '')" : string();
	auto schema_caps = schema_level ? SchemaCapsExpr(name_expr, vcat_expr) : string();
	if (caps.empty() && schema_caps.empty()) {
		return "g.\"caps\"";
	}
	vector<string> terms;
	if (!caps.empty()) {
		terms.push_back(caps);
	}
	if (!schema_caps.empty()) {
		terms.push_back(schema_caps);
	}
	terms.push_back("g.\"caps\"");
	return "coalesce(" + StringUtil::Join(terms, ", ") + ")";
}

vector<CatalogBackend::GrantDecisionRow> CatalogBackend::GrantDecisions(const string &role, const string &vcat,
                                                                        const vector<string> &vnames) {
	vector<GrantDecisionRow> out(vnames.size());
	if (vnames.empty()) {
		return out;
	}
	Principal principal;
	principal.roles = {role};
	auto cat = Lit(vcat);
	// the names asked, numbered - one query for all of them (a row per name was the whole cost, spec 120.2's bench)
	string values;
	for (idx_t i = 0; i < vnames.size(); i++) {
		values += (i ? ", (" : "(") + std::to_string(i) + ", " + Lit(vnames[i]) + ")";
	}
	auto name = string("q.\"vname\"");
	string oc_join = HasObjectCaps() ? " LEFT JOIN " + ObjectCapsSource(principal, vnames) +
	                                       " oc ON oc.\"role\" = g.\"role\" AND oc.\"vcat\" = g.\"vcat\" AND " +
	                                       KeyEqSql("oc.\"vname\"", name)
	                                 : string();
	auto object_term = HasObjectCaps() ? string("nullif(trim(oc.\"caps\"), '')") : string("NULL");
	auto schema_term = SchemaCapsExpr(name, cat);
	// the row SchemaCapsExpr picks (the same WHERE and ORDER), to name it
	auto schema_row = function_mode
	                      ? string("NULL")
	                      : "(SELECT sc.\"schema_path\" || chr(31) || CASE WHEN sc.\"inherited\" THEN 'i' "
	                        "ELSE '' END FROM " +
	                            Tbl("role_schemas") + " sc WHERE sc.\"role\" = g.\"role\" AND sc.\"vcat\" = " + cat +
	                            " AND " + KeyPrefixSql(name, "sc.\"schema_path\"") +
	                            " ORDER BY length(sc.\"schema_path\") DESC LIMIT 1)";
	auto sql =
	    GrantsCte(principal) + "SELECT q.\"i\", " + CapsExpr(name, cat) + ", " + object_term + ", " +
	    (schema_term.empty() ? string("NULL") : schema_term) + ", " + schema_row +
	    ", g.\"is_main\" AND (SELECT unique_main FROM main_ok), " +
	    (function_mode
	         ? string("NULL, NULL, NULL, NULL, NULL")
	         : string("g.\"rls\", ") + (HasObjectCaps() ? "oc.\"rls\"" : "NULL") + ", g.\"columns\", " +
	               (HasObjectCaps() ? "oc.\"columns\"" : "NULL") + ", " + (HasObjectCaps() ? "oc.\"masks\"" : "NULL")) +
	    " FROM (VALUES " + values + ") q(\"i\", \"vname\") JOIN grants g ON " + KeyEqSql("g.\"vcat\"", cat) + oc_join;
	auto result = Query(sql);
	ResultRows rows(*result);
	for (idx_t r = 0; r < rows.Count(); r++) {
		auto text = [&](idx_t column) {
			auto value = rows.GetValue(column, r);
			return value.IsNull() ? string() : value.ToString();
		};
		auto &row = out[rows.GetValue(0, r).GetValue<int64_t>()];
		row.granted = true;
		row.caps = EffectiveCaps(rows.GetValue(1, r));
		if (!text(2).empty()) {
			row.level = "object";
		} else if (!text(3).empty()) {
			auto picked = text(4);
			auto split = picked.find('\x1f');
			row.schema_path = picked.substr(0, split);
			row.schema_inherited = split != string::npos && picked.substr(split + 1) == "i";
			row.level = "schema";
		} else {
			row.level = "catalog";
		}
		auto main = rows.GetValue(5, r);
		row.main = !main.IsNull() && main.GetValue<bool>();
		row.catalog_rls = text(6);
		row.object_rls = text(7);
		row.catalog_columns = text(8);
		row.object_columns = text(9);
		row.object_masks = text(10);
	}
	return out;
}

string CatalogBackend::GrantPolicyExprs() {
	// spec 158: an object grant's COLUMNS and MASK travel as one struct, so no index of the readers moves
	return function_mode ? "NULL AS crls, NULL AS ccols, false AS cchk, NULL AS orls, NULL AS ocols,"
	                       " false AS ochk"
	                     : "g.\"rls\" AS crls, g.\"columns\" AS ccols, g.\"rls_checked\" AS cchk,"
	                       " oc.\"rls\" AS orls, struct_pack(c := oc.\"columns\", m := oc.\"masks\") AS ocols,"
	                       " oc.\"rls_checked\" AS ochk";
}

GrantPolicy CatalogBackend::RowPolicy(const PolicyRows &result_rows, idx_t row, idx_t first_column) {
	auto text = [&](idx_t column) {
		auto value = result_rows.GetValue(column, row);
		return value.IsNull() ? string() : value.ToString();
	};
	auto flag = [&](idx_t column) {
		auto value = result_rows.GetValue(column, row);
		return !value.IsNull() && value.GetValue<bool>();
	};
	GrantPolicy policy;
	policy.Narrow(text(first_column), flag(first_column + 2));     // catalog level
	policy.Narrow(text(first_column + 3), flag(first_column + 5)); // object level
	policy.catalog_columns = text(first_column + 1);
	StringUtil::Trim(policy.catalog_columns);
	auto object = result_rows.GetValue(first_column + 4, row);
	if (!object.IsNull() && object.type().id() == LogicalTypeId::STRUCT) {
		auto &fields = StructValue::GetChildren(object);
		policy.ReadColumns(fields[0].IsNull() ? string() : fields[0].ToString(),
		                   fields[1].IsNull() ? string() : fields[1].ToString());
	}
	return policy;
}

void CatalogBackend::SplitName(const string &vname, string &head, string &rest) {
	// spec 116: a key's first part and the rest, both keys (a part may hold a quoted `.`)
	NamePath::SplitHeadKey(vname, head, rest);
}

bool CatalogBackend::ResolveTable(const Principal &principal, const string &vname, TablePolicy &out,
                                  const string &capability) {
	if (principal.roles.empty()) {
		return false;
	}
	EnsureFresh();
	// spec 099: the node's type settings shape the read, so a SET GLOBAL never serves a stale one
	auto instance = Db();
	auto sig = RoleSig(principal);
	// spec 220: the name's generation in every catalog the role set's reading of it can answer in - a change to the
	// same leaf in a catalog the set does not read leaves its entries. The catalogs are this version's: read past it,
	// the answer is computed and not kept
	vector<string> catalogs;
	bool keepable = ReadingCatalogs(principal, sig, vname, catalogs) && vname.size() <= MAX_KEPT_NAME;
	auto key = sig + "\x1f" + StringUtil::Lower(vname) + "\x1f" + (NodeStripsAliases(*instance) ? "b" : "k") +
	           (NodeEnumsToVarchar(*instance) ? "v" : "k") + "\x1f" + capability + "\x1f" +
	           std::to_string(NameGeneration(catalogs, vname)); // spec 213: a "not found" too
	uint64_t read_at; // spec 147 review: what is computed across a version change is answered, not kept
	auto cache_key = CacheKey(key, read_at);
	if (keepable) {
		if (auto kept = Kept<CachedPolicy>("acl_objects", cache_key)) {
			out = kept->second;
			return kept->first;
		}
	}
	TablePolicy policy;
	// spec 203 / 205: the relation reading, then the alias reading (from the same chunks, no read of its own), from
	// one version's chunks - a table store's (ChunkRows: the adopted version's, else one snapshot's) or a driver's
	// answers for this name, composed alike: one rule
	auto rows = ChunkRows([&](ChunkScope &scope) {
		if (function_mode) {
			scope.cached = false;
			scope.driver = DriverReadsFor(principal, vname, nullptr);
		}
		return RelationRowsFromChunks(principal, vname, scope);
	});
	bool found = LookupRelation(principal, vname, rows, policy, capability);
	if (!found &&
	    LookupSchemaAlias(principal, vname, AliasRowsFromChunks(principal, vname, rows), policy, capability)) {
		found = true;
		policy.from_schema_alias = true;
	}
	// spec 205: a snapshot's answer is a version the node has not adopted - answered, not kept (spec 220: nor one whose
	// reading catalogs were read past it)
	if (!rows.from_snapshot && keepable) {
		Keep("acl_objects", cache_key, read_at, make_shared_ptr<const CachedPolicy>(found, policy),
		     TextBytes(cache_key) + policy.EstimatedBytes(), CacheTags().Roles(principal.roles).Name(catalogs, vname));
	}
	if (found) {
		out = policy;
	}
	return found;
}

namespace {

//! spec 148: a stored policy text that is not one expression (written before the rule, or past it by the operator's
//! own SQL into the policy tables) refuses the read - it is never pasted into the statement
void RequireStoredExpressions(DatabaseInstance &db, const string &object, const string &own_rls,
                              const vector<std::pair<string, string>> &own_columns,
                              const vector<std::pair<string, GrantPolicy>> &united) {
	vector<string> texts = {own_rls};
	for (auto &column : own_columns) {
		if (!IsStarItem(column)) {
			texts.push_back(column.second);
		}
	}
	if (HoldsStar(own_columns) && !StoredListOk(db, own_columns)) {
		texts.push_back(";"); // spec 158 stage 2: a stored star that does not read back as one star refuses as well
	}
	for (auto &role : united) {
		for (auto &predicate : role.second.predicates) {
			texts.push_back(predicate);
		}
		for (auto &mask : role.second.columns.masks) {
			texts.push_back(mask.second);
		}
	}
	if (!StoredExpressionsOk(db, texts)) {
		NoteDenyReason(Reason::POLICY_ERROR);
		throw BinderException("acl: the policy of \"%s\" holds a stored expression that is not one expression (spec "
		                      "148) - acl_check_catalog names it",
		                      object);
	}
}

} // namespace

PolicyRows CatalogBackend::RelationRowsFromSql(const Principal &principal, const string &vname) {
	string head, rest;
	SplitName(vname, head, rest);
	string qualified_cond = head.empty()
	                            ? string("false")
	                            : KeyEqSql("r.\"vcat\"", Lit(head)) + " AND " + KeyEqSql("r.\"vname\"", Lit(rest));
	// An object of the default schema is stored under a bare name, so `main.orders` names the same
	// thing `orders` does. A client that loaded a catalog addresses tables that way - it is what a
	// quack client pushes to the server - and refusing it left a served connection unable to read
	// its own objects (spec 041). The qualified interpretation still wins, so a catalog actually
	// named `main` is unaffected.
	string unqualified = vname;
	if (StringUtil::CIEquals(head, "main") && !rest.empty()) {
		unqualified = rest;
	}
	vector<string> names = head.empty() ? vector<string> {vname} : vector<string> {vname, rest};
	if (unqualified != vname) {
		names.push_back(unqualified);
	}
	string oc_join = HasObjectCaps() ? " LEFT JOIN " + ObjectCapsSource(principal, names) +
	                                       " oc ON oc.\"role\" = g.\"role\" AND oc.\"vcat\" = r.\"vcat\""
	                                       " AND oc.\"vname\" = r.\"vname\""
	                                 : string();
	auto sql = GrantsCte(principal) + "SELECT r.\"form\", r.\"phys\", r.\"view_sql\", r.\"rls\", " + CapsExpr() +
	           " AS caps, " + GrantPolicyExprs() +
	           ","
	           " CASE WHEN " +
	           qualified_cond + " THEN 1 WHEN " + KeyEqSql("r.\"vname\"", Lit(vname)) +
	           " THEN 2 ELSE 3 END AS prio," // spec 268: the whole name before the bare one `main.` stands for
	           " (SELECT list(struct_pack(cname := c.\"name\", cexpr := c.\"expr\") ORDER BY c.\"pos\") FROM " +
	           ColumnsSource(principal, names) +
	           " c WHERE c.\"vcat\" = r.\"vcat\" AND c.\"vname\" = r.\"vname\") AS cols, " +
	           (function_mode ? "NULL" : "r.\"rls_checked\"") + " AS rchk, " +
	           // spec 099: the relation's type policy and its source's type facts (a driver has neither)
	           (function_mode
	                ? string("NULL, NULL, NULL")
	                : "r.\"alias_types\", r.\"enum_types\", (SELECT list(struct_pack(tcol := t.\"column\","
	                  " tbase := t.\"as_base\", tvarchar := t.\"as_varchar\", tboth := t.\"as_both\")) FROM " +
	                      Tbl("relation_types") + " t WHERE t.\"vcat\" = r.\"vcat\" AND t.\"vname\" = r.\"vname\")") +
	           // spec 169: a principal's view's query (a driver keeps none) - before the last three, read from the end
	           (function_mode ? string(", NULL") : string(", r.\"query\"")) +
	           " AS vquery"
	           // spec 107: where the name resolved - the object's canonical virtual name, last so no index moves
	           ", r.\"vcat\" AS cvcat, r.\"vname\" AS cvname"
	           // spec 146: whose row it is - after them, so no index moves
	           ", g.\"role\" AS grole"
	           " FROM " +
	           RelationsSource(principal, names) + " r JOIN grants g ON g.\"vcat\" = r.\"vcat\"" + oc_join +
	           " WHERE (" + qualified_cond + ") OR (g.\"is_main\" = true AND (SELECT unique_main FROM main_ok) AND " +
	           (unqualified == vname ? string() : "(" + KeyEqSql("r.\"vname\"", Lit(vname)) + " OR ") +
	           KeyEqSql("r.\"vname\"", Lit(unqualified)) + (unqualified == vname ? "" : ")") +
	           // by role, so a principal holding several of them merges their column lists in one
	           // order rather than in whatever order the store returned (spec 036)
	           ") ORDER BY prio, g.\"role\"";
	auto result = Query(sql);
	return PolicyRows(*result);
}

bool CatalogBackend::LookupRelation(const Principal &principal, const string &vname, const PolicyRows &result_rows,
                                    TablePolicy &out, const string &capability) {
	// spec 203: `result_rows` from the policy's chunks (a role set answered in C++) or by SQL - the same columns
	if (resolver_compare && result_rows.from_chunks) {
		CompareRows("relation", vname, RelationRowsFromSql(principal, vname), result_rows);
	}
	if (result_rows.Count() == 0) {
		return false;
	}
	auto prio = result_rows.GetValue(11, 0).GetValue<int64_t>();
	{
		// spec 116: the winning reading names ONE object - two that match it equally (a driver's
		// `Orders` and `orders`, a catalog that predates the one-spelling rule) are refused, never merged
		auto ncols = result_rows.ColumnCount(); // cvcat, cvname, then spec 146's grole
		auto object_of = [&](idx_t row) {
			return result_rows.GetValue(ncols - 3, row).ToString() + "\x1f" +
			       result_rows.GetValue(ncols - 2, row).ToString();
		};
		auto first = object_of(0);
		for (idx_t row = 1; row < result_rows.Count(); row++) {
			if (result_rows.GetValue(11, row).GetValue<int64_t>() != prio) {
				break;
			}
			if (object_of(row) != first) {
				NoteDenyReason(Reason::NO_ACCESS);
				throw BinderException("acl: ambiguous name \"%s\" - it matches more than one object of the policy "
				                      "(names compare case-insensitively)",
				                      vname);
			}
		}
	}
	auto form = result_rows.GetValue(0, 0).ToString();
	auto phys = result_rows.GetValue(1, 0);
	auto view_sql = result_rows.GetValue(2, 0);
	auto rls = result_rows.GetValue(3, 0);
	out.phys = phys.IsNull() ? string() : phys.ToString();
	out.query = view_sql.IsNull() ? string() : view_sql.ToString();
	out.is_view = form == "view";
	if (out.is_view) {
		// spec 169: a principal's view is read as its query, rewritten under the reader's grants; `query` (its
		// author's resolution) is then its shape only, replaced by that rewrite where the view is read
		auto vquery = result_rows.GetValue(result_rows.ColumnCount() - 4, 0);
		out.invoker_query = vquery.IsNull() ? string() : vquery.ToString();
		if (out.invoker_query.empty() && LegacyPrincipalView(out.query)) {
			NoteDenyReason(Reason::POLICY_ERROR);
			throw BinderException("acl: the view \"%s\" was created by a principal on an earlier build - its body "
			                      "holds its author's policy (spec 169): create it again",
			                      vname);
		}
	}
	out.rls = rls.IsNull() ? string() : rls.ToString();
	auto rchk = result_rows.GetValue(13, 0);
	out.rls_unchecked = !out.rls.empty() && (rchk.IsNull() || !rchk.GetValue<bool>());
	out.subquery_form = form != "alias";
	out.writable = form == "alias"; // a real table stays writable, however a grant narrows it
	{
		auto ncols = result_rows.ColumnCount(); // cvcat, cvname, then spec 146's grole
		auto cvcat = result_rows.GetValue(ncols - 3, 0);
		auto cvname = result_rows.GetValue(ncols - 2, 0);
		if (!cvcat.IsNull() && !cvname.IsNull()) {
			out.canonical = cvcat.ToString() + "." + cvname.ToString();
		}
	}
	ApplyTypeFacts(result_rows, out);
	vector<std::pair<string, string>> object_columns;
	auto cols = result_rows.GetValue(12, 0);
	if (!cols.IsNull() && form != "view") {
		for (auto &item : ListValue::GetChildren(cols)) {
			auto &fields = StructValue::GetChildren(item);
			auto name = fields[0].IsNull() ? string() : fields[0].ToString(); // spec 158 stage 2: the star has none
			auto expr = fields[1].IsNull() ? string() : fields[1].ToString();
			if (form == "alias" && !expr.empty()) {
				// the list maps virtual -> physical, and a write maps the name back (spec 010)
				out.renames.emplace_back(name, expr);
			}
			object_columns.emplace_back(name, expr);
		}
	}
	// spec 029: a column list is a projection at every level, whatever it is made of. An alias-form
	// list still maps names back on writes and still leaves the relation writable - what it no
	// longer does is pass the columns it did not list straight through, which is what a list made
	// only of renames used to do while every metadata surface said otherwise.
	if (form == "alias" && !object_columns.empty()) {
		out.subquery_form = true;
		for (auto &column : object_columns) {
			out.write_columns.insert(column.second.empty() ? column.first : column.second);
			out.visible_columns.insert(column.second.empty() ? column.first : column.second);
			out.write_order.push_back(column.first); // spec 171: a listless INSERT writes the columns it was shown
		}
	}
	// remaining rows of the winning interpretation differ only by role: union their caps, and the
	// policies of their grant chains (spec 011) - spec 145: of the rows that hold the capability exercised, so a
	// role that may not do it (an ingest role's `insert` only, an object grant's '{}') lifts no other role's policy
	GrantUnion grants;
	vector<std::pair<string, GrantPolicy>> united; // spec 146: each role's own, for RoleUnionWidens
	auto role_column = result_rows.ColumnCount() - 1;
	for (idx_t row = 0; row < result_rows.Count(); row++) {
		if (result_rows.GetValue(11, row).GetValue<int64_t>() != prio) {
			break; // ordered by prio; the losing interpretation starts here
		}
		auto caps = EffectiveCaps(result_rows.GetValue(4, row));
		for (auto &cap : caps) {
			out.caps.insert(cap);
		}
		if (caps.count(capability)) {
			auto row_policy = RowPolicy(result_rows, row, 5);
			grants.Add(row_policy);
			united.emplace_back(result_rows.GetValue(role_column, row).ToString(), std::move(row_policy));
			out.capability_rows_read = out.capability_rows_read && caps.count("select");
		}
	}
	RequireStoredExpressions(*Db(), vname, out.rls, object_columns, united);
	// spec 146: the object's columns where it declares them (type facts are only the columns exposed differently)
	vector<string> known;
	for (auto &column : object_columns) {
		known.push_back(column.first);
	}
	if (HoldsStar(object_columns)) {
		known.clear(); // spec 158 stage 2: a star's columns are not known here - RoleUnionWidens judges every one
	}
	ApplyGrantPolicy(vname, grants, object_columns, out);
	NoteUnionWidens(out.canonical.empty() ? vname : out.canonical, capability, united, known);
	ReadWriteValueRows(result_rows, out);
	if (!out.is_view) { // a view reads what its body reads: the constructor's (spec 138), and refuses an AT
		ApplyGrantVersions(united, result_rows.GetValue(result_rows.ColumnCount() - 3, 0).ToString(),
		                   result_rows.GetValue(result_rows.ColumnCount() - 2, 0).ToString(),
		                   out.canonical.empty() ? vname : out.canonical, capability, out, &result_rows);
	}
	return true;
}

namespace {

//! spec 172: a stored ON INSERT / ON UPDATE expression in physical names - each column reference (bare or `new.x`)
//! of a virtual column the object renames read as its physical column
string PhysicalWriteValue(const string &expr, const vector<std::pair<string, string>> &renames) {
	auto parsed = Parser(ParserOptions::Builtin()).ParseExpressionList(expr);
	if (parsed.size() != 1) {
		throw BinderException("acl: a computed value is one expression (\"%s\")", expr);
	}
	auto physical = [&](const string &name) {
		for (auto &rename : renames) {
			if (StringUtil::CIEquals(rename.first, name)) {
				return rename.second;
			}
		}
		return name;
	};
	std::function<void(ParsedExpression &)> walk = [&](ParsedExpression &node) {
		if (node.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &names = node.Cast<ColumnRefExpression>().ColumnNamesMutable();
			auto &column = names.back();
			if (names.size() == 1 || (names.size() == 2 && StringUtil::CIEquals(names[0].GetIdentifierName(), "new"))) {
				column = Identifier(physical(column.GetIdentifierName()));
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(node, [&](ParsedExpression &child) { walk(child); });
	};
	walk(*parsed[0]);
	return parsed[0]->ToString();
}

} // namespace

PolicyRows CatalogBackend::WriteValueRowsFromSql(const string &vcat, const string &vname) {
	return PolicyRows(*Query("SELECT \"verb\", \"column\", \"expr\" FROM " + Tbl("relation_write_values") + " WHERE " +
	                         KeyEqSql("\"vcat\"", Lit(vcat)) + " AND " + KeyEqSql("\"vname\"", Lit(vname)) +
	                         " ORDER BY \"verb\", \"pos\""));
}

void CatalogBackend::ReadWriteValueRows(const PolicyRows &resolved, TablePolicy &out) {
	if (function_mode || out.canonical.empty()) {
		return; // a driver's source has no such slot: nothing is computed on its writes
	}
	string vcat, vname;
	NamePath::SplitHeadKey(out.canonical, vcat, vname);
	// spec 203: the object's chunk carries them (the list its query made: verb, then pos)
	PolicyRows read;
	read.columns = 3;
	read.from_chunks = resolved.from_chunks;
	read.version = resolved.version;
	auto object = resolved.objects.find(ChunkKey(vcat, vname));
	if (!resolved.from_chunks || object == resolved.objects.end()) {
		// spec 205: a decision reads one version's chunks, never the store beside them
		NoteDenyReason(Reason::POLICY_ERROR);
		throw BinderException("acl: the write values of \"%s\" were not read with its policy", out.canonical);
	} else {
		auto &list = object->second->row[ObjectChunk::WRITE_VALUES];
		if (!list.IsNull()) {
			for (auto &item : ListValue::GetChildren(list)) {
				read.rows.push_back(StructValue::GetChildren(item));
			}
		}
		if (resolver_compare) {
			CompareRows("write values", out.canonical, WriteValueRowsFromSql(vcat, vname), read);
		}
	}
	for (idx_t row = 0; row < read.Count(); row++) {
		auto verb = read.GetValue(0, row).ToString();
		auto column = read.GetValue(1, row).ToString();
		for (auto &rename : out.renames) {
			if (StringUtil::CIEquals(rename.first, column)) {
				column = rename.second;
				break;
			}
		}
		auto expr = PhysicalWriteValue(read.GetValue(2, row).ToString(), out.renames);
		(verb == "insert" ? out.on_insert : out.on_update).emplace_back(column, expr);
	}
}

PolicyRows CatalogBackend::GrantVersionRowsFromSql(const vector<string> &roles, const string &vcat,
                                                   const string &vname) {
	return PolicyRows(*Query("SELECT g.\"role\", oc.\"versions\", g.\"versions\" FROM " + Tbl("role_catalogs") +
	                         " g LEFT JOIN " + Tbl("role_object_caps") +
	                         " oc ON oc.\"role\" = g.\"role\" AND oc.\"vcat\" = g.\"vcat\" AND " +
	                         KeyEqSql("oc.\"vname\"", Lit(vname)) + " WHERE " + KeyEqSql("g.\"vcat\"", Lit(vcat)) +
	                         " AND g.\"role\" IN (" + LitList(roles) + ")"));
}

void CatalogBackend::ApplyGrantVersions(const vector<std::pair<string, GrantPolicy>> &united, const string &vcat,
                                        const string &vname, const string &object, const string &capability,
                                        TablePolicy &out, const PolicyRows *resolved) {
	if (function_mode || united.empty()) {
		return;
	}
	vector<string> roles;
	for (auto &role : united) {
		roles.push_back(role.first);
	}
	// spec 203: each role's rows from the role chunks the relation's rows were made from - one version
	if (!resolved || !resolved->from_chunks) {
		// spec 205: a decision reads one version's chunks, never the store beside them
		NoteDenyReason(Reason::POLICY_ERROR);
		throw BinderException("acl: the versions of \"%s\" were not read with its policy", object);
	}
	auto rows = GrantVersionRowsFromChunks(*resolved, roles, vcat, vname);
	if (resolver_compare && rows.from_chunks) {
		CompareRows("versions", vname, GrantVersionRowsFromSql(roles, vcat, vname), rows);
	}
	vector<string> stated;
	std::unordered_map<string, string> by_role;
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto object_versions = rows.GetValue(1, row);
		auto catalog_versions = rows.GetValue(2, row);
		auto text = !object_versions.IsNull()    ? object_versions.ToString()
		            : !catalog_versions.IsNull() ? catalog_versions.ToString()
		                                         : string();
		stated.push_back(text);
		by_role[rows.GetValue(0, row).ToString()] = text;
	}
	out.versions = UniteVersions(stated, out.versions_differ);
	if (!on_union_widens || out.versions != "ANY" || out.versions_differ) {
		return;
	}
	// every version won: a limited role's slice read in history through a role that reads every version but another
	// slice (spec 146 - the union is per object, documented and audited, never refused)
	auto every = [&](const string &role) {
		auto text = by_role[role];
		StringUtil::Trim(text);
		return StringUtil::CIEquals(text, "ANY");
	};
	auto same = [](const GrantPolicy &a, const GrantPolicy &b) {
		return a.Predicate() == b.Predicate() && a.columns.test == b.columns.test && a.columns.masks == b.columns.masks;
	};
	vector<UnionWidening> pairs;
	for (auto &limited : united) {
		if (every(limited.first)) {
			continue;
		}
		for (auto &wide : united) {
			if (every(wide.first) && (wide.second.Restricts() || !wide.second.Predicate().empty()) &&
			    !same(wide.second, limited.second) && pairs.size() <= UnionWidening::REPORTED) {
				pairs.push_back({limited.first, wide.first, {UnionWidening::EVERY_VERSION}});
			}
		}
	}
	if (!pairs.empty()) {
		on_union_widens(object, capability, pairs);
	}
}

void CatalogBackend::ApplyTypeFacts(const PolicyRows &row, TablePolicy &out) {
	auto alias_types = row.GetValue(14, 0);
	auto enum_types = row.GetValue(15, 0);
	auto facts = row.GetValue(16, 0);
	if (facts.IsNull()) {
		return;
	}
	auto instance = Db();
	bool strip_alias = alias_types.IsNull() ? NodeStripsAliases(*instance) : alias_types.ToString() == "base";
	bool enums_to_varchar = enum_types.IsNull() ? NodeEnumsToVarchar(*instance) : enum_types.ToString() == "varchar";
	if (!strip_alias && !enums_to_varchar) {
		return;
	}
	idx_t field = strip_alias && enums_to_varchar ? 3 : (strip_alias ? 1 : 2);
	for (auto &item : ListValue::GetChildren(facts)) {
		auto &fields = StructValue::GetChildren(item);
		if (!fields[field].IsNull()) {
			out.casts.emplace_back(fields[0].ToString(), fields[field].ToString());
		}
	}
}

namespace {

//! spec 158: a mask reads the object's columns - in physical terms, each reference to one of them (unqualified, not
//! a lambda's parameter) replaced by what the object reads it from (`object_columns`: name -> its expression, ''
//! the source's column of that name)
string OverObject(const string &mask, const vector<std::pair<string, string>> &object_columns) {
	auto parsed = Parser(ParserOptions::Builtin()).ParseExpressionList(mask);
	if (parsed.size() != 1) {
		throw BinderException("acl: a mask is one expression (\"%s\")", mask);
	}
	string why;
	if (!MaskReadsColumnsPlainly(mask, why)) {
		NoteDenyReason(Reason::POLICY_ERROR);
		throw BinderException("acl: %s", why);
	}
	std::function<void(unique_ptr<ParsedExpression> &, const case_insensitive_set_t &)> walk;
	walk = [&](unique_ptr<ParsedExpression> &expr, const case_insensitive_set_t &params) {
		if (expr->GetExpressionClass() == ExpressionClass::LAMBDA) {
			auto &lambda = expr->Cast<LambdaExpression>();
			vector<string> names;
			ParsedExpressionIterator::EnumerateChildren(lambda.Left(), [&](const ParsedExpression &child) {
				if (child.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
					names.push_back(child.Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName());
				}
			});
			if (lambda.Left().GetExpressionClass() == ExpressionClass::COLUMN_REF) {
				names.push_back(lambda.Left().Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName());
			}
			auto inner = params;
			inner.insert(names.begin(), names.end());
			walk(lambda.RightMutable(), inner);
			return;
		}
		if (expr->GetExpressionClass() == ExpressionClass::COLUMN_REF) {
			auto &names = expr->Cast<ColumnRefExpression>().ColumnNames();
			if (names.size() != 1 || params.count(names[0].GetIdentifierName())) {
				return;
			}
			for (auto &column : object_columns) {
				if (!StringUtil::CIEquals(column.first, names[0].GetIdentifierName())) {
					continue;
				}
				auto source = column.second.empty() ? Ident(column.first) : column.second;
				auto replaced = Parser(ParserOptions::Builtin()).ParseExpressionList(source);
				if (replaced.size() == 1) {
					expr = std::move(replaced[0]);
				}
				return;
			}
			return;
		}
		ParsedExpressionIterator::EnumerateChildren(*expr,
		                                            [&](unique_ptr<ParsedExpression> &child) { walk(child, params); });
	};
	walk(parsed[0], case_insensitive_set_t());
	return parsed[0]->ToString();
}

} // namespace

bool MaskReadsColumnsPlainly(const string &mask, string &why) {
	vector<unique_ptr<ParsedExpression>> parsed;
	try {
		parsed = Parser(ParserOptions::Builtin()).ParseExpressionList(mask);
	} catch (std::exception &) {
		why = "a mask is one expression";
		return false;
	}
	bool plain = true;
	std::function<void(const ParsedExpression &, const case_insensitive_set_t &)> walk;
	walk = [&](const ParsedExpression &expr, const case_insensitive_set_t &params) {
		switch (expr.GetExpressionClass()) {
		case ExpressionClass::SUBQUERY:
		case ExpressionClass::STAR:
			plain = false;
			return;
		case ExpressionClass::LAMBDA: {
			auto &lambda = expr.Cast<LambdaExpression>();
			auto inner = params;
			if (lambda.Left().GetExpressionClass() == ExpressionClass::COLUMN_REF) {
				inner.insert(lambda.Left().Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName());
			}
			ParsedExpressionIterator::EnumerateChildren(lambda.Left(), [&](const ParsedExpression &child) {
				if (child.GetExpressionClass() == ExpressionClass::COLUMN_REF) {
					inner.insert(child.Cast<ColumnRefExpression>().GetColumnName().GetIdentifierName());
				}
			});
			walk(lambda.Right(), inner);
			return;
		}
		case ExpressionClass::COLUMN_REF: {
			auto &names = expr.Cast<ColumnRefExpression>().ColumnNames();
			if (names.size() > 1 && !params.count(names[0].GetIdentifierName())) {
				plain = false; // a field path (`s.f`) or a qualified name: read as the physical row's
			}
			return;
		}
		default:
			ParsedExpressionIterator::EnumerateChildren(expr,
			                                            [&](const ParsedExpression &child) { walk(child, params); });
		}
	};
	for (auto &expr : parsed) {
		walk(*expr, case_insensitive_set_t());
	}
	if (!plain) {
		why = "a mask over an object with its own column list names those columns plainly - no subquery, star or "
		      "field path (write struct_extract(<column>, '<field>'), spec 158)";
	}
	return plain;
}

namespace {

//! spec 158: the roles' test as a COLUMNS selector over a read's own columns ("*" for every column)
//! spec 158, 099: a mask is stored cast to its column's source type; where the object exposes that column as
//! another type (`TablePolicy::casts`), the mask is read as that type too - a mask never changes what a column is
string ExposedMask(const string &mask, const string &column, const vector<std::pair<string, string>> &casts) {
	for (auto &cast : casts) {
		if (StringUtil::CIEquals(cast.first, column)) {
			return "CAST((" + mask + ") AS " + cast.second + ")";
		}
	}
	return mask;
}

//! spec 158 stage 2: the source column an object's column `name` reads as it is, under a list holding a star - a
//! named item's by stage 1's rule (a plain reference names it), a RENAME's source, a column the star passes by its
//! own name; '' for one computed (a named expression, a REPLACE)
string StarCastKey(const DeclaredList &list, const string &name) {
	string star;
	for (auto &item : list) {
		if (IsStarItem(item)) {
			star = item.second;
			continue;
		}
		if (StringUtil::CIEquals(item.first, name)) {
			if (item.second.empty()) {
				return item.first;
			}
			return PlainColumnName(item.second) ? item.second : string();
		}
	}
	auto parts = ReadStarParts(star);
	for (auto &replaced : parts.replaced) {
		if (StringUtil::CIEquals(replaced.first, name)) {
			return string();
		}
	}
	for (auto &renamed : parts.renamed) {
		if (StringUtil::CIEquals(renamed.first, name)) {
			return renamed.second;
		}
	}
	return name;
}

string ColumnsSelector(const ColumnTest &test) {
	if (test.All()) {
		return "*";
	}
	vector<string> names;
	for (auto &name : test.names) {
		names.push_back(Lit(FoldColumn(name)));
	}
	return "COLUMNS(lambda __acl_col: " + KeyFoldSql("__acl_col") +
	       (test.kind == ColumnTest::Kind::EXCEPT ? " NOT IN (" : " IN (") + StringUtil::Join(names, ", ") + "))";
}

//! spec 196: what a wrapping puts before and after the query it wraps - kept where a principal's view is read, so
//! the reader's read takes the shape's place without the shape being looked for
struct Wrapping {
	string before;
	string after;
};

Wrapping GrantOverParts(const RoleColumns &columns) {
	Wrapping out;
	out.before = "SELECT " + ColumnsSelector(columns.test) + " FROM (";
	out.after = ") AS __acl_granted";
	if (!columns.masks.empty()) {
		vector<string> replaces;
		for (auto &mask : columns.masks) {
			replaces.push_back(mask.second + " AS " + Ident(mask.first));
		}
		out.before += "SELECT * REPLACE (" + StringUtil::Join(replaces, ", ") + ") FROM (";
		out.after = ") AS __acl_object" + out.after;
	}
	return out;
}

string GrantOver(const RoleColumns &columns, const string &inner) {
	auto parts = GrantOverParts(columns);
	return parts.before + inner + parts.after;
}

//! spec 194: an item that reads the column of its own name - `x`, `"x"`, or `x AS x` (a declared list keeps that as
//! its expression) - is the column itself: lineage tags it visible, never masked
bool ReadsOwnColumn(const string &expr, const string &name) {
	return expr.empty() || StringUtil::CIEquals(expr, name) || StringUtil::CIEquals(expr, Ident(name));
}

} // namespace

string GrantOverSql(const RoleColumns &columns, const string &inner) {
	return GrantOver(columns, inner);
}

void CatalogBackend::ApplyGrantPolicy(const string &vname, const GrantUnion &grants,
                                      vector<std::pair<string, string>> &object_columns, TablePolicy &out) {
	if (!grants.refusal.empty()) {
		NoteDenyReason(Reason::POLICY_ERROR);
		throw BinderException("acl: the grant on \"%s\" cannot be read: %s - acl_check_catalog names it", vname,
		                      grants.refusal);
	}
	auto predicate = grants.Predicate();
	auto columns = grants.Columns(vname);
	bool restricts = !columns.test.All() || !columns.masks.empty();
	out.rls_unchecked = out.rls_unchecked || grants.Unchecked();
	// a view's query wrapped in the grants' SELECTs: `inner` around it, the grant's columns and masks around that.
	// spec 196: a principal's view keeps both halves, where the reader's read of it goes in place of its shape
	auto wrap_view = [&](Wrapping inner) {
		if (restricts) {
			auto granted = GrantOverParts(columns);
			inner.before = granted.before + inner.before;
			inner.after += granted.after;
		}
		out.query = inner.before + out.query + inner.after;
		if (!out.invoker_query.empty()) {
			out.invoker_before = inner.before + out.invoker_before;
			out.invoker_after += inner.after;
		}
	};
	if (!out.query.empty() && !out.rls.empty()) {
		// spec 265: a view's own filter (a driver's row may state one) is applied as the grant's is
		predicate = predicate.empty() ? out.rls : "(" + out.rls + ") AND (" + predicate + ")";
		out.rls.clear();
	}
	if (!out.query.empty() && !out.casts.empty()) {
		// spec 099: a view's output is cast right above the grant's row filter - the predicate reads
		// the view's own values, the grant's columns and masks the exposed ones
		wrap_view({"SELECT " + TablePolicy::CastItems(out.casts) + " FROM (",
		           ") AS __acl_typed" + (predicate.empty() ? "" : " WHERE " + predicate)});
		out.casts.clear();
		return;
	}
	if (!out.is_view && HoldsStar(object_columns)) {
		// spec 158 stage 2: the object's list holds a star - read live, as duckdb expands it; the grant goes over
		// that read as over an object with no list (the test and the masks by duckdb, over the object's columns),
		// the predicate inside it, so RLS reads the source's values. Read-only: what it writes is known only at
		// bind
		if (!predicate.empty()) {
			out.rls = out.rls.empty() ? predicate : "(" + out.rls + ") AND (" + predicate + ")";
		}
		auto read = ObjectListSelect(object_columns, out.ReadFrom());
		out.distinct_guard = DistinctNamesGuard(object_columns, out.ReadFrom());
		if (restricts) {
			auto exposed = columns;
			for (auto &mask : exposed.masks) {
				// a mask is read as the type the object exposes its column as (spec 099): the source column it
				// reads as it is - by its name, or the one a RENAME or a plain item names; a computed one is no
				// source's
				auto key = StarCastKey(object_columns, mask.first);
				if (!key.empty()) {
					mask.second = ExposedMask(mask.second, key, out.casts);
				}
			}
			read = GrantOver(exposed, read);
			// what the grants keep, for the screens that list a role's columns (lineage's tags, spec 107):
			// read-only, so nothing is written by it
			if (columns.test.kind == ColumnTest::Kind::ONLY) {
				out.visible_columns.insert(columns.test.names.begin(), columns.test.names.end());
			} else {
				out.columns_excluded = true;
				out.excluded_columns.insert(columns.test.names.begin(), columns.test.names.end());
			}
		}
		out.query = read;
		out.subquery_form = true;
		out.writable = false; // whatever form is stored: which source columns it writes is known only at bind
		return;
	}
	if (predicate.empty() && !restricts) {
		for (auto &column : object_columns) {
			// the stored name is bare (spec 065 unquotes at parse), so quoting is the emitter's job
			out.projection.push_back(
			    {column.first,
			     column.second.empty() ? Ident(column.first) : column.second + " AS " + Ident(column.first),
			     ReadsOwnColumn(column.second, column.first)});
		}
		out.subquery_form = out.subquery_form || !out.rls.empty(); // spec 265: an alias's own filter filters it
		return;
	}
	if (!out.query.empty()) {
		// a view has no column list of its own: the grant's columns and predicate apply to the view's output
		wrap_view({"SELECT * FROM (", ") AS __acl_viewed" + (predicate.empty() ? "" : " WHERE " + predicate)});
		return;
	}
	if (!predicate.empty()) {
		out.rls = out.rls.empty() ? predicate : "(" + out.rls + ") AND (" + predicate + ")";
	}
	if (!restricts) {
		for (auto &column : object_columns) {
			out.projection.push_back(
			    {column.first,
			     column.second.empty() ? Ident(column.first) : column.second + " AS " + Ident(column.first),
			     ReadsOwnColumn(column.second, column.first)});
		}
		out.subquery_form = out.subquery_form || !out.rls.empty();
		return;
	}
	out.write_columns.clear();
	out.write_order.clear();
	out.visible_columns.clear();
	for (auto &mask : columns.masks) {
		if (!columns.test.Admits(mask.first)) {
			continue; // masks a column no role shows: nothing to read
		}
		bool known = object_columns.empty();
		for (auto &defined : object_columns) {
			known = known || StringUtil::CIEquals(defined.first, mask.first);
		}
		if (!known) {
			throw BinderException("acl: the grant on \"%s\" masks column \"%s\", which the object does not have - a "
			                      "mask that cannot be applied would leave it unprotected",
			                      vname, mask.first);
		}
	}
	if (object_columns.empty()) {
		// the object's columns are its source's, read live (no list of its own): the test and the masks go to
		// duckdb over the read (a mask of a column the source lost refuses at bind); the predicate stays inside, so
		// RLS reads the source's values
		auto exposed = columns;
		for (auto &mask : exposed.masks) {
			mask.second = ExposedMask(mask.second, mask.first, out.casts);
		}
		out.query = GrantOver(exposed, "SELECT *" + out.ReadFrom());
		if (columns.test.kind != ColumnTest::Kind::ONLY) {
			// the columns are every one but those left out: a write and its conditions are judged by exclusion
			out.columns_excluded = true;
			out.excluded_columns.insert(columns.test.names.begin(), columns.test.names.end());
			for (auto &mask : columns.masks) {
				if (out.writable && columns.test.Admits(mask.first)) {
					out.injections.emplace_back(mask.first, mask.second);
				}
			}
			out.subquery_form = true;
			return;
		}
		for (auto &name : columns.test.names) {
			out.visible_columns.insert(name);
			if (!out.writable) {
				continue;
			}
			// a masked column is written too: its mask is assigned, never the client's value (spec 024)
			auto mask = MaskOf(columns.masks, name);
			if (mask) {
				out.injections.emplace_back(name, *mask);
			}
			out.write_columns.insert(name);
			out.write_order.push_back(name);
		}
		out.subquery_form = true;
		return;
	}
	// spec 038: the object states its own columns - the grant keeps those its test admits, in the object's order
	for (auto &defined : object_columns) {
		if (!columns.test.Admits(defined.first)) {
			continue;
		}
		string source = defined.second.empty() ? defined.first : defined.second; // in physical terms
		bool source_is_name = defined.second.empty(); // spec 148 review: a name is emitted quoted, never as text
		for (auto &rename : out.renames) {
			if (StringUtil::CIEquals(rename.first, defined.first)) {
				source = rename.second;
				source_is_name = false;
				break;
			}
		}
		auto mask = MaskOf(columns.masks, defined.first);
		// the exposed type is the source column's the object reads (its type facts are by physical name)
		auto cast_key = defined.second.empty() || PlainColumnName(defined.second) ? source : defined.first;
		auto expr = mask             ? ExposedMask(OverObject(*mask, object_columns), cast_key, out.casts)
		            : source_is_name ? Ident(source)
		                             : source;
		out.projection.push_back({defined.first,
		                          expr == Ident(defined.first) ? expr : expr + " AS " + Ident(defined.first),
		                          ReadsOwnColumn(expr, defined.first)});
		out.visible_columns.insert(source);
		if (!out.writable) {
			continue;
		}
		if (mask) {
			out.injections.emplace_back(source, expr); // assigned on a write, never the client's value (spec 024)
		}
		out.write_columns.insert(source);
		out.write_order.push_back(defined.first);
	}
	// spec 156: nothing the grants show is a column of the object - the role reads no column, whatever the RLS
	out.exposes_nothing = out.projection.empty();
	out.subquery_form = true; // a narrowed read is a projection, so it needs the subquery shape
}

PolicyRows CatalogBackend::AliasRowsFromSql(const Principal &principal, const string &vname) {
	string head, rest;
	SplitName(vname, head, rest);
	auto prefix_match = [](const string &path, const string &alias_expr) {
		return KeyPrefixSql(path, alias_expr);
	};
	string qualified_cond =
	    head.empty() ? string("false")
	                 : KeyEqSql("sa.\"vcat\"", Lit(head)) + " AND " + prefix_match(Lit(rest), "sa.\"alias_path\"");
	// spec 268: the reading that matched the alias - a catalog's own name may begin a path inside it too
	auto path_case = "CASE WHEN " + qualified_cond + " THEN " + Lit(rest) + " ELSE " + Lit(vname) + " END";
	vector<string> names = head.empty() ? vector<string> {vname} : vector<string> {vname, rest};
	string oc_join = HasObjectCaps() ? " LEFT JOIN " + ObjectCapsSource(principal, names) +
	                                       " oc ON oc.\"role\" = g.\"role\" AND oc.\"vcat\" = sa.\"vcat\" AND " +
	                                       KeyEqSql("oc.\"vname\"", path_case)
	                                 : string();
	auto sql = GrantsCte(principal) + "SELECT sa.\"vcat\", sa.\"alias_path\", sa.\"phys_path\", " +
	           CapsExpr(path_case, "sa.\"vcat\"") + " AS caps, " + GrantPolicyExprs() +
	           ","
	           " CASE WHEN " +
	           qualified_cond +
	           " THEN 1 ELSE 2 END AS prio, g.\"role\" AS grole" // spec 146: whose row it is
	           " FROM " +
	           AliasesSource(principal) + " sa JOIN grants g ON g.\"vcat\" = sa.\"vcat\"" + oc_join + " WHERE (" +
	           qualified_cond + ") OR (g.\"is_main\" = true AND (SELECT unique_main FROM main_ok) AND " +
	           prefix_match(Lit(vname), "sa.\"alias_path\"") +
	           ") ORDER BY prio, length(sa.\"alias_path\") DESC, g.\"role\"";
	return PolicyRows(*Query(sql));
}

bool CatalogBackend::LookupSchemaAlias(const Principal &principal, const string &vname, const PolicyRows &result_rows,
                                       TablePolicy &out, const string &capability) {
	// spec 203: `result_rows` from the chunks a relation's rows were looked up in, or by SQL - the same columns
	if (resolver_compare && result_rows.from_chunks) {
		CompareRows("alias", vname, AliasRowsFromSql(principal, vname), result_rows);
	}
	string head, rest;
	SplitName(vname, head, rest);
	if (result_rows.Count() == 0) {
		return false;
	}
	auto prio = result_rows.GetValue(10, 0).GetValue<int64_t>();
	auto vcat = result_rows.GetValue(0, 0).ToString();
	auto alias_path = result_rows.GetValue(1, 0).ToString();
	auto &path = prio == 1 ? rest : vname;
	// spec 116: one object or none - two aliases of the winning reading that match equally (a driver's
	// `Raw` and `raw`) are refused, never merged
	for (idx_t row = 1; row < result_rows.Count(); row++) {
		if (result_rows.GetValue(10, row).GetValue<int64_t>() != prio ||
		    NamePath::KeySize(result_rows.GetValue(1, row).ToString()) != NamePath::KeySize(alias_path)) {
			break; // ordered by prio, then by the alias's length: a shorter alias loses to the longest
		}
		if (result_rows.GetValue(0, row).ToString() != vcat || result_rows.GetValue(1, row).ToString() != alias_path) {
			NoteDenyReason(Reason::NO_ACCESS);
			throw BinderException(
			    "acl: ambiguous name \"%s\" - it matches schema %s and schema %s of the policy", vname,
			    NamePath::JoinKeys(vcat, alias_path),
			    NamePath::JoinKeys(result_rows.GetValue(0, row).ToString(), result_rows.GetValue(1, row).ToString()));
		}
	}
	// spec 116: the tail below the alias by PARTS - a fold that changed a length must never move the cut
	auto written = NamePath::FromKey(path);
	auto alias_parts = NamePath::KeySize(alias_path);
	if (alias_parts == 0 || written.Size() <= alias_parts) {
		return false;
	}
	auto tail =
	    NamePath(vector<string>(written.Parts().begin() + NumericCast<int64_t>(alias_parts), written.Parts().end()))
	        .ToKey();
	out.subquery_form = false;
	out.writable = true; // an aliased schema maps onto real tables
	// spec 205: an alias that names no physical schema (a driver's NULL, an empty path) reads nothing - joined to
	// an empty prefix the tail alone would bind through the connection's search path, a table nobody mapped
	auto phys_path = result_rows.GetValue(2, 0);
	if (phys_path.IsNull() || phys_path.ToString().empty()) {
		NoteDenyReason(Reason::POLICY_ERROR);
		throw BinderException("acl: the schema alias %s names no physical schema",
		                      NamePath::JoinKeys(vcat, alias_path));
	}
	if (NamePath::KeySize(phys_path.ToString()) == 1 && NamePath::KeySize(tail) == 1) {
		// spec 268: under an alias of a whole database a table is `<schema>.<table>` - read by its leaf alone (the
		// database's main) it would be a second name, which no grant on the first one holds for
		return false;
	}
	out.phys = NamePath::JoinKeys(phys_path.ToString(), tail);
	// spec 112 §3: the object a live alias reaches is named like any other - where dbt writes
	out.canonical = NamePath::JoinKeys(vcat, NamePath::JoinKeys(alias_path, tail));
	// rows of the same winning alias differ only by role: union their caps and grant policies
	GrantUnion grants;
	vector<std::pair<string, GrantPolicy>> united; // spec 146: each role's own, for RoleUnionWidens
	for (idx_t row = 0; row < result_rows.Count(); row++) {
		if (result_rows.GetValue(10, row).GetValue<int64_t>() != prio ||
		    result_rows.GetValue(0, row).ToString() != vcat || result_rows.GetValue(1, row).ToString() != alias_path) {
			continue;
		}
		auto caps = EffectiveCaps(result_rows.GetValue(3, row));
		for (auto &cap : caps) {
			out.caps.insert(cap);
		}
		if (caps.count(capability)) { // spec 145: see LookupRelation
			auto row_policy = RowPolicy(result_rows, row, 4);
			grants.Add(row_policy);
			united.emplace_back(result_rows.GetValue(11, row).ToString(), std::move(row_policy));
			out.capability_rows_read = out.capability_rows_read && caps.count("select");
		}
	}
	vector<std::pair<string, string>> no_columns;
	RequireStoredExpressions(*Db(), vname, string(), no_columns, united);
	ApplyGrantPolicy(vname, grants, no_columns, out);
	// the alias is the object: a tail is the client's text, and the alias's policy is one for every tail
	NoteUnionWidens(NamePath::JoinKeys(vcat, alias_path), capability, united, {});
	// spec 167: an object grant on the table under the alias, else the catalog grant's
	ApplyGrantVersions(united, vcat, NamePath::JoinKeys(alias_path, tail), NamePath::JoinKeys(vcat, alias_path),
	                   capability, out, &result_rows);
	return true;
}

void CatalogBackend::NoteUnionWidens(const string &object, const string &capability,
                                     const vector<std::pair<string, GrantPolicy>> &united,
                                     const vector<string> &known) {
	if (!on_union_widens || united.size() < 2) {
		return;
	}
	auto roles = united; // by name: the pairs reported do not depend on the rows' order
	std::sort(roles.begin(), roles.end(),
	          [](const std::pair<string, GrantPolicy> &a, const std::pair<string, GrantPolicy> &b) {
		          return a.first < b.first;
	          });
	auto pairs = RoleUnionWidens(roles, known, UnionWidening::REPORTED);
	if (pairs.empty()) {
		return; // as written: telling two spellings of one filter apart finds no fewer pairs, never more
	}
	for (auto &role : roles) {
		// one filter written two ways (`id=2`, `id = 2`) is one set of rows: compared as the parser prints it
		auto predicate = role.second.Predicate();
		if (predicate.empty()) {
			continue;
		}
		try {
			auto parsed = Parser(ParserOptions::Builtin()).ParseExpressionList(predicate);
			if (parsed.size() == 1) {
				predicate = parsed[0]->ToString();
			}
		} catch (std::exception &) {
			// compared as written
		}
		role.second.predicates = {predicate};
	}
	pairs = RoleUnionWidens(roles, known, UnionWidening::REPORTED);
	if (!pairs.empty()) {
		on_union_widens(object, capability, pairs);
	}
}

PolicyRows CatalogBackend::FunctionRowsFromSql(const Principal &principal, const string &vname, const char *kind) {
	string head, rest;
	SplitName(vname, head, rest);
	string qualified_cond = head.empty()
	                            ? string("false")
	                            : KeyEqSql("f.\"vcat\"", Lit(head)) + " AND " + KeyEqSql("f.\"vname\"", Lit(rest));
	vector<string> names = head.empty() ? vector<string> {vname} : vector<string> {vname, rest};
	string oc_join = HasObjectCaps() ? " LEFT JOIN " + ObjectCapsSource(principal, names) +
	                                       " oc ON oc.\"role\" = g.\"role\" AND oc.\"vcat\" = f.\"vcat\""
	                                       " AND oc.\"vname\" = f.\"vname\""
	                                 : string();
	auto sql = GrantsCte(principal) + "SELECT " +
	           FunctionRowColumns("CASE WHEN " + qualified_cond + " THEN 1 ELSE 2 END") + " FROM " +
	           FunctionsSource(principal, names) + " f JOIN grants g ON g.\"vcat\" = f.\"vcat\"" + oc_join +
	           " WHERE f.\"kind\" = '" + kind + "' AND ((" + qualified_cond +
	           ") OR (g.\"is_main\" = true AND (SELECT unique_main FROM main_ok) AND " +
	           KeyEqSql("f.\"vname\"", Lit(vname)) + ")) ORDER BY prio, g.\"role\"";
	return PolicyRows(*Query(sql));
}

bool CatalogBackend::ResolveFunction(const Principal &principal, const string &vname, bool table_kind,
                                     TablePolicy &out) {
	if (principal.roles.empty()) {
		return false;
	}
	EnsureFresh();
	auto kind = table_kind ? "table" : "scalar";
	// spec 220: the role set's roles and the functions' generation
	auto key = RoleSig(principal) + "\x1f" + kind + "\x1f" + StringUtil::Lower(vname) + "\x1f" +
	           std::to_string(FunctionsGeneration());
	uint64_t read_at; // spec 147 review: what is computed across a version change is answered, not kept
	auto cache_key = CacheKey(key, read_at);
	if (auto kept = Kept<CachedPolicy>("acl_functions", cache_key)) {
		out = kept->second;
		return kept->first;
	}
	// spec 203: the rows from the policy's chunks, the driver's from its callbacks
	auto result_rows = ChunkRows([&](ChunkScope &scope) {
		if (function_mode) { // spec 205: a driver's answers for this name, composed as a table store's chunks are
			scope.cached = false;
			scope.driver = DriverReadsFor(principal, vname, kind);
		}
		return FunctionRowsFromChunks(principal, vname, kind, scope);
	});
	if (resolver_compare && result_rows.from_chunks) {
		CompareRows("function", vname, FunctionRowsFromSql(principal, vname, kind), result_rows);
	}
	TablePolicy policy;
	bool found = result_rows.Count() > 0;
	if (found) {
		auto vcat = result_rows.GetValue(0, 0).ToString();
		auto prio = result_rows.GetValue(11, 0).GetValue<int64_t>();
		// spec 116: one function or none (see LookupRelation)
		auto fvname = result_rows.GetValue(12, 0).ToString();
		for (idx_t row = 1; row < result_rows.Count(); row++) {
			if (result_rows.GetValue(11, row).GetValue<int64_t>() != prio) {
				break;
			}
			if (result_rows.GetValue(0, row).ToString() != vcat || result_rows.GetValue(12, row).ToString() != fvname) {
				NoteDenyReason(Reason::NO_ACCESS);
				throw BinderException("acl: ambiguous name \"%s\" - it matches more than one %s function of the "
				                      "policy (names compare case-insensitively)",
				                      vname, kind);
			}
		}
		idx_t end = 1;
		while (end < result_rows.Count() && result_rows.GetValue(11, end).GetValue<int64_t>() == prio) {
			end++;
		}
		FunctionPolicyFrom(result_rows, 0, end, vname, table_kind, policy);
	}
	if (!result_rows.from_snapshot && vname.size() <= MAX_KEPT_NAME) { // spec 205: a snapshot's - answered, not kept
		Keep("acl_functions", cache_key, read_at, make_shared_ptr<const CachedPolicy>(found, policy),
		     TextBytes(cache_key) + policy.EstimatedBytes(), CacheTags().Roles(principal.roles).Functions());
	}
	if (found) {
		out = policy;
	}
	return found;
}

string CatalogBackend::FunctionRowColumns(const string &prio_expr, bool schema_level) {
	// 0-3 the function, 4 caps, 5.. the grant policy (RowPolicy), 11 prio, 12 its name, 13 whose row (spec 146)
	return "f.\"vcat\", f.\"form\", f.\"target\", f.\"template\", " +
	       CapsExpr("f.\"vname\"", "f.\"vcat\"", true, schema_level) + " AS caps, " + GrantPolicyExprs() + ", " +
	       prio_expr + " AS prio, f.\"vname\" AS fvname, g.\"role\" AS grole";
}

void CatalogBackend::FunctionPolicyFrom(const PolicyRows &rows, idx_t begin, idx_t end, const string &vname,
                                        bool table_kind, TablePolicy &policy) {
	auto vcat = rows.GetValue(0, begin).ToString();
	auto form = rows.GetValue(1, begin).ToString();
	auto target = rows.GetValue(2, begin);
	auto template_sql = rows.GetValue(3, begin);
	auto fvname = rows.GetValue(12, begin).ToString();
	policy.subquery_form = form != "alias";
	policy.phys = target.IsNull() ? string() : target.ToString();
	policy.query = template_sql.IsNull() ? string() : template_sql.ToString();
	// rows of the same winning function differ only by role: union their caps (spec 012 - a
	// call is a read, so it needs one) and their grant policies
	GrantUnion grants;
	vector<std::pair<string, GrantPolicy>> united; // spec 146: each role's own, for RoleUnionWidens
	for (idx_t row = begin; row < end; row++) {
		if (rows.GetValue(0, row).ToString() != vcat) {
			continue;
		}
		auto caps = EffectiveCaps(rows.GetValue(4, row));
		for (auto &cap : caps) {
			policy.caps.insert(cap);
		}
		// spec 145: a call is a read - only a role that may call it narrows or widens what it returns
		if (caps.count("select")) {
			auto row_policy = RowPolicy(rows, row, 5);
			grants.Add(row_policy);
			united.emplace_back(rows.GetValue(13, row).ToString(), std::move(row_policy));
		}
	}
	RequireStoredExpressions(*Db(), vname, string(), {}, united);
	ApplyFunctionGrantPolicy(vname, table_kind, grants, policy);
	NoteUnionWidens(NamePath::JoinKeys(vcat, fvname), "select", united, {});
}

void CatalogBackend::ResolveFunctions(const Principal &principal, const vector<VirtualFunctionKey> &keys,
                                      vector<ResolvedVirtualFunction> &out) {
	out.assign(keys.size(), ResolvedVirtualFunction());
	if (principal.roles.empty() || keys.empty() || function_mode) {
		return; // a function driver enumerates no functions (spec 008), so lists none to resolve
	}
	EnsureFresh();
	auto sig = RoleSig(principal);
	auto functions = std::to_string(FunctionsGeneration()); // spec 220: as ResolveFunction keys them
	auto cache_key = [&](const VirtualFunctionKey &key) {
		return sig + "\x1f" + (key.table_kind ? "table" : "scalar") + "\x1f" +
		       StringUtil::Lower(key.vcat + "." + key.vname) + "\x1f" + functions;
	};
	// what the cache answers already, then the rest from the policy's chunks
	vector<idx_t> missing;
	uint64_t read_at;
	auto prefix = CacheKey(string(), read_at); // spec 189: this version's keys, as ResolveFunction keeps them
	auto instance = Db();
	auto &object_cache = instance->GetObjectCache();
	for (idx_t i = 0; i < keys.size(); i++) {
		if (auto kept = PoolCacheGet<CachedPolicy>(object_cache, "acl_functions", prefix + cache_key(keys[i]))) {
			out[i].found = kept->first;
			out[i].policy = kept->second;
		} else {
			missing.push_back(i);
		}
	}
	// spec 205 step 4: the verdicts from the policy's chunks (the function rows a batch at a time, kept per
	// version)
	if (!missing.empty()) {
		ResolveFunctionsFromChunks(principal, keys, missing, out);
	}
}

void CatalogBackend::ApplyFunctionGrantPolicy(const string &vname, bool table_kind, const GrantUnion &grants,
                                              TablePolicy &out) {
	if (!grants.refusal.empty()) {
		NoteDenyReason(Reason::POLICY_ERROR);
		throw BinderException("acl: the grant on \"%s\" cannot be read: %s - acl_check_catalog names it", vname,
		                      grants.refusal);
	}
	auto predicate = grants.Predicate();
	auto columns = grants.Columns(vname);
	bool restricts = !columns.test.All() || !columns.masks.empty();
	out.rls_unchecked = grants.Unchecked();
	if (predicate.empty() && !restricts) {
		return;
	}
	if (!table_kind) {
		throw BinderException("acl: the grant on scalar function \"%s\" carries a policy, but a scalar "
		                      "function has no rows or columns to narrow",
		                      vname);
	}
	out.rls = predicate;
	if (!restricts) {
		return;
	}
	// spec 038, 158: a function's returns cannot be known without calling it, so the grant is not folded in here
	// but expressed as SQL the engine resolves while binding: its test as a COLUMNS selector over the result (a
	// name the function does not return keeps nothing), its masks a REPLACE (one it cannot apply refuses). Naming
	// and shaping a function's output stays with its declaration in the catalog.
	string inner = "SELECT * FROM \"__acl_inner\"";
	if (!out.rls.empty()) {
		inner += " WHERE " + out.rls;
	}
	out.wrap_sql = GrantOver(columns, inner);
	out.granted_columns = columns;
	out.granted_restricts = true;
}

bool CatalogBackend::PrincipalMainCap(const Principal &principal, const string &capability) {
	if (principal.roles.empty()) {
		return false;
	}
	EnsureFresh();
	auto by_sql = [&]() {
		auto sql = GrantsCte(principal) +
		           "SELECT \"caps\" FROM grants WHERE \"is_main\" = true AND (SELECT unique_main FROM main_ok)";
		auto result = Query(sql);
		ResultRows result_rows(*result);
		for (idx_t row = 0; row < result->RowCount(); row++) {
			if (EffectiveCaps(result_rows.GetValue(0, row)).count(capability)) {
				return true;
			}
		}
		return false;
	};
	vector<shared_ptr<const RoleChunk>> chunks;
	int64_t at;
	RoleSetChunks(principal, chunks, at);
	bool held = false;
	if (MainCatalogsOf(chunks).size() == 1) { // unique_main: the MAIN grants' caps, every role's
		for (auto &chunk : chunks) {
			for (auto &grant : chunk->catalogs) {
				held = held || (grant.is_main && EffectiveCaps(grant.caps).count(capability));
			}
		}
	}
	if (resolver_compare) {
		CompareText("a MAIN capability", capability, by_sql() ? "held" : "-", held ? "held" : "-", at);
	}
	return held;
}

vector<string> CatalogBackend::PrincipalCatalogsWithCap(const Principal &principal, const string &capability) {
	// spec 203: by SQL, never from the chunks - its answer (the `lineage` catalogs) filters a listing's SQL that
	// reads the store as it is now
	vector<string> out;
	if (principal.roles.empty()) {
		return out;
	}
	EnsureFresh();
	auto result = Query(GrantsCte(principal) + "SELECT \"vcat\", \"caps\" FROM grants ORDER BY 1");
	ResultRows rows(*result);
	case_insensitive_set_t seen;
	for (idx_t row = 0; row < result->RowCount(); row++) {
		auto vcat = rows.GetValue(0, row).ToString();
		if (EffectiveCaps(rows.GetValue(1, row)).count(capability) && seen.insert(vcat).second) {
			out.push_back(vcat);
		}
	}
	return out;
}

bool CatalogBackend::DdlTarget(const Principal &principal, const string &vname, const string &capability,
                               acl::DdlTarget &out) {
	if (principal.roles.empty() || function_mode) {
		return false; // the driver contract has no schema grants, so it has no DDL target
	}
	EnsureFresh();
	// spec 113: `[<vcat>.]<schema path>.<object>` - the first part is a catalog when it names one the
	// principal holds a grant on (any of them); otherwise the whole name is a path. The home is the
	// longest granted schema prefix (nested schemas). A name both readings fit is refused, never guessed.
	string head, rest;
	SplitName(vname, head, rest);
	// the home is the object's own parent: `vs.x.m` with no schema `vs.x` has no home (it is not `vs`'s
	// object `x.m` - the review's finding), and only a real parent makes a reading fit
	// (spec 116: keys, compared case-insensitively; the rest after the home is one part)
	auto prefix_of = [](const string &name) {
		return "(" + KeyPrefixSql(Lit(name), "s.\"path\"") + " AND NOT " +
		       KeyNestedSql("substr(" + Lit(name) + ", length(s.\"path\") + 2)") + ")";
	};
	auto qualified =
	    head.empty() ? string("false") : "(" + KeyEqSql("s.\"vcat\"", Lit(head)) + " AND " + prefix_of(rest) + ")";
	// the unqualified reading is the MAIN catalog's - as names resolve in reads - so the same name never
	// lands in different homes depending on which catalogs happen to declare its schema
	auto unqualified = "(g.\"is_main\" = true AND (SELECT unique_main FROM main_ok) AND " + prefix_of(vname) + ")";
	auto sql = GrantsCte(principal) +
	           "SELECT s.\"vcat\", s.\"path\", s.\"phys_path\", s.\"origin\", rs.\"caps\", rs.\"into\","
	           " rs.\"virtual_only\", " +
	           qualified + " AS qualified, " + unqualified + " AS unqualified FROM " + Tbl("schemas") +
	           " s JOIN grants g ON g.\"vcat\" = s.\"vcat\" JOIN " + Tbl("role_schemas") +
	           " rs ON rs.\"role\" = g.\"role\" AND rs.\"vcat\" = s.\"vcat\""
	           " AND rs.\"schema_path\" = s.\"path\" WHERE " +
	           unqualified + " OR " + qualified + " ORDER BY length(s.\"path\") DESC";
	auto result = Query(sql);
	ResultRows result_rows(*result);
	bool any_qualified = false;
	bool any_unqualified = false;
	string unqualified_home;
	for (idx_t row = 0; row < result->RowCount(); row++) {
		if (result_rows.GetValue(7, row).GetValue<bool>()) {
			any_qualified = true;
		}
		if (result_rows.GetValue(8, row).GetValue<bool>()) {
			any_unqualified = true;
			unqualified_home = result_rows.GetValue(0, row).ToString() + "." + result_rows.GetValue(1, row).ToString();
		}
	}
	if (any_qualified && any_unqualified) {
		throw BinderException("acl: \"%s\" is ambiguous - catalog \"%s\" or schema %s of the MAIN catalog; prefix "
		                      "the MAIN catalog's name to mean the schema (the catalog reading needs the operator "
		                      "to rename one of them)",
		                      vname, head, unqualified_home);
	}
	auto chosen = any_qualified ? 7 : 8;
	auto object_name = any_qualified ? rest : vname;
	idx_t first_chosen = DConstants::INVALID_INDEX;
	for (idx_t row = 0; row < result->RowCount(); row++) {
		if (!result_rows.GetValue(chosen, row).GetValue<bool>()) {
			continue;
		}
		if (first_chosen == DConstants::INVALID_INDEX) {
			first_chosen = row;
		}
		auto caps_value = result_rows.GetValue(4, row);
		if (!EffectiveCaps(caps_value).count(capability)) {
			continue; // this role may not; another role of the principal still might
		}
		auto phys_path = result_rows.GetValue(2, row);
		auto origin = result_rows.GetValue(3, row);
		auto into = result_rows.GetValue(5, row);
		auto only = result_rows.GetValue(6, row);
		out.vcat = result_rows.GetValue(0, row).ToString();
		out.schema_path = result_rows.GetValue(1, row).ToString();
		// the record lands under the home as the policy spells it (spec 116): one spelling per name
		string written_home, leaf;
		NamePath::SplitLeaf(object_name, written_home, leaf);
		out.vname = NamePath::ChildKey(out.schema_path, leaf);
		out.origin = origin.IsNull() ? string() : origin.ToString();
		// an alias shows the physical schema live, so nothing has to be recorded; an expansion
		// shows only its own records, so a new object needs one
		out.needs_record = phys_path.IsNull();
		out.virtual_only = !only.IsNull() && only.GetValue<bool>();
		// the grant chooses where this role creates; without a choice the declaration decides
		out.phys_schema = !into.IsNull() ? into.ToString() : (phys_path.IsNull() ? out.origin : phys_path.ToString());
		if (into.IsNull() && !phys_path.IsNull() && NamePath::KeySize(out.phys_schema) == 1) {
			continue; // spec 268: an alias of a whole database holds schemas - a table made in it has no name there
		}
		if (out.phys_schema.empty() && !out.virtual_only) {
			continue; // a schema that is neither an alias nor an expansion has nowhere to create
		}
		return true;
	}
	if (first_chosen != DConstants::INVALID_INDEX) {
		throw BinderException("acl: %s on schema \"%s\" is not allowed", capability,
		                      result_rows.GetValue(1, first_chosen).ToString());
	}
	return false;
}

bool CatalogBackend::HeldSchema(const Principal &principal, const string &written, string &vcat, string &path) {
	if (principal.roles.empty() || function_mode) {
		return false;
	}
	EnsureFresh();
	string head, rest;
	SplitName(written, head, rest);
	auto qualified = head.empty()
	                     ? string("false")
	                     : "(" + KeyEqSql("s.\"vcat\"", Lit(head)) + " AND " + KeyEqSql("s.\"path\"", Lit(rest)) + ")";
	auto unqualified =
	    "(g.\"is_main\" = true AND (SELECT unique_main FROM main_ok) AND " + KeyEqSql("s.\"path\"", Lit(written)) + ")";
	auto sql = GrantsCte(principal) + "SELECT s.\"vcat\", s.\"path\", " + qualified +
	           " AS qualified, rs.\"caps\" FROM " + Tbl("schemas") +
	           " s JOIN grants g ON g.\"vcat\" = s.\"vcat\" JOIN " + Tbl("role_schemas") +
	           " rs ON rs.\"role\" = g.\"role\" AND rs.\"vcat\" = s.\"vcat\" AND rs.\"schema_path\" = s.\"path\""
	           " WHERE " +
	           unqualified + " OR " + qualified + " ORDER BY 3 DESC";
	auto result = Query(sql);
	ResultRows rows(*result);
	bool any_qualified = false, any_unqualified = false;
	idx_t held = DConstants::INVALID_INDEX;
	for (idx_t row = 0; row < result->RowCount(); row++) {
		if (EffectiveCaps(rows.GetValue(3, row)).empty()) {
			continue; // `CAPS '{}'` holds nothing: such a schema is not the principal's to ask about
		}
		(rows.GetValue(2, row).GetValue<bool>() ? any_qualified : any_unqualified) = true;
		if (held == DConstants::INVALID_INDEX) {
			held = row;
		}
	}
	if (any_qualified && any_unqualified) {
		throw BinderException("acl: \"%s\" is ambiguous - a schema of catalog \"%s\" or a schema named so; write "
		                      "the name the other way to choose",
		                      written, head);
	}
	if (held == DConstants::INVALID_INDEX) {
		return false;
	}
	vcat = rows.GetValue(0, held).ToString();
	path = rows.GetValue(1, held).ToString();
	return true;
}

shared_ptr<const FunctionCategoryModel> CatalogBackend::FunctionModel() {
	EnsureFresh();
	uint64_t drops;
	{
		lock_guard<mutex> guard(lock);
		if (function_model) {
			return function_model;
		}
		drops = function_model_drops;
	}
	if (function_mode && !HasSlot("function_categories")) {
		// a function-driver source without the category slots (spec 072 slice 3): no categories of its
		// own, and the seed decides (the store falls back to it on nullptr). EnableFunctions refused a
		// map that declares only some of the three, so one absent means all absent.
		return nullptr;
	}
	// the three sources, whole: a few thousand rows, read once per policy version. In table mode the
	// tables; in function mode the slots, each a listing with no arguments and the positional
	// contract the tables have.
	auto rows = [&](const char *name, const string &columns) {
		if (function_mode) {
			return Query("SELECT * FROM " + Slot(name) + "()");
		}
		return Query("SELECT " + columns + " FROM " + Tbl(name));
	};
	auto model = make_shared_ptr<FunctionCategoryModel>();
	// spec 249: one transaction for the three - over a network each of its own is several round trips
	unique_ptr<QueryResult> categories, members, grants;
	WaitForMemory([&]() {
		ReadTogether([&]() {
			categories = rows("function_categories", "\"category\", \"comment\", \"builtin\"");
			members = rows("function_category_members", "\"category\", \"database\", \"schema\", \"name\", \"kind\"");
			grants =
			    rows("function_grants",
			         "\"role\", \"category\", \"database\", \"schema\", \"name\", \"kind\", \"allowed\", \"context\"");
		});
	});
	ResultRows categories_rows(*categories);
	for (idx_t row = 0; row < categories->RowCount(); row++) {
		auto builtin = categories_rows.GetValue(2, row);
		model->AddCategory(categories_rows.GetValue(0, row).ToString(), categories_rows.GetValue(1, row).ToString(),
		                   !builtin.IsNull() && builtin.GetValue<bool>());
	}
	ResultRows members_rows(*members);
	for (idx_t row = 0; row < members->RowCount(); row++) {
		FunctionKey key;
		key.database = members_rows.GetValue(1, row).ToString();
		key.schema = members_rows.GetValue(2, row).ToString();
		key.name = members_rows.GetValue(3, row).ToString();
		if (!ParseFunctionKind(members_rows.GetValue(4, row).ToString(), key.kind)) {
			continue; // a kind this build does not know is no key it can resolve
		}
		model->AddMember(members_rows.GetValue(0, row).ToString(), key);
	}
	ResultRows grants_rows(*grants);
	for (idx_t row = 0; row < grants->RowCount(); row++) {
		auto allowed_value = grants_rows.GetValue(6, row);
		bool allowed = !allowed_value.IsNull() && allowed_value.GetValue<bool>();
		auto role = grants_rows.GetValue(0, row).ToString();
		auto category = grants_rows.GetValue(1, row).ToString();
		// spec 207: the eighth column, where the source has one (a function-driver slot keeps the seven of its
		// contract)
		bool user_context = false;
		if (grants->ColumnCount() > 7) {
			auto context_value = grants_rows.GetValue(7, row);
			user_context = !context_value.IsNull() && context_value.ToString() == "user";
		}
		if (!category.empty()) {
			model->AddCategoryGrant(role, category, allowed, user_context);
			continue;
		}
		FunctionKey key;
		key.database = grants_rows.GetValue(2, row).ToString();
		key.schema = grants_rows.GetValue(3, row).ToString();
		key.name = grants_rows.GetValue(4, row).ToString();
		if (!ParseFunctionKind(grants_rows.GetValue(5, row).ToString(), key.kind)) {
			continue;
		}
		model->AddNameGrant(role, key, allowed, user_context);
	}
	lock_guard<mutex> guard(lock);
	if (function_model_drops != drops) {
		return model; // spec 271: a change was adopted meanwhile - this statement's answer, and nobody's after it
	}
	if (!function_model) {
		function_model = std::move(model);
	}
	return function_model;
}

void CatalogBackend::LoadRoleClaims(Principal &principal) {
	EnsureFresh();
	// spec 203: a role's default claims are an entry of the object cache (`acl_role_claims`), per policy version
	using Claims = case_insensitive_map_t<string>;
	std::map<string, shared_ptr<const Claims>> kept;
	vector<string> missing;
	uint64_t epoch = 0;
	// spec 220: a role's claims carry its generation (CREATE ROLE, SET CLAIMS are the role's change), taken before the
	// read - an answer read before a change is never kept under the generation that followed
	std::map<string, string> keys;
	for (auto &role : principal.roles) {
		auto &key = keys[role];
		key = CacheKey(role + "\x1f" + std::to_string(RoleGeneration(role)), epoch);
		if (auto entry = Kept<Claims>("acl_role_claims", key)) {
			kept[role] = entry;
		} else {
			missing.push_back(role);
		}
	}
	if (function_mode && !HasSlot("role_claims")) {
		return; // optional slot: no source, no role-default claims
	}
	if (!missing.empty()) {
		// positional contract of the callback: (role, claim, value)
		auto result = function_mode ? Query("SELECT * FROM " + Slot("role_claims") + "(" + ListLit(missing) + ")")
		                            : Query("SELECT \"role\", \"claim\", \"value\" FROM " + Tbl("role_claims") +
		                                    " WHERE \"role\" IN (" + LitList(missing) + ")");
		ResultRows result_rows(*result);
		std::map<string, Claims> read;
		for (auto &role : missing) {
			read[role];
		}
		for (idx_t row = 0; row < result->RowCount(); row++) {
			auto role = result_rows.GetValue(0, row).ToString();
			auto target = read.find(role);
			if (target == read.end() && function_mode) {
				// a driver answers in its own spelling (spec 008)
				for (auto it = read.begin(); it != read.end(); ++it) {
					if (StringUtil::CIEquals(it->first, role)) {
						target = it;
						break;
					}
				}
			}
			if (target != read.end()) {
				target->second[result_rows.GetValue(1, row).ToString()] = result_rows.GetValue(2, row).ToString();
			}
		}
		for (auto &entry : read) {
			idx_t bytes = sizeof(Claims) + TextBytes(entry.first);
			for (auto &claim : entry.second) {
				bytes += TextBytes(claim.first) + TextBytes(claim.second) + 32;
			}
			auto value = make_shared_ptr<const Claims>(std::move(entry.second));
			uint64_t read_at;
			CacheKey(string(), read_at);
			auto key = keys.find(entry.first);
			if (read_at == epoch && key != keys.end()) {
				Keep("acl_role_claims", key->second, read_at, value, bytes, CacheTags().Role(entry.first));
			}
			kept[entry.first] = std::move(value);
		}
	}
	for (auto &role : principal.roles) {
		auto entry = kept.find(role);
		if (entry == kept.end()) {
			continue;
		}
		for (auto &claim : *entry->second) {
			if (!principal.claims.count(claim.first)) { // explicit claims win over role defaults
				principal.claims[claim.first] = claim.second;
			}
		}
	}
}

bool CatalogBackend::SettingBool(const char *name, bool fallback) {
	// spec 221: a setting read while the instance is torn down (a gauge on another thread) is the fallback, never a
	// throw - nothing that reads a setting may stop the process
	auto instance = db.lock();
	Value value;
	if (instance && instance->TryGetCurrentSetting(name, value) && !value.IsNull()) {
		return value.GetValue<bool>();
	}
	return fallback;
}

string CatalogBackend::SettingString(const char *name, const char *fallback) {
	// spec 221: a setting read while the instance is torn down (a gauge on another thread) is the fallback, never a
	// throw - nothing that reads a setting may stop the process
	auto instance = db.lock();
	Value value;
	if (instance && instance->TryGetCurrentSetting(name, value) && !value.IsNull()) {
		return value.ToString();
	}
	return fallback;
}

int64_t CatalogBackend::SettingInt64(const char *name, int64_t fallback) {
	// spec 221: a setting read while the instance is torn down (a gauge on another thread) is the fallback, never a
	// throw - nothing that reads a setting may stop the process
	auto instance = db.lock();
	Value value;
	if (instance && instance->TryGetCurrentSetting(name, value) && !value.IsNull()) {
		return value.GetValue<int64_t>();
	}
	return fallback;
}

namespace {

string Cell(ResultRows &rows, idx_t col, idx_t row) {
	auto value = rows.GetValue(col, row);
	return value.IsNull() ? string() : value.ToString();
}

} // namespace

IdentityModel CatalogBackend::IdentityFromRows(QueryResult *issuers, QueryResult *clients, QueryResult *mappings) {
	IdentityModel model;
	if (issuers) {
		ResultRows rows(*issuers);
		for (idx_t row = 0; row < issuers->RowCount(); row++) {
			IdentityIssuer issuer;
			issuer.name = Cell(rows, 0, row);
			issuer.url = Cell(rows, 1, row);
			issuer.secret_service = Cell(rows, 2, row);
			issuer.secret = Cell(rows, 3, row);
			if (issuers->ColumnCount() > 4) { // a function driver's slot written before spec 225 has four columns
				auto kubernetes = rows.GetValue(4, row);
				issuer.kubernetes =
				    !kubernetes.IsNull() && BooleanValue::Get(kubernetes.DefaultCastAs(LogicalType::BOOLEAN));
			}
			model.issuers.push_back(std::move(issuer));
		}
	}
	if (clients) {
		ResultRows rows(*clients);
		for (idx_t row = 0; row < clients->RowCount(); row++) {
			IdentityClient client;
			client.name = Cell(rows, 0, row);
			client.issuer = Cell(rows, 1, row);
			client.audiences = ReadStoredList(Cell(rows, 2, row));
			client.azp = ReadStoredList(Cell(rows, 3, row));
			client.conditions = ParseStoredConditions(Cell(rows, 4, row));
			client.roles_from = ReadStoredList(Cell(rows, 5, row));
			client.roles_constant = ReadStoredList(Cell(rows, 6, row));
			client.unmapped_as_role = Cell(rows, 7, row) == "as_role";
			client.attributes = ParseStoredAttributes(Cell(rows, 8, row));
			client.subject = ReadStoredList(Cell(rows, 9, row));
			client.token_type = Cell(rows, 10, row);
			client.client_id = Cell(rows, 11, row);
			client.flows = ReadStoredList(Cell(rows, 12, row));
			client.secret_service = Cell(rows, 13, row);
			client.secret = Cell(rows, 14, row);
			auto implicit = rows.GetValue(15, row);
			client.implicit = !implicit.IsNull() && BooleanValue::Get(implicit.DefaultCastAs(LogicalType::BOOLEAN));
			model.clients.push_back(std::move(client));
		}
	}
	if (mappings) {
		ResultRows rows(*mappings);
		for (idx_t row = 0; row < mappings->RowCount(); row++) {
			IdentityMapping mapping;
			mapping.scope_kind = Cell(rows, 0, row);
			mapping.scope_name = Cell(rows, 1, row);
			mapping.source = Cell(rows, 2, row);
			mapping.external_value = Cell(rows, 3, row);
			mapping.role = Cell(rows, 4, row);
			model.mappings.push_back(std::move(mapping));
		}
	}
	return model;
}

shared_ptr<const IdentityModel> CatalogBackend::Identity() {
	EnsureFresh();
	int64_t read_at = -1;
	{
		lock_guard<mutex> guard(lock);
		if (identity_model) {
			return identity_model;
		}
		read_at = version;
	}
	unique_ptr<QueryResult> issuers, clients, mappings;
	if (function_mode) {
		// optional slots: a source without them trusts no tokens
		if (HasSlot("issuers")) {
			issuers = Query("SELECT * FROM " + Slot("issuers") + "()");
		}
		if (HasSlot("clients")) {
			clients = Query("SELECT * FROM " + Slot("clients") + "()");
		}
		if (HasSlot("role_mappings")) {
			mappings = Query("SELECT * FROM " + Slot("role_mappings") + "()");
		}
	} else {
		issuers = Query("SELECT \"name\", \"url\", \"secret_service\", \"secret\", \"kubernetes\" FROM " +
		                Tbl("issuers") + " ORDER BY \"name\"");
		clients = Query("SELECT \"name\", \"issuer\", \"audiences\", \"azp\", \"requires\", \"roles_from\","
		                " \"roles_constant\", \"unmapped\", \"attributes\", \"subject\", \"token_type\","
		                " \"client_id\", \"flows\", \"secret_service\", \"secret\", \"implicit\" FROM " +
		                Tbl("clients") + " ORDER BY \"issuer\", \"name\"");
		mappings = Query("SELECT \"scope_kind\", \"scope_name\", \"source\", \"external_value\", \"role\" FROM " +
		                 Tbl("role_mappings"));
	}
	auto model = make_shared_ptr<const IdentityModel>(IdentityFromRows(issuers.get(), clients.get(), mappings.get()));
	lock_guard<mutex> guard(lock);
	if (version == read_at) {
		// a reload that adopted a newer version meanwhile must not get an older model cached under it
		identity_model = model;
	}
	return model;
}

void CatalogBackend::LoadRights(const Principal &principal, RightsRows &out) {
	if (principal.roles.empty()) {
		return;
	}
	EnsureFresh();
	// spec 203: an entry of the object cache (`acl_rights`); spec 147 review: what is computed across a version
	// change is answered, not kept (Keep checks the epoch)
	uint64_t read_at;
	auto key = CacheKey(RoleSig(principal), read_at);
	if (auto kept = Kept<RightsRows>("acl_rights", key)) {
		out = *kept;
		return;
	}
	ManageCatalogs(principal, out.catalogs);
	AdminScopes(principal, out.scopes);
	PlatformGrants(principal, out.platform);
	idx_t bytes = sizeof(RightsRows) + TextBytes(key);
	for (auto &catalog : out.catalogs) {
		bytes += TextBytes(catalog) + 32;
	}
	for (auto &scope : out.scopes) {
		bytes += TextBytes(scope.first) + TextBytes(scope.second);
	}
	for (auto &grant : out.platform) {
		bytes += TextBytes(grant.first) + 8;
	}
	Keep("acl_rights", key, read_at, make_shared_ptr<const RightsRows>(out), bytes, CacheTags().Roles(principal.roles));
}

void CatalogBackend::PlatformGrants(const Principal &principal, vector<std::pair<string, bool>> &out) {
	if (principal.roles.empty() || function_mode) {
		return; // the driver contract carries no grants on `platform`: its admin_scopes slot is the bundles
	}
	EnsureFresh();
	auto result = Query("SELECT \"kind\", \"object\", \"allowed\" FROM " + Tbl("platform_grants") +
	                    " WHERE \"role\" IN (" + LitList(principal.roles) + ")");
	ResultRows rows(*result);
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto allowed = rows.GetValue(2, row);
		out.emplace_back(StringUtil::Lower(rows.GetValue(0, row).ToString()) + ":" +
		                     StringUtil::Lower(rows.GetValue(1, row).ToString()),
		                 // a NULL is no grant (fail closed) - the column is NOT NULL, a driver-made row may not be
		                 !allowed.IsNull() && BooleanValue::Get(allowed.DefaultCastAs(LogicalType::BOOLEAN)));
	}
}

void CatalogBackend::ManageCatalogs(const Principal &principal, std::set<string> &out) {
	if (principal.roles.empty()) {
		return;
	}
	EnsureFresh();
	if (function_mode) {
		for (auto &grant : Grants(principal.roles)) {
			// an empty catalog name is not a catalog: never let it stand for "all of them"
			if (!grant.vcat.empty() && ParseCaps(grant.caps).count("manage")) {
				out.insert(grant.vcat);
			}
		}
		return;
	}
	auto result = Query("SELECT \"vcat\", \"caps\" FROM " + Tbl("role_catalogs") + " WHERE " + RoleIn(principal.roles));
	ResultRows result_rows(*result);
	for (idx_t row = 0; row < result->RowCount(); row++) {
		auto caps = result_rows.GetValue(1, row);
		auto vcat = result_rows.GetValue(0, row).ToString();
		if (!vcat.empty() && !IsPlatformCatalog(vcat) &&
		    ParseCaps(caps.IsNull() ? string() : caps.ToString()).count("manage")) {
			out.insert(vcat);
		}
	}
}

void CatalogBackend::AdminScopes(const Principal &principal, vector<std::pair<string, string>> &out) {
	if (principal.roles.empty()) {
		return;
	}
	EnsureFresh();
	unique_ptr<QueryResult> result;
	if (function_mode) {
		if (!HasSlot("admin_scopes")) { // optional slot: no admin grants through this source
			return;
		}
		// positional contract: (role, scope, vcat)
		result = Query("SELECT * FROM " + Slot("admin_scopes") + "(" + ListLit(principal.roles) + ")");
	} else {
		result =
		    Query("SELECT \"role\", \"scope\", \"vcat\" FROM " + Tbl("admins") + " WHERE " + RoleIn(principal.roles));
	}
	ResultRows result_rows(*result);
	for (idx_t row = 0; row < result->RowCount(); row++) {
		auto vcat = result_rows.GetValue(2, row);
		out.emplace_back(result_rows.GetValue(1, row).ToString(), vcat.IsNull() ? string() : vcat.ToString());
	}
}

void CatalogBackend::KnownRoles(const vector<string> &values, case_insensitive_set_t &known_roles) {
	if (values.empty()) {
		return;
	}
	EnsureFresh();
	// spec 147: answered per policy version - a gateway statement asks for every role its token claims; spec 203:
	// an entry of the object cache each (`acl_known_role`, exact: roles compare exactly)
	vector<string> missing;
	uint64_t read_at = 0; // an answer computed across a version change is not kept (Keep checks the epoch)
	// spec 220: a role is known by its grants too (role_catalogs) - its key carries its generation, taken before the
	// read, so an answer read before a change to the role's grants is never kept under the generation that followed
	std::unordered_map<string, string> keys;
	for (auto &value : values) {
		auto key = CacheKey(value + "\x1f" + std::to_string(RoleGeneration(value)), read_at);
		keys[value] = key;
		if (auto kept = Kept<bool>("acl_known_role", key)) {
			if (*kept) {
				known_roles.insert(value);
			}
		} else {
			missing.push_back(value);
		}
	}
	if (missing.empty()) {
		return;
	}
	std::set<string> found;                 // exact: roles compare exactly
	case_insensitive_set_t found_by_driver; // a driver answers in its own spelling (spec 008)
	if (function_mode) {
		// a raw value is a known role iff the role_catalogs callback grants it anything
		for (auto &grant : Grants(missing)) {
			found_by_driver.insert(grant.role);
		}
	} else {
		auto known = Query("SELECT \"role\" FROM " + Tbl("roles") + " WHERE \"role\" IN (" + LitList(missing) +
		                   ") UNION SELECT DISTINCT \"role\" FROM " + Tbl("role_catalogs") + " WHERE \"role\" IN (" +
		                   LitList(missing) + ")");
		ResultRows known_rows(*known);
		for (idx_t row = 0; row < known->RowCount(); row++) {
			found.insert(known_rows.GetValue(0, row).ToString());
		}
	}
	for (auto &value : missing) {
		bool known = function_mode ? found_by_driver.count(value) > 0 : found.count(value) > 0;
		uint64_t epoch;
		CacheKey(string(), epoch);
		auto &key = keys[value];
		if (epoch == read_at) {
			Keep("acl_known_role", key, epoch, make_shared_ptr<const bool>(known), TextBytes(key) + 64,
			     CacheTags().Role(value));
		}
		if (known) {
			known_roles.insert(value);
		}
	}
}

string CatalogBackend::RenderSchemaStatement(const AclSchemaStatement &statement) {
	string out;
	for (int i = 0; i < statement.count; i++) {
		auto &part = statement.parts[i];
		switch (part.kind) {
		case AclSchemaPart::Kind::SQL:
			out += part.text;
			break;
		case AclSchemaPart::Kind::SCHEMA:
			out += Ident(db_name) + "." + Ident(schema);
			break;
		case AclSchemaPart::Kind::TABLE:
			out += Tbl(part.text);
			break;
		case AclSchemaPart::Kind::KEY_TYPE:
			// spec 033: the type key columns are declared with follows the catalog's own kind
			out += KeyColumnType();
			break;
		}
	}
	return out;
}

void CatalogBackend::RequireSchemaVersion() {
	auto stored = MetaValue("schema_version");
	if (stored.empty()) {
		throw BinderException("acl catalog: \"%s\".\"%s\" has no schema_version - it is not an acl policy "
		                      "schema, or it was applied without the version stamp (see schema/acl_schema.sql)",
		                      db_name, schema);
	}
	int64_t version = 0;
	try {
		version = std::stoll(stored);
	} catch (std::exception &) {
		throw BinderException("acl catalog: \"%s\".\"%s\" has schema_version \"%s\", which is not a number", db_name,
		                      schema, stored);
	}
	int64_t min_reader = -1;
	auto declared = MetaValue("min_reader_version");
	if (!declared.empty()) {
		try {
			min_reader = std::stoll(declared);
		} catch (std::exception &) {
			min_reader = -1;
		}
	}
	JudgeSchema(version, min_reader, "at open");
}

void CatalogBackend::JudgeSchema(int64_t stamped, int64_t min_reader, const char *on) {
	if (stamped < 0) {
		throw BinderException("acl catalog: \"%s\".\"%s\" has no schema_version (%s)", db_name, schema, on);
	}
	if (min_reader < 0) {
		min_reader = stamped; // a catalog from before spec 094 declares no window: exactly its own build
	}
	if (stamped == ACL_SCHEMA_VERSION) {
		compat_read_only = false;
		return;
	}
	if (stamped < ACL_SCHEMA_VERSION) {
		throw BinderException("acl catalog: \"%s\".\"%s\" is schema version %lld and this build reads %d - migrate "
		                      "it first: SELECT acl_migrate_catalog('%s', '%s') on a node of this build (%s)",
		                      db_name, schema, stamped, ACL_SCHEMA_VERSION, db_name, schema, on);
	}
	if (min_reader <= ACL_SCHEMA_VERSION) {
		compat_read_only = true; // a newer catalog inside its window: served from, never written
		return;
	}
	throw BinderException("acl catalog: \"%s\".\"%s\" is schema version %lld, readable from build %lld on, and "
	                      "this build is %d - upgrade the node (%s)",
	                      db_name, schema, stamped, min_reader, ACL_SCHEMA_VERSION, on);
}

void CatalogBackend::RequireWritableSchema(Connection &con) {
	auto result = con.Query("SELECT \"value\" FROM " + Tbl("meta") + " WHERE \"key\" = 'schema_version'");
	if (result->HasError() || result->RowCount() != 1) {
		throw BinderException("acl catalog: the catalog's schema_version cannot be read - nothing is written");
	}
	auto stamped = result->Collection().GetValue(0, 0).ToString();
	if (stamped != std::to_string(ACL_SCHEMA_VERSION)) {
		throw BinderException("acl catalog: \"%s\".\"%s\" is schema version %s and this node's build writes %d - "
		                      "policy is written from a node of the catalog's build (spec 094); this node only "
		                      "serves from it",
		                      db_name, schema, stamped, ACL_SCHEMA_VERSION);
	}
}

string CatalogBackend::Migrate() {
	string stored;
	try {
		stored = MetaValue("schema_version");
	} catch (std::exception &) {
	}
	if (stored.empty()) {
		throw BinderException("acl_migrate_catalog: \"%s\".\"%s\" is not an acl policy schema - acl_use_db(..., "
		                      "true) creates one",
		                      db_name, schema);
	}
	int64_t from = 0;
	try {
		from = std::stoll(stored);
	} catch (std::exception &) {
		throw BinderException("acl_migrate_catalog: schema_version \"%s\" is not a number", stored);
	}
	auto indexed = [&]() {
		auto why = IndexForScanner();
		return why.empty() ? string() : "; the indexes its reads need are not made: " + why;
	};
	if (from == ACL_SCHEMA_VERSION) {
		return StringUtil::Format("\"%s\".\"%s\" is already schema version %d", db_name, schema, ACL_SCHEMA_VERSION) +
		       indexed();
	}
	if (from > ACL_SCHEMA_VERSION) {
		throw BinderException("acl_migrate_catalog: \"%s\".\"%s\" is schema version %lld, newer than this build "
		                      "(%d) - a catalog is only ever migrated forward, by a node of the newer build",
		                      db_name, schema, from, ACL_SCHEMA_VERSION);
	}
	std::lock_guard<std::recursive_mutex> serial(write_lock); // spec 198
	auto instance = Db();
	Connection con(*instance);
	auto begin = con.Query("BEGIN");
	if (begin->HasError()) {
		throw BinderException("acl_migrate_catalog: %s", begin->GetError());
	}
	int64_t at = from;
	int min_reader = static_cast<int>(from);
	try {
		for (auto &step : ACL_SCHEMA_STEPS) {
			if (step.version <= from) {
				continue;
			}
			if (step.version != at + 1) {
				throw BinderException("acl_migrate_catalog: this build carries no step from schema version %lld to "
				                      "%lld - migrate with an older build first",
				                      at, at + 1);
			}
			for (int i = 0; i < step.count; i++) {
				// a key column takes the type this catalog's kind indexes (spec 033), as the schema's own do
				auto statement = RenderSchemaStatement(step.statements[i]);
				auto result = con.Query(statement);
				if (result->HasError()) {
					throw BinderException("acl_migrate_catalog: step v%d failed: %s", step.version, result->GetError());
				}
			}
			for (auto sql : {"DELETE FROM " + Tbl("meta") + " WHERE \"key\" = 'min_reader_version'",
			                 "INSERT INTO " + Tbl("meta") + " VALUES ('min_reader_version', '" +
			                     std::to_string(step.min_reader) + "')"}) {
				auto result = con.Query(sql);
				if (result->HasError()) {
					throw BinderException("acl_migrate_catalog: %s", result->GetError());
				}
			}
			at = step.version;
			min_reader = step.min_reader;
		}
		if (at != ACL_SCHEMA_VERSION) {
			throw BinderException("acl_migrate_catalog: the steps end at %lld, this build is %d", at,
			                      ACL_SCHEMA_VERSION);
		}
		// spec 203: a step may rewrite the policy's rows - a serving node reads them again, as after any write (its
		// chunks are the version's)
		auto bump = con.Query("UPDATE " + Tbl("meta") +
		                      " SET \"value\" = CAST(CAST(\"value\" AS BIGINT) + 1 AS VARCHAR)"
		                      " WHERE \"key\" = 'policy_version'");
		if (bump->HasError()) {
			throw BinderException("acl_migrate_catalog: %s", bump->GetError());
		}
		auto stamp = con.Query("SELECT \"value\" FROM " + Tbl("meta") + " WHERE \"key\" = 'schema_version'");
		if (stamp->HasError() || stamp->RowCount() != 1 ||
		    stamp->Collection().GetValue(0, 0).ToString() != std::to_string(ACL_SCHEMA_VERSION)) {
			throw BinderException("acl_migrate_catalog: the steps did not stamp schema version %d", ACL_SCHEMA_VERSION);
		}
	} catch (...) {
		con.Query("ROLLBACK");
		throw;
	}
	auto commit = con.Query("COMMIT");
	if (commit->HasError()) {
		throw BinderException("acl_migrate_catalog: %s", commit->GetError());
	}
	return StringUtil::Format("\"%s\".\"%s\" migrated from schema version %lld to %d (readable from build %d on)",
	                          db_name, schema, from, ACL_SCHEMA_VERSION, min_reader) +
	       indexed();
}

string CatalogBackend::IndexForScanner() {
	auto instance = Db();
	auto attached = DatabaseManager::Get(*instance).GetDatabase(Identifier(db_name));
	if (!attached || !StringUtil::CIEquals(attached->GetCatalog().GetCatalogType(), "postgres")) {
		return string();
	}
	// one that stands is left alone: CREATE INDEX IF NOT EXISTS would lock its table to find that out
	auto indexes = "DO $acl$ DECLARE made record; BEGIN FOR made IN SELECT n.nspname, c.relname, c.relname || '_c' AS "
	               "index_name, (SELECT string_agg(quote_ident(a.attname) || CASE WHEN a.attcollation <> 0 THEN ' "
	               "COLLATE \"C\"' ELSE '' END, ', ' ORDER BY k.pos) FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS "
	               "k(attnum, pos) JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum) AS key_columns "
	               "FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN pg_namespace n ON n.oid = "
	               "c.relnamespace WHERE i.indisprimary AND n.nspname = " +
	               Lit(schema) +
	               " LOOP IF to_regclass(format('%I.%I', made.nspname, made.index_name)) IS NULL THEN EXECUTE "
	               "format('CREATE INDEX %I ON %I.%I (%s)', made.index_name, made.nspname, made.relname, "
	               "made.key_columns); END IF; END LOOP; END $acl$";
	Connection con(*instance);
	auto result = con.Query("CALL postgres_execute(" + Lit(db_name) + ", " + Lit(indexes) + ")");
	return result->HasError() ? result->GetError() : string();
}

string CatalogBackend::KeyColumnType() {
	auto result = Query("SELECT \"type\" FROM duckdb_databases() WHERE \"database_name\" = " + Lit(db_name));
	if (result->RowCount() > 0 && !result->Collection().GetValue(0, 0).IsNull() &&
	    StringUtil::CIEquals(result->Collection().GetValue(0, 0).ToString(), "mssql")) {
		return "MSSQL_VARCHAR(255)";
	}
	return "VARCHAR";
}

void CatalogBackend::InitSchema() {
	auto instance = Db();
	Connection con(*instance);
	// spec 034: the schema is written down once, in schema/policy_schema.sql; this header is
	// generated from it, so what an operator applies by hand and what the extension creates here are
	// the same statements.
	// an existing stamp is judged BEFORE anything is applied (spec 048 review): `CREATE TABLE IF
	// NOT EXISTS` cannot add a column to a table that already exists, so replaying the schema over
	// an older catalog and re-stamping it claimed a shape the tables do not have - and destroyed
	// the honest refusal RequireSchemaVersion gives. An older catalog takes its steps from
	// schema/migrations/ (v<n>.sql for every version above its own, in order); a newer one belongs
	// to a newer build. An unreadable stamp is repaired below: init is exactly the moment.
	string stored;
	try {
		stored = MetaValue("schema_version");
	} catch (std::exception &) {
		// no meta table to read: a fresh database, which is exactly what init is for
	}
	int64_t stamped = -1;
	try {
		stamped = stored.empty() ? -1 : std::stoll(stored);
	} catch (std::exception &) {
		stamped = -1;
	}
	if (stamped >= 0 && stamped != ACL_SCHEMA_VERSION) {
		// spec 094: an older catalog is migrated, never re-initialised; a newer one inside its window is
		// served as it is (nothing to apply); one outside it is refused
		int64_t min_reader = -1;
		try {
			auto declared = MetaValue("min_reader_version");
			min_reader = declared.empty() ? -1 : std::stoll(declared);
		} catch (std::exception &) {
			min_reader = -1;
		}
		JudgeSchema(stamped, min_reader, "at init");
		return;
	}
	// spec 033: the type key columns are declared with follows the catalog's own kind (KeyColumnType). duckdb and
	// postgres index a VARCHAR of any length; SQL Server's scanner creates every VARCHAR as NVARCHAR(MAX), which
	// cannot carry an index at all (error 1750), so there they are declared with the scanner's own bounded type
	vector<string> ddl;
	for (auto &statement : ACL_SCHEMA_SQL) {
		ddl.push_back(RenderSchemaStatement(statement));
	}
	for (auto &sql : ddl) {
		auto result = con.Query(sql);
		if (result->HasError()) {
			throw BinderException("acl catalog: init failed at [%s]: %s", sql, result->GetError());
		}
	}
	if (stamped != ACL_SCHEMA_VERSION) { // fresh, or an unreadable stamp being repaired (spec 034)
		auto stamp = con.Query("UPDATE " + Tbl("meta") + " SET \"value\" = '" + std::to_string(ACL_SCHEMA_VERSION) +
		                       "' WHERE \"key\" = 'schema_version'");
		if (stamp->HasError()) {
			throw BinderException("acl catalog: could not stamp the schema version: %s", stamp->GetError());
		}
	}
	auto why = IndexForScanner();
	if (!why.empty()) {
		DUCKDB_LOG_WARNING(*instance, "acl catalog: the indexes its reads need are not made: " + why);
	}
}

} // namespace acl_detail

using acl_detail::CatalogBackend;
using acl_detail::Lit;

PolicyStore::PolicyStore() : memory_functions(FunctionCategoryModel::Seed()) {
	// spec 175: a node that never had a session has been idle since it started
	sessions_quiet_since =
	    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

PolicyStore::~PolicyStore() {
	// spec 078: every session an observer heard open hears its close - the instance going away ends
	// the ones still open. No audit event: the pipeline may already be gone.
	try {
		{
			lock_guard<mutex> guard(lock);
			for (auto &entry : sessions) {
				session_notices.QueueClose(entry.second.id, "shutdown");
			}
		}
		session_notices.Flush();
	} catch (...) {
		// a destructor never throws; the observers' own failures are already caught per call
	}
}

void PolicyStore::EnableCatalog(DatabaseInstance &db, const string &db_name, const string &schema, bool init) {
	auto backend = make_uniq<CatalogBackend>(db, db_name, schema);
	backend->on_policy = [this](const string &detail, const string &reason) {
		AuditPolicy(detail, reason);
	};
	backend->on_written = [this](int64_t version) {
		if (node_traits.policy_written) {
			node_traits.policy_written(version); // spec 213 D
		}
	};
	backend->on_adopted = [this](const vector<CatalogBackend::PolicyChange> &changes, bool everything) {
		if (!node_traits.policy_adopted) {
			return;
		}
		vector<PolicyTouched> touched;
		for (auto &change : changes) {
			touched.push_back({change.kind, change.vcat, change.vname});
		}
		node_traits.policy_adopted(touched, everything); // spec 232
	};
	backend->on_source_reset = [this](const string &database, const string &level, const string &outcome) {
		CountSourceReset(database, level, outcome);
	};
	backend->on_union_widens = [this](const string &object, const string &capability,
	                                  const vector<UnionWidening> &pairs) {
		AuditRoleUnionWidens(object, capability, pairs);
	};
	backend->on_cache_load = [this](const char *kind, int64_t count) {
		CountCacheLoad(kind, count);
	};
	backend->on_cache_event = [this](const char *counter, int64_t count) {
		CountCacheEvent(counter, count);
	};
	backend->on_write_retry = [this](const char *version_key) {
		CountWriteRetry(version_key);
	};
	backend->on_write_failed = [this](const char *stage, const string &error_class, bool conflict) {
		AuditWriteFailed(stage, error_class, conflict);
	};
	if (init) {
		backend->InitSchema();
	}
	backend->RequireSchemaVersion(); // spec 034: a schema applied by hand must be the one this build reads
	backend->EnsureFresh();          // validates reachability and the schema before switching over
	lock_guard<mutex> guard(lock);
	catalog = std::move(backend);
	node_load_policy.valid = false; // spec 096: the report's reads were the old source's
}

void PolicyStore::EnableFunctions(DatabaseInstance &db, const string &slots_json) {
	auto slots = acl_detail::ParseStringMap(slots_json);
	auto backend = make_uniq<CatalogBackend>(db, slots);
	backend->on_policy = [this](const string &detail, const string &reason) {
		AuditPolicy(detail, reason);
	};
	backend->on_union_widens = [this](const string &object, const string &capability,
	                                  const vector<UnionWidening> &pairs) {
		AuditRoleUnionWidens(object, capability, pairs);
	};
	backend->on_cache_load = [this](const char *kind, int64_t count) {
		CountCacheLoad(kind, count);
	};
	backend->on_cache_event = [this](const char *counter, int64_t count) {
		CountCacheEvent(counter, count);
	};
	// explicit slot map, fail closed at enable (design decision): the core slots are required and
	// every named function must actually be registered
	for (auto required :
	     {"policy_version", "role_catalogs", "relations", "relation_columns", "schema_aliases", "functions"}) {
		if (!backend->HasSlot(required)) {
			throw BinderException("acl_use_functions: required slot \"%s\" is missing", required);
		}
	}
	// spec 072: the three category slots come together or not at all - a source that lists the
	// members but not the grants would read as "nothing is granted", which is a refusal of every
	// function, not a policy anyone wrote
	idx_t category_slots = 0;
	for (auto name : {"function_categories", "function_category_members", "function_grants"}) {
		if (backend->HasSlot(name)) {
			category_slots++;
		}
	}
	if (category_slots != 0 && category_slots != 3) {
		throw BinderException("acl_use_functions: the function category slots (function_categories, "
		                      "function_category_members, function_grants) are declared together or not at all");
	}
	for (auto &slot : slots) {
		auto exists = backend->Query("SELECT count(*) FROM duckdb_functions() WHERE \"function_name\" = " +
		                             acl_detail::Lit(slot.second));
		if (exists->Collection().GetValue(0, 0).GetValue<int64_t>() == 0) {
			throw BinderException("acl_use_functions: slot \"%s\" names an unknown function \"%s\"", slot.first,
			                      slot.second);
		}
	}
	backend->EnsureFresh(); // probes the policy_version callback before switching over
	lock_guard<mutex> guard(lock);
	catalog = std::move(backend);
	node_load_policy.valid = false; // spec 096: the report's reads were the old source's
}

bool PolicyStore::CatalogResolveTable(const Principal &principal, const string &vname, TablePolicy &out,
                                      const string &capability) {
	return catalog->ResolveTable(principal, vname, out, capability);
}

bool PolicyStore::CatalogResolveFunction(const Principal &principal, const string &vname, bool table_kind,
                                         TablePolicy &out) {
	return catalog->ResolveFunction(principal, vname, table_kind, out);
}

shared_ptr<const FunctionCategoryModel> PolicyStore::CatalogFunctionModel() {
	return catalog->FunctionModel();
}

vector<string> PolicyStore::PrincipalCatalogsWithCap(const Principal &principal, const string &capability) {
	return catalog ? catalog->PrincipalCatalogsWithCap(principal, capability) : vector<string>();
}

bool PolicyStore::CatalogPrincipalMainCap(const Principal &principal, const string &capability) {
	return catalog->PrincipalMainCap(principal, capability);
}

ResourceLimits CatalogBackend::ResourceLimitsOf(const Principal &principal, const string &node_group) {
	ResourceLimits out;
	if (function_mode) {
		if (!node_group.empty()) {
			out.admitted = false;
			out.refusal = "acl: this node's resource group \"" + node_group +
			              "\" cannot be judged - the function-driver policy source has no resource groups";
		}
		return out;
	}
	EnsureFresh();
	static const char *COLUMNS = "g.\"group\", g.\"window_start\", g.\"window_max\", g.\"batch_bytes\", "
	                             "g.\"max_result_rows\", g.\"queue_priority\", g.\"max_sessions\"";
	// ONE read per open (spec 096): every group, whether the principal's roles hold it and whether it is
	// the default - a policy has few groups, and the node's own must be among them to be known
	string bound = "false";
	if (!principal.roles.empty()) {
		vector<string> roles;
		for (auto &role : principal.roles) {
			roles.push_back(Lit(role));
		}
		bound = "EXISTS (SELECT 1 FROM " + Tbl("role_resource_groups") + " rg WHERE rg.\"group\" = g.\"group\" AND " +
		        "rg.\"role\" IN (" + StringUtil::Join(roles, ", ") + "))";
	}
	auto result = Query(string("SELECT ") + COLUMNS + ", " + bound + ", coalesce(g.\"is_default\", false) FROM " +
	                    Tbl("resource_groups") + " g ORDER BY 1");
	ResultRows result_rows(*result);
	vector<vector<Value>> rows;
	vector<Value> default_row;
	bool known = node_group.empty();
	for (idx_t row = 0; row < result_rows.Count(); row++) {
		vector<Value> values;
		for (idx_t col = 0; col < 7; col++) {
			values.push_back(result_rows.GetValue(col, row));
		}
		if (values[0].ToString() == node_group) {
			known = true;
		}
		if (result_rows.GetValue(7, row).GetValue<bool>()) {
			rows.push_back(values);
		}
		if (default_row.empty() && result_rows.GetValue(8, row).GetValue<bool>()) {
			default_row = std::move(values); // the first by name, should a race have left two
		}
	}
	if (rows.empty() && !default_row.empty()) {
		// a principal whose roles are in no group is a member of the default group
		rows.push_back(std::move(default_row));
	}
	vector<string> groups;
	for (auto &row : rows) {
		groups.push_back(row[0].ToString());
	}
	auto placed = Place(node_group, known, groups);
	if (!placed.admitted) {
		out.admitted = false;
		out.refusal = placed.refusal;
		out.groups = groups;
		return out;
	}
	if (!placed.group.empty()) {
		// a node of a group serves the principal as a member of THAT group: its limits, nothing merged
		vector<vector<Value>> chosen;
		for (auto &row : rows) {
			if (row[0].ToString() == placed.group) {
				chosen.push_back(row);
			}
		}
		rows = std::move(chosen);
	}
	// the most generous value per limit: where 0 means unlimited / off, 0 wins; otherwise the largest
	auto generous = [](optional_idx &into, const Value &value, bool zero_is_unlimited) {
		if (value.IsNull()) {
			return;
		}
		auto v = NumericCast<idx_t>(MaxValue<int64_t>(value.GetValue<int64_t>(), 0));
		if (!into.IsValid()) {
			into = v;
		} else if (zero_is_unlimited && (v == 0 || into.GetIndex() == 0)) {
			into = 0;
		} else if (v > into.GetIndex()) {
			into = v;
		}
	};
	bool any_priority = false;
	bool unlimited_sessions = false;
	for (auto &row : rows) {
		auto group = row[0].ToString();
		out.groups.push_back(group);
		generous(out.window_start, row[1], true);
		generous(out.window_max, row[2], true);
		generous(out.batch_bytes, row[3], false);
		generous(out.max_result_rows, row[4], true);
		auto &priority = row[5];
		if (!priority.IsNull()) {
			auto p = priority.GetValue<int64_t>();
			out.queue_priority = any_priority ? MaxValue(out.queue_priority, p) : p;
			any_priority = true;
		}
		// a group that states no max_sessions, or 0, limits nothing: the session is charged to none
		auto &max_sessions = row[6];
		if (max_sessions.IsNull() || max_sessions.GetValue<int64_t>() <= 0) {
			unlimited_sessions = true;
		} else if (!unlimited_sessions) {
			auto m = NumericCast<idx_t>(max_sessions.GetValue<int64_t>());
			if (out.charged.empty() || m > out.charged_max) {
				out.charged = group; // rows come ordered by name: the first of equals keeps it
				out.charged_max = m;
			}
		}
	}
	if (unlimited_sessions) {
		out.charged.clear();
		out.charged_max = 0;
	}
	return out;
}

vector<SessionScript> CatalogBackend::SessionScripts(const vector<string> &roles, const string &group, bool call) {
	if (function_mode) {
		return {};
	}
	EnsureFresh();
	auto sorted = roles;
	std::sort(sorted.begin(), sorted.end()); // roles compare exactly: name order is byte order
	sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
	// spec 220: each role with its generation - a role's script, or its grant's, is the role's change
	string key = RoleSetSig(sorted);
	// spec 231: and the group with its own - its script is the group's change
	key += "\x1f" + group + "@" + std::to_string(GroupGeneration(group)) +
	       (call ? "\x1f"
	               "call"
	             : "");
	// spec 203: an entry of the object cache (`acl_session_scripts`), per policy version
	uint64_t read_at;
	auto cache_key = CacheKey(key, read_at);
	if (auto kept = Kept<vector<SessionScript>>("acl_session_scripts", cache_key)) {
		return *kept;
	}
	// ONE read: the group's, the roles', the roles' grants of the group - ordered here, by layer then role name
	string role_list = sorted.empty() ? string() : LitList(sorted);
	// spec 212: the same three places, the call's columns beside the session's
	string script = call ? "\"call_script\"" : "\"session_script\"";
	string columns = script + ", " + (call ? "\"call_on_error\"" : "\"session_on_error\"");
	string sql = "SELECT 0, \"group\", NULL, " + columns + " FROM " + Tbl("resource_groups") + " WHERE " + script +
	             " IS NOT NULL AND \"group\" = " + Lit(group);
	if (!sorted.empty()) {
		sql += " UNION ALL SELECT 1, NULL, \"role\", " + columns + " FROM " + Tbl("roles") + " WHERE " + script +
		       " IS NOT NULL AND \"role\" IN (" + role_list + ")";
		sql += " UNION ALL SELECT 2, \"group\", \"role\", " + columns + " FROM " + Tbl("role_resource_groups") +
		       " WHERE " + script + " IS NOT NULL AND \"group\" = " + Lit(group) + " AND \"role\" IN (" + role_list +
		       ")";
	}
	vector<SessionScript> out;
	vector<std::pair<int64_t, string>> order;
	if (!group.empty() || !sorted.empty()) {
		auto result = Query(sql);
		ResultRows rows(*result);
		for (idx_t row = 0; row < rows.Count(); row++) {
			static const char *LEVELS[] = {"group", "role", "grant"};
			SessionScript script;
			auto layer = rows.GetValue(0, row).GetValue<int32_t>();
			script.level = LEVELS[layer];
			script.group = rows.GetValue(1, row).IsNull() ? string() : rows.GetValue(1, row).ToString();
			script.role = rows.GetValue(2, row).IsNull() ? string() : rows.GetValue(2, row).ToString();
			script.sql = rows.GetValue(3, row).ToString();
			auto on_error = rows.GetValue(4, row);
			script.fail_session = on_error.IsNull() || on_error.ToString() != "continue";
			script.call = call;
			out.push_back(std::move(script));
		}
		std::stable_sort(out.begin(), out.end(), [](const SessionScript &a, const SessionScript &b) {
			auto rank = [](const SessionScript &s) {
				return s.level == "group" ? 0 : s.level == "role" ? 1 : 2;
			};
			if (rank(a) != rank(b)) {
				return rank(a) < rank(b);
			}
			return a.role < b.role;
		});
	}
	idx_t bytes = sizeof(vector<SessionScript>) + TextBytes(cache_key);
	for (auto &script : out) {
		bytes += sizeof(SessionScript) + TextBytes(script.sql) + TextBytes(script.role) + TextBytes(script.group);
	}
	Keep("acl_session_scripts", cache_key, read_at, make_shared_ptr<const vector<SessionScript>>(out), bytes,
	     CacheTags().Roles(sorted).Group(group));
	return out;
}

vector<string> CatalogBackend::ActForTargets(const vector<string> &roles) {
	if (function_mode || roles.empty()) {
		return {};
	}
	EnsureFresh();
	auto sorted = roles;
	std::sort(sorted.begin(), sorted.end()); // roles compare exactly: name order is byte order
	sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
	// spec 220: each role with its generation - a role's ACT FOR set is the role's change
	uint64_t read_at;
	auto cache_key = CacheKey(RoleSetSig(sorted), read_at);
	if (auto kept = Kept<vector<string>>("acl_act_for", cache_key)) {
		return *kept;
	}
	auto result = Query("SELECT DISTINCT \"target\" FROM " + Tbl("role_act_for") + " WHERE \"role\" IN (" +
	                    LitList(sorted) + ") ORDER BY 1");
	ResultRows rows(*result);
	vector<string> out;
	idx_t bytes = sizeof(vector<string>) + TextBytes(cache_key);
	for (idx_t row = 0; row < rows.Count(); row++) {
		out.push_back(rows.GetValue(0, row).ToString());
		bytes += TextBytes(out.back());
	}
	Keep("acl_act_for", cache_key, read_at, make_shared_ptr<const vector<string>>(out), bytes,
	     CacheTags().Roles(sorted));
	return out;
}

vector<string> PolicyStore::ActForTargets(const vector<string> &roles) {
	if (!catalog) {
		return {}; // memory mode keeps no ACT FOR (its writer refuses there)
	}
	return catalog->ActForTargets(roles);
}

CatalogBackend::StatedDoors CatalogBackend::DoorsOf(const vector<string> &roles) {
	if (function_mode || roles.empty()) {
		return {};
	}
	EnsureFresh();
	auto sorted = roles;
	std::sort(sorted.begin(), sorted.end()); // roles compare exactly: name order is byte order
	sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
	// spec 220: each role with its generation - a role's doors are the role's change
	uint64_t read_at;
	auto cache_key = CacheKey(RoleSetSig(sorted), read_at);
	if (auto kept = Kept<StatedDoors>("acl_doors", cache_key)) {
		return *kept;
	}
	// a role the policy does not know (an IdP's own) states nothing and adds nothing
	auto result = Query("SELECT r.\"role\", d.\"door\" FROM " + Tbl("roles") + " r LEFT JOIN " + Tbl("role_doors") +
	                    " d ON d.\"role\" = r.\"role\" WHERE r.\"role\" IN (" + LitList(sorted) + ") ORDER BY 2");
	ResultRows rows(*result);
	StatedDoors out;
	out.unstated = rows.Count() == 0;
	idx_t bytes = sizeof(StatedDoors) + TextBytes(cache_key);
	for (idx_t row = 0; row < rows.Count(); row++) {
		auto door = rows.GetValue(1, row);
		if (door.IsNull()) {
			out.unstated = true;
			continue;
		}
		auto name = door.ToString();
		if (!name.empty() && (out.doors.empty() || out.doors.back() != name)) { // '' is a role with none
			bytes += TextBytes(name);
			out.doors.push_back(std::move(name));
		}
	}
	Keep("acl_doors", cache_key, read_at, make_shared_ptr<const StatedDoors>(out), bytes, CacheTags().Roles(sorted));
	return out;
}

vector<string> PolicyStore::DoorsFor(const vector<string> &roles) {
	auto stated = catalog ? catalog->DoorsOf(roles) : CatalogBackend::StatedDoors();
	if (stated.unstated) {
		// what is no list of doors - the setting refuses one - opens none
		for (auto &door :
		     DoorsOfSetting(catalog ? catalog->SettingString("acl_default_doors", DEFAULT_DOORS) : DEFAULT_DOORS)) {
			stated.doors.push_back(door);
		}
	}
	return stated.doors;
}

vector<SessionScript> PolicyStore::SessionScriptsFor(const vector<string> &roles, const string &group, bool call) {
	if (!catalog) {
		return {}; // memory mode keeps no session scripts (their writers refuse there, as the groups' do)
	}
	return catalog->SessionScripts(roles, group, call);
}

string PolicyStore::SessionScriptGroup(const ResourceLimits &limits) {
	auto node_group = NodeGroup();
	if (!node_group.empty()) {
		return node_group;
	}
	if (!limits.charged.empty()) {
		return limits.charged;
	}
	// a group that limits no sessions charges none: a principal in exactly one group (its own, or the default one for
	// a principal in none) still has that group's script
	return limits.groups.size() == 1 ? limits.groups[0] : string();
}

bool PolicyStore::OnWorkingCopy() const {
	return catalog && !catalog->origin_db_name.empty();
}

uint64_t PolicyStore::CatalogLocalWrites() {
	return catalog ? catalog->local_writes.load() : 0;
}

bool CatalogBackend::GroupIsDefault(const string &group) {
	if (function_mode) {
		return false;
	}
	EnsureFresh();
	auto result = Query("SELECT 1 FROM " + Tbl("resource_groups") + " WHERE \"group\" = " + Lit(group) +
	                    " AND \"is_default\" = true");
	return result->RowCount() > 0;
}

bool PolicyStore::NodeGroupDefault() {
	auto node_group = NodeGroup();
	return catalog && !node_group.empty() && catalog->GroupIsDefault(node_group);
}

ResourceLimits PolicyStore::ResolveResourceLimits(const Principal &principal) {
	auto node_group = NodeGroup(); // spec 126: the platform's part names it; an open node has none
	if (!catalog) {
		ResourceLimits out; // memory mode has no groups
		if (!node_group.empty()) {
			out.admitted = false;
			out.refusal = "acl: this node's resource group \"" + node_group +
			              "\" cannot be judged - the in-memory policy has no resource groups";
		}
		return out;
	}
	return catalog->ResourceLimitsOf(principal, node_group);
}

int64_t PolicyStore::MaxResultRowsFor(const string &handle) {
	{
		lock_guard<mutex> guard(lock);
		auto entry = sessions.find(handle);
		if (entry != sessions.end() && entry->second.limits.max_result_rows.IsValid()) {
			return NumericCast<int64_t>(entry->second.limits.max_result_rows.GetIndex());
		}
	}
	return MaxResultRows();
}

int64_t PolicyStore::QueuePriorityFor(const string &handle) {
	lock_guard<mutex> guard(lock);
	auto entry = sessions.find(handle);
	return entry == sessions.end() ? 0 : entry->second.limits.queue_priority;
}

void PolicyStore::CatalogLoadRoleClaims(Principal &principal) {
	catalog->LoadRoleClaims(principal);
}

shared_ptr<const IdentityModel> PolicyStore::CatalogIdentity() {
	return catalog->Identity();
}

void PolicyStore::CatalogKnownRoles(const vector<string> &values, case_insensitive_set_t &known_roles) {
	catalog->KnownRoles(values, known_roles);
}

//! spec 095: a setting of the instance the store belongs to - what the memory mode reads now that it
//! verifies through discovery like any other (the catalog reads its own the same way)
static bool InstanceSetting(const weak_ptr<DatabaseInstance> &instance, const char *name, Value &out) {
	auto db = instance.lock();
	return db && db->TryGetCurrentSetting(name, out) && !out.IsNull();
}

int64_t PolicyStore::InstanceInt64(const char *name, int64_t fallback) {
	try {
		Value value;
		return InstanceSetting(instance, name, value) ? value.GetValue<int64_t>() : fallback;
	} catch (...) {
		return fallback;
	}
}

void PolicyStore::RecordTrace(TraceRecord record, int64_t trace_until_us) {
	try {
		auto keep = MaxValue<int64_t>(0, InstanceInt64("acl_trace_keep_minutes", TRACE_KEEP_MINUTES));
		record.expires_us = trace_until_us + keep * 60LL * 1000000LL;
		traces.Add(std::move(record), InstanceInt64("acl_trace_max_records", TRACE_MAX_RECORDS),
		           InstanceInt64("acl_trace_max_bytes", TRACE_MAX_BYTES));
	} catch (...) { // NOLINT: a record is never worth the statement
	}
}

int64_t PolicyStore::JwtClockSkew() {
	if (catalog) {
		return catalog->SettingInt64("acl_jwt_clock_skew", 60);
	}
	Value value;
	return InstanceSetting(instance, "acl_jwt_clock_skew", value) ? value.GetValue<int64_t>() : 60;
}

int64_t PolicyStore::SessionIdleTimeout() {
	if (catalog) {
		return catalog->SettingInt64("acl_session_idle_timeout", 900);
	}
	return 900;
}

bool PolicyStore::SessionExpEveryUse() {
	// spec 059: 'connect' (default) binds token freshness to session establishment; 'every_use'
	// re-judges exp per use, the pre-059 behaviour. An unknown value fails CLOSED to the stricter
	// mode - the set-callback refuses unknown values loudly, this is the second line of defence.
	// Memory mode (no catalog) cannot read the setting at all, so it KEEPS the pre-059 strict rule
	// rather than silently ignoring an operator's every_use: stricter, and unchanged from before.
	if (!catalog) {
		return true;
	}
	return !StringUtil::CIEquals(catalog->SettingString("acl_session_token_binding", "connect"), "connect");
}

int64_t PolicyStore::MaxIngestRows() {
	if (catalog) {
		return catalog->SettingInt64("acl_max_ingest_rows", 0);
	}
	return 0;
}

int64_t PolicyStore::MaxResultRows() {
	if (catalog) {
		return catalog->SettingInt64("acl_max_result_rows", 0);
	}
	return 0;
}

int64_t PolicyStore::FlightStreamIdleSeconds() {
	if (catalog) {
		return catalog->SettingInt64("acl_flight_stream_idle", 30);
	}
	return 30;
}

int64_t PolicyStore::FlightPreparedLifetimeSeconds() {
	if (catalog) {
		return catalog->SettingInt64("acl_flight_prepared_lifetime", 0);
	}
	return 0;
}

int64_t PolicyStore::FlightIngestIdleSeconds() {
	if (catalog) {
		return catalog->SettingInt64("acl_flight_ingest_idle", 300);
	}
	return 300;
}

int64_t PolicyStore::MaxActingRecords() {
	if (catalog) {
		return catalog->SettingInt64("acl_max_acting_records", 256); // the registered default (spec 223)
	}
	return 256;
}

idx_t PolicyStore::MaxUserCalls() {
	int64_t most = catalog ? catalog->SettingInt64("acl_max_user_calls", 256) : 256; // the registered default
	return most > 0 ? static_cast<idx_t>(most) : 0;
}

int64_t PolicyStore::MaxSessions() {
	if (catalog) {
		return catalog->SettingInt64("acl_max_sessions", 1000); // the registered default (spec 044)
	}
	return 1000;
}

int64_t PolicyStore::PrunePolicyChanges(int64_t keep) {
	if (!catalog) {
		throw BinderException("acl_prune_policy_changes requires a policy catalog - run acl_use_db() first");
	}
	return catalog->PruneChanges(keep);
}

void PolicyStore::PolicyNotice(int64_t version) {
	// spec 213 D: the platform says a write made `version` - noted; the next due freshness check applies it, with every
	// version told meanwhile (not under the store's lock: a statement reaches the backend the same way)
	if (!catalog) {
		return;
	}
	catalog->Notice(version);
}

int64_t PolicyStore::PolicyVersion() {
	// the store's lock first: a gauge reader is not a statement, and acl_use_db may be swapping the
	// backend under it (the 2026-09-04 review)
	lock_guard<mutex> store_guard(lock);
	if (!catalog) {
		return -1;
	}
	lock_guard<mutex> guard(catalog->lock);
	return catalog->version;
}

int64_t PolicyStore::PolicyStalenessSeconds() {
	lock_guard<mutex> store_guard(lock);
	if (!catalog) {
		return -1;
	}
	lock_guard<mutex> guard(catalog->lock);
	if (!catalog->checked_once) {
		return -1;
	}
	auto since = catalog->clock() - catalog->last_check;
	return std::chrono::duration_cast<std::chrono::seconds>(since).count();
}

int64_t PolicyStore::JwksRefreshInterval() {
	if (!catalog) {
		Value value;
		return InstanceSetting(instance, "acl_jwks_refresh_interval", value) ? value.GetValue<int64_t>() : 300;
	}
	return catalog->SettingInt64("acl_jwks_refresh_interval", 300);
}

int64_t PolicyStore::JwksMaxStale() {
	if (!catalog) {
		Value value;
		return InstanceSetting(instance, "acl_jwks_max_stale", value) ? value.GetValue<int64_t>() : 3600;
	}
	return catalog->SettingInt64("acl_jwks_max_stale", 3600);
}

string PolicyStore::JwksLocations() {
	if (!catalog) {
		Value value;
		return InstanceSetting(instance, "acl_jwks_locations", value) ? value.ToString() : "https://";
	}
	return catalog->SettingString("acl_jwks_locations", "https://");
}

string PolicyStore::KubernetesFile(const char *setting, const char *name) {
	Value value;
	// the instance's, with a catalog too: which file this node's token is in is never the policy's to say
	return InstanceSetting(instance, setting, value) ? value.ToString()
	                                                 : string("/var/run/secrets/kubernetes.io/serviceaccount/") + name;
}

string PolicyStore::CaBundle() {
	Value value;
	return InstanceSetting(instance, "ca_cert_file", value) ? value.ToString() : string();
}

//! spec 071: a location is allowed when it starts with one of the operator's prefixes, compared as
//! written - no URL normalisation, so no normalisation bugs; the list is the operator's to shape
bool PolicyStore::JwksLocationAllowed(const string &uri, string &why) {
	// a prefix admits a directory or an origin, and ".." would walk out of either: refused whatever
	// the list says (review: `/etc/acl/jwks/../../tmp/evil.json` passed a textual prefix)
	if (uri.find("..") != string::npos) {
		why = "\"" + uri + "\" contains \"..\", which no location may";
		return false;
	}
	auto setting = JwksLocations();
	for (auto &item : StringUtil::Split(setting, ',')) {
		auto prefix = item;
		StringUtil::Trim(prefix);
		if (!prefix.empty() && StringUtil::StartsWith(uri, prefix)) {
			why.clear();
			return true;
		}
	}
	why = "\"" + uri + "\" is outside acl_jwks_locations (" + setting + ")";
	return false;
}

vector<string> PolicyStore::PrincipalCatalogs(const Principal &principal) {
	return catalog ? catalog->HeldCatalogs(principal) : vector<string>();
}

string PolicyStore::PrincipalMainCatalog(const Principal &principal) {
	return catalog ? catalog->MainCatalog(principal) : string();
}

bool PolicyStore::ResolveHeldSchema(const Principal &principal, const string &written, string &vcat, string &path) {
	return catalog && catalog->HeldSchema(principal, written, vcat, path);
}

bool PolicyStore::ResolveDdlTarget(const Principal &principal, const string &vname, const string &capability,
                                   DdlTarget &out) {
	if (!catalog) {
		return false; // the memory store has no schema grants (dev/tests)
	}
	return catalog->DdlTarget(principal, vname, capability, out);
}

} // namespace acl
} // namespace duckdb

namespace duckdb {
namespace acl {

string PolicyStore::CatalogMigrate(DatabaseInstance &db, const string &db_name, const string &schema) {
	acl_detail::CatalogBackend backend(db, db_name, schema);
	auto answer = backend.Migrate();
	lock_guard<mutex> guard(lock);
	if (catalog && !catalog->function_mode && StringUtil::CIEquals(catalog->db_name, db_name) &&
	    StringUtil::CIEquals(catalog->schema, schema)) {
		lock_guard<mutex> catalog_guard(catalog->lock);
		catalog->checked_once = false; // the next statement re-reads the stamp
		catalog->must_answer = true;
	}
	return answer;
}

Value PolicyStore::CatalogSchemaState() {
	Value stamped(LogicalType::BIGINT), min_reader(LogicalType::BIGINT);
	string mode = "none";
	if (catalog && !catalog->function_mode) {
		auto version = catalog->MetaValue("schema_version");
		auto declared = catalog->MetaValue("min_reader_version");
		if (!version.empty()) {
			stamped = Value::BIGINT(std::stoll(version));
		}
		min_reader =
		    Value::BIGINT(declared.empty() ? (version.empty() ? 0 : std::stoll(version)) : std::stoll(declared));
		mode = version == std::to_string(ACL_SCHEMA_VERSION) ? "current"
		       : catalog->compat_read_only                   ? "read_only"
		                                                     : "refused";
	}
	child_list_t<Value> children {{"build", Value::BIGINT(ACL_SCHEMA_VERSION)},
	                              {"build_min_reader", Value::BIGINT(ACL_SCHEMA_MIN_READER)},
	                              {"catalog", stamped},
	                              {"min_reader", min_reader},
	                              {"mode", Value(mode)}};
	return Value::STRUCT(std::move(children));
}

bool PolicyStore::RoleDefined(const string &role) {
	if (!catalog || catalog->FunctionMode()) {
		return true; // memory mode keeps no list of roles; a driver answers per call
	}
	auto rows = catalog->Query("SELECT 1 FROM " + catalog->Tbl("roles") + " WHERE \"role\" = " + acl_detail::Lit(role) +
	                           " UNION ALL SELECT 1 FROM " + catalog->Tbl("role_catalogs") +
	                           " WHERE \"role\" = " + acl_detail::Lit(role) + " LIMIT 1");
	return rows->RowCount() > 0;
}

PolicyReads PolicyReadClock() {
	return PolicyReads {acl_detail::read_count, acl_detail::read_us};
}

void SetPolicyCacheLimit(DatabaseInstance &db, const string &text) {
	auto limit = text;
	StringUtil::Trim(limit);
	idx_t bytes = 0;
	double percent = 0;
	if (!limit.empty() && limit.back() == '%') {
		auto number = Value(limit.substr(0, limit.size() - 1));
		if (!number.DefaultTryCastAs(LogicalType::DOUBLE) || !(number.GetValue<double>() >= 0) ||
		    number.GetValue<double>() > 100) {
			throw InvalidInputException("acl_policy_cache_limit: a percentage is 0 to 100");
		}
		percent = number.GetValue<double>();
	} else if (limit != "0") {
		auto parsed = limit.empty() ? optional_idx() : DBConfig::ParseMemoryLimit(limit);
		if (!parsed.IsValid()) {
			throw InvalidInputException("acl_policy_cache_limit is a size like '256MB' or a percentage like '2%%'");
		}
		bytes = parsed.GetIndex();
	}
	db.GetObjectCache().GetOrCreate<PoolCacheRegistry>(PoolCacheRegistry::ObjectType())->SetHeldLimit(bytes, percent);
}

} // namespace acl
} // namespace duckdb
