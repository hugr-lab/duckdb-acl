//===----------------------------------------------------------------------===//
// acl_audit_pipeline.hpp — the base's side of the audit (spec 069): acl's own, never a consumer's
//
// What drains the registry of acl_audit.hpp: the bounded queue, the audit
// thread that hands every event to every sink and then to the ring and the
// JSON-lines file, the counters derived from the events, the levels. Held by
// the PolicyStore and the doors; an extended extension never sees it (it
// could not resolve a symbol of acl's anyway - RTLD_LOCAL).
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_audit.hpp"
#include "acl_policy.hpp"

#include "duckdb/common/file_system.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <thread>

namespace duckdb {
class ExtensionLoader;

namespace acl {

class AuditPipeline {
public:
	explicit AuditPipeline(shared_ptr<AuditHooks> hooks);
	~AuditPipeline();

	//! duckdb-ext-common spec 023: acl's id of a decided statement - increasing per instance, never reused, never 0
	int64_t NextStatementId() {
		return ++statement_ids;
	}

	//! Bind to the instance whose settings drive the pipeline (level, queue, ring, file, node id).
	void Attach(DatabaseInstance &db);
	AuditHooks &Hooks() {
		return *hooks;
	}
	//! The instance level, read from `acl_audit_level` on every call: a SET takes effect on the next
	//! statement.
	AuditLevel InstanceLevel();
	//! Whether an event at `level` is recorded for a session at `session_level` (`-1` = inherit).
	bool Records(AuditLevel level, int8_t session_level);
	//! Ask the registered policy for a session's level; false = no opinion (a policy that throws has
	//! none, and never refuses a session).
	bool LevelForSession(const Principal &principal, const string &door, AuditLevel &out);
	//! Enqueue. Fills node, seq and ts; drops and counts when the queue is full. Never blocks.
	//! Answers the `seq` it assigned - what a later event names to say "this decision" (spec 074's
	//! `decision_seq`) - or 0 when the event was dropped.
	int64_t Emit(AuditEvent event);
	//! spec 074: the instance's profile level, read from `acl_profile_level` on every call.
	ProfileLevel InstanceProfileLevel();
	//! spec 074: the registered policy's profile level for a session; false = no opinion.
	bool ProfileForSession(const Principal &principal, const string &door, ProfileLevel &out);
	//! The events of the ring, oldest first.
	vector<AuditEvent> Ring();
	//! spec 107: the lineage events, oldest first - a ring of their own (`acl_lineage_buffer`), never
	//! the audit ring or file.
	vector<AuditEvent> LineageRing();
	int64_t Dropped() const;
	//! spec 190: the bytes the queue and the two rings keep, counted in the buffer pool (tag EXTENSION)
	int64_t HeldBytes() const {
		return pool.Held();
	}
	//! Wait until every event enqueued so far has been handled (tests; shutdown), then flush the sinks
	//! and sync the file. Bounded: false when the thread did not drain in time (a sink is stuck).
	bool Flush(int64_t timeout_ms = 30000);
	//! End the thread: the backlog gets a bounded while to reach the sinks, the rest is dropped and
	//! counted, the file is synced and closed. Idempotent; safe from the audit thread itself (the
	//! instance's teardown may run on whichever thread held its last reference - then it detaches).
	void Stop();

private:
	std::atomic<int64_t> statement_ids {0};
	void Run();
	//! `bytes`: the event's weight, counted in the pool since Emit - kept by a ring or given back here
	void Handle(const AuditEvent &event, idx_t bytes);
	void Count(const AuditEvent &event);
	void WriteFile(const AuditEvent &event);
	//! On the emitting thread: (re)open the file sink when the path changed or a write failed. The
	//! worker only ever writes to a handle opened here, so it never touches the instance.
	void OpenFileIfNeeded(const string &path);
	void SyncFile();
	string Setting(const char *name, const string &fallback);
	int64_t SettingInt(const char *name, int64_t fallback);

	shared_ptr<AuditHooks> hooks;
	weak_ptr<DatabaseInstance> db;
	std::atomic<int64_t> seq {0};
	std::atomic<int64_t> dropped {0};
	string node;

	std::mutex queue_lock;
	std::condition_variable queue_cv;
	std::condition_variable drained_cv;
	std::deque<AuditEvent> queue;
	idx_t queue_bytes = 0; // spec 190: the queued events' weights
	int64_t handled = 0;
	int64_t enqueued = 0;
	bool stopping = false;
	bool abandon = false; // Stop() gave up on the backlog: the worker drops what is left, counted
	std::thread worker;

	//! The denial rate limit (spec 069): per source - a session, else a principal, else a door - at
	//! most `acl_audit_denials_per_second` denials are RECORDED per second; the rest are counted (the
	//! counters stay exact) and reported as dropped where=rate_limit. One principal's flood of cheap
	//! refusals cannot push everybody else's records out of the ring, the queue or a sink.
	bool AdmitDenial(const AuditEvent &event, int64_t per_second);
	std::mutex rate_lock;
	unordered_map<string, std::pair<int64_t, int64_t>> denial_buckets; // source -> (second, count)

	// the settings the worker uses, read on the emitting thread (inside the instance) per event
	std::atomic<int64_t> ring_cap {10000};
	std::atomic<int64_t> ring_bytes_cap {64 * 1024 * 1024};
	std::mutex ring_lock;
	std::deque<AuditEvent> ring;
	idx_t ring_bytes = 0; // spec 190, under ring_lock
	std::atomic<int64_t> lineage_cap {1000};
	std::atomic<int64_t> lineage_bytes_cap {16 * 1024 * 1024};
	std::deque<AuditEvent> lineage_ring; // under ring_lock
	idx_t lineage_ring_bytes = 0;        // under ring_lock

	//! spec 190: every queued or ringed event's weight in the buffer pool - reserved where it is emitted (the
	//! instance's thread: a pool with no room drops it), given back from the worker without the instance
	PoolHeld pool;

	// the file sink: opened by path on the emitting thread, written by the worker
	std::mutex file_lock;
	string file_path;
	unique_ptr<FileHandle> file;
	std::chrono::steady_clock::time_point last_open_attempt;
};

//! spec 190: what an event holds, roughly - its own size, its texts, its lists (the plan, the lineage facts)
idx_t AuditEventBytes(const AuditEvent &event);

//! JSON-lines rendering of one event, the base file sink's line: every field, no claim values.
string AuditEventJson(const AuditEvent &event);

//! What a refusal's text may carry onto an event, by code (spec 069): a `parse` refusal echoes the
//! statement's own text ("at or near ..."), so it is replaced by a fixed sentence; a `principal`
//! refusal may echo a claim of an UNVERIFIED token (its issuer, its algorithm), so every quoted
//! value is blanked; every other code is our own text, which names virtual objects and nothing else.
string AuditReasonText(const string &reason_code, const string &text);

//! Register the audit surface: `acl_audit_events()`, `acl_metrics()`, `acl_audit_dropped()`,
//! `acl_audit_flush()`, `acl_session_audit_level()`, and the gauges the store owns.
void RegisterAclAudit(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store,
                      const shared_ptr<AuditPipeline> &pipeline);

} // namespace acl
} // namespace duckdb
