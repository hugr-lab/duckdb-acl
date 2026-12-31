// The audit pipeline (spec 069): one bounded queue, one thread, every registered sink, then the
// base's own ring and JSON-lines file; the counters derived from the events on that thread; the
// gauges read from their owners at snapshot time. The contract a consumer sees is acl_audit.hpp
// (header-only); this is acl's side of it.

#include "acl_audit_pipeline.hpp"

#include "acl_door_common.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"

#include <algorithm>
#include <chrono>

#ifdef _WIN32
#include "duckdb/common/windows.hpp" // NOMINMAX and the rest of the project's idiom, then windows.h
#include <process.h>
#else
#include <unistd.h>
#endif

namespace duckdb {
namespace acl {

namespace {

int64_t NowMicros() {
	return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

string HostPid() {
	char host[256];
	host[0] = '\0';
#ifdef _WIN32
	DWORD size = sizeof(host);
	if (!GetComputerNameA(host, &size)) {
		host[0] = '\0';
	}
	auto pid = _getpid();
#else
	if (gethostname(host, sizeof(host)) != 0) {
		host[0] = '\0';
	}
	auto pid = getpid();
#endif
	host[sizeof(host) - 1] = '\0';
	return string(host[0] ? host : "unknown") + ":" + std::to_string(pid);
}

} // namespace

//===--------------------------------------------------------------------===//
// The pipeline
//===--------------------------------------------------------------------===//

AuditPipeline::AuditPipeline(shared_ptr<AuditHooks> hooks_p) : hooks(std::move(hooks_p)) {
	hooks->Gauges().Register("acl.audit.queue_fill", {}, "{event}", "events waiting on the audit thread", [this]() {
		std::lock_guard<std::mutex> guard(queue_lock);
		return int64_t(queue.size());
	});
	hooks->Gauges().Register("acl.audit.ring_fill", {}, "{event}", "events held in the ring", [this]() {
		std::lock_guard<std::mutex> guard(ring_lock);
		return int64_t(ring.size());
	});
	hooks->Gauges().Register("acl.audit.held_bytes", {}, "By",
	                         "bytes the audit's queue and rings hold in the buffer pool (spec 190)",
	                         [this]() { return pool.Held(); });
}

AuditPipeline::~AuditPipeline() {
	// the readers registered above hold `this`; a consumer that kept the registry past the pipeline
	// (a shared_ptr<AuditHooks> of its own) must not be handed freed memory by a later snapshot
	hooks->Gauges().Remove("acl.audit.queue_fill");
	hooks->Gauges().Remove("acl.audit.ring_fill");
	hooks->Gauges().Remove("acl.audit.held_bytes");
	Stop();
}

void AuditPipeline::Attach(DatabaseInstance &db_p) {
	db = db_p.shared_from_this();
	pool.Attach(db_p); // spec 190
	node = HostPid();  // the fallback; acl_node_id is read per event, so a SET after load takes effect
}

string AuditPipeline::Setting(const char *name, const string &fallback) {
	auto instance = db.lock();
	if (!instance) {
		return fallback;
	}
	Value value;
	if (!instance->TryGetCurrentSetting(name, value) || value.IsNull()) {
		return fallback;
	}
	return value.ToString();
}

int64_t AuditPipeline::SettingInt(const char *name, int64_t fallback) {
	auto instance = db.lock();
	if (!instance) {
		return fallback;
	}
	Value value;
	if (!instance->TryGetCurrentSetting(name, value) || value.IsNull()) {
		return fallback;
	}
	return value.GetValue<int64_t>();
}

AuditLevel AuditPipeline::InstanceLevel() {
	// read every time: a setting lookup is a map read under the config lock, and a SET must take
	// effect on the next statement, not later (a test sets levels back to back)
	AuditLevel parsed;
	if (ParseAuditLevel(Setting("acl_audit_level", "decisions"), parsed)) {
		return parsed;
	}
	return AuditLevel::DECISIONS;
}

ProfileLevel AuditPipeline::InstanceProfileLevel() {
	ProfileLevel parsed;
	if (ParseProfileLevel(Setting("acl_profile_level", "off"), parsed)) {
		return parsed;
	}
	return ProfileLevel::OFF;
}

bool AuditPipeline::ProfileForSession(const Principal &principal, const string &door, ProfileLevel &out) {
	auto policy = hooks->Policy();
	if (!policy) {
		return false;
	}
	try {
		return policy->ProfileFor(principal, door, out);
	} catch (...) {
		hooks->Counters().Add("acl.audit.sink_errors", {{"sink", "policy"}});
		return false;
	}
}

bool AuditPipeline::Records(AuditLevel level, int8_t session_level) {
	auto effective = session_level >= 0 ? static_cast<AuditLevel>(session_level) : InstanceLevel();
	return effective != AuditLevel::OFF && static_cast<uint8_t>(level) <= static_cast<uint8_t>(effective);
}

bool AuditPipeline::LevelForSession(const Principal &principal, const string &door, AuditLevel &out) {
	auto policy = hooks->Policy();
	if (!policy) {
		return false;
	}
	try {
		return policy->LevelFor(principal, door, out);
	} catch (...) {
		hooks->Counters().Add("acl.audit.sink_errors", {{"sink", "policy"}});
		return false;
	}
}

int64_t AuditPipeline::Emit(AuditEvent event) {
	int64_t assigned = 0;
	// Every setting is read HERE, on the emitting thread - which runs inside the instance - and
	// carried to the worker. The worker must never take a reference to the instance: a worker that
	// held its last one would run the instance's teardown, and this pipeline's own Stop(), on
	// itself (the 2026-09-04 review).
	auto configured = Setting("acl_node_id", "");
	event.node = configured.empty() ? node : configured;
	auto cap = SettingInt("acl_audit_queue", 10000);
	auto bytes_cap = SettingInt("acl_audit_queue_bytes", 64 * 1024 * 1024);
	ring_cap = SettingInt("acl_audit_buffer", 10000);
	ring_bytes_cap = SettingInt("acl_audit_buffer_bytes", 64 * 1024 * 1024);
	lineage_cap = SettingInt("acl_lineage_buffer", 1000);
	lineage_bytes_cap = SettingInt("acl_lineage_buffer_bytes", 16 * 1024 * 1024);
	OpenFileIfNeeded(Setting("acl_audit_sink", ""));
	// what a caller could have made long is bounded here, once, for every sink: a refusal's text
	// and the trace ids (the reason's content was already decided by its code, AuditReasonText)
	// (spec 274: and a text a caller sent is made a text, or no reader could show the record)
	event.reason = TruncateUtf8(ValidUtf8(std::move(event.reason)), 512);
	event.principal.subject = TruncateUtf8(ValidUtf8(std::move(event.principal.subject)), 512);
	event.principal.issuer = TruncateUtf8(ValidUtf8(std::move(event.principal.issuer)), 512);
	for (auto &role : event.principal.roles) {
		role = ValidUtf8(std::move(role));
	}
	event.detail = ValidUtf8(std::move(event.detail));
	for (auto &object : event.objects) {
		object.name = ValidUtf8(std::move(object.name));
	}
	event.correlation_id = ValidUtf8(BoundTrace(event.correlation_id));
	event.traceparent = ValidUtf8(BoundTrace(event.traceparent));
	if (!event.allowed && event.recorded && !AdmitDenial(event, SettingInt("acl_audit_denials_per_second", 100))) {
		event.recorded = false; // counted below like any other, recorded nowhere
		dropped++;
		hooks->Counters().Add("acl.audit.dropped", {{"where", "rate_limit"}});
	}
	// spec 190: the event's weight is the pool's while the queue or a ring keeps it. Reserved here, on the emitting
	// thread (inside the instance): the pool evicts its caches for it, and with no room the event is dropped and
	// counted like a full queue's - the audit never takes the memory a query needs. Off the instance (its teardown
	// emits the last session closes) it is counted without a refusal.
	auto bytes = AuditEventBytes(event);
	{
		auto instance = db.lock();
		if (!instance) {
			pool.Add(bytes);
		} else if (!pool.Reserve(*instance, bytes)) {
			dropped++;
			hooks->Counters().Add("acl.audit.dropped", {{"where", "pool"}});
			if (event.kind == "lineage") {
				hooks->Counters().Add("acl.lineage.dropped", {});
			}
			return 0;
		}
	}
	{
		std::lock_guard<std::mutex> guard(queue_lock);
		if (stopping) {
			pool.Release(bytes);
			return 0;
		}
		if ((cap > 0 && int64_t(queue.size()) >= cap) || (bytes_cap > 0 && int64_t(queue_bytes + bytes) > bytes_cap)) {
			pool.Release(bytes);
			dropped++;
			hooks->Counters().Add("acl.audit.dropped", {{"where", "queue"}});
			if (event.kind == "lineage") {
				hooks->Counters().Add("acl.lineage.dropped", {});
			}
			return 0;
		}
		// under the lock: the sequence is the queue's order, which is what a sink is promised
		event.ts_us = NowMicros();
		event.seq = ++seq;
		assigned = event.seq;
		queue.push_back(std::move(event));
		queue_bytes += bytes;
		enqueued++;
		if (!worker.joinable()) {
			// started on the first event; a thread the platform refuses costs this event, never the
			// decision that produced it (the audit is off the decision path in failure too)
			try {
				worker = std::thread([this]() { Run(); });
			} catch (std::exception &) {
				queue.pop_back();
				queue_bytes -= bytes;
				pool.Release(bytes);
				enqueued--;
				dropped++;
				hooks->Counters().Add("acl.audit.dropped", {{"where", "queue"}});
				return 0;
			}
		}
	}
	queue_cv.notify_one();
	return assigned;
}

bool AuditPipeline::AdmitDenial(const AuditEvent &event, int64_t per_second) {
	if (per_second <= 0) {
		return true;
	}
	// the source: the session when there is one, else the principal (a gateway's ROLE form has roles
	// only), else the door - the last is what an unauthenticated flood of refused tokens falls to
	string source;
	if (!event.session.empty()) {
		source = "session:" + event.session;
	} else if ((!event.principal.subject.empty() || !event.principal.roles.empty()) &&
	           !(event.kind == "session" && event.detail == "refused" && event.principal.roles.empty())) {
		// (spec 274: a refused sign-in whose name nobody verified has no roles, and the name is the client's to vary)
		source = "principal:" + event.principal.issuer + "|" + event.principal.subject + "|" +
		         StringUtil::Join(event.principal.roles, ",");
	} else {
		source = "door:" + event.door;
		if (event.kind == "door" && event.detail.compare(0, 8, "observe_") == 0) {
			// spec 097: a tokenless GET /metrics is the cheapest refusal there is - its own bucket, so a
			// flood of them never keeps the door's refused logins out of the record
			source += ":observe";
		} else if (event.kind == "policy" && event.detail == "source_unreadable") {
			// spec 136: floored per source already; its own bucket, so a burst of policy or keys failures in the same
			// second never drops the one record a minute a listing's failing source gets
			source += ":listing";
		}
	}
	auto second = NowMicros() / 1000000;
	std::lock_guard<std::mutex> guard(rate_lock);
	if (denial_buckets.size() > 4096) {
		// bounded: the seconds that are over go; more sources than that in one second share a bucket (spec 274)
		for (auto it = denial_buckets.begin(); it != denial_buckets.end();) {
			it = it->second.first != second ? denial_buckets.erase(it) : std::next(it);
		}
		if (denial_buckets.size() > 4096 && !denial_buckets.count(source)) {
			source = "others";
		}
	}
	auto &bucket = denial_buckets[source];
	if (bucket.first != second) {
		bucket = {second, 0};
	}
	return ++bucket.second <= per_second;
}

void AuditPipeline::Run() {
	while (true) {
		AuditEvent event;
		idx_t bytes;
		{
			std::unique_lock<std::mutex> guard(queue_lock);
			queue_cv.wait(guard, [this]() { return !queue.empty() || stopping; });
			if (abandon && !queue.empty()) {
				// Stop() waited its bound: what is left is dropped and counted, not delivered
				dropped += int64_t(queue.size());
				hooks->Counters().Add("acl.audit.dropped", {{"where", "queue"}}, int64_t(queue.size()));
				queue.clear();
				pool.Release(queue_bytes);
				queue_bytes = 0;
			}
			if (queue.empty()) {
				drained_cv.notify_all();
				return; // stopping, and nothing left
			}
			event = std::move(queue.front());
			queue.pop_front();
			bytes = AuditEventBytes(event); // as Emit weighed it: sizes, never capacities
			queue_bytes -= bytes;
		}
		Handle(event, bytes);
		{
			std::lock_guard<std::mutex> guard(queue_lock);
			handled++;
		}
		drained_cv.notify_all();
	}
}

void AuditPipeline::Count(const AuditEvent &event) {
	auto &counters = hooks->Counters();
	counters.Add("acl.audit.events", {});
	auto verdict = event.allowed ? "allowed" : "denied";
	if (event.kind == "statement" || event.kind == "admin" || event.kind == "ingest") {
		counters.Add(
		    "acl.decisions",
		    {{"verdict", verdict}, {"kind", event.kind}, {"door", event.door}, {"statement", event.statement}});
		if (!event.allowed) {
			counters.Add("acl.denials", {{"reason_code", event.reason_code}, {"door", event.door}});
		}
		if (event.kind == "admin") {
			counters.Add("acl.admin.statements", {{"verdict", verdict}, {"scope", event.detail}});
		}
		if (event.kind == "ingest") {
			counters.Add("acl.ingest.statements", {{"door", event.door}, {"verdict", verdict}});
		}
	} else if (event.kind == "lineage" && event.lineage) {
		// spec 107: bounded attributes - the event type and whether it is exact
		counters.Add("acl.lineage.events", {{"event_type", event.lineage->event_type}});
		if (event.lineage->approximate) {
			counters.Add("acl.lineage.approximate", {});
		}
	} else if (event.kind == "profile") {
		// spec 074: what ran, and how much of it each source took - the attribute sets are the
		// doors, the statement classes and the attached catalogs, all bounded
		counters.Add("acl.exec.statements",
		             {{"door", event.door}, {"statement", event.statement}, {"result", event.error ? "error" : "ok"}});
		for (auto &source : event.sources) {
			counters.Add("acl.exec.rows", {{"source", source.source}, {"kind", source.kind}}, source.rows);
			counters.Add("acl.exec.time_us", {{"source", source.source}, {"kind", source.kind}}, source.timing_us);
		}
	} else if (event.kind == "session") {
		if (event.detail == "opened") {
			counters.Add("acl.sessions.opened", {{"door", event.door}});
		} else if (event.detail == "refused") {
			counters.Add("acl.sessions.refused", {{"door", event.door}, {"reason_code", event.reason_code}});
		} else if (event.detail == "script_failed") {
			counters.Add("acl.sessions.script_failed", {{"door", event.door}}); // spec 181: ON ERROR CONTINUE
		} else if (event.detail == "script_ran") {
			counters.Add("acl.sessions.scripts_ran", {{"door", event.door}}); // spec 181
		} else if (event.detail == "call_script_ran") {
			counters.Add("acl.user_calls.scripts_ran", {{"door", event.door}}); // spec 212: per call scope
		} else if (event.detail == "call_script_failed") {
			counters.Add("acl.user_calls.script_failed", {{"door", event.door}}); // spec 212: ON ERROR CONTINUE
		} else if (event.detail == "call_refused") {
			// spec 212: a call its user context scripts refused - the session stays open
			counters.Add("acl.user_calls.refused", {{"door", event.door}, {"reason_code", event.reason_code}});
		} else if (event.detail == "moved") {
			counters.Add("acl.sessions.moved", {{"door", event.door}}); // spec 135
		} else if (event.detail == "move_refused") {
			counters.Add("acl.sessions.move_refused", {{"door", event.door}, {"reason_code", event.reason_code}});
		} else if (event.detail == "trace_on" || event.detail == "trace_off") {
			counters.Add("acl.trace.switched", {{"door", event.door}, {"to", event.detail.substr(6)}}); // spec 222
		} else {
			counters.Add("acl.sessions.closed", {{"door", event.door}, {"how", event.detail}});
		}
	} else if (event.kind == "door") {
		if (event.detail.compare(0, 7, "ticket_") == 0) {
			counters.Add("acl.door.tickets", {{"door", event.door}, {"outcome", event.detail.substr(7)}});
		} else if (event.detail.compare(0, 7, "stream_") == 0) {
			counters.Add("acl.door.streams", {{"door", event.door}, {"outcome", event.detail.substr(7)}});
		} else if (event.detail.compare(0, 7, "ingest_") == 0) {
			// the stream in the other direction (spec 070): a load its client cancelled
			counters.Add("acl.door.streams", {{"door", event.door}, {"outcome", event.detail}});
		} else if (event.detail.compare(0, 8, "observe_") == 0) {
			// spec 097: a read of the load report or the metrics - the reads are counted, not recorded
			counters.Add("acl.door.observe", {{"door", event.door},
			                                  {"surface", event.detail.substr(8)},
			                                  {"result", event.allowed ? string("allowed") : event.reason_code}});
		} else if (event.detail == "discovery") {
			// the pre-auth document (spec 040 addendum) is not a handshake, and a client may ask for it
			// far more often than it authenticates - counting the two together would read as a wave of
			// failed logins whenever the policy source is down
			counters.Add("acl.door.discoveries", {{"door", event.door}, {"result", verdict}});
		} else {
			// what is left is the door deciding about a client: Flight's password handshake, and
			// quack's authenticate/authorize callbacks when their own catch fires (spec 041)
			counters.Add("acl.door.handshakes", {{"door", event.door}, {"result", verdict}});
		}
	} else if (event.kind == "policy") {
		if (event.detail == "reloaded") {
			counters.Add("acl.policy.reloads", {});
		} else if (event.detail == "source_error") {
			counters.Add("acl.policy.source_errors", {});
		} else if (event.detail == "written") {
			counters.Add("acl.policy.writes", {});
		}
	} else if (event.kind == "keys") {
		string issuer = event.objects.empty() ? "" : event.objects[0].name;
		counters.Add("acl.jwks.refreshes", {{"issuer", issuer}, {"result", event.detail}});
	}
}

void AuditPipeline::Handle(const AuditEvent &event, idx_t bytes) {
	// counted whatever the level: metrics are a state of the node, audit is a record of it
	Count(event);
	// the level decided what is recorded where the event was emitted (the session's own level is
	// known there); an unrecorded event stops here - no sink, no ring, no file
	if (!event.recorded) {
		pool.Release(bytes);
		return;
	}
	if (event.kind == "lineage") {
		// spec 107: lineage names physical datasets and may carry a normalized statement text, so it
		// reaches only the sinks that ask for it, and its own ring - never the audit ring or file
		for (auto &sink : hooks->Sinks()) {
			try {
				if (sink->WantsLineage()) {
					sink->OnEvent(event);
				}
			} catch (...) {
				hooks->Counters().Add("acl.audit.sink_errors", {{"sink", "extension"}});
			}
		}
		auto lineage_limit = lineage_cap.load();
		auto lineage_bytes = lineage_bytes_cap.load();
		if (lineage_limit > 0) {
			std::lock_guard<std::mutex> guard(ring_lock);
			lineage_ring.push_back(event);
			lineage_ring_bytes += bytes;
			while (!lineage_ring.empty() && (int64_t(lineage_ring.size()) > lineage_limit ||
			                                 (lineage_bytes > 0 && int64_t(lineage_ring_bytes) > lineage_bytes))) {
				auto oldest = AuditEventBytes(lineage_ring.front());
				lineage_ring_bytes -= oldest;
				pool.Release(oldest);
				lineage_ring.pop_front();
			}
		} else {
			pool.Release(bytes);
		}
		return;
	}
	for (auto &sink : hooks->Sinks()) {
		try {
			sink->OnEvent(event);
		} catch (...) {
			hooks->Counters().Add("acl.audit.sink_errors", {{"sink", "extension"}});
		}
	}
	auto cap = ring_cap.load();
	auto bytes_cap = ring_bytes_cap.load();
	if (cap > 0) {
		std::lock_guard<std::mutex> guard(ring_lock);
		ring.push_back(event);
		ring_bytes += bytes;
		while (!ring.empty() && (int64_t(ring.size()) > cap || (bytes_cap > 0 && int64_t(ring_bytes) > bytes_cap))) {
			auto oldest = AuditEventBytes(ring.front());
			ring_bytes -= oldest;
			pool.Release(oldest);
			ring.pop_front();
			dropped++;
			hooks->Counters().Add("acl.audit.dropped", {{"where", "ring"}});
		}
	} else {
		pool.Release(bytes);
	}
	WriteFile(event);
}

void AuditPipeline::OpenFileIfNeeded(const string &path) {
	std::lock_guard<std::mutex> guard(file_lock);
	if (path != file_path) {
		file.reset(); // the setting changed: the old file is closed, the new one opened below, now
		file_path = path;
		last_open_attempt = std::chrono::steady_clock::time_point();
	}
	if (path.empty() || file) {
		return;
	}
	// a path that will not open is retried once a second, not once per statement
	auto now = std::chrono::steady_clock::now();
	if (now - last_open_attempt < std::chrono::seconds(1)) {
		return;
	}
	last_open_attempt = now;
	auto instance = db.lock();
	if (!instance) {
		return;
	}
	try {
		auto &fs = FileSystem::GetFileSystem(*instance);
		file = fs.OpenFile(path, FileFlags::FILE_FLAGS_WRITE | FileFlags::FILE_FLAGS_APPEND |
		                             FileFlags::FILE_FLAGS_FILE_CREATE);
	} catch (std::exception &) {
		file.reset();
		hooks->Counters().Add("acl.audit.sink_errors", {{"sink", "file"}});
	}
}

void AuditPipeline::WriteFile(const AuditEvent &event) {
	std::lock_guard<std::mutex> guard(file_lock);
	if (file_path.empty()) {
		return;
	}
	if (!file) {
		// the path is set and did not open (counted where it failed): this event is lost to the file
		dropped++;
		hooks->Counters().Add("acl.audit.dropped", {{"where", "sink"}});
		return;
	}
	try {
		// one write per event, no fsync: a sync per line would bound the whole audit to the disk's
		// fsync rate and fill the queue under load. Flush() and Stop() sync what was written.
		auto line = AuditEventJson(event) + "\n";
		file->Write(const_cast<char *>(line.data()), NumericCast<int64_t>(line.size()));
	} catch (std::exception &) {
		file.reset(); // the next Emit reopens
		dropped++;
		hooks->Counters().Add("acl.audit.dropped", {{"where", "sink"}});
		hooks->Counters().Add("acl.audit.sink_errors", {{"sink", "file"}});
	}
}

vector<AuditEvent> AuditPipeline::Ring() {
	std::lock_guard<std::mutex> guard(ring_lock);
	return vector<AuditEvent>(ring.begin(), ring.end());
}

vector<AuditEvent> AuditPipeline::LineageRing() {
	std::lock_guard<std::mutex> guard(ring_lock);
	return vector<AuditEvent>(lineage_ring.begin(), lineage_ring.end());
}

int64_t AuditPipeline::Dropped() const {
	return dropped.load();
}

bool AuditPipeline::Flush(int64_t timeout_ms) {
	bool drained;
	{
		std::unique_lock<std::mutex> guard(queue_lock);
		auto target = enqueued;
		// bounded: a sink that blocks must not hang the operator's connection that asked for a flush
		drained = drained_cv.wait_for(guard, std::chrono::milliseconds(timeout_ms),
		                              [&]() { return handled >= target || stopping; });
	}
	for (auto &sink : hooks->Sinks()) {
		try {
			sink->Flush();
		} catch (...) {
			hooks->Counters().Add("acl.audit.sink_errors", {{"sink", "extension"}});
		}
	}
	SyncFile();
	return drained;
}

void AuditPipeline::SyncFile() {
	std::lock_guard<std::mutex> guard(file_lock);
	if (!file) {
		return;
	}
	try {
		file->Sync();
	} catch (std::exception &) {
		file.reset();
		hooks->Counters().Add("acl.audit.sink_errors", {{"sink", "file"}});
	}
}

void AuditPipeline::Stop() {
	{
		std::unique_lock<std::mutex> guard(queue_lock);
		stopping = true;
		queue_cv.notify_all();
		// the backlog gets a bounded while to reach the sinks; what is still queued after that is
		// dropped and counted rather than holding the instance's shutdown for a slow sink
		if (worker.joinable()) {
			drained_cv.wait_for(guard, std::chrono::seconds(5), [this]() { return queue.empty(); });
		}
		abandon = true;
		queue_cv.notify_all();
	}
	if (worker.joinable()) {
		if (worker.get_id() == std::this_thread::get_id()) {
			worker.detach(); // the teardown reached us from our own thread: joining would be a deadlock
		} else {
			worker.join();
		}
	}
	SyncFile();
	std::lock_guard<std::mutex> guard(file_lock);
	file.reset();
}

//===--------------------------------------------------------------------===//
// What a reason may carry
//===--------------------------------------------------------------------===//

string AuditReasonText(const string &reason_code, const string &text) {
	if (reason_code == "parse") {
		// the parser echoes the text at or near the error - a literal, a value: not for the audit
		return "acl_rewrite: the statement did not parse (its text is not recorded)";
	}
	if (reason_code == "principal") {
		// "unknown issuer \"...\"", "algorithm \"...\" is not allowed": the quoted value is a claim of
		// a token nobody verified, and it is the caller's to make as long as they like
		// - with quotes in it as they like: all from the first quote to the last goes (spec 274)
		auto first = text.find_first_of("\"'");
		auto last = text.find_last_of("\"'");
		if (first == string::npos) {
			return text;
		}
		return text.substr(0, first + 1) + (last > first ? text.substr(last) : string());
	}
	return text;
}

//===--------------------------------------------------------------------===//
// JSON lines
//===--------------------------------------------------------------------===//

//! What the event's outcome is called: a decision is allowed or denied; an execution (spec 074)
//! ran ok or failed - `error` says which, and a failure was never a refusal.
const char *VerdictOf(const AuditEvent &event) {
	if (event.kind == "profile") {
		return event.error ? "error" : "ok";
	}
	return event.allowed ? "allowed" : "denied";
}

//! spec 074: the rollup and the tree as JSON arrays - names quoted, numbers bare; the same text the
//! file sink writes and the ring's two JSON columns hold.
string AuditSourcesJson(const vector<AuditSource> &sources) {
	string out = "[";
	for (idx_t i = 0; i < sources.size(); i++) {
		auto &s = sources[i];
		out += string(i ? "," : "") + "{\"source\":" + JsonQuote(s.source) + ",\"kind\":" + JsonQuote(s.kind) +
		       ",\"scans\":" + std::to_string(s.scans) + ",\"rows\":" + std::to_string(s.rows) +
		       ",\"rows_scanned\":" + std::to_string(s.rows_scanned) + ",\"timing_us\":" + std::to_string(s.timing_us) +
		       ",\"bytes\":" + std::to_string(s.bytes) + ",\"filters\":" + std::to_string(s.filters) +
		       ",\"projections\":" + std::to_string(s.projections) +
		       ",\"dynamic_filters\":" + (s.dynamic_filters ? "true" : "false") + "}";
	}
	return out + "]";
}

string AuditPlanJson(const vector<AuditPlanNode> &plan) {
	string out = "[";
	for (idx_t i = 0; i < plan.size(); i++) {
		auto &n = plan[i];
		out += string(i ? "," : "") + "{\"id\":" + std::to_string(n.id) + ",\"parent\":" + std::to_string(n.parent) +
		       ",\"depth\":" + std::to_string(n.depth) + ",\"type\":" + JsonQuote(n.type) +
		       ",\"kind\":" + JsonQuote(n.kind) + ",\"source\":" + JsonQuote(n.source) +
		       ",\"rows\":" + std::to_string(n.rows) + ",\"rows_scanned\":" + std::to_string(n.rows_scanned) +
		       ",\"timing_us\":" + std::to_string(n.timing_us) + ",\"bytes\":" + std::to_string(n.bytes) +
		       ",\"peak_memory_observed\":" + std::to_string(n.peak_memory_observed) +
		       ",\"filters\":" + std::to_string(n.filters) + ",\"projections\":" + std::to_string(n.projections) +
		       ",\"dynamic_filters\":" + (n.dynamic_filters ? "true" : "false") + "}";
	}
	return out + "]";
}

namespace {

idx_t FieldBytes(const AuditLineageField &field) {
	idx_t bytes = sizeof(AuditLineageField) + field.name.size() + field.type.size();
	for (auto &child : field.fields) {
		bytes += FieldBytes(child);
	}
	return bytes;
}

idx_t LineageBytes(const AuditLineage &lineage) {
	idx_t bytes = sizeof(AuditLineage) + lineage.event_type.size() + lineage.run_id.size() + lineage.job_ns.size() +
	              lineage.job_name.size() + lineage.sql.size() + lineage.dialect.size() + lineage.client.size() +
	              lineage.issuer.size() + lineage.subject.size() + lineage.node_group.size();
	for (auto *ref : {&lineage.parent, &lineage.root_parent}) {
		bytes += ref->ns.size() + ref->job.size() + ref->run_id.size();
	}
	for (auto &role : lineage.roles) {
		bytes += sizeof(string) + role.size();
	}
	bytes += (lineage.inputs.size() + lineage.outputs.size()) * sizeof(int32_t);
	for (auto &dataset : lineage.datasets) {
		bytes += sizeof(AuditLineageDataset) + dataset.ns.size() + dataset.name.size() + dataset.dataset_type.size() +
		         dataset.lifecycle.size();
		for (auto &field : dataset.schema) {
			bytes += FieldBytes(field);
		}
		for (auto &symlink : dataset.symlinks) {
			bytes += sizeof(AuditLineageSymlink) + symlink.ns.size() + symlink.name.size() + symlink.type.size();
		}
		for (auto &tag : dataset.tags) {
			bytes += sizeof(AuditLineageTag) + tag.key.size() + tag.value.size() + tag.field.size();
		}
	}
	for (auto &edge : lineage.edges) {
		bytes += sizeof(AuditLineageEdge) + edge.target_field.size() + edge.source_field.size() + edge.type.size() +
		         edge.subtype.size();
	}
	return bytes;
}

} // namespace

idx_t AuditEventBytes(const AuditEvent &event) {
	// sizes, never capacities: a ring's copy weighs what the queued event weighed
	idx_t bytes = sizeof(AuditEvent) + event.node.size() + event.door.size() + event.session.size() +
	              event.kind.size() + event.statement.size() + event.reason_code.size() + event.reason.size() +
	              event.correlation_id.size() + event.traceparent.size() + event.detail.size();
	auto &principal = event.principal;
	bytes +=
	    principal.subject.size() + principal.issuer.size() + principal.ingest_stream.size() + principal.session.size();
	for (auto &role : principal.roles) {
		bytes += sizeof(string) + role.size();
	}
	for (auto &claim : principal.claims) {
		bytes += 2 * sizeof(string) + claim.first.size() + claim.second.size() + 32; // a node of the map
	}
	for (auto &object : event.objects) {
		bytes += sizeof(AuditObject) + object.name.size() + object.capability.size();
	}
	for (auto &source : event.sources) {
		bytes += sizeof(AuditSource) + source.source.size() + source.kind.size();
	}
	for (auto &node : event.plan) {
		bytes += sizeof(AuditPlanNode) + node.type.size() + node.kind.size() + node.source.size();
	}
	if (event.lineage) {
		bytes += LineageBytes(*event.lineage);
	}
	return bytes;
}

string AuditEventJson(const AuditEvent &event) {
	string out = "{";
	auto field = [&](const char *name, const string &value, bool quoted = true) {
		if (out.size() > 1) {
			out += ",";
		}
		out += string("\"") + name + "\":" + (quoted ? JsonQuote(value) : value);
	};
	field("ts_us", std::to_string(event.ts_us), false);
	field("seq", std::to_string(event.seq), false);
	field("node", event.node);
	field("level", AuditLevelName(event.level));
	field("door", event.door);
	field("session", event.session);
	field("subject", event.principal.subject);
	field("issuer", event.principal.issuer);
	string roles = "[";
	for (idx_t i = 0; i < event.principal.roles.size(); i++) {
		roles += (i ? "," : "") + JsonQuote(event.principal.roles[i]);
	}
	roles += "]";
	field("roles", roles, false);
	if (!event.principal.actor.Empty()) {
		// spec 223: a pool acted for the principal - who it was, by name (duckdb-ext-common spec 023)
		field("actor_subject", event.principal.actor.subject);
		field("actor_issuer", event.principal.actor.issuer);
		if (!event.principal.actor.client.empty()) {
			field("actor_client", event.principal.actor.client);
		}
		field("actor_session", event.principal.actor.session);
	}
	field("kind", event.kind);
	field("statement", event.statement);
	string objects = "[";
	for (idx_t i = 0; i < event.objects.size(); i++) {
		objects += string(i ? "," : "") + "{\"name\":" + JsonQuote(event.objects[i].name) +
		           ",\"capability\":" + JsonQuote(event.objects[i].capability) + "}";
	}
	objects += "]";
	field("objects", objects, false);
	field("verdict", VerdictOf(event));
	field("reason_code", event.reason_code);
	field("reason", event.reason);
	field("correlation_id", event.correlation_id);
	field("traceparent", event.traceparent);
	if (event.trace_minted) {
		field("trace_minted", "true", false); // spec 204: acl made the traceparent - the caller sent none
	}
	field("rewrite_us", std::to_string(event.rewrite_us), false);
	field("rows", std::to_string(event.rows), false);
	field("duration_us", std::to_string(event.duration_us), false);
	field("detail", event.detail);
	if (event.kind == "profile") {
		field("decision_seq", std::to_string(event.decision_seq), false);
		field("error", event.error ? "true" : "false", false);
		field("exec_us", std::to_string(event.exec_us), false);
		field("cpu_us", std::to_string(event.cpu_us), false);
		field("rows_scanned", std::to_string(event.rows_scanned), false);
		field("rows_out", std::to_string(event.rows_out), false);
		field("bytes_read", std::to_string(event.bytes_read), false);
		field("bytes_written", std::to_string(event.bytes_written), false);
		field("peak_memory", std::to_string(event.peak_memory), false);
		field("memory_allocated", std::to_string(event.memory_allocated), false);
		field("blocked_us", std::to_string(event.blocked_us), false);
		field("truncated", event.truncated ? "true" : "false", false);
		field("sources", AuditSourcesJson(event.sources), false);
		field("plan", AuditPlanJson(event.plan), false);
	}
	out += "}";
	return out;
}

//===--------------------------------------------------------------------===//
// The SQL surface
//===--------------------------------------------------------------------===//

namespace {

//! Carried on the scalar functions that need the pipeline and nothing else
struct AuditPipelineInfo : ScalarFunctionInfo {
	explicit AuditPipelineInfo(shared_ptr<AuditPipeline> pipeline_p) : pipeline(std::move(pipeline_p)) {
	}
	shared_ptr<AuditPipeline> pipeline;
};

struct AuditFunctionInfo : TableFunctionInfo {
	explicit AuditFunctionInfo(shared_ptr<AuditPipeline> pipeline_p) : pipeline(std::move(pipeline_p)) {
	}
	shared_ptr<AuditPipeline> pipeline;
};

struct AuditBindData : TableFunctionData {
	explicit AuditBindData(shared_ptr<AuditPipeline> pipeline_p) : pipeline(std::move(pipeline_p)) {
	}
	shared_ptr<AuditPipeline> pipeline;
};

struct AuditEventsState : GlobalTableFunctionState {
	vector<AuditEvent> events;
	idx_t emitted = 0;
};

AuditPipeline &PipelineOf(ExpressionState &state) {
	return *state.expr.Cast<BoundFunctionExpression>()
	            .Function()
	            .GetExtraFunctionInfo()
	            .Cast<AuditPipelineInfo>()
	            .pipeline;
}

unique_ptr<FunctionData> AuditEventsBind(ClientContext &, TableFunctionBindInput &input,
                                         vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto &info = input.info->Cast<AuditFunctionInfo>();
	auto column = [&](const char *name, const LogicalType &type) {
		names.push_back(Identifier(name));
		return_types.push_back(type);
	};
	column("ts", LogicalType::TIMESTAMP_TZ);
	column("seq", LogicalType::BIGINT);
	column("node", LogicalType::VARCHAR);
	column("level", LogicalType::VARCHAR);
	column("door", LogicalType::VARCHAR);
	column("session", LogicalType::VARCHAR);
	column("subject", LogicalType::VARCHAR);
	column("issuer", LogicalType::VARCHAR);
	column("roles", LogicalType::LIST(LogicalType::VARCHAR));
	column("kind", LogicalType::VARCHAR);
	column("statement", LogicalType::VARCHAR);
	column("objects", LogicalType::LIST(
	                      LogicalType::STRUCT({{"name", LogicalType::VARCHAR}, {"capability", LogicalType::VARCHAR}})));
	column("verdict", LogicalType::VARCHAR);
	column("reason_code", LogicalType::VARCHAR);
	column("reason", LogicalType::VARCHAR);
	column("correlation_id", LogicalType::VARCHAR);
	column("traceparent", LogicalType::VARCHAR);
	column("trace_minted", LogicalType::BOOLEAN); // spec 204
	column("rewrite_us", LogicalType::INTEGER);
	column("rows", LogicalType::BIGINT);
	column("duration_us", LogicalType::BIGINT);
	column("detail", LogicalType::VARCHAR);
	// spec 074: the profile's numbers, NULL on every other kind; the rollup and the tree as JSON
	column("decision_seq", LogicalType::BIGINT);
	column("exec_us", LogicalType::BIGINT);
	column("cpu_us", LogicalType::BIGINT);
	column("rows_scanned", LogicalType::BIGINT);
	column("rows_out", LogicalType::BIGINT);
	column("bytes_read", LogicalType::BIGINT);
	column("bytes_written", LogicalType::BIGINT);
	column("peak_memory", LogicalType::BIGINT);
	column("memory_allocated", LogicalType::BIGINT);
	column("blocked_us", LogicalType::BIGINT);
	column("truncated", LogicalType::BOOLEAN);
	column("sources", LogicalType::JSON());
	column("plan", LogicalType::JSON());
	// spec 223: who acted for the principal - a service's pool (NULL when the principal acted for itself)
	column("actor_subject", LogicalType::VARCHAR);
	column("actor_session", LogicalType::VARCHAR);
	return make_uniq<AuditBindData>(info.pipeline);
}

unique_ptr<GlobalTableFunctionState> AuditEventsInit(ClientContext &, TableFunctionInitInput &input) {
	auto state = make_uniq<AuditEventsState>();
	state->events = input.bind_data->Cast<AuditBindData>().pipeline->Ring();
	return std::move(state);
}

Value NullableVarchar(const string &value) {
	return value.empty() ? Value(LogicalType::VARCHAR) : Value(value);
}

Value NullableBigint(int64_t value) {
	return value < 0 ? Value(LogicalType::BIGINT) : Value::BIGINT(value);
}

void AuditEventsScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<AuditEventsState>();
	auto object_type = LogicalType::STRUCT({{"name", LogicalType::VARCHAR}, {"capability", LogicalType::VARCHAR}});
	idx_t count = 0;
	while (state.emitted < state.events.size() && count < STANDARD_VECTOR_SIZE) {
		auto &event = state.events[state.emitted++];
		idx_t col = 0;
		output.data[col++].SetValue(count, Value::TIMESTAMPTZ(timestamp_tz_t(event.ts_us)));
		output.data[col++].SetValue(count, Value::BIGINT(event.seq));
		output.data[col++].SetValue(count, Value(event.node));
		output.data[col++].SetValue(count, Value(AuditLevelName(event.level)));
		output.data[col++].SetValue(count, NullableVarchar(event.door));
		output.data[col++].SetValue(count, NullableVarchar(event.session));
		output.data[col++].SetValue(count, NullableVarchar(event.principal.subject));
		output.data[col++].SetValue(count, NullableVarchar(event.principal.issuer));
		vector<Value> roles;
		for (auto &role : event.principal.roles) {
			roles.emplace_back(role);
		}
		output.data[col++].SetValue(count, Value::LIST(LogicalType::VARCHAR, std::move(roles)));
		output.data[col++].SetValue(count, Value(event.kind));
		output.data[col++].SetValue(count, NullableVarchar(event.statement));
		vector<Value> objects;
		for (auto &object : event.objects) {
			child_list_t<Value> fields;
			fields.emplace_back("name", Value(object.name));
			fields.emplace_back("capability", Value(object.capability));
			objects.push_back(Value::STRUCT(std::move(fields)));
		}
		output.data[col++].SetValue(count, Value::LIST(object_type, std::move(objects)));
		output.data[col++].SetValue(count, Value(VerdictOf(event)));
		output.data[col++].SetValue(count, NullableVarchar(event.reason_code));
		output.data[col++].SetValue(count, NullableVarchar(event.reason));
		output.data[col++].SetValue(count, NullableVarchar(event.correlation_id));
		output.data[col++].SetValue(count, NullableVarchar(event.traceparent));
		output.data[col++].SetValue(count, Value::BOOLEAN(event.trace_minted));
		output.data[col++].SetValue(count, event.rewrite_us < 0
		                                       ? Value(LogicalType::INTEGER)
		                                       : Value::INTEGER(NumericCast<int32_t>(event.rewrite_us)));
		output.data[col++].SetValue(count, NullableBigint(event.rows));
		output.data[col++].SetValue(count, NullableBigint(event.duration_us));
		output.data[col++].SetValue(count, NullableVarchar(event.detail));
		bool profile = event.kind == "profile";
		output.data[col++].SetValue(count, NullableBigint(event.decision_seq));
		output.data[col++].SetValue(count, NullableBigint(event.exec_us));
		output.data[col++].SetValue(count, NullableBigint(event.cpu_us));
		output.data[col++].SetValue(count, NullableBigint(event.rows_scanned));
		output.data[col++].SetValue(count, NullableBigint(event.rows_out));
		output.data[col++].SetValue(count, NullableBigint(event.bytes_read));
		output.data[col++].SetValue(count, NullableBigint(event.bytes_written));
		output.data[col++].SetValue(count, NullableBigint(event.peak_memory));
		output.data[col++].SetValue(count, NullableBigint(event.memory_allocated));
		output.data[col++].SetValue(count, NullableBigint(event.blocked_us));
		output.data[col++].SetValue(count, profile ? Value::BOOLEAN(event.truncated) : Value(LogicalType::BOOLEAN));
		output.data[col++].SetValue(count,
		                            profile ? Value(AuditSourcesJson(event.sources)) : Value(LogicalType::VARCHAR));
		output.data[col++].SetValue(count, profile ? Value(AuditPlanJson(event.plan)) : Value(LogicalType::VARCHAR));
		output.data[col++].SetValue(count, NullableVarchar(event.principal.actor.subject));
		output.data[col++].SetValue(count, NullableVarchar(event.principal.actor.session));
		count++;
	}
	output.SetChildCardinality(count);
}

struct MetricsState : GlobalTableFunctionState {
	vector<AuditMetric> metrics;
	idx_t emitted = 0;
};

unique_ptr<FunctionData> MetricsBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                     vector<Identifier> &names) {
	auto &info = input.info->Cast<AuditFunctionInfo>();
	auto column = [&](const char *name, const LogicalType &type) {
		names.push_back(Identifier(name));
		return_types.push_back(type);
	};
	column("name", LogicalType::VARCHAR);
	column("kind", LogicalType::VARCHAR);
	column("attributes", LogicalType::VARCHAR);
	column("value", LogicalType::BIGINT);
	column("unit", LogicalType::VARCHAR);
	column("description", LogicalType::VARCHAR);
	return make_uniq<AuditBindData>(info.pipeline);
}

unique_ptr<GlobalTableFunctionState> MetricsInit(ClientContext &, TableFunctionInitInput &input) {
	auto state = make_uniq<MetricsState>();
	auto &hooks = input.bind_data->Cast<AuditBindData>().pipeline->Hooks();
	state->metrics = hooks.Counters().Snapshot();
	auto gauges = hooks.Gauges().Snapshot();
	state->metrics.insert(state->metrics.end(), gauges.begin(), gauges.end());
	std::sort(state->metrics.begin(), state->metrics.end(), [](const AuditMetric &a, const AuditMetric &b) {
		return a.name == b.name ? AuditAttributesKey(a.attributes) < AuditAttributesKey(b.attributes) : a.name < b.name;
	});
	return std::move(state);
}

void MetricsScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<MetricsState>();
	idx_t count = 0;
	while (state.emitted < state.metrics.size() && count < STANDARD_VECTOR_SIZE) {
		auto &metric = state.metrics[state.emitted++];
		string attributes = "{";
		for (auto &attribute : metric.attributes) {
			if (attributes.size() > 1) {
				attributes += ",";
			}
			attributes += JsonQuote(attribute.first) + ":" + JsonQuote(attribute.second);
		}
		attributes += "}";
		output.data[0].SetValue(count, Value(metric.name));
		output.data[1].SetValue(count, Value(metric.kind));
		output.data[2].SetValue(count, Value(attributes));
		output.data[3].SetValue(count, Value::BIGINT(metric.value));
		output.data[4].SetValue(count, Value(metric.unit));
		output.data[5].SetValue(count, NullableVarchar(metric.description));
		count++;
	}
	output.SetChildCardinality(count);
}

//! acl_audit_dropped(): how many events the queue, the ring or a sink lost since load
void AuditDroppedFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.Reference(Value::BIGINT(PipelineOf(state).Dropped()), count_t(args.size()));
}

//! acl_audit_flush(): wait until everything enqueued so far reached every sink (tests, shutdown);
//! false when the audit thread did not drain within the bound (a sink is stuck)
void AuditFlushFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto drained = PipelineOf(state).Flush();
	result.Reference(Value::BOOLEAN(drained), count_t(args.size()));
}

//! acl_session_audit_level(id, level): the operator's per-session level (spec 069); '' inherits
void SessionAuditLevelFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto id = RequiredArg(args, 0, row, "acl_session_audit_level", "session id");
		auto text = RequiredArg(args, 1, row, "acl_session_audit_level", "level");
		int8_t level = -1;
		if (!Trimmed(text).empty()) {
			AuditLevel parsed;
			if (!ParseAuditLevel(text, parsed)) {
				throw InvalidInputException(
				    "acl_session_audit_level: unknown level \"%s\" (off, denied, decisions, all)", text);
			}
			level = static_cast<int8_t>(parsed);
		}
		result.SetValue(row, Value::BOOLEAN(StoreOf(state).SetSessionAuditLevel(id, level)));
	}
}

//! acl_session_profile(id, level): the operator's profile level on a session (spec 074 slice 3):
//! off / sampled / all, or '' to clear it back to the policy's and the instance's (as
//! acl_session_audit_level). In force from the session's next statement: the door decides before
//! each execution it runs.
void SessionProfileFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto id = RequiredArg(args, 0, row, "acl_session_profile", "session id");
		auto text = RequiredArg(args, 1, row, "acl_session_profile", "level");
		int8_t level = -1;
		if (!Trimmed(text).empty()) {
			ProfileLevel parsed;
			if (!ParseProfileLevel(text, parsed)) {
				throw InvalidInputException("acl_session_profile: unknown level \"%s\" (off, sampled, all)", text);
			}
			level = static_cast<int8_t>(parsed);
		}
		result.SetValue(row, Value::BOOLEAN(StoreOf(state).SetSessionProfile(id, level)));
	}
}

} // namespace

void RegisterAclAudit(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store,
                      const shared_ptr<AuditPipeline> &pipeline) {
	// the states the store owns, read at snapshot time (spec 069: a gauge is a state, never an event)
	auto &gauges = pipeline->Hooks().Gauges();
	weak_ptr<PolicyStore> weak_store = store;
	// spec 221: a reader runs on whoever snapshots (acl-otel's metrics thread too), maybe while the instance is torn
	// down - it never throws: a reading it cannot make is -1
	auto with_store = [weak_store](const std::function<int64_t(PolicyStore &)> &read) {
		return [weak_store, read]() -> int64_t {
			try {
				auto locked = weak_store.lock();
				return locked ? read(*locked) : -1;
			} catch (...) {
				return -1;
			}
		};
	};
	gauges.RegisterDynamic("acl.sessions.live", "{session}", "sessions alive right now, per door", [weak_store]() {
		vector<std::pair<vector<std::pair<string, string>>, int64_t>> out;
		try {
			auto locked = weak_store.lock();
			if (!locked) {
				return out;
			}
			for (auto &door : locked->SessionCountsByDoor()) {
				out.emplace_back(vector<std::pair<string, string>> {{"door", door.first}}, door.second);
			}
		} catch (...) {
			out.clear(); // spec 221: as above - no reading, never a throw
		}
		return out;
	});
	gauges.Register("acl.sessions.max", {}, "{session}", "acl_max_sessions",
	                with_store([](PolicyStore &s) { return s.MaxSessions(); }));
	gauges.Register("acl.sessions.acting", {}, "{session}",
	                "pools' records of the users they act for (spec 223) - no seat of acl_max_sessions",
	                with_store([](PolicyStore &s) { return s.ActingRecordCount(); }));
	gauges.Register("acl.node.draining", {}, "", "1 while acl_drain() is in effect",
	                with_store([](PolicyStore &s) { return int64_t(s.Draining() ? 1 : 0); }));
	gauges.Register("acl.policy.version", {}, "", "the policy version the caches are keyed by (-1: no catalog)",
	                with_store([](PolicyStore &s) { return s.PolicyVersion(); }));
	gauges.Register("acl.policy.staleness", {}, "s",
	                "seconds since the last successful policy version check (-1: never)",
	                with_store([](PolicyStore &s) { return s.PolicyStalenessSeconds(); }));
	gauges.RegisterDynamic(
	    "acl.jwks.age", "s", "seconds since an issuer's keys were last read (-1: never)", [weak_store]() {
		    vector<std::pair<vector<std::pair<string, string>>, int64_t>> out;
		    try {
			    auto locked = weak_store.lock();
			    if (!locked) {
				    return out;
			    }
			    for (auto &age : locked->JwksAges()) {
				    out.emplace_back(vector<std::pair<string, string>> {{"issuer", age.first}}, age.second);
			    }
		    } catch (...) {
			    out.clear(); // spec 221: no reading, never a throw
		    }
		    return out;
	    });

	auto info = make_shared_ptr<AuditFunctionInfo>(pipeline);
	{
		TableFunction events(Identifier("acl_audit_events"), {}, AuditEventsScan, AuditEventsBind, AuditEventsInit);
		events.function_info = info;
		loader.RegisterFunction(events);
	}
	{
		TableFunction metrics(Identifier("acl_metrics"), {}, MetricsScan, MetricsBind, MetricsInit);
		metrics.function_info = info;
		loader.RegisterFunction(metrics);
	}
	auto pipeline_info = make_shared_ptr<AuditPipelineInfo>(pipeline);
	{
		ScalarFunction dropped(Identifier("acl_audit_dropped"), {}, LogicalType::BIGINT, AuditDroppedFunc);
		dropped.SetExtraFunctionInfo(pipeline_info);
		dropped.SetFallible();
		dropped.SetVolatile();
		loader.RegisterFunction(dropped);
	}
	{
		ScalarFunction flush(Identifier("acl_audit_flush"), {}, LogicalType::BOOLEAN, AuditFlushFunc);
		flush.SetExtraFunctionInfo(pipeline_info);
		flush.SetFallible();
		flush.SetVolatile();
		loader.RegisterFunction(flush);
	}
	{
		ScalarFunction level(Identifier("acl_session_audit_level"), {LogicalType::VARCHAR, LogicalType::VARCHAR},
		                     LogicalType::BOOLEAN, SessionAuditLevelFunc);
		MarkAclScalar(level, store);
		loader.RegisterFunction(level);
	}
	{
		// spec 074 slice 3: the operator's profile level on a session; '' clears it
		ScalarFunction profile(Identifier("acl_session_profile"), {LogicalType::VARCHAR, LogicalType::VARCHAR},
		                       LogicalType::BOOLEAN, SessionProfileFunc);
		MarkAclScalar(profile, store);
		loader.RegisterFunction(profile);
	}
}

} // namespace acl
} // namespace duckdb
