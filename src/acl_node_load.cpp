//===----------------------------------------------------------------------===//
// acl_node_load.cpp — what a node reports about its load (spec 079)
//===----------------------------------------------------------------------===//

#include "acl_node_load.hpp"
#ifdef ACL_TSQL_ENABLED
#include "acl_tds_door.hpp"
#endif
#include "acl_stream_place.hpp"

#include "acl_connection.hpp"
#include "acl_door_common.hpp"
#include "acl_node_label.hpp"
#include "acl_rewriter.hpp"

#include "duckdb/common/operator/cast_operators.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/storage/buffer_manager.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <fstream>

#ifdef ACL_QUACK_EMBED_ENABLED
#include "acl_quack_embed.hpp"
#include "acl_quack_server.hpp"
#endif

namespace duckdb {
namespace acl {

namespace {

idx_t SettingOf(DatabaseInstance &db, const char *name, idx_t fallback) {
	Value value;
	if (!DBConfig::GetConfig(db).TryGetCurrentSetting(name, value) || value.IsNull()) {
		return fallback;
	}
	return value.GetValue<idx_t>();
}

double DoubleSettingOf(DatabaseInstance &db, const char *name, double fallback) {
	Value value;
	if (!DBConfig::GetConfig(db).TryGetCurrentSetting(name, value) || value.IsNull()) {
		return fallback;
	}
	return value.GetValue<double>();
}

void AclNodeLoadFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &db = DatabaseInstance::GetDatabase(state.GetContext());
	result.Reference(Value(NodeLoadJson(db, StoreOf(state), CallingSession(state.GetContext()))), count_t(args.size()));
}

} // namespace

string CallingSession(ClientContext &context) {
	AclSessionView current;
	string why;
	auto connection = AclConnection::Reach(context, why);
	return connection && connection->Current(current) ? current.session_id : string();
}

bool NodeLoadServed(DatabaseInstance &db) {
	Value on;
	return DBConfig::GetConfig(db).TryGetCurrentSetting("acl_metrics_endpoint", on) && !on.IsNull() &&
	       on.GetValue<bool>();
}

string NodeLabel(DatabaseInstance &db) {
	Value label;
	if (!DBConfig::GetConfig(db).TryGetCurrentSetting("acl_node_label", label) || label.IsNull()) {
		return string();
	}
	auto text = label.ToString();
	return ValidNodeLabel(text) ? text : string(); // the setting's validator holds it; a name never carries less
}

namespace {

//! spec 097: the operator's explicit opt-out - the pull surfaces answer without a token
bool ObserveOpen(DatabaseInstance &db) {
	Value open;
	return DBConfig::GetConfig(db).TryGetCurrentSetting("acl_observe_unauthenticated", open) && !open.IsNull() &&
	       open.GetValue<bool>();
}

} // namespace

ObserveVerdict ObserveAuthorize(DatabaseInstance &db, PolicyStore &store, const string &authorization, const char *door,
                                const char *surface) {
	auto detail = string("observe_") + surface;
	auto refuse = [&](ObserveVerdict verdict, const string &code, const string &reason, const Principal *who) {
		try {
			store.AuditDoor(door, detail, false, code, reason, string(), who);
		} catch (...) { // NOLINT: the refusal stands whatever the audit does
		}
		return verdict;
	};
	// the decision cannot be made - the node's policy or keys - is 503, never the caller's 401
	auto unavailable = [&](const string &code, const string &reason, const Principal *who) {
		return refuse(ObserveVerdict::UNAVAILABLE, code, reason, who);
	};
	try {
		if (!NodeLoadServed(db)) {
			return ObserveVerdict::OFF;
		}
		if (ObserveOpen(db)) {
			store.AuditDoor(door, detail, true, "", "");
			return ObserveVerdict::ALLOWED;
		}
		// `Bearer <token>`, the scheme case-insensitive (RFC 6750); anything else is no token
		string token;
		auto trimmed = authorization;
		StringUtil::Trim(trimmed);
		if (trimmed.size() > 7 && StringUtil::CIEquals(trimmed.substr(0, 7), "bearer ")) {
			token = trimmed.substr(7);
			StringUtil::Trim(token);
		}
		if (token.empty()) {
			return refuse(ObserveVerdict::UNAUTHENTICATED, "principal", "acl: the load report needs a bearer token",
			              nullptr);
		}
		TakeDenyReason(); // a note nobody audited must not name this refusal
		try {
			// the identity model first, as SessionOpen reads it: a source that fails here is the node's
			store.Identity();
		} catch (std::exception &ex) {
			TakeDenyReason();
			return unavailable("source_error", ErrorData(ex).RawMessage(), nullptr);
		}
		Principal principal;
		try {
			if (!store.VerifyPrincipal(true, token, principal)) {
				return refuse(ObserveVerdict::UNAUTHENTICATED, "principal", "acl: the bearer token did not verify",
				              nullptr);
			}
		} catch (std::exception &ex) {
			// the keys' source failing, or a policy the node cannot apply (a refused key location, an
			// ambiguous client), is not the caller's fault: 503, and the audit says which
			auto message = ErrorData(ex).RawMessage();
			auto code = TokenRefusalCode(message);
			if (code == "source_error" || code == "policy_error") {
				return unavailable(code, message, nullptr);
			}
			return refuse(ObserveVerdict::UNAUTHENTICATED, code, message, nullptr);
		}
		PolicyStore::AdminRights rights;
		try {
			// cached per principal until the next policy version - a poll costs one signature check
			rights = store.AdminRightsOf(principal);
		} catch (std::exception &ex) {
			TakeDenyReason(); // EnsureFresh's note: this thread serves the next request too
			return unavailable("source_error", ErrorData(ex).RawMessage(), &principal);
		}
		if (!rights.observe) {
			return refuse(ObserveVerdict::FORBIDDEN, "capability",
			              "acl: reading the load report needs the observe scope (GRANT ADMIN observe)", &principal);
		}
		store.AuditDoor(door, detail, true, "", "", string(), &principal);
		return ObserveVerdict::ALLOWED;
	} catch (std::exception &ex) {
		TakeDenyReason();
		return unavailable("source_error", ErrorData(ex).RawMessage(), nullptr);
	} catch (...) { // NOLINT: never into the HTTP or gRPC handler
		return ObserveVerdict::UNAVAILABLE;
	}
}

string NodeLoadJson(DatabaseInstance &db, PolicyStore &store, const string &besides) {
	auto draining = store.Draining();
	// every count at one look, the calling call's own session left out of each
	auto tally = store.SessionTallyBesides(besides);
	auto live = tally.live;
	auto max_sessions = SettingOf(db, "acl_max_sessions", 1000);
	// spec 096: the node's resource group and the profile version it targets / has applied. Read from
	// the policy, so guarded: the report answers callers that are not authenticated, and a source that
	// does not answer reads as "unknown", never as its own text
	auto group = store.NodeGroup();
	bool group_known = group.empty();
	bool group_default = false;
	auto label = NodeLabel(db); // spec 134: the name the node's sessions carry, for a front to match
	string target = "null";
	auto now = std::chrono::steady_clock::now();
	uint64_t writes = store.CatalogLocalWrites();
	bool cached = false;
	{
		lock_guard<mutex> guard(store.lock);
		auto &policy = store.node_load_policy;
		if (policy.valid && policy.group == group && policy.writes == writes &&
		    now - policy.at < std::chrono::seconds(2)) {
			group_known = policy.group_known;
			group_default = policy.group_default;
			target = policy.target;
			cached = true;
		}
	}
	if (!cached) {
		// a catalog this build may not read (spec 094) admits nobody: neither known nor targeted
		try {
			group_known = store.node_traits.node_group_known ? store.node_traits.node_group_known() : true;
		} catch (std::exception &) {
			group_known = false;
		}
		try {
			group_default = group_known && store.NodeGroupDefault();
		} catch (std::exception &) {
		}
		try {
			if (store.node_traits.config_target) { // spec 126: an open node has no profile to target
				target = std::to_string(store.node_traits.config_target());
			}
		} catch (std::exception &) {
		}
		lock_guard<mutex> guard(store.lock);
		store.node_load_policy = {now, group, group_known, group_default, target, writes, true};
	}
	auto applied = store.cluster_applied.load();
	// spec 175: memory in its two parts - the buffer manager's working RAM against memory_limit, and what it spilled to
	// the temp directory against max_temp_directory_size (none set: no share to take). Past acl_node_admit_memory of
	// either, the node takes no new work: the front seats a new client elsewhere, running queries keep what is left
	auto &buffers = BufferManager::GetBufferManager(db);
	auto memory_used = buffers.GetUsedMemory();
	// working memory (the owner, 2026-11-19): what the node uses less the cache duckdb drops whenever it needs room -
	// a persistent table's blocks it read, the file cache of remote reads. A node that read a lot sits at its limit
	// with nothing running; only the rest is pressure (an in-memory table's blocks evict to the spill, counted there)
	idx_t cache = EvictableMemory(db);
	auto memory_working = memory_used > cache ? memory_used - cache : 0;
	// spec 189: two of the tags on their own - EXTENSION (what the doors hold for their clients, specs 187 / 188) and
	// OBJECT_CACHE (acl's caches among duckdb's own, evicted first)
	idx_t extension = 0, object_cache = 0;
	for (auto &tag : buffers.GetMemoryUsageInfo()) {
		if (tag.tag == MemoryTag::EXTENSION) {
			extension = tag.size;
		} else if (tag.tag == MemoryTag::OBJECT_CACHE) {
			object_cache = tag.size;
		}
	}
	auto memory_limit = buffers.GetMaxMemory();
	auto memory_set = store.node_memory.pool_set.load(); // spec 259: a lower limit is in force for now
	auto temp_used = buffers.GetUsedSwap();
	auto temp_max = buffers.GetMaxSwap();
	// duckdb keeps "no limit" as the largest index less one (memory_limit / max_temp_directory_size = -1, a disk it
	// could not size): no limit, so no share to take - null in the report, never a number a consumer reads as a size
	auto bounded = [](idx_t limit) {
		return limit > 0 && limit < NumericLimits<idx_t>::Maximum() - 1;
	};
	bool memory_limited = bounded(memory_limit);
	bool temp_limited = temp_max.IsValid() && bounded(temp_max.GetIndex());
	auto admit_memory = DoubleSettingOf(db, "acl_node_admit_memory", 0.95);
	auto past = [&](idx_t used, idx_t limit) {
		return admit_memory > 0 && limit > 0 && double(used) >= admit_memory * double(limit);
	};
	// spec 236: and the container's - what is allocated past the pool (a door's messages, a catalog's entries) counts
	// for the kernel, which ends the node at the container's limit whatever duckdb's own numbers say
	auto container = ReadContainerMemory();
	auto container_reserve = container.Reserve(DoubleSettingOf(db, "acl_node_memory_reserve", 0.15));
	auto cpu_wait = ReadContainerCpuWait(); // spec 258
	bool memory_critical = (memory_limited && past(memory_working, memory_limit)) ||
	                       (admit_memory > 0 && container.Past(cache, container_reserve)) ||
	                       (temp_limited && past(temp_used, temp_max.GetIndex()));
	// spec 175: since when the node has had no live session (null while it has one) - what an autoscaler stops by
	string idle_since = "null";
	if (live == 0) {
		idle_since = std::to_string(MaxValue<int64_t>(store.sessions_quiet_since.load(), tally.last_used));
	}
	bool session_room = !draining && group_known && (max_sessions == 0 || live < max_sessions) && !memory_critical;

	string by_door;
	for (auto &door : tally.by_door) {
		by_door += (by_door.empty() ? "" : ",") + JsonQuote(door.first) + ":" + std::to_string(door.second);
	}
	// spec 085: sessions per resource group that caps them - what an orchestrator routes a tenant by
	string groups;
	for (auto &group : tally.by_group) {
		groups += (groups.empty() ? "" : ",") + JsonQuote(group.first) +
		          ":{\"live\":" + std::to_string(group.second.first) +
		          ",\"max\":" + std::to_string(group.second.second) + "}";
	}

	string quack = "null";
	bool quack_room = false;
	string streams = "null";
	bool stream_room = !memory_critical;
#ifdef ACL_QUACK_EMBED_ENABLED
	{
		auto per_client = SettingOf(db, "acl_quack_client_depth", ACL_QUACK_CLIENT_DEPTH_DEFAULT);
		auto slots = SettingOf(db, "acl_quack_server_max_connections", 1024);
		auto seats = per_client == 0 ? slots : MaxValue<idx_t>(1, slots / per_client);
		string doors;
		for (auto &door : AclQuackDoorLoads(db)) {
			auto left = door.seated >= seats ? 0 : seats - door.seated;
			quack_room = quack_room || left > 0;
			doors += string(doors.empty() ? "" : ",") + "{\"uri\":" + JsonQuote(door.uri) +
			         ",\"seated\":" + std::to_string(door.seated) + ",\"seats_left\":" + std::to_string(left) + "}";
		}
		quack = "{\"slots\":" + std::to_string(slots) + ",\"per_client\":" + std::to_string(per_client) +
		        ",\"seats\":" + std::to_string(seats) + ",\"doors\":[" + doors + "]}";
		// spec 080 / 187: the streams in duckdb's pool - what they hold, the line before a stream starts, and the
		// batches that waited for room or got in only as their stream's head
		auto budget = AclNodeStreamBudget(db);
		auto admit = AclQuackStreamAdmitBytes(db);
		auto line = store.stream_budget.Now();
		auto memory = store.memory_line.Now(MemoryRoomNow(db)); // specs 247, 248: what both doors' statements count for
		auto pool = store.stream_pool->Now();
		stream_room = stream_room && line.queued == 0 && memory.queued == 0 &&
		              (line.producing == 0 || (line.producing + 1) * admit <= budget);
		streams = "{\"budget_bytes\":" + std::to_string(budget) + ",\"admit_bytes\":" + std::to_string(admit) +
		          ",\"held_bytes\":" + std::to_string(pool.held) + ",\"producing\":" + std::to_string(line.producing) +
		          ",\"promised_bytes\":" + std::to_string(memory.read_bytes + memory.compute_bytes) +
		          ",\"reading\":" + std::to_string(memory.reading) +
		          ",\"demand_percent\":" + std::to_string(memory.demand_percent) +
		          ",\"queued\":" + std::to_string(line.queued + memory.queued) +
		          ",\"refused\":" + std::to_string(line.refused + memory.refused) +
		          ",\"parked\":" + std::to_string(pool.parked) + ",\"forced\":" + std::to_string(pool.forced) + "}";
	}
#endif
	auto door_certificates = store.DoorCertificates();
	string tds = "null";
#ifdef ACL_TSQL_ENABLED
	{
		// spec 250: a door seats who it likes up to its own cap; its statements wait in the line of `streams`
		string doors;
		for (auto &door : TdsLoadOf(store).doors) {
			doors += string(doors.empty() ? "" : ",") + "{\"uri\":" + JsonQuote(door.address) +
			         ",\"connections\":" + std::to_string(door.connections) +
			         ",\"running\":" + std::to_string(door.running) +
			         ",\"held_bytes\":" + std::to_string(door.bytes_held) + "}";
			if (!door.followed) {
				DoorCertificateStatus certificate;
				certificate.door = "tds";
				certificate.watched = door.from_secret;
				certificate.not_after = door.not_after;
				certificate.refreshed_at = door.taken_at;
				certificate.error = door.certificate_error;
				door_certificates.push_back(std::move(certificate));
			}
		}
		tds = "{\"doors\":[" + doors + "]}";
	}
#endif
	// spec 140: the served doors' certificates - when each expires, when its pair was taken, and the class
	// of a renewal it refused (a door that re-reads its files says watched)
	string certificates;
	for (auto &certificate : door_certificates) {
		certificates +=
		    string(certificates.empty() ? "" : ",") + "{\"door\":" + JsonQuote(certificate.door) +
		    ",\"watched\":" + (certificate.watched ? "true" : "false") +
		    ",\"not_after\":" + (certificate.not_after.empty() ? string("null") : JsonQuote(certificate.not_after)) +
		    ",\"refreshed_at\":" + std::to_string(certificate.refreshed_at) +
		    ",\"error\":" + (certificate.error.empty() ? string("null") : JsonQuote(certificate.error)) + "}";
	}
	return "{\"draining\":" + string(draining ? "true" : "false") +
	       ",\"observe\":" + (ObserveOpen(db) ? "\"open\"" : "\"token\"") +
	       ",\"group\":" + (group.empty() ? string("null") : JsonQuote(group)) +
	       ",\"group_known\":" + (group_known ? "true" : "false") +
	       ",\"group_default\":" + (group_default ? "true" : "false") +
	       ",\"label\":" + (label.empty() ? string("null") : JsonQuote(label)) + ",\"config\":{\"target\":" + target +
	       ",\"applied\":" + (applied < 0 ? string("null") : std::to_string(applied)) + "}" +
	       ",\"sessions\":{\"live\":" + std::to_string(live) + ",\"max\":" + std::to_string(max_sessions) +
	       ",\"idle_since\":" + idle_since + ",\"by_door\":{" + by_door + "},\"by_group\":{" + groups + "}}" +
	       ",\"memory\":{\"used\":" + std::to_string(memory_used) + ",\"working\":" + std::to_string(memory_working) +
	       ",\"limit\":" + (memory_limited ? std::to_string(memory_limit) : string("null")) +
	       ",\"container_used\":" + (container.limit > 0 ? std::to_string(container.used) : string("null")) +
	       ",\"container_limit\":" + (container.limit > 0 ? std::to_string(container.limit) : string("null")) +
	       ",\"container_reserve\":" + (container.limit > 0 ? std::to_string(container_reserve) : string("null")) +
	       ",\"extension\":" + std::to_string(extension) + ",\"object_cache\":" + std::to_string(object_cache) +
	       ",\"temp_used\":" + std::to_string(temp_used) +
	       ",\"temp_limit\":" + (temp_limited ? std::to_string(temp_max.GetIndex()) : string("null")) +
	       ",\"limit_set\":" + (memory_set > 0 ? std::to_string(memory_set) : string("null")) +
	       ",\"stuck\":" + (store.node_memory.stuck ? "true" : "false") +
	       ",\"critical\":" + (memory_critical ? "true" : "false") + "},\"cpu\":{\"wait_percent\":" +
	       (cpu_wait.IsValid() ? std::to_string(cpu_wait.GetIndex()) : string("null")) + "},\"quack\":" + quack +
	       ",\"tds\":" + tds + ",\"streams\":" + streams + ",\"certificates\":[" + certificates + "]" +
	       ",\"admit\":{\"new_session\":" + (session_room ? "true" : "false") +
	       ",\"new_quack_client\":" + (session_room && quack_room ? "true" : "false") +
	       ",\"new_stream\":" + (stream_room ? "true" : "false") + "}}";
}

ContainerMemory ReadContainerMemory(const string &root) {
	ContainerMemory out;
	// a line's first number, 0 for none ("max": no limit)
	auto number = [](const string &path) -> idx_t {
		std::ifstream file(path);
		idx_t value = 0;
		return file >> value ? value : 0;
	};
	auto stat = [](const string &path, const string &name) -> idx_t {
		std::ifstream file(path);
		string key;
		idx_t value = 0;
		while (file >> key >> value) {
			if (key == name) {
				return value;
			}
		}
		return 0;
	};
	out.limit = number(root + "/memory.max");
	if (out.limit > 0) {
		out.used = stat(root + "/memory.stat", "anon");
	} else {
		out.limit = number(root + "/memory/memory.limit_in_bytes");
		out.used = out.limit > 0 ? stat(root + "/memory/memory.stat", "total_rss") : 0;
	}
	// v1 says "no limit" as the largest page-aligned number
	if (out.limit >= idx_t(1) << 60) {
		return ContainerMemory();
	}
	return out;
}

optional_idx ReadContainerCpuWait(const string &root) {
	// some avg10=0.00 avg60=12.34 avg300=1.00 total=123 - a kernel without pressure accounting has no file, or refuses
	// the read
	std::ifstream file(root + "/cpu.pressure");
	string kind, field;
	const string wanted = "avg60=";
	if (!(file >> kind) || kind != "some") {
		return optional_idx();
	}
	while (file >> field && field != "full") {
		double percent;
		if (StringUtil::StartsWith(field, wanted) &&
		    TryCast::Operation<string_t, double>(string_t(field.substr(wanted.size())), percent) && percent >= 0 &&
		    percent <= 100) {
			return optional_idx(LossyNumericCast<idx_t>(percent + 0.5));
		}
	}
	return optional_idx();
}

void RegisterAclNodeLoad(ExtensionLoader &loader, shared_ptr<PolicyStore> store) {
	ScalarFunction function(Identifier("acl_node_load"), {}, LogicalType::VARCHAR, AclNodeLoadFunc);
	MarkAclScalar(function, store);
	loader.RegisterFunction(function);
}

} // namespace acl
} // namespace duckdb
