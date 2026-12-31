#ifndef ACL_EMBEDDED // spec 127: an extension that builds acl in is the one main
#define DUCKDB_EXTENSION_MAIN
#endif

#include "acl_extension.hpp"
#include "acl_lineage.hpp"
#ifdef ACL_QUACK_EMBED_ENABLED
#include "acl_quack_embed.hpp"
#endif
#include "acl_oidc_secret.hpp"

#include "acl_flight_door.hpp"

#include "duckdb/common/string_util.hpp"
#include "duckdb/main/settings.hpp"

#include "acl_admin_functions.hpp"
#include "acl_statement_depth.hpp"
#include "acl_users.hpp"
#include "acl_audit_pipeline.hpp"
#include "acl_introspection.hpp"
#include "acl_maintenance.hpp"
#include "acl_types.hpp"
#include "acl_parser_override.hpp"
#include "acl_policy.hpp"
#include "acl_policy_catalog.hpp"
#include "acl_stream_place.hpp"
#include "acl_policy_load.hpp"
#include "acl_profile.hpp"
#include "acl_node_label.hpp"
#include "acl_node_load.hpp"
#include "acl_wait_term.hpp"
#include "acl_user_call.hpp"
#include "acl_platform.hpp"
#include "duckdb/common/helper.hpp"

#include <chrono>
#include <mutex>
#include "duckdb/main/config.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

// Role/token-scoped access control by rewriting the query AST before bind (see
// specs/001-parser-override-ast-rewrite/spec.md; since spec 200 our grammar on duckdb's parser, no override).
//
// A trusted gateway prepends `ACL ROLE "<role>"` / `ACL TOKEN '<token>'` / `ACL ADMIN` to a statement, or a door
// binds its connection to the principal. Every connection parses with our grammar (acl_grammar.cpp): the prefixed
// statement is decided where duckdb reads it (acl_parser_override.cpp) - the principal verified offline, the AST
// rewritten in place (acl_rewriter.cpp). The resolver (acl_policy.cpp) picks one of two replacement forms per relation:
//   * RENAME - swap a virtual name for its physical target in place (full path a.b.c -> pdb.psch.pobj);
//     it stays a real table, so it is writable (INSERT/UPDATE/DELETE flow through). Used when the whole
//     physical object is exposed as-is;
//   * SUBQUERY - wrap a SELECT: allowed columns (masks / computed columns), an RLS predicate whose claim
//     values are baked in as constants, or a view's/vfunc's full defining SQL. Read-only by construction
//     (you cannot write through a subquery), so masked/RLS/view relations reject DML;
//   * a virtual table function -> either a RENAME-alias of a physical/system table function (retarget
//     the call in place, keep args) or a SUBQUERY-macro whose template substitutes the call arguments
//     via acl_arg(n) markers (claims/RLS via acl_claim), read-only;
//   * a virtual scalar function -> a RENAME-alias of a physical/system scalar, or an expression macro
//     whose template substitutes the call arguments via acl_arg(n) (claims via acl_claim);
//   * every other function (scalar or table) -> routed through one resolver seam, which decides
//     allow/deny; the stub denies only source readers and rights-bypass functions (ST_Read/read_csv/
//     postgres_query/query/getvariable/...) and passes the rest (pure transforms like ST_AsGeoJSON),
//     refused at parse time before any bind - production plugs the role-aware ACL callback in here;
//   * an unknown name -> hard denial (never left for the binder to resolve against the real catalog);
//   * a DML target -> capability check + resolve-in-place to the physical name; reads additionally
//     require the 'select' capability (spec 003).
// Service statements (CALL/PRAGMA/DDL) never reach the DML/SELECT rewrite and are denied by the
// statement gate, so pragma-form passthroughs (e.g. postgres_execute as a pragma) are refused too.
// The rewritten statements flow through the normal bind->optimize->execute path, so DML/DDL/CTAS work
// as ordinary top-level statements. The admin functions (acl_admin_functions.cpp) are in-process stubs;
// in production they are the read-only policy loaders described by the contract (offline token verify +
// bounded LRU policy cache).

#ifdef ACL_TSQL_ENABLED
#include "acl_tds_door.hpp"
#endif

namespace duckdb {
namespace {

//! spec 246: one allocator in the process. A loadable extension carries its own copy of duckdb's default allocator - on
//! Linux a second jemalloc, whose freed pages duckdb neither counts nor returns. duckdb hands out its own for this
//! (`default_allocator`, the process's, not an instance's), and whatever the extension's code takes by default -
//! vectors, chunks, the doors' answers - comes from it from here on
void OneAllocator(DBConfig &config) {
	static std::once_flag once;
	std::call_once(once, [&config] {
		auto &own = Allocator::DefaultAllocatorReference();
		if (!config.default_allocator || config.default_allocator.get() == own.get()) {
			return; // linked into duckdb: it is the same one
		}
		static shared_ptr<Allocator> before = own; // what was allocated until now is freed through it
		own = config.default_allocator;
	});
}

shared_ptr<acl::PolicyStore> LoadInternal(ExtensionLoader &loader) {
	auto &db = loader.GetDatabaseInstance();
#ifdef ACL_TSQL_ENABLED
	acl::RefuseBesideTsql(db); // before anything is registered
#endif
	auto &config = DBConfig::GetConfig(db);
	OneAllocator(config);

	// bounded staleness of the catalog-backed policy (spec 006): the policy_version is re-read at
	// most once per this many milliseconds; 0 = check on every batch
	// all three are read through DatabaseInstance (the parser override has no client context), so they
	// are registered GLOBAL: a session-scoped SET would report success and change nothing
	config.AddExtensionOption("acl_version_check_interval",
	                          "acl: milliseconds between policy_version checks of the policy catalog (with "
	                          "acl_policy_notices: the least time between two applies of what the platform told)",
	                          LogicalType::BIGINT, Value::BIGINT(1000), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_policy_max_staleness",
	                          "acl: seconds this node serves on the rights it holds while the policy catalog does not "
	                          "answer, from its last answer; past them every statement of a principal is refused "
	                          "(0 = at once)",
	                          LogicalType::BIGINT, Value::BIGINT(60), nullptr, SetScope::GLOBAL);
	// spec 213 D: the platform tells this node of every policy write (PolicyStore::PolicyNotice) - no poll: the store
	// is read only for a notice past the adopted version (or this node's own write), at most once per interval, so the
	// versions told meanwhile apply together
	// spec 213: how many versions behind its own a policy writer keeps in policy_changes (0 = the writer never prunes:
	// the platform calls acl_prune_policy_changes - when it is ready, or on a schedule)
	// spec 222: a client traces its own statements - how long a trace may run, how long its records stay after it, and
	// what the node keeps
	config.AddExtensionOption("acl_trace_max_minutes", "acl: the longest a session's trace runs, in minutes (spec 222)",
	                          LogicalType::BIGINT, Value::BIGINT(acl::TRACE_MAX_MINUTES), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_trace_keep_minutes",
	                          "acl: how long a traced statement's record stays after its trace ends, in minutes "
	                          "(spec 222)",
	                          LogicalType::BIGINT, Value::BIGINT(acl::TRACE_KEEP_MINUTES), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_trace_max_records",
	                          "acl: a traced session's records kept, its oldest dropped past it (spec 222)",
	                          LogicalType::BIGINT, Value::BIGINT(acl::TRACE_MAX_RECORDS), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_trace_max_bytes",
	                          "acl: the bytes the node's traced records hold, the oldest dropped past it (spec 222)",
	                          LogicalType::BIGINT, Value::BIGINT(acl::TRACE_MAX_BYTES), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_policy_changes_kept",
	                          "acl: versions of policy_changes a policy write keeps behind its own (0 = pruned only by "
	                          "acl_prune_policy_changes) (spec 213)",
	                          LogicalType::BIGINT, Value::BIGINT(1024), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption(
	    "acl_max_template_nodes",
	    "acl: how many nodes of call arguments the templates of one statement's virtual functions "
	    "are given, each use counted (spec 267)",
	    LogicalType::BIGINT, Value::BIGINT(acl::MAX_TEMPLATE_NODES), nullptr, SetScope::GLOBAL);
	// spec 219: a test's stand-in for another node's commit - each policy-store write's first N tries to take its
	// version row fail as a conflict (0: none)
	config.AddExtensionOption("acl_debug_policy_write_conflicts",
	                          "acl: test only - a policy-store write's first N tries of its version row fail as a "
	                          "conflict (spec 219)",
	                          LogicalType::BIGINT, Value::BIGINT(0), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_policy_notices",
	                          "acl: the platform tells this node of policy writes - read the policy catalog only "
	                          "when told, at most once per acl_version_check_interval (spec 213)",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false), nullptr, SetScope::GLOBAL);
	// spec 249: a series of writes (dbt's tables, a tool's statements) is adopted once, not once a write
	config.AddExtensionOption("acl_policy_settle",
	                          "acl: with acl_policy_notices, milliseconds without another policy write before the node "
	                          "applies what it was told - never later than acl_version_check_interval after the first "
	                          "(0 = at once) (spec 249)",
	                          LogicalType::BIGINT, Value::BIGINT(acl::acl_detail::POLICY_SETTLE_MS), nullptr,
	                          SetScope::GLOBAL);
	// spec 249: the policy's cache holds its entries itself - the pool, short of blocks, would empty it
	config.AddExtensionOption(
	    "acl_policy_cache_limit",
	    "acl: the most the policy cache (rights, names, listings) holds - a size like '256MB', or a percentage of "
	    "memory_limit; over it the least recently read entries go (0 = held by duckdb's object cache, which a pool "
	    "short of memory empties) (spec 249)",
	    LogicalType::VARCHAR, Value(acl::POLICY_CACHE_LIMIT_DEFAULT),
	    [](ClientContext &context, SetScope, Value &value) {
		    if (value.IsNull()) {
			    throw InvalidInputException("acl_policy_cache_limit is a size like '256MB' or a percentage like '2%%'");
		    }
		    acl::SetPolicyCacheLimit(*context.db, value.ToString());
	    },
	    SetScope::GLOBAL);
	config.AddExtensionOption("acl_policy_memory_wait",
	                          "acl: milliseconds a read of the policy that found no memory is tried again before the "
	                          "statement is refused (0 = refused at once) (spec 249)",
	                          LogicalType::BIGINT, Value::BIGINT(acl::acl_detail::POLICY_MEMORY_WAIT_MS), nullptr,
	                          SetScope::GLOBAL);
	// spec 263: a write that lost its version row to another node's commit
	config.AddExtensionOption(
	    "acl_policy_write_wait",
	    "acl: milliseconds a policy write that met another node's commit is tried again before it "
	    "is refused (0 = refused at once) (spec 263)",
	    LogicalType::BIGINT, Value::BIGINT(acl::acl_detail::POLICY_WRITE_WAIT_MS), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_listing_connections",
	                          "acl: how many connections with a prepared metadata listing are kept between statements, "
	                          "2 to 6 MiB each (0 = every listing is planned by its statement) (spec 249)",
	                          LogicalType::BIGINT, Value::BIGINT(acl::acl_detail::LISTING_CONNECTIONS), nullptr,
	                          SetScope::GLOBAL);
	config.AddExtensionOption("acl_allow_anonymous_admin",
	                          "acl: allow a bare `ACL ADMIN` (no principal) once a policy source is "
	                          "enabled - the gateway's own escape hatch (spec 009)",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_jwt_clock_skew", "acl: allowed clock skew in seconds for JWT exp/nbf checks",
	                          LogicalType::BIGINT, Value::BIGINT(60), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_user_ticket_lifetime",
	                          "acl: seconds a native user's ticket lives after a sign-in (spec 192)",
	                          LogicalType::BIGINT, Value::BIGINT(43200), nullptr, SetScope::GLOBAL);
	// the audit (spec 069): the instance's level, the pipeline's bounds, the base file sink, the node's
	// name on every event, the Prometheus rendering on the embedded listener - all read through the
	// instance by the audit thread and the emitting seams, so GLOBAL
	config.AddExtensionOption(
	    "acl_audit_level",
	    "acl: what is recorded - off, denied (refusals only), decisions (every "
	    "statement/admin/ingest decision), all (plus the session and door lifecycle)",
	    LogicalType::VARCHAR, Value("decisions"),
	    [](ClientContext &, SetScope, Value &value) {
		    // refused at SET time: a level nobody meant must not quietly become `decisions`
		    acl::AuditLevel parsed;
		    if (value.IsNull() || !acl::ParseAuditLevel(value.ToString(), parsed)) {
			    throw InvalidInputException("acl_audit_level: unknown level \"%s\" (off, denied, decisions, all)",
			                                value.IsNull() ? "NULL" : value.ToString());
		    }
	    },
	    SetScope::GLOBAL);
	// spec 074: whether the node profiles what it executes - off (nothing), sampled (statements the
	// caller's trace context marks as sampled), all; read before each decided statement, by the
	// door that runs it or by the connection's own state on the gateway path
	config.AddExtensionOption(
	    "acl_profile_level",
	    "acl: what is profiled (spec 074) - off, sampled (statements whose traceparent is sampled), all",
	    LogicalType::VARCHAR, Value("off"),
	    [](ClientContext &, SetScope, Value &value) {
		    acl::ProfileLevel parsed;
		    if (value.IsNull() || !acl::ParseProfileLevel(value.ToString(), parsed)) {
			    throw InvalidInputException("acl_profile_level: unknown level \"%s\" (off, sampled, all)",
			                                value.IsNull() ? "NULL" : value.ToString());
		    }
	    },
	    SetScope::GLOBAL);
	acl::AddLineageOptions(config); // spec 107: the lineage facts' settings (and the client's context)
	config.AddExtensionOption("acl_audit_buffer",
	                          "acl: how many of the newest audit events acl_audit_events() holds (0 = none)",
	                          LogicalType::BIGINT, Value::BIGINT(10000), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_audit_queue",
	                          "acl: events waiting for the audit thread before new ones are dropped and counted",
	                          LogicalType::BIGINT, Value::BIGINT(10000), nullptr, SetScope::GLOBAL);
	// spec 190: beside each count, a bound in bytes - what the queue and the ring keep is counted in the buffer pool
	config.AddExtensionOption("acl_audit_buffer_bytes",
	                          "acl: bytes the audit ring may hold, counted in the buffer pool; the oldest events go "
	                          "past it (0 = the count alone)",
	                          LogicalType::BIGINT, Value::BIGINT(64 * 1024 * 1024), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_audit_queue_bytes",
	                          "acl: bytes of events waiting for the audit thread, counted in the buffer pool; past "
	                          "it new events are dropped and counted (0 = the count alone)",
	                          LogicalType::BIGINT, Value::BIGINT(64 * 1024 * 1024), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_audit_sink",
	                          "acl: a path or URI the audit appends one JSON line per event to ('' = none); read "
	                          "through duckdb's filesystem, so an object store rides httpfs",
	                          LogicalType::VARCHAR, Value(""), nullptr, SetScope::GLOBAL);
	// spec 070: the Flight door streams. What a statement may hand out (0 = unlimited), and how long
	// an open result stream may sit unpulled before the session's next statement supersedes it.
	config.AddExtensionOption("acl_max_result_rows",
	                          "acl: rows a statement may hand out through the Flight door (0 = unlimited); "
	                          "exactly that many go out, then the stream ends in a refusal",
	                          LogicalType::BIGINT, Value::BIGINT(0), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_flight_stream_idle",
	                          "acl: seconds an open result may sit unread before a Flight session's "
	                          "next statement, or one that waits for its memory, ends it and runs (0 = never: the "
	                          "statement waits for the stream)",
	                          LogicalType::BIGINT, Value::BIGINT(30), nullptr, SetScope::GLOBAL);
	// spec 247: what a read asks in the line for memory, and the reads' part of the pool
	config.AddExtensionOption(
	    "acl_read_buffers_per_thread",
	    "acl: memory a read asks for each thread its scan keeps busy, before it starts ('100MB'; "
	    "0 = reads ask nothing). A role's or a group's session script may set its own",
	    LogicalType::VARCHAR, Value(acl::READ_BUFFERS_PER_THREAD_DEFAULT),
	    [](ClientContext &, SetScope, Value &value) {
		    if (value.IsNull()) {
			    throw InvalidInputException("acl_read_buffers_per_thread is a size like '100MB' "
			                                "(0 = reads ask nothing)");
		    }
		    acl::ParseReadBuffers(value.ToString());
	    },
	    SetScope::SESSION);
	config.AddExtensionOption(
	    "acl_operator_memory_limit",
	    "acl: the operator_memory_limit a door's session gets as it opens, unless a session script set one: empty = "
	    "none, 'auto' = memory_limit divided by the node's threads, or a size. A role's or a group's session script "
	    "may set its own",
	    LogicalType::VARCHAR, Value(""),
	    [](ClientContext &, SetScope, Value &value) {
		    if (value.IsNull()) {
			    throw InvalidInputException("acl_operator_memory_limit is 'auto', a size like '1GB' or empty (none)");
		    }
		    acl::OperatorLimitOf(value.ToString(), 1, 1);
	    },
	    SetScope::SESSION);
	auto percent = [](ClientContext &, SetScope, Value &value) {
		if (value.IsNull() || value.GetValue<idx_t>() > 100) {
			throw InvalidInputException("acl: a percentage, 0 to 100");
		}
	};
	config.AddExtensionOption("acl_read_free_percent",
	                          "acl: the threads of a read that starts beside others take at most this percentage of "
	                          "what is left for reads; one it always has. A "
	                          "role's or a group's session script may set its own",
	                          LogicalType::UBIGINT, Value::UBIGINT(acl::READ_FREE_PERCENT_DEFAULT), percent,
	                          SetScope::SESSION);
	config.AddExtensionOption("acl_read_max_percent",
	                          "acl: a read starts while the running reads, it included, ask at most this percentage of "
	                          "memory_limit. A role's or a group's session script may set its own",
	                          LogicalType::UBIGINT, Value::UBIGINT(acl::READ_MAX_PERCENT_DEFAULT), percent,
	                          SetScope::SESSION);
	config.AddExtensionOption(
	    "acl_read_warmup",
	    "acl: seconds after its start a read counts for all it asked; then the running reads count for what is at work "
	    "in the pool, at most what they asked. A role's or a group's session script may set its own",
	    LogicalType::UBIGINT, Value::UBIGINT(acl::READ_WARMUP_SECONDS_DEFAULT),
	    [](ClientContext &, SetScope, Value &value) {
		    if (value.IsNull() || value.GetValue<idx_t>() > acl::READ_WARMUP_SECONDS_MAX) {
			    throw InvalidInputException("acl_read_warmup is a number of seconds, 0 to %llu",
			                                acl::READ_WARMUP_SECONDS_MAX);
		    }
	    },
	    SetScope::SESSION);
	// spec 238: a prepared statement runs as it was decided; past this it is decided again
	config.AddExtensionOption(
	    "acl_flight_prepared_lifetime",
	    "acl: seconds a Flight prepared statement runs as it was decided; past them its next "
	    "execution prepares it again, under the policy of then (0 = as long as its session lives)",
	    LogicalType::BIGINT, Value::BIGINT(0), nullptr, SetScope::GLOBAL);
	// spec 174: a Flight ingest whose client stops sending holds its session's lock and its transaction; past this
	// the load rolls back and the session is free (the client's read ends when it next acts)
	config.AddExtensionOption("acl_flight_ingest_idle",
	                          "acl: seconds a Flight bulk ingest may wait for its next batch before the load rolls "
	                          "back and the session is free (0 = no limit: it waits for the client)",
	                          LogicalType::BIGINT, Value::BIGINT(300), nullptr, SetScope::GLOBAL);
	// spec 188: Arrow lifts gRPC's bound on a received message; a client's batch is held whole while it is read, so
	// the door bounds it again (read when a door is served)
	config.AddExtensionOption(
	    "acl_flight_max_message_bytes",
	    "acl: the largest message a Flight door receives, in bytes - a bigger batch is refused by gRPC (0 = no "
	    "limit; read when the door is served)",
	    LogicalType::BIGINT, Value::BIGINT(64LL * 1024 * 1024),
	    [](ClientContext &, SetScope, Value &value) {
		    auto bytes = value.IsNull() ? -1 : value.GetValue<int64_t>();
		    if (bytes < 0 || bytes > NumericLimits<int32_t>::Maximum()) {
			    throw InvalidInputException("acl_flight_max_message_bytes is between 0 (no limit) and 2147483647");
		    }
	    },
	    SetScope::GLOBAL);
	// spec 256: how much a worker puts into one Arrow batch of a streamed read
	config.AddExtensionOption(
	    "acl_flight_batch_bytes",
	    "acl: bytes of rows in one batch of a read the Flight door streams - more: fewer messages and a faster big "
	    "read, but each worker holds that much and a slow query's first rows come later. A role's or a group's "
	    "session script may set its own",
	    LogicalType::BIGINT, Value::BIGINT(acl::FLIGHT_BATCH_BYTES_DEFAULT),
	    [](ClientContext &, SetScope, Value &value) {
		    if (value.IsNull() || value.GetValue<int64_t>() < 1) {
			    throw InvalidInputException("acl_flight_batch_bytes is one byte at least");
		    }
	    },
	    SetScope::SESSION);
	// spec 175: the critical memory level - past this share of memory_limit or of max_temp_directory_size the load
	// report admits no new session or stream (the front seats a new client on another node)
	config.AddExtensionOption(
	    "acl_node_admit_memory",
	    "acl: the share (0-1) of memory_limit or of max_temp_directory_size past which the load "
	    "report admits no new session or stream (0 = never)",
	    LogicalType::DOUBLE, Value::DOUBLE(0.95),
	    [](ClientContext &, SetScope, Value &value) {
		    auto share = value.IsNull() ? -1.0 : value.GetValue<double>();
		    if (!(share >= 0 && share <= 1)) { // NaN fails both
			    throw InvalidInputException("acl_node_admit_memory is a share between 0 and 1 (0 = never)");
		    }
	    },
	    SetScope::GLOBAL);
	// spec 236: what a node keeps free of its container's memory - the kernel ends the node at the limit, with no
	// warning and every session on it, and a statement's allocations outside duckdb's pool come in steps
	config.AddExtensionOption(
	    "acl_node_memory_reserve",
	    "acl: the share (0-0.9) of the container's memory limit kept free: past the rest the load report admits no new "
	    "session or stream",
	    LogicalType::DOUBLE, Value::DOUBLE(0.15),
	    [](ClientContext &, SetScope, Value &value) {
		    auto share = value.IsNull() ? -1.0 : value.GetValue<double>();
		    if (!(share >= 0 && share <= 0.9)) { // NaN fails both
			    throw InvalidInputException("acl_node_memory_reserve is a share between 0 and 0.9");
		    }
	    },
	    SetScope::GLOBAL);
	// spec 140: a door served from local files re-reads its certificate and key - the csi-driver renews
	// them in place - and the renewed pair serves the new connections
	config.AddExtensionOption(
	    "acl_door_certificate_refresh",
	    "acl: seconds between a door's re-reads of its certificate and key when it was served from local files; "
	    "a renewed pair that checks serves the new connections (0 = read once, at serve)",
	    LogicalType::BIGINT, Value::BIGINT(60),
	    [](ClientContext &, SetScope, Value &value) {
		    if (!value.IsNull() && value.GetValue<int64_t>() < 0) {
			    throw InvalidInputException("acl_door_certificate_refresh: seconds, 0 or more");
		    }
	    },
	    SetScope::GLOBAL);
	config.AddExtensionOption("acl_audit_denials_per_second",
	                          "acl: refusals RECORDED per second per source (a session, a principal, a door); "
	                          "the rest are counted only, as dropped where=rate_limit (0 = unlimited)",
	                          LogicalType::BIGINT, Value::BIGINT(100), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_node_id",
	                          "acl: the node's name on every audit event and metric ('' = <hostname>:<pid>)",
	                          LogicalType::VARCHAR, Value(""), nullptr, SetScope::GLOBAL);
	// spec 134: the node's label in its sessions' names - the acl_node cookie both doors set and the
	// prefix of the quack door's connection ids, for a front that routes by the name alone
	config.AddExtensionOption(
	    "acl_node_label",
	    "acl: the node's label in its sessions' names ('' = none): both doors set the cookie acl_node=<label> "
	    "and quack connection ids start with <label>. - a DNS label, [a-z0-9-], at most 63 (spec 134)",
	    LogicalType::VARCHAR, Value(""),
	    [](ClientContext &, SetScope scope, Value &value) {
		    if (scope != SetScope::GLOBAL) {
			    // the doors read the global: a session-scoped value would show and be ignored
			    throw InvalidInputException("acl_node_label is global - use SET GLOBAL");
		    }
		    auto text = value.IsNull() ? string() : value.ToString();
		    if (!text.empty() && !acl::ValidNodeLabel(text)) {
			    throw InvalidInputException("acl_node_label: \"%s\" is not a DNS label - 1 to 63 of a-z, 0-9 and "
			                                "'-', a letter or a digit at both ends",
			                                text);
		    }
	    },
	    SetScope::GLOBAL);
	config.AddExtensionOption("acl_metrics_endpoint",
	                          "acl: serve GET /metrics (Prometheus text) on the embedded quack listener",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false), nullptr, SetScope::GLOBAL);
	// spec 097: the load report and /metrics answer a bearer token holding `observe`; this opens them
	// to anyone who reaches the port (a standalone node scraped without credentials) - an opt-out
	config.AddExtensionOption("acl_observe_unauthenticated",
	                          "acl: serve the load report and /metrics without a token (default: only to a "
	                          "bearer token whose roles hold the observe scope)",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false), nullptr, SetScope::GLOBAL);
	// the two client-local trace settings (spec 069): session scope, and the one pair a principal may
	// SET on a session of its own (spec 068's allowlist) - a door composes them into the prefix
	config.AddExtensionOption("acl_correlation_id",
	                          "acl: the correlation id the audit events of this session's statements carry",
	                          LogicalType::VARCHAR, Value(""));
	config.AddExtensionOption("acl_traceparent",
	                          "acl: the W3C traceparent the audit events of this session's statements carry",
	                          LogicalType::VARCHAR, Value(""));
	config.AddExtensionOption("acl_jwks_refresh_interval",
	                          "acl: seconds a fetched JWKS is used before it is read again (spec 023)",
	                          LogicalType::BIGINT, Value::BIGINT(300), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption(
	    "acl_jwks_locations",
	    "acl: comma-separated prefixes a KEYS FROM location may start with; a location "
	    "outside them is refused where it is written and where it would be read; '' "
	    "admits none (spec 071)",
	    LogicalType::VARCHAR, Value("https://"),
	    [](ClientContext &, SetScope scope, Value &) {
		    if (scope != SetScope::GLOBAL) {
			    // a session-scoped value would show in current_setting() and be
			    // ignored by the judgement, which reads the global: an operator who
			    // narrowed the list would believe a location cut off that is still read
			    throw InvalidInputException("acl_jwks_locations is global - use SET GLOBAL");
		    }
	    },
	    SetScope::GLOBAL);
	for (auto &file : vector<pair<const char *, const char *>> {{"acl_kubernetes_token_file", "token"},
	                                                            {"acl_kubernetes_ca_file", "ca.crt"}}) {
		config.AddExtensionOption(
		    file.first,
		    string("acl: ") +
		        (string(file.second) == "token"
		             ? "the node's service account token, sent to a KUBERNETES issuer when its documents are read"
		             : "the cluster's CA, the only one trusted when a KUBERNETES issuer's documents are read") +
		        " (spec 225)",
		    LogicalType::VARCHAR, Value(string("/var/run/secrets/kubernetes.io/serviceaccount/") + file.second),
		    [](ClientContext &, SetScope scope, Value &) {
			    if (scope != SetScope::GLOBAL) {
				    throw InvalidInputException("acl_kubernetes_token_file and acl_kubernetes_ca_file are global - "
				                                "use SET GLOBAL");
			    }
		    },
		    SetScope::GLOBAL);
	}
	config.AddExtensionOption(
	    "acl_session_idle_timeout",
	    "acl: seconds a session may go unused before it is dead, whatever its "
	    "token's exp says; 0 disables the rule (spec 044) - refused while "
	    "acl_session_token_binding='connect', where idle is the only automatic reaper (spec 059)",
	    LogicalType::BIGINT, Value::BIGINT(900),
	    [](ClientContext &context, SetScope, Value &parameter) {
		    if (!parameter.IsNull() && parameter.GetValue<int64_t>() == 0) {
			    Value binding;
			    auto have = context.TryGetCurrentSetting("acl_session_token_binding", binding);
			    auto value = have && !binding.IsNull() ? StringUtil::Lower(binding.ToString()) : string("connect");
			    if (value == "connect") {
				    throw InvalidInputException(
				        "acl_session_idle_timeout=0 would leave no automatic session reaper under "
				        "acl_session_token_binding='connect' - set the binding to 'every_use' first (spec 059)");
			    }
		    }
	    },
	    SetScope::GLOBAL);
	config.AddExtensionOption(
	    "acl_session_token_binding",
	    "acl: when the token's exp is judged - 'connect' (default) gates only session establishment, "
	    "so a session opened with a fresh token keeps working until idle/close/kill; 'every_use' "
	    "re-judges exp on every use (spec 059)",
	    LogicalType::VARCHAR, Value("connect"),
	    [](ClientContext &context, SetScope scope, Value &parameter) {
		    if (scope != SetScope::GLOBAL) {
			    // a session-scoped value would validate, show in current_setting() and be ignored by
			    // the judgment, which reads the global - refuse the false comfort outright
			    throw InvalidInputException("acl_session_token_binding is global - use SET GLOBAL");
		    }
		    auto value = StringUtil::Lower(parameter.ToString());
		    if (value != "connect" && value != "every_use") {
			    throw InvalidInputException("acl_session_token_binding accepts 'connect' or 'every_use', not '%s'",
			                                parameter.ToString());
		    }
		    if (value == "connect") {
			    // under 'connect' the idle rule is the ONLY automatic reaper; with it disabled every
			    // abandoned session would pin acl_max_sessions forever (spec 059)
			    Value idle;
			    if (context.TryGetCurrentSetting("acl_session_idle_timeout", idle) && !idle.IsNull() &&
			        idle.GetValue<int64_t>() == 0) {
				    throw InvalidInputException("acl_session_token_binding='connect' needs a live idle reaper: "
				                                "set acl_session_idle_timeout > 0 first (it is currently 0/disabled)");
			    }
		    }
	    },
	    SetScope::GLOBAL);
	// spec 119: the most rows a metadata surface answers a principal - above it the statement is refused,
	// never cut. A session may LOWER it for itself (spec 068's allowlist); never raise it above the node's
	config.AddExtensionOption(
	    "acl_metadata_max_rows",
	    "acl: the most rows a metadata surface (information_schema, duckdb_*, SHOW, the Flight catalog RPCs, "
	    "quack's catalog load) answers a principal - above it the statement is refused, never cut; 0 = unlimited. "
	    "A session may only lower it",
	    LogicalType::BIGINT, Value::BIGINT(1000000),
	    [](ClientContext &context, SetScope scope, Value &value) {
		    auto wanted = value.IsNull() ? int64_t(-1) : value.GetValue<int64_t>();
		    if (wanted < 0) {
			    throw InvalidInputException("acl_metadata_max_rows is a row count (0 = unlimited)");
		    }
		    if (scope == SetScope::GLOBAL) {
			    return;
		    }
		    Value node;
		    int64_t limit = 0;
		    if (context.db->TryGetCurrentSetting("acl_metadata_max_rows", node) && !node.IsNull()) {
			    limit = node.GetValue<int64_t>();
		    }
		    // a RESET passes the default: harmless - the listing judges the lower of the two
		    if (limit > 0 && wanted != 1000000 && (wanted == 0 || wanted > limit)) {
			    throw InvalidInputException("acl_metadata_max_rows: a session may only lower the node's %lld",
			                                static_cast<long long>(limit));
		    }
	    },
	    SetScope::SESSION);
	// spec 099: how a type the clients may not know is exposed - in the description and the data alike.
	// A virtual table's own value (ALTER VIRTUAL TABLE ... SET TYPES) overrides these.
	config.AddExtensionOption(
	    "acl_alias_types",
	    "acl: an extension's alias type (MSSQL_VARCHAR(n), ...) is exposed as its base type ('base', the "
	    "default - a quack client without that extension cannot ATTACH it otherwise) or as it is ('keep')",
	    LogicalType::VARCHAR, Value("base"),
	    [](ClientContext &, SetScope scope, Value &value) {
		    if (scope != SetScope::GLOBAL) {
			    throw InvalidInputException("acl_alias_types is global - use SET GLOBAL");
		    }
		    auto lowered = StringUtil::Lower(value.ToString());
		    if (lowered != "base" && lowered != "keep") {
			    throw InvalidInputException("acl_alias_types is 'base' or 'keep'");
		    }
		    value = Value(lowered);
	    },
	    SetScope::GLOBAL);
	config.AddExtensionOption(
	    "acl_enum_types",
	    "acl: an ENUM column is exposed as it is ('keep', the default) or as VARCHAR ('varchar') - an "
	    "ENUM's description carries its whole domain, whatever RLS leaves visible",
	    LogicalType::VARCHAR, Value("keep"),
	    [](ClientContext &, SetScope scope, Value &value) {
		    if (scope != SetScope::GLOBAL) {
			    throw InvalidInputException("acl_enum_types is global - use SET GLOBAL");
		    }
		    auto lowered = StringUtil::Lower(value.ToString());
		    if (lowered != "keep" && lowered != "varchar") {
			    throw InvalidInputException("acl_enum_types is 'keep' or 'varchar'");
		    }
		    value = Value(lowered);
	    },
	    SetScope::GLOBAL);
	// spec 251: what a role that states no doors has
	config.AddExtensionOption(
	    "acl_default_doors",
	    "acl: the doors a principal may come through when its role states none (ALTER ROLE ... SET DOORS) - a "
	    "comma-separated list of flight, quack, tds; '' is none",
	    LogicalType::VARCHAR, Value(acl::DEFAULT_DOORS),
	    [](ClientContext &, SetScope scope, Value &value) {
		    if (scope != SetScope::GLOBAL) {
			    throw InvalidInputException("acl_default_doors is global - use SET GLOBAL");
		    }
		    if (value.IsNull()) {
			    throw InvalidInputException("acl_default_doors is a list of doors like 'flight,quack' ('' for none)");
		    }
		    value = Value(StringUtil::Join(acl::DoorsOfSetting(value.ToString()), ","));
	    },
	    SetScope::GLOBAL);
	config.AddExtensionOption("acl_max_sessions",
	                          "acl: how many sessions may live at once; at the cap a new one is refused "
	                          "rather than an old one evicted, and 0 means unlimited (spec 044). Each "
	                          "session holds a duckdb connection (spec 050), so this bounds held "
	                          "connections too - 1000 is a deliberately conservative default",
	                          LogicalType::BIGINT, Value::BIGINT(1000), nullptr, SetScope::GLOBAL);
	// spec 280: behind a front or a NAT all clients have one address, so it is off unless somebody knows better
	config.AddExtensionOption("acl_max_unidentified_per_address",
	                          "acl: how many quack connections, and how many Flight calls, of one address may be open "
	                          "at once before the door knows whose they are; past it a new one is refused (0 = no "
	                          "limit). An IPv6 address counts by its /64",
	                          LogicalType::BIGINT, Value::BIGINT(0), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_max_acting_records",
	                          "acl: how many users one pool session may act for at once (spec 223) - at the cap the "
	                          "pool's own oldest idle record ends; 0 means unlimited. A record holds no connection "
	                          "and no seat of acl_max_sessions",
	                          LogicalType::BIGINT, Value::BIGINT(256), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption(
	    "acl_max_user_calls",
	    "acl: how many calls in a user's context (AS USER, acl_user_call) may be open on the node "
	    "at once - each holds a connection; past it a call is refused, and the last quarter is for "
	    "principals who hold less than a quarter; 0 means unlimited (spec 270)",
	    LogicalType::BIGINT, Value::BIGINT(256), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_max_ingest_rows",
	                          "acl: maximum rows one Flight ingest may stream (0 = unlimited, spec 049)",
	                          LogicalType::BIGINT, Value::BIGINT(0), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_jwks_max_stale",
	                          "acl: seconds a JWKS that can no longer be read may still be used; past "
	                          "that a token is refused rather than verified against keys of unknown age",
	                          LogicalType::BIGINT, Value::BIGINT(3600), nullptr, SetScope::GLOBAL);

	config.AddExtensionOption("acl_policy_cache_ttl",
	                          "acl: seconds a cached answer that reads the source or the node (an object's comments "
	                          "and tags, a role set's callable functions) may be served before it is read again, and "
	                          "seconds any cached answer may go unread before it is dropped; 0 = the policy's version "
	                          "alone bounds them (spec 203)",
	                          LogicalType::BIGINT, Value::BIGINT(300), nullptr, SetScope::GLOBAL);

	// one policy store per database instance, shared by the parser override and the admin functions
	auto store = make_shared_ptr<acl::PolicyStore>();
	// spec 190: the registries count what they keep in this instance's pool, from their first entry
	store->principal_texts.pool.Attach(db);
	store->write_guards.pool.Attach(db);
	// spec 203: the keys acl puts into the object cache, for the idle sweep - counted in the pool too
	db.GetObjectCache().GetOrCreate<acl::PoolCacheRegistry>(acl::PoolCacheRegistry::ObjectType())->Attach(db);
	acl::SetPolicyCacheLimit(db, acl::POLICY_CACHE_LIMIT_DEFAULT);
	acl::RegisterQuackOidcProvider(loader);   // spec 061: CREATE SECRET (TYPE quack, PROVIDER oidc, ...)
	acl::RegisterIdentitySecretTypes(loader); // spec 095: the oidc_issuer / oidc_client secret types
	acl::RegisterAclParser(loader, store);
	acl::RegisterAclIntrospection(loader, store);
	acl::RegisterAclPolicyLoad(loader, store);  // spec 234: LOAD POLICY / CHECK POLICY LOAD
	acl::RegisterAclMaintenance(loader, store); // spec 039: acl_check_catalog / acl_repair_relation
	// the platform part (the cluster profile, node groups, drift, the deployment, the cluster bundle - specs 093 /
	// 096 / 118) is hugr-node's: it builds acl in and registers its part after LoadAclCore (specs 126 / 127)
	acl::RegisterAclTypes(loader, store); // spec 099: acl_exposed_type, the listings' type rule
	// The audit and observability hooks (spec 069): one registry per instance, reached through the
	// object cache so an extension loaded before or after us finds the same one - unless the one
	// there was stamped with another contract version (an extension built from another revision of
	// acl_audit.hpp): then a private registry, whose sinks are only ours, and a gauge that says so.
	// Reached before the doors register, which put their gauges on it.
	string contract_mismatch;
	auto hooks = acl::AuditHooks::Reach(db.GetObjectCache(), contract_mismatch);
	if (!hooks) {
		hooks = make_shared_ptr<acl::AuditHooks>();
	}
	store->hooks = hooks;
	// spec 078: the session observers of acl_connection.hpp (tresor's delegation), reached the same
	// way; a registry stamped with another contract gets nothing from us, and says so below
	string session_contract_mismatch;
	auto session_hooks = acl::AclSessionHooks::Reach(db.GetObjectCache(), session_contract_mismatch);
	store->session_notices.Attach(session_hooks);
	if (!session_hooks) {
		store->session_notices.MarkRefused();
	} else {
		// spec 081: the publisher mark - a consumer that must act for sessions tells this node, where
		// sessions are published, from one without acl (either way no statement would show a session)
		string build;
#ifdef EXT_VERSION_ACL
		build = EXT_VERSION_ACL;
#endif
		session_hooks->MarkPublisher("duckdb-acl " + (build.empty() ? string("dev") : build) + " (ACLC " +
		                             std::to_string(acl::AclConnectionContract::VERSION) + ")");
	}
#ifdef ACL_QUACK_EMBED_ENABLED
	// The embedded quack door (spec 063): the acl_quack_* server settings and the acl_quack_scan_data
	// drain the server INSERTs through, then the door itself - serve/stop and the two callbacks the
	// server calls (src/quack_embed/acl_quack_door.cpp, the shape of the Flight door below). Present in
	// every non-WASM build unless ACL_NO_QUACK_EMBED; without it there is no acl_quack_* function at all.
	acl::RegisterAclQuackEmbed(loader);
	acl::RegisterAclQuackDoor(loader, store);
#endif
#ifdef ACL_FLIGHT_ENABLED
	// The Flight SQL door (spec 045), present only in an ACL_FLIGHT=1 build. Registered here so the
	// seam is real rather than declared: if Arrow ever fails to link, it fails at build time and not
	// the first time somebody opens a door.
	acl::RegisterAclFlightDoor(loader, store);
#endif
	// attached to the store, which emits the session events, and registered with its SQL surface
	auto pipeline = make_shared_ptr<acl::AuditPipeline>(hooks);
	pipeline->Attach(db);
	store->audit = pipeline;
	store->instance = db.shared_from_this();
	store->lineage_worker = acl::StartLineageWorker(store, pipeline, db); // spec 107
	store->memory_guard = acl::StartMemoryGuard(store, db);               // spec 259
	acl::RegisterLineageOptimizer(db, store);    // spec 107: physical statements, from the bound plan
	acl::RegisterWriteGuardOptimizer(db, store); // spec 157: a write binds the role's read first
	if (!contract_mismatch.empty()) {
		// the full reason, once, where the operator reads refusals (the ring, the file, a sink of ours)
		store->AuditPolicy("contract_mismatch", contract_mismatch);
	}
	if (!session_contract_mismatch.empty()) {
		store->AuditPolicy("contract_mismatch", session_contract_mismatch);
	}
	{
		// spec 078: the observers of session opens and closes, and what their calls cost
		weak_ptr<acl::PolicyStore> weak_store = store;
		auto read = [weak_store](int64_t (acl::SessionNotifier::*what)() const) {
			return [weak_store, what]() {
				auto locked = weak_store.lock();
				return locked ? ((locked->session_notices).*what)() : int64_t(0);
			};
		};
		hooks->Gauges().Register("acl.user_calls.open", {}, "{call}",
		                         "connections open for calls in the user's context (spec 207)", [weak_store]() {
			                         auto locked = weak_store.lock();
			                         return locked ? locked->user_calls.Open() : int64_t(0);
		                         });
		hooks->Gauges().Register("acl.sessions.observers", {}, "{observer}",
		                         "session observers registered (acl_connection.hpp); -1 = another contract version",
		                         read(&acl::SessionNotifier::ObserverCount));
		hooks->Gauges().Register("acl.sessions.observer_failures", {}, "{call}",
		                         "session observer calls that threw (the session opened or closed regardless)",
		                         read(&acl::SessionNotifier::Failures));
		// spec 080 / 187: the streams in duckdb's pool and the line before one starts
		auto streams = [weak_store](const char *which) {
			return [weak_store, which]() -> int64_t {
				auto locked = weak_store.lock();
				if (!locked) {
					return 0;
				}
				auto line = locked->stream_budget.Now();
				auto instance = locked->instance.lock();
				if (!instance) {
					return 0;
				}
				auto memory = locked->memory_line.Now(acl::MemoryRoomNow(*instance));
				auto pool = locked->stream_pool->Now();
				string what(which);
				return what == "held"        ? NumericCast<int64_t>(pool.held)
				       : what == "producing" ? NumericCast<int64_t>(line.producing)
				       : what == "reading"   ? NumericCast<int64_t>(memory.reading)
				       : what == "promised"  ? NumericCast<int64_t>(memory.read_bytes + memory.compute_bytes)
				       : what == "demand"    ? NumericCast<int64_t>(memory.demand_percent)
				       : what == "queued"    ? NumericCast<int64_t>(line.queued + memory.queued)
				       : what == "parked"    ? pool.parked
				       : what == "forced"    ? pool.forced
				       : what == "released"  ? pool.released
				                             : line.refused + memory.refused;
			};
		};
		hooks->Gauges().Register("acl.streams.held_bytes", {}, "By",
		                         "bytes the quack streams' batches hold in the buffer pool (spec 187)",
		                         streams("held"));
		hooks->Gauges().Register("acl.streams.producing", {}, "{statement}", "quack statements producing",
		                         streams("producing"));
		hooks->Gauges().Register("acl.streams.promised_bytes", {}, "By",
		                         "memory the running statements count for: the reads' buffers and the "
		                         "computations' operator_memory_limit (specs 247, 248)",
		                         streams("promised"));
		hooks->Gauges().Register("acl.streams.reading", {}, "{stream}", "the reads among them (spec 247)",
		                         streams("reading"));
		hooks->Gauges().Register(
		    "acl.streams.demand_percent", {}, "%",
		    "what the statements whose clients take the rows hold and the waiting ones ask, of the "
		    "room their kind has (above 100 they wait), averaged over 30 s (spec 247)",
		    streams("demand"));
		hooks->Gauges().Register("acl.streams.queued", {}, "{statement}",
		                         "statements waiting for room for their stream", streams("queued"));
		hooks->Gauges().Register("acl.streams.refused", {}, "{statement}",
		                         "statements refused after waiting for room for their stream", streams("refused"));
		hooks->Gauges().Register("acl.streams.parked", {}, "{batch}",
		                         "stream batches that waited for room in the pool (spec 187)", streams("parked"));
		hooks->Gauges().Register("acl.streams.forced", {}, "{batch}",
		                         "stream batches admitted over the pool as their stream's head (spec 187)",
		                         streams("forced"));
		hooks->Gauges().Register("acl.streams.released", {}, "{result}",
		                         "unread results released because their client went silent (spec 230)",
		                         streams("released"));
		if (store->memory_guard) {
			auto memory = [weak_store](std::atomic<int64_t> acl::NodeMemoryState::*what) {
				return [weak_store, what]() -> int64_t {
					auto locked = weak_store.lock();
					return locked ? (locked->node_memory.*what).load() : int64_t(0);
				};
			};
			hooks->Gauges().Register("acl.memory.gave_way", {}, "{time}",
			                         "how often the pool's limit went down because the container was short of memory "
			                         "(spec 259)",
			                         memory(&acl::NodeMemoryState::gave_way));
			hooks->Gauges().Register("acl.memory.statements_ended", {}, "{statement}",
			                         "statements ended because the container was short of memory (spec 259)",
			                         memory(&acl::NodeMemoryState::ended));
		}
		if (acl::ReadContainerCpuWait().IsValid()) {
			hooks->Gauges().Register(
			    "acl.container.cpu_wait_percent", {}, "%",
			    "the share of the last minute in which a thread of the node's container waited for "
			    "a CPU (spec 258)",
			    []() {
				    auto wait = acl::ReadContainerCpuWait();
				    return wait.IsValid() ? NumericCast<int64_t>(wait.GetIndex()) : int64_t(0);
			    });
		}
#ifdef ACL_TSQL_ENABLED
		// spec 250: the TDS doors; their statements in the line for memory are among acl.streams.*
		auto tds = [weak_store](uint64_t acl::TdsLoad::Door::*what) {
			return [weak_store, what]() -> int64_t {
				auto locked = weak_store.lock();
				uint64_t sum = 0;
				if (locked) {
					for (auto &door : acl::TdsLoadOf(*locked).doors) {
						sum += door.*what;
					}
				}
				return NumericCast<int64_t>(sum);
			};
		};
		hooks->Gauges().Register("acl.tds.connections", {}, "{connection}", "clients of the TDS doors",
		                         tds(&acl::TdsLoad::Door::connections));
		hooks->Gauges().Register("acl.tds.running", {}, "{request}", "requests the TDS doors run",
		                         tds(&acl::TdsLoad::Door::running));
		hooks->Gauges().Register("acl.tds.held_bytes", {}, "By", "what the TDS doors hold of requests and answers",
		                         tds(&acl::TdsLoad::Door::bytes_held));
#endif
		// spec 188: the Flight ingests' received batches in the pool
		auto ingest = [weak_store](bool forced) {
			return [weak_store, forced]() -> int64_t {
				auto locked = weak_store.lock();
				if (!locked) {
					return 0;
				}
				return forced ? locked->ingest_pool->forced.load() : locked->ingest_pool->held.load();
			};
		};
		hooks->Gauges().Register("acl.ingest.held_bytes", {}, "By",
		                         "bytes the Flight ingests' received batches hold in the buffer pool (spec 188)",
		                         ingest(false));
		hooks->Gauges().Register("acl.ingest.forced", {}, "{batch}",
		                         "Flight ingest batches counted over the pool: it had no room when they arrived",
		                         ingest(true));
		// spec 190: what the store's registries keep in the pool (the audit's queue and rings: acl.audit.held_bytes)
		hooks->Gauges().Register("acl.registries.held_bytes", {}, "By",
		                         "bytes the principal texts and the write guards hold in the buffer pool (spec 190)",
		                         [weak_store]() -> int64_t {
			                         auto locked = weak_store.lock();
			                         return locked
			                                    ? locked->principal_texts.pool.Held() + locked->write_guards.pool.Held()
			                                    : 0;
		                         });
		// spec 222: the traced sessions' records in the pool (a reader never throws: spec 221)
		hooks->Gauges().Register("acl.trace.held_bytes", {}, "By",
		                         "bytes the traced sessions' records hold in the buffer pool (spec 222)",
		                         [weak_store]() -> int64_t {
			                         auto locked = weak_store.lock();
			                         return locked ? locked->traces.pool.Held() : 0;
		                         });
		hooks->Gauges().Register("acl.trace.records", {}, "{statement}", "traced statements' records kept (spec 222)",
		                         [weak_store]() -> int64_t {
			                         try {
				                         auto locked = weak_store.lock();
				                         return locked ? locked->traces.HeldRecords() : 0;
			                         } catch (...) {
				                         return -1;
			                         }
		                         });
		hooks->Gauges().Register("acl.trace.dropped", {}, "{statement}",
		                         "traced statements' records dropped past the node's limits (spec 222)",
		                         [weak_store]() -> int64_t {
			                         auto locked = weak_store.lock();
			                         return locked ? locked->traces.Dropped() : 0;
		                         });
		hooks->Gauges().Register("acl.sessions.observer_slow", {}, "{call}",
		                         "session observer calls slower than 100 ms (a client's connect waits on an open)",
		                         read(&acl::SessionNotifier::Slow));
	}
	acl::RegisterAclAudit(loader, store, pipeline);
	acl::RegisterAclLineage(loader, store, pipeline); // spec 107: acl_lineage_events()
	acl::RegisterAclProfile(loader, store);           // spec 074: the execution profile, on every connection
	acl::RegisterAclNodeLoad(loader, store);          // spec 079: acl_node_load(), the orchestrator's report
	acl::RegisterAclWaitTerm(loader);                 // spec 199: PRAGMA acl_wait_term, a node's file's last line
	acl::RegisterAclUserCall(loader);                 // spec 207: a call in the user's context
	acl::RegisterAclPlatform(loader, store);          // spec 117: the platform catalog's node views, conversions
	acl::RegisterAclTrace(loader, store);             // spec 222: a client traces its own statements
	// the node's own gauges (spec 069): how long it has been up, and which build it is
	{
		string version;
#ifdef EXT_VERSION_ACL
		version = EXT_VERSION_ACL;
#endif
		auto loaded = std::chrono::steady_clock::now();
		hooks->Gauges().Register("acl.node.uptime", {}, "s", "seconds since the extension loaded", [loaded]() {
			return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - loaded).count();
		});
		hooks->Gauges().Register("acl.node.info", {{"version", version.empty() ? "dev" : version}}, "",
		                         "always 1; the build in the attributes", []() { return int64_t(1); });
		// the contract the registry speaks (acl_audit.hpp): `shared` is the normal state; `private`
		// means an extension loaded here was built from another revision (`found` = its stamp, 0 =
		// none) and hears nothing - bounded attributes, the full reason is in the audit file below
		vector<std::pair<string, string>> contract {{"registry", contract_mismatch.empty() ? "shared" : "private"}};
		if (!contract_mismatch.empty()) {
			contract.emplace_back("found", std::to_string(acl::AuditHooks::StampOf(db.GetObjectCache())));
		}
		hooks->Gauges().Register("acl.audit.contract", contract, "",
		                         "the audit contract version this build speaks; the registry's state in the attributes",
		                         []() { return int64_t(acl::AuditHooks::CONTRACT_VERSION); });
	}
	// the store's own handle in the cache (weak): what PolicyStore::Of(db) answers to code that holds a
	// connection and nothing else - the embedded quack server's drain thread (spec 069)
	db.GetObjectCache().GetOrCreate<acl::PolicyStoreHandle>(acl::PolicyStoreHandle::ObjectType())->store = store;
	acl::RegisterAclAdminFunctions(loader, store);
	acl::RegisterAclNativeUsers(loader, store); // spec 192: the acl_user secret type, CREATE USER's functions
#ifdef ACL_TSQL_ENABLED
	acl::RegisterAclTdsDoor(loader, store); // spec 250: tsql, with acl deciding about its door's clients
#endif
	return store;
}

} // namespace

shared_ptr<acl::PolicyStore> LoadAclCore(ExtensionLoader &loader) {
	return LoadInternal(loader);
}

#ifndef ACL_EMBEDDED
void AclExtension::Load(ExtensionLoader &loader) {
	LoadInternal(loader);
}
std::string AclExtension::Name() {
	return "acl";
}
std::string AclExtension::Version() const {
#ifdef EXT_VERSION_ACL
	return EXT_VERSION_ACL;
#else
	return "";
#endif
}
#endif

} // namespace duckdb

#ifndef ACL_EMBEDDED
extern "C" {
DUCKDB_CPP_EXTENSION_ENTRY(acl, loader) {
	duckdb::LoadInternal(loader);
}
}
#endif
