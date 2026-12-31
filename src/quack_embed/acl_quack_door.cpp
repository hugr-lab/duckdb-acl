//===----------------------------------------------------------------------===//
// acl_quack_door.cpp — the quack door's SQL surface (specs 041/063), beside the server it drives
//
// Four scalars, registered here and nowhere else: acl_quack_serve / acl_quack_stop
// open and close the embedded server, acl_quack_authenticate / acl_quack_authorize
// are the callbacks the server calls per connection and per statement. All four
// are thin over the session contract of spec 040 (PolicyStore::Session*), which
// is what makes serving under the ACL two wrappers rather than a second gate.
// The Flight door is the same shape in src/flight/ (release plan 4.3).
//===----------------------------------------------------------------------===//

#include "acl_quack_embed.hpp"
#include "acl_binding.hpp"
#include "acl_admin_functions.hpp"
#include "acl_placement.hpp"
#include "acl_pool_bytes.hpp"
#include "acl_stream_place.hpp"
#include "mbedtls_wrapper.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/execution/physical_plan_generator.hpp"
#include "duckdb/storage/buffer_manager.hpp"
#include "duckdb/parallel/task_scheduler.hpp"
#include "duckdb/storage/buffer/buffer_pool.hpp"
#include "duckdb/common/serializer/memory_stream.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "quack_fetch_collector.hpp"
#include "quack_rebalancer_sink.hpp"
#include "quack_settings.hpp"
#include "duckdb/main/client_config.hpp"
#include "quack_server.hpp"
#include "acl_lineage.hpp"
#include "acl_quack_batch.hpp"
#include "acl_quack_load.hpp"
#include "acl_quack_fetch_window.hpp"
#include "acl_node_label.hpp"
#include "acl_node_load.hpp"

#include "acl_audit_pipeline.hpp"
#include "acl_parser_override.hpp"
#include "acl_profile.hpp"
#include "acl_door_auth.hpp"
#include "acl_door_common.hpp"
#include "acl_quack_server.hpp"
#include "acl_session_scripts.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/common/thread.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/query_result.hpp"
#include "duckdb/execution/operator/helper/physical_pragma.hpp"

#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {
namespace acl {

namespace {

//! spec 097: the verdict as the HTTP status the route answers
AclQuackObserveAnswer ObservedAnswer(ObserveVerdict verdict) {
	AclQuackObserveAnswer answer;
	switch (verdict) {
	case ObserveVerdict::ALLOWED:
		answer.status = 200;
		break;
	case ObserveVerdict::UNAUTHENTICATED:
		answer.status = 401;
		break;
	case ObserveVerdict::FORBIDDEN:
		answer.status = 403;
		break;
	case ObserveVerdict::UNAVAILABLE:
		answer.status = 503;
		break;
	case ObserveVerdict::OFF:
		answer.status = 404;
		break;
	}
	return answer;
}

//! acl_quack_serve(uri, token[, cert, key][, mode]): the safe way to open the quack door (spec 041).
//! It starts the embedded server (spec 063) - but only from an instance a client cannot step out of,
//! and it says which condition is missing rather than serving something half-configured. Everything
//! it sets could be set by hand; the point of the function is that it is all of it or none.
void AclQuackServeFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto uri = RequiredArg(args, 0, row, "acl_quack_serve", "listen uri");
		auto token = args.ColumnCount() > 1 ? OptionalArg(args, 1, row, "") : string();
		auto &store = StoreOf(state);
		if (token.empty()) {
			throw BinderException("acl_quack_serve: pass a server token explicitly. It is not what admits a "
			                      "client - their JWT is - but a default-configured quack accepts whatever a "
			                      "caller sends, and this is the outer fence around that");
		}
		// Argument shapes (mode defaults to 'embedded'):
		//   (uri, token)                     embedded, discovery on, cleartext
		//   (uri, token, mode)               mode ∈ {embedded, plain}
		//   (uri, token, cert, key)          embedded + TLS
		//   (uri, token, cert, key, mode)    embedded + TLS + mode
		auto cols = args.ColumnCount();
		string cert_arg, key_arg, mode;
		if (cols == 3) {
			mode = Trimmed(OptionalArg(args, 2, row, ""));
		} else if (cols >= 4) {
			cert_arg = OptionalArg(args, 2, row, "");
			key_arg = OptionalArg(args, 3, row, "");
			if (cols >= 5) {
				mode = Trimmed(OptionalArg(args, 4, row, ""));
			}
		}
		if (cert_arg.empty() != key_arg.empty()) {
			throw BinderException("acl_quack_serve: TLS needs both the certificate and the key");
		}
		if (!mode.empty() && !StringUtil::CIEquals(mode, "embedded") && !StringUtil::CIEquals(mode, "plain")) {
			throw BinderException("acl_quack_serve: unknown mode \"%s\" (expected 'embedded' or 'plain')", mode);
		}
		bool plain = StringUtil::CIEquals(mode, "plain");
		if (plain && (!cert_arg.empty() || !key_arg.empty())) {
			throw BinderException("acl_quack_serve: 'plain' mode is a cleartext server - terminate TLS upstream, "
			                      "or drop the mode to serve TLS here");
		}
		// The preconditions both doors share (acl_door_common), checked before quack is touched at
		// all so the refusal names the thing to fix. `plain` is the explicit cleartext opt-in - a
		// proxy terminates TLS upstream - so it, like a certificate, lifts the loopback-only rule;
		// the default embedded cleartext door binds only localhost, exactly as the Flight door does.
		RefuseUnlessServable(context, store, "acl_quack_serve", ListenHost(uri), !cert_arg.empty(), plain);
		// spec 063: quack's own server, compiled into acl. It binds the public address itself,
		// terminates TLS where asked, and answers /.well-known/quack-auth - no loopback front, no
		// heartbeat headroom tax. It reads acl_quack_* settings (defaulted to acl_quack_authenticate /
		// acl_quack_authorize), so there is nothing to SET and quack need not be loaded at all.
		// 'plain' drops the discovery route for a bare, still-acl-gated quack server (TLS upstream).
		AclQuackServeConfig cfg;
		cfg.uri = uri;
		cfg.token = token;
		cfg.discovery = !plain;
		cfg.cert_pem = cert_arg.empty() ? string() : ReadPemArg(context, cert_arg, "certificate", "acl_quack_serve");
		cfg.key_pem = key_arg.empty() ? string() : ReadPemArg(context, key_arg, "private key", "acl_quack_serve");
		auto shared_store = SharedStoreOf(state);
		if (!cert_arg.empty()) {
			// spec 140: a pair given as local files is re-read and a renewed one swapped in; every TLS door
			// says what its certificate is (the load report's `certificates`), its stop withdraws it
			auto refresh = DoorCertificateRefresh(*context.db);
			if (refresh > 0 && IsLocalCertificatePath(cert_arg) && IsLocalCertificatePath(key_arg)) {
				cfg.cert_path = LocalCertificatePath(cert_arg);
				cfg.key_path = LocalCertificatePath(key_arg);
				cfg.certificate_refresh = refresh;
			}
			weak_ptr<PolicyStore> weak_store = shared_store;
			auto key = "quack " + uri;
			cfg.certificate_report = [weak_store, key](const DoorCertificateStatus &status, bool failed) {
				auto store_now = weak_store.lock();
				if (!store_now) {
					return;
				}
				store_now->NoteDoorCertificate(key, status);
				if (failed) {
					store_now->AuditDoor("quack", "certificate_refresh_failed", false, "unavailable",
					                     "acl: the door's renewed certificate was not taken (" + status.error + ")");
				}
			};
			cfg.certificate_forget = [weak_store, key]() {
				if (auto store_now = weak_store.lock()) {
					store_now->ForgetDoorCertificate(key);
				}
			};
		}
		// per request, so the discovery document tracks an issuer added or dropped after the serve;
		// the document is spec 064's - the same one the Flight door answers to `discover-auth`
		cfg.wellknown = [shared_store] {
			return DoorAuthJson(*shared_store, "quack");
		};
		// spec 192: the door's token endpoint signs a native user in - the ticket as an OAuth answer; every refusal is
		// invalid_grant (the audit says why), a storage that did not answer 503
		cfg.sign_in = [shared_store](const string &username, const string &password,
		                             const string &address) -> AclQuackObserveAnswer {
			AclQuackObserveAnswer answer;
			auto signed_in = shared_store->NativeSignIn(username, password, "quack", address);
			if (signed_in.ticket.empty()) {
				answer.status = signed_in.outcome == "source_error" ? 503 : 400;
				auto said = signed_in.outcome == "throttled" || signed_in.outcome == "at_capacity"
				                ? signed_in.refusal
				                : string("acl: the login or the password is wrong");
				answer.body = "{\"error\":\"invalid_grant\",\"error_description\":" + JsonQuote(said) + "}";
				return answer;
			}
			answer.status = 200;
			answer.body =
			    "{\"access_token\":" + JsonQuote(signed_in.ticket) +
			    ",\"token_type\":\"Bearer\",\"expires_in\":" + std::to_string(shared_store->NativeTicketLifetime()) +
			    "}";
			return answer;
		};
		// spec 066: while draining, the discovery route answers 503 - the LB's take-me-out signal
		cfg.draining = [shared_store] {
			return shared_store->Draining();
		};
		// spec 069: GET /metrics, read per request - the operator's SET GLOBAL acl_metrics_endpoint
		// after the serve counts, 404 while it is off; spec 097: only to a bearer token holding observe
		weak_ptr<DatabaseInstance> weak_db = context.db;
		cfg.metrics = [shared_store, weak_db](const string &authorization) -> AclQuackObserveAnswer {
			auto db = weak_db.lock();
			if (!db || !shared_store->audit) {
				return AclQuackObserveAnswer();
			}
			auto answer = ObservedAnswer(ObserveAuthorize(*db, *shared_store, authorization, "quack", "metrics"));
			if (answer.status == 200) {
				answer.body = RenderPrometheus(shared_store->audit->Hooks());
			}
			return answer;
		};
		cfg.node_load = [shared_store, weak_db](const string &authorization) -> AclQuackObserveAnswer {
			auto db = weak_db.lock();
			if (!db) {
				return AclQuackObserveAnswer();
			}
			auto answer = ObservedAnswer(ObserveAuthorize(*db, *shared_store, authorization, "quack", "node_load"));
			if (answer.status == 200) {
				answer.body = NodeLoadJson(*db, *shared_store);
			}
			return answer;
		};
		string actual_uri;
		// a bind or PEM failure inside is an IOException that carries this function's prefix and passes
		// through untouched (the error contract, website/docs/security.md section 8); what comes back as text is
		// a refused state - an occupied uri, a missing crypto module - and stays a binder error
		auto error = StartAclQuackServer(context, cfg, actual_uri);
		if (!error.empty()) {
			throw BinderException("acl_quack_serve: %s", error);
		}
		// From here the fence on unprefixed statements applies: a drained stream is now ours to judge
		// (spec 043). Set after the listener is up, so a refused serve leaves nothing behind.
		store.SetDoorOpen(true);
		result.SetValue(row, Value(actual_uri));
	}
}

//! acl_quack_stop(uri): close the door, and the sessions it served with it (spec 041). Stopping the
//! listener leaves every session bound to a connection that will never come back, and nothing else
//! can tell that they are gone - a door is the only thing that knows it closed.
//!
//! quack does not tell a callback which server a connection arrived at, so sessions cannot be
//! attributed to one. They are therefore swept only when no quack server is left in the instance:
//! with two doors open, stopping one says what it did rather than guessing whose sessions to drop.
void AclQuackStopFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto uri = RequiredArg(args, 0, row, "acl_quack_stop", "listen uri");
		auto stopped = StopAclQuackServer(*context.db, uri);
		string note = stopped ? ("Stopped listening on " + uri) : ("No server found listening on " + uri);
		if (!stopped) {
			// nothing of ours closed, so there is nothing to sweep: a stop of a uri nobody serves must
			// not end the sessions of the doors that ARE open (found writing website/docs/serving.md)
			result.SetValue(row, Value(note));
			continue;
		}
		// The embedded registry knows exactly how many doors THIS instance has left, so the last-door
		// judgement is exact (no guessing which door's sessions to drop) - and another instance's
		// doors do not keep this instance's fence armed.
		bool last_door = AclQuackServerCount(*context.db) == 0;
		if (!last_door) {
			result.SetValue(row, Value(note + " (another quack server is still open, so its sessions stay)"));
			continue;
		}
		auto &store = StoreOf(state);
		// The last door is closed, so the fence on unprefixed statements lifts with it: a drained
		// stream is once again nobody's business but quack's own (spec 043).
		store.SetDoorOpen(false);
		{
			// spec 107 / 109: the connections' noted headers end with the last door
			lock_guard<mutex> guard(store.quack_lineage_lock);
			store.quack_lineage.clear();
			store.quack_lineage_reported.clear();
		}
		auto closed = store.SessionCloseAll();
		result.SetValue(row, Value(note + " (" + std::to_string(closed) + " session(s) closed)"));
	}
}

//! acl_quack_authenticate(session_id, client_token, server_token): the server's authentication
//! callback (spec 041). The client's token is a JWT we verify for ourselves, so quack's own shared
//! token is not what admits anyone - it stays the operator's outer fence, and this decides the
//! principal. Binding is by quack's `session_id`, which is the `connection_id` every later message
//! carries.
void AclQuackAuthenticateFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.SetVectorType(VectorType::FLAT_VECTOR);
	auto &store = StoreOf(state);
	for (idx_t row = 0; row < args.size(); row++) {
		string placement;
		// Since quack f4328c5 the server hands a failed callback's error text back over the wire, so
		// an exception here would tell a client that has not authenticated yet what our policy source
		// said - a DSN, a catalog name. Fail closed and keep the reason where it belongs: the audit
		// (spec 069 - the door refuses, it does not learn why; the same rule SessionOpen follows for
		// a JWKS document it cannot read).
		try {
			auto session_id = RequiredArg(args, 0, row, "acl_quack_authenticate", "session id");
			auto token = RequiredArg(args, 1, row, "acl_quack_authenticate", "client token");
			// spec 085: a re-authentication replaces the connection's session, so a group at its
			// max_sessions does not refuse the connection its own token refresh
			string replacing;
			store.SessionHandleFor(session_id, replacing);
			vector<string> groups;
			auto handle = store.SessionOpen(token, "quack", replacing, &placement, &groups);
			if (!placement.empty() && !groups.empty()) {
				// spec 096 addendum: for the CONNECT handler's answer, under this connection's id
				lock_guard<mutex> guard(store.quack_placement_lock);
				if (store.quack_placements.size() >= 1024) {
					store.quack_placements.clear(); // each note is taken at once; a stray one never accumulates
				}
				store.quack_placements[session_id] = ResourceGroupsHeader(groups);
			}
			if (handle.empty() && placement.empty()) {
				result.SetValue(row, Value::BOOLEAN(false));
				continue;
			}
			if (!handle.empty()) {
				store.SessionBind(session_id, handle);
				result.SetValue(row, Value::BOOLEAN(true));
			}
		} catch (std::exception &ex) {
			store.AuditDoor("quack", "authenticate", false, "policy_error", ErrorData(ex).RawMessage());
			result.SetValue(row, Value::BOOLEAN(false));
		}
		if (!placement.empty()) {
			// spec 096: the one refusal a client should act on - go to a node of its resource group. The
			// server hands this text to the client (quack f4328c5); it names groups and nothing else.
			throw InvalidInputException(placement);
		}
	}
}

//! acl_quack_authorize(connection_id, query): the server's authorization callback (spec 041). A
//! VARCHAR return replaces the SQL quack executes; NULL is a refusal, which is what an unknown or expired
//! session gets. Since spec 200 the answer is the client's text as written: quack runs it on the client's
//! connection, which the door bound to the session when it was made (AclQuackSessionOpened) - so whatever
//! runs there is the session's, and nothing in a text names a principal.
//!
//! One statement arrives here that quack does *not* execute: before a stream starts it asks about the
//! write with `INSERT INTO <schema>.<table> VALUES (NULL)` and reads only whether the answer is NULL.
//! It gets the same treatment as everything else: the write itself is judged where it runs (spec 042), so
//! refusing here would refuse every bulk load.
void AclQuackAuthorizeFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.SetVectorType(VectorType::FLAT_VECTOR);
	auto &store = StoreOf(state);
	for (idx_t row = 0; row < args.size(); row++) {
		// NULL is the refusal this callback speaks, and it is also what an exception has to become:
		// the server would otherwise put our error text in front of the client (see the note in
		// acl_quack_authenticate)
		try {
			auto connection_id = RequiredArg(args, 0, row, "acl_quack_authorize", "connection id");
			auto sql = RequiredArg(args, 1, row, "acl_quack_authorize", "query");
			string handle;
			if (!store.SessionHandleFor(connection_id, handle)) {
				result.SetValue(row, Value());
				continue;
			}
			// spec 200: the client's text runs as written on its connection, which is bound to the session - the
			// trace and lineage context is read there by the parse (the request's headers kept by connection id, the
			// connection's settings, the session's record). The answer is the session's use: NULL when it is gone
			result.SetValue(row, store.SessionUse(handle) ? Value(sql) : Value());
		} catch (std::exception &ex) {
			store.AuditDoor("quack", "authorize", false, "policy_error", ErrorData(ex).RawMessage());
			result.SetValue(row, Value());
		}
	}
}

} // namespace

namespace {

idx_t SettingOr(DatabaseInstance &db, const char *name, idx_t fallback) {
	Value value;
	if (!DBConfig::GetConfig(db).TryGetCurrentSetting(name, value) || value.IsNull()) {
		return fallback;
	}
	return value.GetValue<idx_t>();
}

} // namespace

idx_t AclQuackSilenceSeconds(QuackConnection &connection) {
	auto timeout = connection.heartbeat_timeout_seconds;
	if (connection.query_state.load() != QuackQueryState::ACTIVE || !connection.duckdb_connection) {
		return timeout;
	}
	try {
		auto bound = SettingOr(*connection.duckdb_connection->context->db, "acl_quack_running_silence_max",
		                       ACL_QUACK_RUNNING_SILENCE_MAX_DEFAULT);
		if (bound == 0) {
			return NumericLimits<idx_t>::Maximum(); // as long as it runs
		}
		return MaxValue(timeout, bound);
	} catch (...) {
		return timeout; // a setting that cannot be read: the client's own timeout, as before
	}
}

bool AclQuackHeartbeatIgnored(DatabaseInstance &db, bool heartbeat) {
	if (!heartbeat) {
		return false;
	}
	Value value;
	return DBConfig::GetConfig(db).TryGetCurrentSetting("acl_quack_debug_heartbeats_ignored", value) &&
	       !value.IsNull() && value.GetValue<bool>();
}

shared_ptr<const ResourceLimits> AclQuackLimitsOf(ClientContext &context) {
	auto state = context.registered_state->Get<AclQuackSessionLimits>(AclQuackSessionLimits::KEY);
	if (!state) {
		return nullptr;
	}
	return state->Get();
}

idx_t AclQuackStreamAdmitBytes(DatabaseInstance &db, const ResourceLimits *limits) {
	auto batch = limits && limits->batch_bytes.IsValid()
	                 ? limits->batch_bytes.GetIndex()
	                 : SettingOr(db, "acl_quack_target_batch_bytes", 8ULL * 1024ULL * 1024ULL);
	// what a producing stream holds at least: a batch being built on each worker, and one sealed for the client
	auto threads = MaxValue<idx_t>(TaskScheduler::GetScheduler(db).NumberOfThreads(), 1);
	return batch * (threads + 1);
}

idx_t AclQuackStreamBufferBytes(ClientContext &context) {
	auto bytes = QuackServerStreamBufferBytes(*context.db);
	// through the client's own buffer manager, which knows the session's operator_memory_limit
	auto cap = BufferManager::GetBufferManager(context).GetOperatorMemoryLimit() / 4;
	if (cap == 0) {
		return bytes;
	}
	return bytes == 0 ? cap : MinValue(bytes, cap);
}

idx_t AclNodeStreamBudget(DatabaseInstance &db) {
	auto limit = BufferManager::GetBufferManager(db).GetOperatorMemoryLimit();
	auto budget = SettingOr(db, "acl_node_stream_budget", 0);
	if (budget == 0) {
		return limit / 2;
	}
	// spec 187: the streams never take the whole pool - its last quarter is the queries' own
	return limit > 0 ? MinValue<idx_t>(budget, limit / 4 * 3) : budget;
}

namespace {

//! An admitted batch's bytes in the pool, given back once its memory is freed - from the stream buffer, the served
//! map, a reconnect cache or a response, whichever is last
class AclPooledBatch : public AclQuackBatchAccount {
public:
	AclPooledBatch(shared_ptr<StreamPool> pool_p, shared_ptr<StreamPool::Stream> stream_p,
	               weak_ptr<DatabaseInstance> db_p, idx_t index_p, idx_t bytes_p)
	    : pool(std::move(pool_p)), stream(std::move(stream_p)), db(std::move(db_p)), index(index_p), bytes(bytes_p) {
	}
	~AclPooledBatch() override {
		if (auto instance = db.lock()) {
			PoolFree(*instance, bytes);
		}
		pool->Freed(*stream, index, bytes);
	}

private:
	shared_ptr<StreamPool> pool;
	shared_ptr<StreamPool::Stream> stream;
	weak_ptr<DatabaseInstance> db;
	idx_t index;
	idx_t bytes;
};

//! The pool's view of one server connection's streams, found by identity as the fetch windows are (a superseded
//! stream's FETCH can still be in its handler); an entry goes with its stream
template <class STREAM>
class AclQuackStreamLedgers : public ClientContextState {
public:
	shared_ptr<StreamPool::Stream> For(const shared_ptr<STREAM> &stream) {
		lock_guard<mutex> guard(lock);
		shared_ptr<StreamPool::Stream> found;
		for (auto entry = ledgers.begin(); entry != ledgers.end();) {
			auto held = entry->first.lock();
			if (!held) {
				entry = ledgers.erase(entry);
				continue;
			}
			if (held.get() == stream.get()) {
				found = entry->second;
			}
			++entry;
		}
		if (!found) {
			found = make_shared_ptr<StreamPool::Stream>();
			ledgers.emplace_back(weak_ptr<STREAM>(stream), found);
		}
		return found;
	}

private:
	mutex lock;
	vector<std::pair<weak_ptr<STREAM>, shared_ptr<StreamPool::Stream>>> ledgers;
};

shared_ptr<StreamPool::Stream> LedgerOf(ClientContext &context, const shared_ptr<QuackResultStream> &stream) {
	return context.registered_state->GetOrCreate<AclQuackStreamLedgers<QuackResultStream>>("acl_quack_stream_ledgers")
	    ->For(stream);
}

//! spec 245: the same view of a load's stream
shared_ptr<StreamPool::Stream> LoadLedgerOf(ClientContext &context, const shared_ptr<QuackInsertStream> &stream) {
	return context.registered_state->GetOrCreate<AclQuackStreamLedgers<QuackInsertStream>>("acl_quack_load_ledgers")
	    ->For(stream);
}

} // namespace

bool AclQuackStreamRoom(DatabaseInstance &db, idx_t bytes, idx_t producing) {
	// the streams producing will each grow to what they hold at least, whatever they hold now: each is promised it.
	// Not whether the pool has it now (spec 254): the computations' memory is the memory line's to wait for, and a
	// batch that finds no room waits itself, but for the one its client takes next
	auto budget = AclNodeStreamBudget(db);
	return budget == 0 || (producing + 1) * bytes <= budget;
}

bool AclQuackPoolAdmit(ClientContext &context, const shared_ptr<QuackResultStream> &stream, idx_t dense_index,
                       unique_ptr<MemoryStream> &payload, optional_ptr<const InterruptState> interrupt,
                       optional_ptr<AclQuackPoolGrowth> growth) {
	try {
		auto &db = *context.db;
		auto store = PolicyStore::Of(db);
		if (!store || !payload) {
			return true;
		}
		auto ledger = LedgerOf(context, stream);
		auto bytes = payload->GetCapacity();
		// the batch is judged by its own bytes once, not by them and by its build's account too
		idx_t built = growth ? growth->StepAside() : 0;
		auto answer = store->stream_pool->Decide(
		    *ledger, dense_index, bytes, AclNodeStreamBudget(db), [&db](idx_t n) { return PoolReserve(db, n); },
		    [&db](idx_t n) { PoolForce(db, n); }, interrupt);
		if (answer == StreamPool::Admit::PARKED) {
			if (growth) {
				growth->Track(bytes);
			}
			return false;
		}
		bool takes_nothing = answer == StreamPool::Admit::AGAIN || answer == StreamPool::Admit::CLOSED;
		if (built > (takes_nothing ? 0 : bytes)) {
			store->stream_pool->Shrink(0); // the build's account held more than the batch takes: room for a waiter
		}
		if (takes_nothing) {
			return true;
		}
		// every payload is acl's writer's (sync.py)
		static_cast<AclQuackBatchStream &>(*payload).SetAccount(make_uniq<AclPooledBatch>(
		    store->stream_pool, std::move(ledger), db.shared_from_this(), dense_index, bytes));
		return true;
	} catch (std::exception &) {
		// never fail the producer for the account's sake
		return true;
	}
}

void AclQuackLoadAdmit(ClientContext &context, const shared_ptr<QuackInsertStream> &stream, AclQuackSendData &message) {
	auto &db = *context.db;
	auto store = PolicyStore::Of(db);
	if (!store || message.Chunks().empty() || !message.BatchIndex().IsValid()) {
		return;
	}
	auto ledger = LoadLedgerOf(context, stream);
	auto index = message.BatchIndex().GetIndex();
	auto bytes = message.body->GetCapacity();
	for (bool retry = false; !stream->buffer.HasError(); retry = true) {
		message.body->ForgetArrived(); // judged by its own bytes once
		auto answer = store->stream_pool->Decide(
		    *ledger, index, bytes, AclNodeStreamBudget(db), [&db](idx_t n) { return PoolReserve(db, n); },
		    [&db](idx_t n) { PoolForce(db, n); }, nullptr, retry, true);
		if (answer == StreamPool::Admit::RESERVED || answer == StreamPool::Admit::FORCED) {
			message.body->SetAccount(
			    make_uniq<AclPooledBatch>(store->stream_pool, std::move(ledger), db.shared_from_this(), index, bytes));
			return;
		}
		if (answer != StreamPool::Admit::PARKED) {
			return; // a transport retry of a batch that is here: the buffer drops it
		}
		message.body->CountArrived(db, false); // the pool was asked just now
		// a load that fails wakes nobody here, so the wait looks for itself
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
	}
}

void AclQuackLoadPopped(ClientContext &context, const shared_ptr<QuackInsertStream> &stream, idx_t batch_index) {
	if (auto store = PolicyStore::Of(*context.db)) {
		store->stream_pool->Popped(*LoadLedgerOf(context, stream), batch_index);
	}
}

void AclQuackPoolPopped(ClientContext &context, const shared_ptr<QuackResultStream> &stream, idx_t dense_index) {
	try {
		auto store = PolicyStore::Of(*context.db);
		if (!store) {
			return;
		}
		store->stream_pool->Popped(*LedgerOf(context, stream), dense_index);
	} catch (std::exception &) {
	}
}

void AclQuackPoolClosed(ClientContext &context, const shared_ptr<QuackResultStream> &stream) {
	try {
		auto store = PolicyStore::Of(*context.db);
		if (store && stream) {
			store->stream_pool->Close(*LedgerOf(context, stream));
		}
	} catch (std::exception &) {
	}
}

idx_t AclQuackUnreadSweepMs(const weak_ptr<DatabaseInstance> &db) {
	static constexpr idx_t LONGEST_MS = 1000; // spec 269: an ended session's statement stops within it
	try {
		auto instance = db.lock();
		auto bound =
		    instance ? SettingOr(*instance, "acl_quack_unread_silence_max", ACL_QUACK_UNREAD_SILENCE_MAX_DEFAULT) : 0;
		return bound == 0 || bound >= LONGEST_MS / 250 ? LONGEST_MS : bound * 250;
	} catch (...) {
		return LONGEST_MS;
	}
}

void AclQuackReleaseUnread(DatabaseInstance &db, QuackConnection &connection) {
	try {
		auto bound = SettingOr(db, "acl_quack_unread_silence_max", ACL_QUACK_UNREAD_SILENCE_MAX_DEFAULT);
		auto store = PolicyStore::Of(db);
		if (bound == 0 || !store || !connection.duckdb_connection) {
			return;
		}
		// a client that asked for a longer silence of its own heartbeats less often: it is not gone before that
		auto silence = MaxValue(bound, connection.heartbeat_timeout_seconds);
		// the stream first, the silence after: a client that starts a new statement in between has put another stream
		// in this one's place
		shared_ptr<QuackResultStream> stream;
		{
			annotated_lock_guard<annotated_mutex> guard(connection.statement.lock);
			stream = connection.statement.stream;
		}
		if (!stream) {
			return;
		}
		{
			annotated_lock_guard<annotated_mutex> guard(connection.lease_lock);
			if (steady_clock::now() - connection.lease_last_renewed_at < std::chrono::seconds(silence)) {
				return;
			}
		}
		bool unread = store->stream_pool->Unread(*LedgerOf(*connection.duckdb_connection->context, stream));
		{
			lock_guard<mutex> guard(stream->serve_lock);
			if (stream->retain_all) {
				return; // a result kept for a reconnect has a bound of its own (acl_quack_result_ttl)
			}
			unread = unread || !stream->served.empty(); // sent, never acknowledged
		}
		// the connection's state stays: a client that comes back finds its session, as before the release (spec 217)
		if (unread && AclQuackAbortStream(connection, *stream,
		                                  "acl: the client was silent for " + to_string(silence) +
		                                      " s, so the rest of its result was released")) {
			store->stream_pool->Released();
		}
	} catch (...) { // the next sweep judges it again
	}
}

static string ShortHash(const string &text) {
	duckdb_mbedtls::MbedTlsWrapper::SHA256State state;
	state.AddString(text);
	string hex(duckdb_mbedtls::MbedTlsWrapper::SHA256_HASH_LENGTH_TEXT, '\0');
	state.FinishHex(&hex[0]);
	return "#" + hex.substr(0, 16);
}

string AclQuackLogText(const string &query) {
	return query.empty() ? query : ShortHash(query);
}

string AclQuackLogError(const string &error) {
	static constexpr const char *PARSER = "Parser Error";
	if (StringUtil::StartsWith(error, PARSER) || error.find("syntax error at or near") != string::npos) {
		return string(PARSER) + ": the statement did not parse (its text is not recorded)";
	}
	return error.substr(0, error.find("\n\nLINE "));
}

string AclQuackLogId(const string &connection_id) {
	if (connection_id.empty()) {
		return connection_id;
	}
	auto dot = connection_id.rfind('.');
	// the label as the node writes it - a client may send anything as an id
	auto label = dot == string::npos || dot > 64 ? string() : connection_id.substr(0, dot + 1);
	for (auto &c : label) {
		c = StringUtil::CharacterIsAlphaNumeric(c) || c == '.' || c == '-' || c == '_' ? c : '?';
	}
	return label + ShortHash(connection_id);
}

bool AclQuackSessionLives(QuackConnection &connection, bool used) {
	try {
		if (!connection.duckdb_connection) {
			return true;
		}
		auto &context = *connection.duckdb_connection->context;
		auto store = PolicyStore::Of(*context.db);
		auto binding = AclBinding::Get(context);
		if (!store || !binding || binding->kind != AclBinding::Kind::SESSION) {
			return true; // no session was opened for it: every statement of it is refused by the authorization
		}
		if (!used && connection.query_state.load() == QuackQueryState::ACTIVE) {
			// a statement at work is the client's work, whatever its client asks meanwhile - unless its result waits,
			// and nobody takes it
			shared_ptr<QuackResultStream> stream;
			{
				annotated_lock_guard<annotated_mutex> guard(connection.statement.lock);
				stream = connection.statement.stream;
			}
			used = stream && !store->stream_pool->Unread(*LedgerOf(context, stream));
		}
		return used ? store->SessionTouch(binding->value) : store->SessionAlive(binding->value);
	} catch (...) {
		return true; // the next look judges it
	}
}

void AclQuackStrangerRefused(DatabaseInstance &db, const string &address) {
	try {
		if (auto store = PolicyStore::Of(db)) {
			store->AuditDoor("quack", "connect_refused", false, "at_capacity", UnidentifiedRefusal(address));
		}
	} catch (...) { // NOLINT: the connection is refused whatever the audit does
	}
}

void AclQuackEndStatement(QuackConnection &connection, const string &reason) {
	if (connection.duckdb_connection) {
		connection.duckdb_connection->Interrupt();
	}
	shared_ptr<QuackResultStream> stream;
	{
		annotated_lock_guard<annotated_mutex> guard(connection.statement.lock);
		stream = connection.statement.stream;
	}
	if (stream) {
		AclQuackAbortStream(connection, *stream, reason);
	}
}

idx_t AclQuackHeartbeatSeconds(DatabaseInstance &db, idx_t asked) {
	auto most = SettingOr(db, "acl_quack_heartbeat_max", ACL_QUACK_HEARTBEAT_MAX_DEFAULT);
	return most == 0 ? asked : MinValue(asked, most);
}

AclQuackPoolGrowth::AclQuackPoolGrowth(shared_ptr<StreamPool> pool_p, weak_ptr<DatabaseInstance> db_p)
    : pool(std::move(pool_p)), db(std::move(db_p)) {
}

AclQuackPoolGrowth::~AclQuackPoolGrowth() {
	Track(0);
}

void AclQuackPoolGrowth::Track(idx_t allocated) {
	if (allocated == bytes) {
		return;
	}
	auto instance = db.lock();
	if (allocated > bytes) {
		auto delta = allocated - bytes;
		if (instance) {
			PoolForce(*instance, delta);
		}
		pool->Grow(delta);
	} else {
		auto delta = bytes - allocated;
		if (instance) {
			PoolFree(*instance, delta);
		}
		pool->Shrink(delta);
	}
	bytes = allocated;
}

idx_t AclQuackPoolGrowth::StepAside() {
	auto stepped = bytes;
	if (stepped > 0) {
		if (auto instance = db.lock()) {
			PoolFree(*instance, stepped);
		}
		pool->StepAside(stepped);
		bytes = 0;
	}
	return stepped;
}

unique_ptr<AclQuackPoolGrowth> AclQuackPoolGrowthFor(ClientContext &context) {
	try {
		auto store = PolicyStore::Of(*context.db);
		if (!store) {
			return nullptr;
		}
		return make_uniq<AclQuackPoolGrowth>(store->stream_pool, context.db->shared_from_this());
	} catch (std::exception &) {
		return nullptr;
	}
}

bool AclQuackPoolShort(ClientContext &context, const shared_ptr<QuackResultStream> &stream) {
	try {
		auto store = PolicyStore::Of(*context.db);
		return store && store->stream_pool->ShortOfRoom(*LedgerOf(context, stream));
	} catch (std::exception &) {
		return false;
	}
}

bool AclQuackPoolPressed(ClientContext &context, const shared_ptr<QuackResultStream> &stream) {
	try {
		auto store = PolicyStore::Of(*context.db);
		return store && store->stream_pool->Pressed(*LedgerOf(context, stream));
	} catch (std::exception &) {
		return false;
	}
}

namespace {

//! The place of the statement a server connection runs, where the sweep of silent clients finds it
struct AclQuackMemoryPlace : public ClientContextState {
	static constexpr const char *KEY = "acl_quack_memory_place";
	mutex lock;
	weak_ptr<MemoryPlace> place;
};

} // namespace

AclQuackStreamSlot::AclQuackStreamSlot(Connection &connection, const shared_ptr<QuackResultStream> &stream_p)
    : deadline(StreamQueueDeadline(*connection.context->db)), stream(stream_p) {
	// a cancel that came when no statement ran is of one that is over, and only a query's own start clears it - after
	// this wait. A cancel of this statement fails its stream before it interrupts: none is lost
	connection.context->ClearInterrupt();
	if (stream->buffer.HasError()) {
		stream->buffer.GetError().Throw();
	}
	auto &db = *connection.context->db;
	store = PolicyStore::Of(db);
	if (!store) {
		return;
	}
	auto &context = *connection.context;
	refusals = make_uniq<MemoryRefusalScope>(context);
	auto limits = AclQuackLimitsOf(context);
	auto want = AclQuackStreamAdmitBytes(db, limits.get());
	auto timeout = std::chrono::seconds(SettingOr(db, "acl_stream_queue_timeout", STREAM_QUEUE_TIMEOUT_DEFAULT));
	bool interrupted = false;
	// spec 085: the session's group's priority orders the line (aging keeps a low one from starving)
	priority = limits ? limits->queue_priority : 0;
	auto entered = std::chrono::steady_clock::now();
	auto passed =
	    store->stream_budget.Acquire([&db, want](idx_t producing) { return AclQuackStreamRoom(db, want, producing); },
	                                 timeout, [&context]() { return context.IsInterrupted(); }, interrupted, priority);
	store->CountQueue("stream", "stream",
	                  passed        ? "admitted"
	                  : interrupted ? "interrupted"
	                                : "refused",
	                  std::chrono::steady_clock::now() - entered);
	if (!passed) {
		if (interrupted) {
			throw InterruptException();
		}
		auto budget = AclNodeStreamBudget(db);
		throw InvalidInputException(
		    "acl: node at capacity - no room for another stream for %llu s (streams hold %s of their %s, %llu "
		    "producing statements); try again or another node",
		    NumericCast<idx_t>(timeout.count()), StringUtil::BytesToHumanReadableString(store->stream_pool->Now().held),
		    StringUtil::BytesToHumanReadableString(budget), store->stream_budget.Now().producing);
	}
	admitted = true;
}

void AclQuackStreamSlot::Planned(ClientContext &context, PhysicalPlan &plan) {
	if (!store) {
		return;
	}
	place.reset(); // the text's statement before this one is over
	string refusal;
	auto ask = MemoryAskOf(context, plan.Root());
	switch (MemoryPlace::Take(
	    *context.db, store, ask, priority, deadline, [&context]() { return context.IsInterrupted(); }, place,
	    refusal)) {
	case MemoryPlace::Outcome::TAKEN:
		break;
	case MemoryPlace::Outcome::INTERRUPTED:
		throw InterruptException();
	case MemoryPlace::Outcome::REFUSED:
		refusals->Refuse(refusal);
	}
	LimitReadThreads(plan, place ? place->Threads() : ask.threads, ask.threads);
	if (place) {
		// spec 259: the error first, which is what the client reads; it wakes a producer that waits for the client
		weak_ptr<ClientContext> running = context.shared_from_this();
		auto held = stream;
		place->EndBy([running, held]() -> shared_ptr<void> {
			held->buffer.SetError(ErrorData(ExceptionType::OUT_OF_MEMORY, NODE_SHORT_OF_MEMORY));
			auto client = running.lock();
			if (client) {
				AclQuackPoolClosed(*client, held);
				client->Interrupt();
			}
			return client;
		});
	}
	auto known = context.registered_state->GetOrCreate<AclQuackMemoryPlace>(AclQuackMemoryPlace::KEY);
	lock_guard<mutex> guard(known->lock);
	known->place = place;
}

AclQuackStreamSlot::~AclQuackStreamSlot() {
	place.reset();
	if (store && admitted) {
		store->stream_budget.Release();
	}
}

void AclQuackEndForgotten(DatabaseInstance &db, QuackConnection &connection) {
	try {
		auto store = PolicyStore::Of(db);
		auto idle = store ? store->FlightStreamIdleSeconds() : 0;
		if (idle <= 0 || !connection.duckdb_connection) {
			return;
		}
		auto &context = *connection.duckdb_connection->context;
		auto known = context.registered_state->Get<AclQuackMemoryPlace>(AclQuackMemoryPlace::KEY);
		if (!known) {
			return;
		}
		shared_ptr<QuackResultStream> stream;
		{
			annotated_lock_guard<annotated_mutex> guard(connection.statement.lock);
			stream = connection.statement.stream;
		}
		shared_ptr<MemoryPlace> place;
		{
			lock_guard<mutex> guard(known->lock);
			place = known->place.lock();
		}
		if (!stream || !place || !place->InLine()) {
			return;
		}
		auto forgotten = store->stream_pool->Unread(*LedgerOf(context, stream), std::chrono::seconds(idle));
		place->SetForgotten(forgotten);
		place.reset(); // the abort waits for the statement, which gives the place back
		if (forgotten && MemoryLineStuck(db, *store) &&
		    AclQuackAbortStream(connection, *stream,
		                        "acl: nobody read this result for " + to_string(idle) +
		                            " s and another statement needed its memory")) {
			store->stream_pool->Released();
		}
	} catch (...) { // the next sweep judges it again
	}
}

AclQuackSeatClaim::AclQuackSeatClaim(DatabaseInstance &db_p, idx_t seated, string &refusal) : db(db_p) {
	auto store = PolicyStore::Of(db);
	if (!store) {
		granted = true; // no acl state to account against: quack's own pool is the bound
		return;
	}
	lock_guard<mutex> guard(store->quack_seat_lock);
	granted = AclQuackAdmit(db, seated + store->quack_seats_claimed, refusal);
	if (granted) {
		store->quack_seats_claimed++;
		counted = true;
	}
}

AclQuackSeatClaim::~AclQuackSeatClaim() {
	if (!counted) {
		return;
	}
	try {
		if (auto store = PolicyStore::Of(db)) {
			lock_guard<mutex> guard(store->quack_seat_lock);
			if (store->quack_seats_claimed > 0) {
				store->quack_seats_claimed--;
			}
		}
	} catch (...) {
	}
}

bool AclQuackAdmit(DatabaseInstance &db, idx_t seated, string &refusal) {
	try {
		auto &config = DBConfig::GetConfig(db);
		auto read = [&](const char *name, idx_t fallback) {
			Value value;
			if (!config.TryGetCurrentSetting(name, value) || value.IsNull()) {
				return fallback;
			}
			return value.GetValue<idx_t>();
		};
		auto per_client = read("acl_quack_client_depth", ACL_QUACK_CLIENT_DEPTH_DEFAULT);
		if (per_client == 0) {
			return true; // no seat accounting: quack's own pool is the only bound
		}
		auto slots = read("acl_quack_server_max_connections", 1024);
		auto seats = MaxValue<idx_t>(1, slots / per_client);
		if (seated < seats) {
			return true;
		}
		refusal = StringUtil::Format("acl: node at capacity - %llu of %llu quack clients seated "
		                             "(acl_quack_server_max_connections %llu / acl_quack_client_depth %llu); "
		                             "try another node",
		                             seated, seats, slots, per_client);
		if (auto store = PolicyStore::Of(db)) {
			store->AuditSessionRefused("quack", "at_capacity", refusal);
		}
		return false;
	} catch (...) {
		return true; // accounting that fails never refuses a client: the pool still bounds the node
	}
}

void AclQuackActAsRefused(DatabaseInstance &db) {
	try {
		if (auto store = PolicyStore::Of(db)) {
			store->AuditSessionRefused("quack", "act_as",
			                           "act_as: the quack door acts for nobody - the Flight door does");
		}
	} catch (...) { // NOLINT: an event that cannot be made never turns a refusal into something else
	}
}

void AclQuackNoteRequestLineage(DatabaseInstance &db, const string &connection_id, const string &parent,
                                const string &root_parent, const string &job) {
	auto store = PolicyStore::Of(db);
	if (!store) {
		return;
	}
	// only a connection the door bound a session to: a request names its connection id before quack
	// has checked it, and an id nobody authenticated would sit in the map (and report) forever
	string handle;
	if (!store->SessionHandleFor(connection_id, handle)) {
		return;
	}
	// spec 109: a parent the transport would drop is not taken. quack's authorization cannot carry a
	// message back, and refusing the statement for a header would read as an access refusal - so the
	// value is left out, said once per connection as a door event, and counted
	string error;
	bool parent_ok = LineageRunRefCheck(parent, error);
	bool root_ok = LineageRunRefCheck(root_parent, error);
	bool first_report = false;
	{
		lock_guard<mutex> guard(store->quack_lineage_lock);
		auto &entry = store->quack_lineage[connection_id];
		entry = {parent_ok ? parent : string(), root_ok ? root_parent : string(), job};
		if ((!parent_ok || !root_ok) && !store->quack_lineage_reported.count(connection_id)) {
			store->quack_lineage_reported.insert(connection_id);
			first_report = true;
		}
	}
	if (!parent_ok || !root_ok) {
		if (store->hooks) {
			store->hooks->Counters().Add("acl.lineage.parent_invalid", {{"door", "quack"}});
		}
		if (first_report) {
			store->AuditDoor("quack", "lineage_parent_invalid", false, "parse",
			                 "x-openlineage-parent / -root-parent: " + error);
		}
	}
}

void AclQuackConnectionGone(DatabaseInstance &db, const string &connection_id, const char *how, const string &note) {
	try {
		if (auto store = PolicyStore::Of(db)) {
			{
				lock_guard<mutex> guard(store->quack_lineage_lock);
				store->quack_lineage.erase(connection_id);
				store->quack_lineage_reported.erase(connection_id);
			}
			store->SessionEndBound(connection_id, how, note);
		}
	} catch (...) {
		// the idle timeout still ends it
	}
}

string AclQuackTakePlacement(DatabaseInstance &db, const string &connection_id) {
	try {
		if (auto store = PolicyStore::Of(db)) {
			lock_guard<mutex> guard(store->quack_placement_lock);
			auto found = store->quack_placements.find(connection_id);
			if (found != store->quack_placements.end()) {
				auto groups = std::move(found->second);
				store->quack_placements.erase(found);
				return groups;
			}
		}
	} catch (...) { // NOLINT: never into the server's CONNECT handler - the refusal's sentence still says it
	}
	return string();
}

string AclQuackConnectionIdPrefix(DatabaseInstance &db) {
	try {
		return NodeLabelIdPrefix(NodeLabel(db));
	} catch (...) { // NOLINT: never into the server's CONNECT handler - an id without a label still works
		return string();
	}
}

string AclQuackNodeLabelCookie(DatabaseInstance &db, const vector<string> &cookie_headers) {
	try {
		return NodeLabelSetCookie(NodeLabel(db), cookie_headers);
	} catch (...) { // NOLINT: never into the HTTP handler - a response without the cookie still works
		return string();
	}
}

namespace {

//! spec 085: the session's limits onto the server connection its statement runs on - the connection
//! is the door's (a client cannot SET on it: spec 068), so its session-scoped batch setting is ours
//! to set, and to clear for a session whose groups name none
void ApplySessionLimits(ClientContext &context, const ResourceLimits &limits) {
	context.registered_state->GetOrCreate<AclQuackSessionLimits>(AclQuackSessionLimits::KEY)->Set(limits);
	optional_ptr<const ConfigurationOption> option;
	auto index = DBConfig::GetConfig(context).TryGetSettingIndex(Identifier("acl_quack_target_batch_bytes"), option);
	if (!index.IsValid()) {
		return;
	}
	auto &settings = ClientConfig::GetConfig(context).user_settings;
	if (limits.batch_bytes.IsValid()) {
		settings.SetUserSetting(index.GetIndex(), Value::UBIGINT(limits.batch_bytes.GetIndex()));
	} else {
		settings.ClearSetting(index.GetIndex());
	}
}

} // namespace

void AclQuackStatementStarting(Connection &connection, const string &connection_id) {
	try {
		// spec 217, a test's: a statement that takes this long before it runs, its connection ACTIVE meanwhile (quack's
		// own emit delays are random)
		auto delay_ms = SettingOr(*connection.context->db, "acl_quack_debug_statement_delay_ms", 0);
		if (delay_ms > 0) {
			ThreadUtil::SleepMs(delay_ms);
		}
		auto store = PolicyStore::Of(*connection.context->db);
		string handle;
		PolicyStore::SessionRef ref;
		if (!store || !store->SessionHandleFor(connection_id, handle) || !store->SessionRefOf(handle, ref)) {
			return;
		}
		ProfileConnectionFor(*connection.context, store->audit, ref.principal, ref.door, ref.traceparent,
		                     ref.profile_override, ref.trace_until_us > Timestamp::GetCurrentTimestamp().value);
		ApplySessionLimits(*connection.context, ref.limits);
	} catch (...) {
		// a profile is never worth the statement
	}
}

bool AclQuackSessionOpened(Connection &connection, const string &connection_id) {
	try {
		auto store = PolicyStore::Of(*connection.context->db);
		string handle;
		if (!store || !store->SessionHandleFor(connection_id, handle)) {
			return true; // no session: every statement of the connection is refused by the authorization
		}
		// spec 200: everything on it is the session's - no text names its principal
		BindSession(*connection.context, handle, "quack", connection_id);
		return PrepareSession(*store, *connection.context, handle, "quack");
	} catch (...) {
		return false; // fail closed: a session whose scripts did not run as written is not served
	}
}

bool AclQuackRecordStatement(StatementType type, const PhysicalOperator &root) {
	return type == StatementType::PRAGMA_STATEMENT && root.type == PhysicalOperatorType::PRAGMA &&
	       IsAclRecordPragma(root.Cast<PhysicalPragma>().info->function.name.GetIdentifierName());
}

void AclQuackStatementCompleted(Connection &connection, const string &connection_id, const string &sql,
                                QueryResult &result) {
	// the connection id is what acl_quack_authenticate bound to a session; a drain on a connection
	// nobody bound was refused at parse and has nothing to complete
	auto store = PolicyStore::Of(*connection.context->db);
	string handle;
	if (!store || !store->SessionHandleFor(connection_id, handle)) {
		return;
	}
	// what makes the statement a drain is the note the override left on the session when the rewrite exempted
	// the call on the AST (spec 042) - never this text, which a client could dress up with a literal
	// or an alias to have an ordinary statement recorded as a load. spec 196: the note carries the hash of
	// the text it was decided in, and the statement that completed must be that text - the server ran
	// exactly what the override read
	auto drain = store->TakeSessionDrain(handle);
	if (drain.first.empty() || drain.second != StatementTextHash(sql)) {
		return; // an ordinary statement: its decision is the override's event
	}
	if (result.HasError()) {
		store->AuditIngest(handle, -1, result.GetError());
		return;
	}
	// an INSERT answers one count row through the default collector, complete by the time the server
	// hands it here (Query is blocking); RowCount/GetValue read the retained rows without moving the
	// cursor the server's own Fetch loop uses next
	int64_t rows = -1;
	if (result.RowCount() == 1 && result.ColumnCount() == 1) {
		auto count = result.Collection().GetValue(0, 0);
		if (!count.IsNull() && count.type().id() == LogicalTypeId::BIGINT) {
			rows = count.GetValue<int64_t>();
		}
	}
	store->AuditIngest(handle, rows, string());
}

void RegisterAclQuackDoor(ExtensionLoader &loader, shared_ptr<PolicyStore> store) {
	// the door's state gauge (spec 069): listeners of this instance serving right now. Through the
	// registry in the object cache, which exists before the pipeline is attached.
	{
		auto &db = loader.GetDatabaseInstance();
		auto hooks = store->hooks; // the instance's registry, or the private one (AuditHooks::Reach)
		weak_ptr<DatabaseInstance> weak_db = db.shared_from_this();
		hooks->Gauges().Register("acl.door.state", {{"door", "quack"}}, "{door}", "listeners serving right now",
		                         [weak_db]() -> int64_t {
			                         auto locked = weak_db.lock();
			                         return locked ? int64_t(AclQuackServerCount(*locked)) : 0;
		                         });
	}
	const LogicalType &v = LogicalType::VARCHAR;
	auto register_text = [&](const string &name, vector<vector<LogicalType>> signatures, const scalar_function_t &fn) {
		ScalarFunctionSet set((Identifier(name)));
		for (auto &arguments : signatures) {
			ScalarFunction function(Identifier(name), std::move(arguments), v, fn);
			MarkAclScalar(function, store);
			set.AddFunction(function);
		}
		loader.RegisterFunction(set);
	};
	// spec 062/063: (uri, token[, mode]) serves in the clear; (uri, token, cert, key[, mode]) serves TLS
	register_text("acl_quack_serve", {{v, v}, {v, v, v}, {v, v, v, v}, {v, v, v, v, v}}, AclQuackServeFunc);
	register_text("acl_quack_stop", {{v}}, AclQuackStopFunc);
	register_text("acl_quack_authorize", {{v, v}}, AclQuackAuthorizeFunc);
	ScalarFunction authenticate(Identifier("acl_quack_authenticate"), {v, v, v}, LogicalType::BOOLEAN,
	                            AclQuackAuthenticateFunc);
	MarkAclScalar(authenticate, store);
	loader.RegisterFunction(authenticate);
}

} // namespace acl
} // namespace duckdb
