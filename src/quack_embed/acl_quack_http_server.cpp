//===----------------------------------------------------------------------===//
// acl_quack_http_server.cpp — the embedded quack door's listener (spec 063)
//
// AclQuackServer is a sibling of quack's HttpQuackServer: it derives the same
// QuackServer base (so the protocol — HandleMessage and the whole connection
// lifecycle — is quack's own, unchanged), but owns the httplib listener so it can
// (1) bind the PUBLIC address directly, (2) terminate TLS here, and (3) answer the
// unauthenticated GET /.well-known/quack-auth. The loopback proxy of spec 062 is
// gone: a remote client's request lands on this one listener.
//
// The ElasticThreadPool and the POST /quack plumbing are copied verbatim from
// quack_http_server.cpp @ f28823d (re-sync on a submodule bump); only the TLS
// branch, the discovery route, and the acl_quack_* settings are acl's.
//
// This TU is force-included with acl_quack_httplib_ns.hpp (CMake) so quack's
// hardcoded `duckdb_httplib::` names resolve onto the OpenSSL namespace when TLS
// is compiled in.
//===----------------------------------------------------------------------===//

#include "duckdb/common/serializer/binary_deserializer.hpp"
#include "duckdb/common/serializer/memory_stream.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"

#include "quack_server.hpp"
#include "quack_message.hpp"
#include "quack_periodic_worker.hpp"
#include "quack_uri.hpp"

#include "acl_door_common.hpp"
#include "acl_door_port.hpp"
#include "acl_quack_server.hpp"
#include "acl_quack_embed.hpp"
#include "acl_quack_load.hpp"
#include "acl_placement.hpp"

#include "acl_quack_door_http.hpp"

#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
#include "mbedtls_wrapper.hpp"
#include <openssl/rand.h>
#endif

#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <cstdlib>
#include <mutex>
#include <thread>
#include <unordered_set>

namespace duckdb {
namespace acl {
namespace {

//! spec 097: a pull surface - its answer given the request's `Authorization` header
using ObservedRoute = std::function<AclQuackObserveAnswer(const string &authorization)>;

//! spec 097: a pull surface's answer onto the wire. The body of a refusal says no more than its status
//! (the audit has the reason); a 401 names the scheme, as RFC 6750 asks.
void RespondObserved(const AclQuackObserveAnswer &answer, const char *content_type, duckdb_httplib::Response &res) {
	res.status = answer.status;
	switch (answer.status) {
	case 200:
		res.set_content(answer.body, content_type);
		return;
	case 401:
		res.set_header("WWW-Authenticate", "Bearer");
		res.set_content("unauthorized\n", "text/plain");
		return;
	case 403:
		res.set_content("forbidden\n", "text/plain");
		return;
	case 503:
		res.set_content("unavailable\n", "text/plain");
		return;
	default:
		res.status = 404;
		res.set_content("not found\n", "text/plain");
	}
}

//! spec 269: the request the calling worker serves is here whole
void RequestArrived() {
	if (auto connection = AclQuackStrangers::Connection::Current()) {
		connection->Arrived();
	}
}

//! Verbatim from quack_http_server.cpp: httplib hands each accepted socket to the task queue as one
//! task spanning the connection's whole keep-alive lifetime, so a fixed pool deadlocks once idle
//! connections pin every worker. This pool grows a thread per connection up to `max_threads` and
//! sheds at the cap (clients retry). In acl's anonymous namespace so a co-loaded quack never clashes.
class ElasticThreadPool final : public duckdb_httplib::TaskQueue {
public:
	explicit ElasticThreadPool(idx_t max_threads_p) : max_threads(max_threads_p) {
	}

	~ElasticThreadPool() override {
		shutdown();
	}

	bool enqueue(std::function<void()> fn) override {
		std::unique_lock<std::mutex> guard(lock);
		JoinFinishedWorkers(guard);
		if (shutting_down) {
			return false;
		}
		if (idle_workers > jobs.size()) {
			jobs.push_back(std::move(fn));
			cv.notify_one();
			return true;
		}
		if (live_workers >= max_threads) {
			return false;
		}
		jobs.push_back(std::move(fn));
		try {
			workers.emplace_back(&ElasticThreadPool::WorkerLoop, this);
		} catch (...) {
			jobs.pop_back();
			return false;
		}
		live_workers++;
		return true;
	}

	void shutdown() override {
		std::unique_lock<std::mutex> guard(lock);
		if (!shutting_down) {
			shutting_down = true;
			cv.notify_all();
		}
		done_cv.wait(guard, [&] { return live_workers == 0; });
		JoinFinishedWorkers(guard);
	}

private:
	void WorkerLoop() {
		std::unique_lock<std::mutex> guard(lock);
		for (;;) {
			idle_workers++;
			bool has_work = cv.wait_for(guard, std::chrono::milliseconds(IDLE_WORKER_TIMEOUT_MS),
			                            [&] { return !jobs.empty() || shutting_down; });
			idle_workers--;
			if (!jobs.empty()) {
				auto fn = std::move(jobs.front());
				jobs.pop_front();
				guard.unlock();
				fn();
				guard.lock();
				continue;
			}
			if (shutting_down || !has_work) {
				break;
			}
		}
		live_workers--;
		finished_workers.insert(std::this_thread::get_id());
		if (shutting_down && live_workers == 0) {
			done_cv.notify_all();
		}
	}

	void JoinFinishedWorkers(std::unique_lock<std::mutex> &guard) {
		if (finished_workers.empty()) {
			return;
		}
		std::vector<std::thread> to_join;
		for (auto it = workers.begin(); it != workers.end();) {
			if (finished_workers.count(it->get_id())) {
				finished_workers.erase(it->get_id());
				to_join.push_back(std::move(*it));
				it = workers.erase(it);
			} else {
				++it;
			}
		}
		guard.unlock();
		for (auto &thread : to_join) {
			thread.join();
		}
		guard.lock();
	}

	static constexpr uint64_t IDLE_WORKER_TIMEOUT_MS = 30000;

	const idx_t max_threads;
	std::mutex lock;
	std::condition_variable cv;
	std::condition_variable done_cv;
	std::deque<std::function<void()>> jobs;
	std::vector<std::thread> workers;
	std::unordered_set<std::thread::id> finished_workers;
	idx_t live_workers = 0;
	idx_t idle_workers = 0;
	bool shutting_down = false;
};

#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
//! The door mints session ids and server tokens from a CSPRNG. duckdb's default crypto module is
//! read-only (it refuses to hand out an RNG unless httpfs is loaded), and its bundled mbedtls RNG is a
//! non-crypto PRNG (RandomEngine) gated behind `force_mbedtls_unsafe` — unfit for auth tokens. We
//! already link OpenSSL for Arrow Flight, so the door's RNG comes from OpenSSL's `RAND_bytes`. The
//! rest of the EncryptionUtil surface (Hash/Hmac) is inherited from duckdb's mbedtls factory, which is
//! correct and ungated; the door never encrypts through the util, so the cipher path stays the base's.
struct AclDoorRandomState : public EncryptionState {
	explicit AclDoorRandomState(unique_ptr<EncryptionStateMetadata> metadata) : EncryptionState(std::move(metadata)) {
	}
	void GenerateRandomData(data_ptr_t data, idx_t len) override {
		if (RAND_bytes(data, NumericCast<int>(len)) != 1) {
			throw InternalException("OpenSSL RAND_bytes failed");
		}
	}
};

struct AclDoorCryptoUtil : public duckdb_mbedtls::MbedTlsWrapper::AESStateMBEDTLSFactory {
	shared_ptr<EncryptionState> CreateEncryptionState(unique_ptr<EncryptionStateMetadata> metadata) const override {
		return make_shared_ptr<AclDoorRandomState>(std::move(metadata));
	}
};

std::mutex g_crypto_lock;

//! Give the instance a real crypto module for the server's RNG if it has none — WITHOUT loading httpfs
//! or the unsafe mbedtls flag. Only-if-empty, so a loaded httpfs (its own OpenSSL util) always wins,
//! and only at serve time, so a non-serving instance keeps duckdb's default crypto posture. The lock
//! keeps two concurrent serves from racing on the shared_ptr assignment.
void EnsureDoorCryptoModule(ClientContext &context) {
	auto &config = DBConfig::GetConfig(*context.db);
	std::lock_guard<std::mutex> guard(g_crypto_lock);
	if (!config.encryption_util) {
		config.encryption_util = make_shared_ptr<AclDoorCryptoUtil>();
	}
}
#endif

enum class AclServerState { WAITING_TO_START, RUNNING, CLOSED };

//! The acl-owned listener. Same base as HttpQuackServer, same POST /quack protocol; the difference is
//! the public bind, the TLS branch and the discovery route.
class AclQuackServer : public QuackServer {
public:
	AclQuackServer(ClientContext &context, const QuackUri &uri_p, const string &token_p, const string &cert_pem,
	               const string &key_pem, std::function<string()> wellknown, std::function<bool()> draining,
	               ObservedRoute metrics, ObservedRoute node_load, bool discovery, const AclQuackServeConfig &cfg);
	~AclQuackServer() override;

	void StopAccepting() override;
	void Close() override;

	//! True once the DatabaseInstance that served this listener is gone. A server left in the registry
	//! by an instance destroyed without acl_quack_stop is a leak, not a live door - a later serve of
	//! the same address reclaims it rather than refusing forever (spec 062 review, kept in 063).
	bool OwnerExpired() const {
		return db_ptr.expired();
	}
	//! Whether this database instance opened the server: the registry is per process, and a stop or
	//! a "last door" count from another instance would act on the wrong sessions (the 2026-09-03
	//! review).
	bool OwnedBy(const DatabaseInstance &db) const {
		auto owner = db_ptr.lock();
		return owner.get() == &db;
	}

private:
	static void ListenThread(AclQuackServer *self);
	//! What no message starts: the clients that went silent (specs 230, 269), the sessions that ended (269)
	void Sweep();
	//! spec 140: hand the TLS context a renewed pair (already judged whole by the watcher)
	bool UpdateCertificate(const string &cert_pem, const string &key_pem);

	//! spec 269: before the server, whose workers stand in it
	AclQuackStrangers strangers;
	std::unique_ptr<duckdb_httplib::Server> server;
	//! spec 140: the watcher of a door served from local files, stopped before the listener (the flight
	//! build's, with its OpenSSL); and the door's withdrawal of what it said of its certificate
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
	unique_ptr<DoorCertificateWatcher> certificate;
#endif
	std::function<void()> certificate_forget;
	std::mutex state_lock;
	AclServerState server_state = AclServerState::WAITING_TO_START;
	std::function<string()> wellknown;
	std::function<bool()> draining;
	ObservedRoute metrics;
	ObservedRoute node_load;
	//! spec 230: judges the silent clients' results - nothing else does while no message comes
	QuackPeriodicWorker sweep;
	//! spec 269: ends the overdue strangers - its own, since the sweep may wait for a statement's end
	QuackPeriodicWorker strangers_watch;
};

AclQuackServer::AclQuackServer(ClientContext &context, const QuackUri &uri_p, const string &token_p,
                               const string &cert_pem, const string &key_pem, std::function<string()> wellknown_p,
                               std::function<bool()> draining_p, ObservedRoute metrics_p, ObservedRoute node_load_p,
                               bool discovery, const AclQuackServeConfig &cfg)
    : QuackServer(context, uri_p, token_p), certificate_forget(cfg.certificate_forget),
      wellknown(std::move(wellknown_p)), draining(std::move(draining_p)), metrics(std::move(metrics_p)),
      node_load(std::move(node_load_p)) {
	if (!cert_pem.empty() || !key_pem.empty()) {
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
		if (cert_pem.empty() || key_pem.empty()) {
			throw IOException("acl_quack_serve: TLS needs both a certificate and a key");
		}
		duckdb_httplib::SSLServer::PemMemory pem {};
		pem.cert_pem = cert_pem.c_str();
		pem.cert_pem_len = cert_pem.size();
		pem.key_pem = key_pem.c_str();
		pem.key_pem_len = key_pem.size();
		auto tls = make_uniq<AclQuackHttpsListener>(strangers, pem);
		if (!tls->is_valid()) {
			throw IOException("acl_quack_serve: the TLS context refused the certificate/key pair");
		}
		server = std::move(tls);
		// spec 140: what the load report says of the door's certificate - a watched door's watcher keeps
		// saying it, and swaps a renewed pair into the TLS context for the new handshakes
		if (!cfg.cert_path.empty() && cfg.certificate_refresh > 0) {
			certificate = make_uniq<DoorCertificateWatcher>(
			    "quack", cfg.cert_path, cfg.key_path, cfg.certificate_refresh, cert_pem, key_pem,
			    [this](const string &cert, const string &key) { return UpdateCertificate(cert, key); },
			    cfg.certificate_report);
		} else if (cfg.certificate_report) {
			DoorCertificateStatus status;
			status.door = "quack";
			status.refreshed_at =
			    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
			        .count();
			string error_class;
			CheckCertificatePair(cert_pem, key_pem, status.not_after, error_class);
			cfg.certificate_report(status, false);
		}
#else
		throw IOException("acl_quack_serve: TLS needs a build that carries OpenSSL (the flight build) - "
		                  "this build serves cleartext only");
#endif
	} else {
		server = make_uniq<AclQuackHttpListener>(strangers);
	}

	// spec 280: before the listener serves anybody
	auto owner_db = db_ptr;
	strangers.most_per_address = [owner_db]() -> int64_t {
		auto owner = owner_db.lock();
		return owner ? MostUnidentifiedPerAddress(*owner) : 0;
	};
	strangers.refused = [owner_db](const string &address) {
		if (auto owner = owner_db.lock()) {
			acl::AclQuackStrangerRefused(*owner, address);
		}
	};

	auto &db_config = DBConfig::GetConfig(*context.db);
	Value max_connections_val = Value::UBIGINT(1024);
	db_config.TryGetCurrentSetting("acl_quack_server_max_connections", max_connections_val);
	auto max_connections = MaxValue<idx_t>(1, max_connections_val.GetValue<idx_t>());
	Value keep_alive_timeout_val = Value::UBIGINT(300);
	db_config.TryGetCurrentSetting("acl_quack_server_keep_alive_timeout", keep_alive_timeout_val);
	auto keep_alive_timeout = MaxValue<idx_t>(1, keep_alive_timeout_val.GetValue<idx_t>());

	server->new_task_queue = [max_connections] {
		return new ElasticThreadPool(max_connections);
	};
	server->set_keep_alive_max_count(1 << 20);
	server->set_keep_alive_timeout(NumericCast<time_t>(keep_alive_timeout));
	server->set_tcp_nodelay(true);
	// spec 273: the port is this door's alone - httplib's default lets another process listen on it beside us, and the
	// kernel deals the clients out between the two
	server->set_socket_options([](socket_t sock) {
#ifdef _WIN32
		duckdb_httplib::set_socket_opt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1);
#else
		duckdb_httplib::set_socket_opt(sock, SOL_SOCKET, SO_REUSEADDR, 1);
#endif
	});

	// spec 269: nothing but these two routes has a body to read
	server->set_pre_routing_handler([](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
		if (req.path != "/quack" && req.path != "/acl/token") {
			RequestArrived();
			if (duckdb_httplib::detail::has_framed_body(req)) {
				res.set_header("Connection", "close");
				res.status = 404;
				return duckdb_httplib::Server::HandlerResponse::Handled;
			}
		}
		return duckdb_httplib::Server::HandlerResponse::Unhandled;
	});

	server->Get("/", [](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
		res.set_content("This is a DuckDB Quack RPC endpoint. Use ATTACH 'quack:...' to connect here.\n", "text/plain");
	});

	// Unauthenticated discovery, by design: the same class of fact OIDC discovery itself publishes -
	// where to authenticate, nothing about who may. Composed per request, so it tracks policy live.
	// `mode := 'plain'` leaves it off entirely - a bare quack server.
	if (discovery) {
		auto wk = wellknown;
		auto dr = draining;
		server->Get("/.well-known/quack-auth",
		            [wk, dr](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
			            // A draining node (spec 066) answers 503 here BEFORE the document: this route is what a
			            // load balancer's health check watches, and new connections are refused anyway.
			            if (dr && dr()) {
				            res.status = 503;
				            res.set_content("draining", "text/plain");
				            return;
			            }
			            res.set_content(wk ? wk() : "{\"issuers\":[]}", "application/json");
		            });
	}

	// spec 192: the door is the token endpoint of its own users - the OAuth password grant, nothing else, so a client's
	// provider secret (spec 061) and a driver's password flow sign a native user in unchanged. Its discovery document
	// names the door as the client reached it: a Host of anything but a host and a port is refused. TLS only.
	if (discovery && cfg.sign_in && !cert_pem.empty()) {
		auto host_ok = [](const string &host) {
			if (host.empty() || host.size() > 255) {
				return false;
			}
			for (auto c : host) {
				if (!StringUtil::CharacterIsAlphaNumeric(c) && c != '.' && c != '-' && c != ':' && c != '[' &&
				    c != ']') {
					return false;
				}
			}
			return true;
		};
		server->Get("/.well-known/openid-configuration",
		            [host_ok](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			            auto host = req.get_header_value("Host");
			            if (!host_ok(host)) {
				            res.status = 400;
				            res.set_content("bad host\n", "text/plain");
				            return;
			            }
			            auto base = "https://" + host;
			            res.set_content("{\"issuer\":\"" + base + "\",\"token_endpoint\":\"" + base +
			                                "/acl/token\",\"grant_types_supported\":[\"password\"]}",
			                            "application/json");
		            });
		auto si = cfg.sign_in;
		server->Post("/acl/token", [si](const duckdb_httplib::Request &req, duckdb_httplib::Response &res,
		                                const duckdb_httplib::ContentReader &content_reader) {
			res.set_header("Cache-Control", "no-store");
			auto refuse = [&](const char *error) {
				res.status = 400;
				res.set_content(string("{\"error\":\"") + error + "\"}", "application/json");
			};
			string form;
			if (req.is_multipart_form_data() || !content_reader([&](const char *data, size_t size) {
				    if (size > AclQuackReceiver::STRANGER_MAX - form.size()) {
					    return false;
				    }
				    form.append(data, size);
				    return true;
			    })) {
				res.set_header("Connection", "close"); // the rest of it is not read
				refuse("invalid_request");
				return;
			}
			RequestArrived();
			duckdb_httplib::Params params;
			duckdb_httplib::detail::parse_query_text(form, params);
			auto given = [&](const char *name) {
				auto entry = params.find(name);
				return entry == params.end() ? string() : string(entry->second);
			};
			if (given("grant_type") != "password") {
				refuse("unsupported_grant_type");
				return;
			}
			if (!params.count("username") || !params.count("password")) {
				refuse("invalid_request");
				return;
			}
			auto answer = si(given("username"), given("password"), req.remote_addr);
			res.status = answer.status;
			res.set_content(answer.body, "application/json");
		});
	}

	// spec 069: GET /metrics, opt-in (`acl_metrics_endpoint`) - the Prometheus text of acl_metrics(),
	// composed per request so a SET after the serve takes effect; 404 while off, like a route that is
	// not there. Since spec 097 only to a bearer token whose roles hold `observe` (or opened by the
	// operator with `acl_observe_unauthenticated`): counts and states of the node, never a handle, a
	// principal or an object name (the bounded attribute sets of acl_metrics()).
	if (metrics) {
		auto mt = metrics;
		server->Get("/metrics", [mt](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			RespondObserved(mt(req.get_header_value("Authorization")), "text/plain; version=0.0.4; charset=utf-8", res);
		});
	}

	// spec 079: GET /.well-known/acl-node, the load report an orchestrator routes by - behind the same
	// switch as /metrics (`acl_metrics_endpoint`), 404 while off; counts and states, like /metrics
	if (node_load) {
		auto nl = node_load;
		server->Get("/.well-known/acl-node", [nl](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			RespondObserved(nl(req.get_header_value("Authorization")), "application/json", res);
		});
	}

	server->Options("/quack", [](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
		res.set_header("Access-Control-Allow-Origin", "*");
		res.set_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
		res.set_header("Access-Control-Allow-Headers", "*");
		res.status = 204;
	});

	server->Post("/quack", [&](const duckdb_httplib::Request &req, duckdb_httplib::Response &res,
	                           const duckdb_httplib::ContentReader &content_reader) {
		res.set_header("Access-Control-Allow-Origin", "*");
		// spec 134: the node's label, for a front that keeps the connection on this node by cookie - set
		// before the message is handled, so every answer carries it, a refusal included
		if (auto owner = db_ptr.lock()) {
			vector<string> cookies;
			for (auto range = req.headers.equal_range("Cookie"); range.first != range.second; ++range.first) {
				cookies.push_back(range.first->second);
			}
			auto cookie = acl::AclQuackNodeLabelCookie(*owner, cookies);
			if (!cookie.empty()) {
				res.set_header("Set-Cookie", cookie);
			}
		}
		if (req.has_header("x-acl-act-as")) {
			// spec 223: acting for a user is the Flight door's - a quack client sends one header set per connection,
			// and a pool needs one user per call. Refused before anything is read
			if (auto owner = db_ptr.lock()) {
				acl::AclQuackActAsRefused(*owner);
			}
			res.status = 403;
			res.set_content("acl: act_as is the Flight door's - a quack client sends one header set per connection",
			                "text/plain");
			return;
		}
		// spec 245: the body is written into the database's memory - a bulk load's batch waits for its INSERT in it.
		// Spec 269: as much of it as its header allows - who the door does not know sends little
		AclQuackReceiver receiver(db_ptr, req.get_header_value_u64("Content-Length"), [this](const string &id) {
			if (!GetConnection(id)) {
				return false;
			}
			if (auto connection = AclQuackStrangers::Connection::Current()) {
				connection->Known();
			}
			return true;
		});
		auto whole = !req.is_multipart_form_data() &&
		             content_reader([&](const char *data, size_t size) { return receiver.Write(data, size); });
		RequestArrived();
		if (!whole || !receiver.Seal()) {
			res.set_header("Connection", "close"); // the rest of it is not read
			MemoryStream answer;
			ErrorResponse(receiver.Refusal()).ToMemoryStream(answer);
			res.status = 200; // quack's errors are answers; httplib put its own for a body not taken whole
			res.set_content((const char *)answer.GetData(), answer.GetPosition(), "application/vnd.duckdb");
			return;
		}
		auto &stream = receiver.Stream();
		// spec 107: the request's lineage context, noted by its connection for the authorization callback
		auto parent = req.get_header_value("x-openlineage-parent");
		auto root_parent = req.get_header_value("x-openlineage-root-parent");
		auto job = req.get_header_value("x-openlineage-job");
		if (!parent.empty() || !root_parent.empty() || !job.empty()) {
			try {
				stream.Rewind();
				BinaryDeserializer peek(stream);
				auto header = QuackMessage::DeserializeHeader(peek);
				auto owner = db_ptr.lock();
				if (owner && !header.connection_id.empty()) {
					acl::AclQuackNoteRequestLineage(*owner, header.connection_id, parent, root_parent, job);
				}
			} catch (...) {
				// a message that does not parse is HandleMessage's to refuse
			}
		}
		// quack 3bc63c0 (#360): the request's log row carries the caller's address as the transport saw it
		auto response = HandleMessage(stream, req.remote_addr);
		if (response->Type() == MessageType::CONNECTION_RESPONSE) {
			if (auto connection = AclQuackStrangers::Connection::Current()) {
				connection->Known(); // seated: no stranger any more (spec 280)
			}
		}
		if (response->Type() == MessageType::ERROR_RESPONSE) {
			// spec 096 addendum: a CONNECT refused by placement names the groups that serve the principal
			auto &extra = response->Cast<ErrorResponse>().Error().ExtraInfo();
			auto groups = extra.find(acl::QUACK_PLACEMENT_INFO);
			if (groups != extra.end()) {
				res.set_header(acl::RESOURCE_GROUPS_HEADER, groups->second);
			}
		}
		auto raw = response->RawPayload();
		if (raw) {
			// already serialized: httplib sends the bytes with no copy (quack f4328c5: the wire header
			// is prepended, so the body starts at RawPayloadStart())
			auto body_start = response->RawPayloadStart();
			auto data = const_char_ptr_cast(raw->GetData()) + body_start;
			auto size = raw->GetPosition() - body_start;
			shared_ptr<QuackMessage> owned(std::move(response));
			res.set_content_provider(size, "application/vnd.duckdb",
			                         [owned, data](size_t offset, size_t length, duckdb_httplib::DataSink &sink) {
				                         sink.write(data + offset, length);
				                         return true;
			                         });
		} else {
			// not into the request's stream: a load's batch is read from it still
			MemoryStream answer;
			response->ToMemoryStream(answer);
			res.set_content((const char *)answer.GetData(), answer.GetPosition(), "application/vnd.duckdb");
		}
	});

	if (!server->is_valid()) {
		throw IOException("acl_quack_serve: failed to instantiate the server at %s", uri_p.Http());
	}

	bool success;
	if (uri_p.Port() == 0) {
		int actual_port = server->bind_to_any_port(uri_p.Host());
		success = actual_port >= 0;
		if (success) {
			uri = QuackUri(uri_p, NumericCast<uint16_t>(actual_port));
		}
	} else {
		acl::RequirePortFree(uri_p.Host(), uri_p.Port(), "acl_quack_serve");
		success = server->bind_to_port(uri_p.Host(), uri_p.Port());
	}
	if (!success) {
		throw IOException("acl_quack_serve: failed to bind %s (address in use, permission denied, or invalid "
		                  "host/port)",
		                  uri_p.Http());
	}

	server_state = AclServerState::WAITING_TO_START;
	listen_threads.emplace_back(ListenThread, this);
	sweep.Start([this] { return milliseconds(AclQuackUnreadSweepMs(db_ptr)); }, [this] { Sweep(); });
	strangers_watch.Start([] { return milliseconds(1000); }, [this] { strangers.EndOverdue(); });
}

void AclQuackServer::Sweep() {
	auto db = db_ptr.lock();
	if (!db) {
		return;
	}
	vector<shared_ptr<QuackConnection>> connections;
	{
		std::lock_guard<std::mutex> guard(active_connections_mutex);
		for (auto &entry : active_connections) {
			connections.push_back(entry.second);
		}
	}
	for (auto &connection : connections) {
		if (!AclQuackSessionLives(*connection)) {
			// spec 269: the session ended - killed, expired, idle, its user dropped - and the connection with it
			if (DisconnectConnection(connection->connection_id)) {
				AclQuackEndStatement(*connection, "acl: the session has ended on this node");
				AclQuackConnectionGone(*db, connection->connection_id, "client");
			}
			continue;
		}
		AclQuackReleaseUnread(*db, *connection);
		AclQuackEndForgotten(*db, *connection);
	}
}

void AclQuackServer::ListenThread(AclQuackServer *self) {
	D_ASSERT(self->server);
	{
		std::lock_guard<std::mutex> guard(self->state_lock);
		if (self->server_state != AclServerState::WAITING_TO_START) {
			return;
		}
		self->server_state = AclServerState::RUNNING;
	}
	try {
		self->server->listen_after_bind();
	} catch (...) {
		self->server_state = AclServerState::CLOSED;
	}
}

bool AclQuackServer::UpdateCertificate(const string &cert_pem, const string &key_pem) {
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
	return static_cast<AclQuackHttpsListener *>(server.get())->Renew(cert_pem.c_str(), key_pem.c_str());
#else
	return false;
#endif
}

void AclQuackServer::StopAccepting() {
	// spec 140: the watcher first - nothing swaps into a context being torn down - then what it said
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
	if (certificate) {
		certificate->Stop();
	}
#endif
	if (certificate_forget) {
		auto forget = std::move(certificate_forget);
		certificate_forget = nullptr;
		forget();
	}
	{
		std::lock_guard<std::mutex> guard(state_lock);
		if (server_state == AclServerState::RUNNING) {
			server->wait_until_ready();
			server->stop();
			server->decommission();
		}
		server_state = AclServerState::CLOSED;
	}
	strangers_watch.Stop();
	sweep.Stop(); // after the listener: a release that waits for its statement's end holds no port
}

void AclQuackServer::Close() {
	StopAccepting();
	for (auto &thread : listen_threads) {
		if (thread.joinable()) {
			thread.join();
		}
	}
}

AclQuackServer::~AclQuackServer() {
	try {
		AclQuackServer::Close();
	} catch (std::exception &) {
	}
}

//! Process-wide registry of embedded servers, keyed by canonical uri (host:port). Mirrors quack's own
//! per-instance map, but acl's door is one-per-process by uri and the ops surface stays tiny.
//!
//! Never destroyed (spec 084). A server's connections hold its instance, so a door nobody stopped keeps
//! the instance alive until the process ends - quack's own per-instance map is the same cycle, and a
//! leak at exit there. A static map would instead be destroyed among the static destructors, and the
//! instance with it: closing an attached quack client's catalog then runs httpfs's curl client
//! destructor on a mutex already gone ("mutex lock failed: Invalid argument", abort). The mutex is
//! leaked for the same reason - it may be taken after its static twin would have died.
std::mutex &ServersLock() {
	static auto *lock = new std::mutex();
	return *lock;
}
std::map<string, unique_ptr<AclQuackServer>> &Servers() {
	static auto *servers = new std::map<string, unique_ptr<AclQuackServer>>();
	return *servers;
}

//! At exit, a door still open stops accepting: the listener ends and the port is released before the
//! static destructors run, and nothing else is torn down - the instance behind it is left as the
//! process leaves it (spec 084). Registered once, at the first serve.
void StopAcceptingAtExit() {
	std::lock_guard<std::mutex> guard(ServersLock());
	for (auto &entry : Servers()) {
		try {
			entry.second->StopAccepting();
		} catch (...) { // NOLINT: nothing may escape an exit handler
		}
	}
}

void RegisterExitStop() {
	static std::once_flag once;
	std::call_once(once, [] { std::atexit(StopAcceptingAtExit); });
}

} // namespace

string StartAclQuackServer(ClientContext &context, const AclQuackServeConfig &cfg, string &actual_uri_out) {
	try {
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
		// The server's token/session RNG needs a crypto module; give it OpenSSL's before it starts, so a
		// plain flight build serves with neither `LOAD httpfs` nor `force_mbedtls_unsafe`.
		EnsureDoorCryptoModule(context);
#endif
		// The server always listens without SSL at the socket level UNLESS we hand it cert/key; the
		// QuackUri's own ssl flag is about how a CLIENT dials, so build it cleartext here.
		QuackUri listen_uri(cfg.uri, /* ssl */ false);

		// Reclaim a leaked server of a dead instance BEFORE we bind, so its port is actually freed - a
		// live zombie still holding the port would otherwise fail our bind before we ever got here
		// (don't rely on SO_REUSEPORT). Keyed by the requested uri; an auto-port :0 serve never
		// collides, so it needs no reclaim. A live server on this address is refused, untouched.
		{
			unique_ptr<AclQuackServer> zombie;
			{
				std::lock_guard<std::mutex> guard(ServersLock());
				auto existing = Servers().find(listen_uri.CanonicalUri());
				if (existing != Servers().end()) {
					if (!existing->second->OwnerExpired()) {
						return "a server is already listening on " + listen_uri.CanonicalUri();
					}
					zombie = std::move(existing->second);
					Servers().erase(existing);
				}
			}
			if (zombie) {
				zombie->StopAccepting(); // free the listening socket now
				zombie.reset();          // join the listener outside the lock
			}
		}

		auto server =
		    make_uniq<AclQuackServer>(context, listen_uri, cfg.token, cfg.cert_pem, cfg.key_pem, cfg.wellknown,
		                              cfg.draining, cfg.metrics, cfg.node_load, cfg.discovery, cfg);
		auto key = server->ListenUri().CanonicalUri();
		actual_uri_out = server->ListenUri().Uri();
		RegisterExitStop();
		std::lock_guard<std::mutex> guard(ServersLock());
		if (Servers().find(key) != Servers().end()) {
			// another serve took this address between our reclaim and our bind
			return "a server is already listening on " + key;
		}
		Servers().emplace(key, std::move(server));
		return "";
	} catch (IOException &) {
		// a bind or PEM failure is the environment's, not the policy's: it keeps its IO class all the
		// way to the caller (the error contract, website/docs/security.md section 8)
		throw;
	} catch (std::exception &ex) {
		string message = ex.what();
		// The server's token/session RNG needs a writable crypto module; without one the raw mbedtls
		// message is opaque. Point at the fix acl deployments already use (httpfs is loaded for JWKS).
		if (message.find("crypto module") != string::npos || message.find("force_mbedtls_unsafe") != string::npos) {
			return "the server needs a writable crypto module for its token/session RNG - "
			       "`LOAD httpfs` (the usual choice, also used for JWKS) or `SET force_mbedtls_unsafe='true'` "
			       "before serving. (" +
			       message + ")";
		}
		return message;
	}
}

bool StopAclQuackServer(const DatabaseInstance &caller, const string &uri) {
	unique_ptr<AclQuackServer> gone;
	{
		std::lock_guard<std::mutex> guard(ServersLock());
		QuackUri parsed(uri, false);
		auto it = Servers().find(parsed.CanonicalUri());
		if (it == Servers().end()) {
			return false;
		}
		if (!it->second->OwnedBy(caller)) {
			throw BinderException("acl_quack_stop: the server on %s belongs to another database instance", uri);
		}
		gone = std::move(it->second);
		Servers().erase(it);
	}
	// Stop accepting (frees the port), then tear down fully and SYNCHRONOUSLY - joining the listener
	// and the worker pool here rather than on a detached thread. The detach saved the caller a moment
	// on a busy server, but a detached teardown racing process exit is exactly what left a joinable
	// std::thread to be destroyed under us on Linux ("terminate called without an active exception").
	gone->StopAccepting();
	gone.reset();
	return true;
}

vector<AclQuackDoorLoad> AclQuackDoorLoads(const DatabaseInstance &db) {
	std::lock_guard<std::mutex> guard(ServersLock());
	vector<AclQuackDoorLoad> loads;
	for (auto &entry : Servers()) {
		if (entry.second->OwnedBy(db)) {
			AclQuackDoorLoad load;
			load.uri = entry.second->ListenUri().CanonicalUri();
			load.seated = entry.second->ActiveConnectionCount();
			loads.push_back(std::move(load));
		}
	}
	return loads;
}

idx_t AclQuackServerCount(const DatabaseInstance &db) {
	std::lock_guard<std::mutex> guard(ServersLock());
	idx_t count = 0;
	for (auto &entry : Servers()) {
		if (entry.second->OwnedBy(db)) {
			count++;
		}
	}
	return count;
}

} // namespace acl
} // namespace duckdb
