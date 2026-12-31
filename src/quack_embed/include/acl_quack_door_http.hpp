//===----------------------------------------------------------------------===//
// acl_quack_door_http.hpp — how long the quack listener waits for a client it does not know (spec 269)
//
// httplib gives a connection one worker for its whole life and one wait, the same before its first request as between
// two of a client at work. Here a connection waits FIRST_WAIT_SECONDS for a request, the TLS handshake and a request
// that comes a byte at a time included, until it carried a message of a quack connection the door seated.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_stranger_count.hpp"
#include "httplib.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <set>

namespace duckdb {
namespace acl {

//! The connections nobody is known on yet. The door's periodic worker ends those past their time: a worker that reads
//! the socket cannot be told otherwise
class AclQuackStrangers {
public:
	static constexpr int64_t FIRST_WAIT_SECONDS = 10;

	//! spec 280: `acl_max_unidentified_per_address` as it stands, and what is made of a refusal
	std::function<int64_t()> most_per_address;
	std::function<void(const std::string &address)> refused;

	//! One accepted socket, from its accept to its close, on the worker that serves it
	class Connection {
	public:
		Connection(AclQuackStrangers &strangers_p, socket_t sock_p, const std::string &address)
		    : strangers(strangers_p), sock(sock_p) {
			before = Current();
			admitted = strangers.Admit(place, address);
			if (!admitted) {
				return;
			}
			std::lock_guard<std::mutex> guard(strangers.lock);
			strangers.open.insert(this);
			Current() = this;
			WaitLocked();
		}
		~Connection() {
			std::lock_guard<std::mutex> guard(strangers.lock);
			strangers.open.erase(this);
			Current() = before;
		}
		//! False: its address has as many strangers here as it may, and the connection is closed unread
		bool Admitted() const {
			return admitted;
		}
		//! The request is here, and what is made of it takes its time
		void Arrived() {
			std::lock_guard<std::mutex> guard(strangers.lock);
			waits = false;
		}
		//! It carries a message of a connection the door seated: from now on it waits as the door's setting says
		void Known() {
			std::lock_guard<std::mutex> guard(strangers.lock);
			known = true;
			waits = false;
			place.Leave();
		}
		//! The request was answered: the next one
		void Next() {
			std::lock_guard<std::mutex> guard(strangers.lock);
			if (!known) {
				WaitLocked();
			}
		}
		bool IsKnown() const {
			std::lock_guard<std::mutex> guard(strangers.lock);
			return known;
		}
		//! The connection the calling worker serves
		static Connection *&Current() {
			static thread_local Connection *current = nullptr;
			return current;
		}

	private:
		friend class AclQuackStrangers;
		void WaitLocked() {
			waits = true;
			until = std::chrono::steady_clock::now() + std::chrono::seconds(FIRST_WAIT_SECONDS);
		}
		AclQuackStrangers &strangers;
		socket_t sock;
		Connection *before = nullptr;
		StrangerCount::Place place;
		bool admitted = true;
		bool known = false;
		bool waits = false;
		std::chrono::steady_clock::time_point until;
	};

	void EndOverdue() {
		std::lock_guard<std::mutex> guard(lock);
		auto now = std::chrono::steady_clock::now();
		for (auto connection : open) {
			if (connection->waits && now > connection->until) {
				connection->waits = false;
				// its worker closes it: the number is this socket's until the Connection is gone
				duckdb_httplib::detail::shutdown_socket(connection->sock);
			}
		}
	}

private:
	bool Admit(StrangerCount::Place &place, const std::string &address) {
		if (!most_per_address || count->Take(place, address, most_per_address())) {
			return true;
		}
		if (refused && count->Tells()) {
			refused(address);
		}
		return false;
	}

	shared_ptr<StrangerCount> count = make_shared_ptr<StrangerCount>();
	std::mutex lock;
	std::set<Connection *> open;
};

//! httplib's process_server_socket_core with the wait of a stranger. `request(close_connection, connection_closed)`
template <class REQUEST>
bool AclQuackServeSocket(const std::atomic<socket_t> &listener, socket_t sock,
                         AclQuackStrangers::Connection &connection, size_t max_requests, time_t keep_alive_seconds,
                         REQUEST request) {
	bool ok = false;
	for (auto left = max_requests; left > 0; left--) {
		auto wait = connection.IsKnown() ? keep_alive_seconds
		                                 : std::min<time_t>(keep_alive_seconds, AclQuackStrangers::FIRST_WAIT_SECONDS);
		if (!duckdb_httplib::detail::keep_alive(listener, sock, wait)) {
			break;
		}
		bool closed = false;
		ok = request(left == 1, closed);
		if (!ok || closed) {
			break;
		}
		connection.Next();
	}
	return ok;
}

//! The clear listener
class AclQuackHttpListener : public duckdb_httplib::Server {
public:
	explicit AclQuackHttpListener(AclQuackStrangers &strangers_p) : strangers(strangers_p) {
	}

private:
	bool process_and_close_socket(socket_t sock) override {
		bool ok;
		{
			std::string peer, local;
			int peer_port = 0, local_port = 0;
			duckdb_httplib::detail::get_remote_ip_and_port(sock, peer, peer_port);
			AclQuackStrangers::Connection connection(strangers, sock, peer);
			if (!connection.Admitted()) {
				duckdb_httplib::detail::shutdown_socket(sock);
				duckdb_httplib::detail::close_socket(sock);
				return false;
			}
			duckdb_httplib::detail::get_local_ip_and_port(sock, local, local_port);
			ok = AclQuackServeSocket(svr_sock_, sock, connection, keep_alive_max_count_, keep_alive_timeout_sec_,
			                         [&](bool close_connection, bool &connection_closed) {
				                         duckdb_httplib::detail::SocketStream stream(
				                             sock, read_timeout_sec_, read_timeout_usec_, write_timeout_sec_,
				                             write_timeout_usec_);
				                         stream.set_readable_hint();
				                         return process_request(stream, peer, peer_port, local, local_port,
				                                                close_connection, connection_closed, nullptr);
			                         });
		}
		duckdb_httplib::detail::drain_and_close_socket(sock);
		return ok;
	}

	AclQuackStrangers &strangers;
};

#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
//! The TLS listener: httplib's, the handshake inside the stranger's wait
class AclQuackHttpsListener : public duckdb_httplib::SSLServer {
public:
	AclQuackHttpsListener(AclQuackStrangers &strangers_p, const PemMemory &pem)
	    : duckdb_httplib::SSLServer(pem), strangers(strangers_p) {
	}

	//! A renewed pair for the handshakes that begin after it
	bool Renew(const char *cert_pem, const char *key_pem) {
		std::lock_guard<std::mutex> guard(context_lock);
		return update_certs_pem(cert_pem, key_pem);
	}

private:
	bool process_and_close_socket(socket_t sock) override {
		namespace tls = duckdb_httplib::tls;
		std::string peer;
		int peer_port = 0;
		duckdb_httplib::detail::get_remote_ip_and_port(sock, peer, peer_port);
		tls::session_t session = nullptr;
		bool ok = false;
		{
			// gone before the socket is closed: its number may be another connection's then
			AclQuackStrangers::Connection connection(strangers, sock, peer);
			if (connection.Admitted()) {
				std::lock_guard<std::mutex> guard(context_lock);
				session = tls::create_session(tls_context(), sock);
			}
			if (session && tls::accept_nonblocking(session, sock, read_timeout_sec_, read_timeout_usec_, nullptr)) {
				std::string local;
				int local_port = 0;
				duckdb_httplib::detail::get_local_ip_and_port(sock, local, local_port);
				try {
					ok = AclQuackServeSocket(
					    svr_sock_, sock, connection, keep_alive_max_count_, keep_alive_timeout_sec_,
					    [&](bool close_connection, bool &connection_closed) {
						    duckdb_httplib::detail::SSLSocketStream stream(sock, session, read_timeout_sec_,
						                                                   read_timeout_usec_, write_timeout_sec_,
						                                                   write_timeout_usec_);
						    stream.set_readable_hint();
						    return process_request(stream, peer, peer_port, local, local_port, close_connection,
						                           connection_closed,
						                           [&](duckdb_httplib::Request &request) { request.ssl = session; });
					    });
				} catch (...) { // NOLINT: the session and the socket are freed below
					ok = false;
				}
				tls::shutdown(session, ok);
			}
		}
		if (session) {
			tls::free_session(session);
		}
		duckdb_httplib::detail::shutdown_socket(sock);
		duckdb_httplib::detail::close_socket(sock);
		return ok;
	}

	AclQuackStrangers &strangers;
	std::mutex context_lock;
};
#endif

} // namespace acl
} // namespace duckdb
