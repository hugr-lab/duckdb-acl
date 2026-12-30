//===----------------------------------------------------------------------===//
// acl_door_port.cpp — a door's port is its own (spec 273)
//===----------------------------------------------------------------------===//
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "acl_door_port.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/unique_ptr.hpp"

namespace duckdb {
namespace acl {

namespace {

#ifdef _WIN32
using native_t = SOCKET;
const native_t NO_SOCKET = INVALID_SOCKET;

//! Winsock is counted per use
struct Sockets {
	Sockets() {
		WSADATA data;
		started = WSAStartup(MAKEWORD(2, 2), &data) == 0;
	}
	~Sockets() {
		if (started) {
			WSACleanup();
		}
	}
	bool started;
};

void CloseNative(native_t sock) {
	closesocket(sock);
}

bool Taken() {
	auto error = WSAGetLastError();
	return error == WSAEADDRINUSE || error == WSAEACCES; // the second: another holds it exclusively
}
#else
using native_t = int;
const native_t NO_SOCKET = -1;

void CloseNative(native_t sock) {
	close(sock);
}

bool Taken() {
	return errno == EADDRINUSE;
}
#endif

void SetOption(native_t sock, int level, int option) {
	int on = 1;
	setsockopt(sock, level, option, reinterpret_cast<const char *>(&on), sizeof(on));
}

//! Whether another socket has the port on this address. Any other failure (no such address here) is the server's to say
bool TakenAt(const addrinfo &address) {
	auto sock = socket(address.ai_family, address.ai_socktype, address.ai_protocol);
	if (sock == NO_SOCKET) {
		return false;
	}
#ifdef _WIN32
	SetOption(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE);
#else
	SetOption(sock, SOL_SOCKET, SO_REUSEADDR); // connections that are closing do not hold it
#endif
	if (address.ai_family == AF_INET6) {
		SetOption(sock, IPPROTO_IPV6, IPV6_V6ONLY); // this address, not the IPv4 ones beside it
	}
	bool taken = ::bind(sock, address.ai_addr, static_cast<socklen_t>(address.ai_addrlen)) != 0 && Taken();
	CloseNative(sock);
	return taken;
}

} // namespace

void RequirePortFree(const string &host_p, int port, const char *fn) {
	if (port <= 0) {
		return; // the system picks a free one
	}
#ifdef _WIN32
	Sockets sockets;
#endif
	auto host = host_p;
	if (host.size() > 2 && host.front() == '[' && host.back() == ']') {
		host = host.substr(1, host.size() - 2);
	}
	addrinfo hints {};
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_PASSIVE;
	addrinfo *found = nullptr;
	if (getaddrinfo(host.empty() ? nullptr : host.c_str(), std::to_string(port).c_str(), &hints, &found) != 0) {
		return; // the server's own bind says it
	}
	unique_ptr<addrinfo, void (*)(addrinfo *)> addresses(found, [](addrinfo *list) { freeaddrinfo(list); });
	for (auto entry = found; entry; entry = entry->ai_next) {
		if (TakenAt(*entry)) {
			throw IOException("%s: failed to bind %s:%d - the port is in use on %s", fn, host_p, port,
			                  entry->ai_family == AF_INET6 ? "its IPv6 address" : "its IPv4 address");
		}
	}
}

} // namespace acl
} // namespace duckdb
