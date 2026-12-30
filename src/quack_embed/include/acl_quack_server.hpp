//===----------------------------------------------------------------------===//
// acl_quack_server.hpp — the embedded server's own API (spec 063), for the module's units only
//
// What acl_quack_door.cpp composes and drives, and acl_quack_http_server.cpp
// provides: the serve configuration, start, stop and the per-instance count.
// The extension's seam is acl_quack_embed.hpp (the two registrations); nothing
// outside src/quack_embed/ reaches the server directly.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/constants.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/vector.hpp"
#include "acl_door_certificate.hpp"

#include <functional>

namespace duckdb {

class ClientContext;
class DatabaseInstance;

namespace acl {

//! spec 097: one answer of a pull surface - the status, and the body when it is 200
struct AclQuackObserveAnswer {
	int status = 404;
	string body;
};

struct AclQuackServeConfig {
	//! The public listen uri, e.g. "quack:0.0.0.0:8815" (the acl_quack_serve argument, verbatim).
	string uri;
	//! The server token every connection presents; validated by acl_quack_authenticate.
	string token;
	//! Both empty = cleartext listener; both set = TLS terminated here (inline PEM). A build without
	//! OpenSSL (no flight) refuses TLS by name.
	string cert_pem;
	string key_pem;
	//! Composes the /.well-known/quack-auth document PER REQUEST, so an issuer added or dropped after
	//! the serve is advertised immediately. The callback must own everything it touches.
	std::function<string()> wellknown;
	//! Answers whether the node is draining (spec 066), read per discovery request: while true,
	//! /.well-known/quack-auth answers 503 `draining` - the health-check shape a load balancer or an
	//! ops probe already watches. Unset = never draining.
	std::function<bool()> draining;
	//! Renders the Prometheus text of acl_metrics() PER REQUEST for GET /metrics (spec 069), given the
	//! request's `Authorization` header (spec 097: 401 / 403 / 503 / 404 while `acl_metrics_endpoint`
	//! is off, like a route that is not there). Unset = no route at all.
	std::function<AclQuackObserveAnswer(const string &authorization)> metrics;
	//! spec 079: the load report for GET /.well-known/acl-node, composed per request, under the same
	//! rule as /metrics (spec 097). Unset = no route at all.
	std::function<AclQuackObserveAnswer(const string &authorization)> node_load;
	//! spec 192: a native user's sign-in for the door's token endpoint (`POST /acl/token`, the OAuth password grant
	//! only) - the answer's status and JSON body, given the form's username and password. Served with its discovery
	//! document on a TLS door that advertises discovery. Unset = no route.
	std::function<AclQuackObserveAnswer(const string &username, const string &password, const string &address)> sign_in;
	//! Default (true): advertise /.well-known/quack-auth so an acl-aware client discovers the issuers.
	//! `mode := 'plain'` sets false - a bare quack server (no discovery route), for a stock client or
	//! when TLS is terminated by a reverse proxy upstream. Still acl-gated; still cleartext-only here.
	bool discovery = true;
	//! spec 140: the pair's local files when the door watches them ("" = read once), and how often; a renewed
	//! pair that checks serves the new connections
	string cert_path;
	string key_path;
	idx_t certificate_refresh = 0;
	//! what the door says of its certificate (the load report's `certificates`, a refusal's event), and
	//! its stop withdrawing that. Unset for a cleartext door.
	std::function<void(const DoorCertificateStatus &status, bool failed)> certificate_report;
	std::function<void()> certificate_forget;
};

//! Start the embedded server on `cfg.uri`. Returns "" on success (with `actual_uri_out` set to the
//! bound uri, port filled in when the request named :0), otherwise the reason (address in use, TLS on
//! a non-OpenSSL build, unparseable PEM, ...). One server per canonical uri.
string StartAclQuackServer(ClientContext &context, const AclQuackServeConfig &cfg, string &actual_uri_out);

//! Stop the embedded server for this uri; false when none is registered. Frees the port synchronously.
//! Refuses (throws) a server another database instance opened: the registry is per process, and
//! the sessions the caller would close afterwards are its own, not the door's.
bool StopAclQuackServer(const DatabaseInstance &caller, const string &uri);

//! Number of embedded servers THIS database instance has open (the "last door" judgement of
//! acl_quack_stop): another instance's servers must not keep this one's fence armed.
idx_t AclQuackServerCount(const DatabaseInstance &db);

//! A quack door of this instance as the load report shows it (spec 079): where it listens, and the
//! clients it holds (connections whose lease has not been swept - a lapsed one goes at the next connect).
struct AclQuackDoorLoad {
	string uri;
	idx_t seated = 0;
};
vector<AclQuackDoorLoad> AclQuackDoorLoads(const DatabaseInstance &db);

//! spec 223: a quack request that declared `x-acl-act-as` was refused - its `session` event (act_as)
void AclQuackActAsRefused(DatabaseInstance &db);
//! spec 107: the lineage context a quack request carried in its headers (`x-openlineage-parent` /
//! `-root-parent` / `-job`, sent by a client through an http secret's EXTRA_HTTP_HEADERS), noted by
//! the request's quack connection id for the authorization callback - which runs inside a query, on
//! whichever of the instance's threads takes it, so nothing thread-bound can carry it.
void AclQuackNoteRequestLineage(DatabaseInstance &db, const string &connection_id, const string &parent,
                                const string &root_parent, const string &job);

//! spec 134: the Set-Cookie value the node's label asks for on a `/quack` response - `acl_node=<label>;
//! ...` when the label is set and none of the request's Cookie headers carries it already, '' otherwise.
//! Never throws.
string AclQuackNodeLabelCookie(DatabaseInstance &db, const vector<string> &cookie_headers);

} // namespace acl
} // namespace duckdb
