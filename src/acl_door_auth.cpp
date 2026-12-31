//===----------------------------------------------------------------------===//
// acl_door_auth.cpp — the auth-discovery document (spec 064), shared by the doors
//===----------------------------------------------------------------------===//

#include "duckdb/common/error_data.hpp"
#include "duckdb/common/string_util.hpp"
#include "acl_door_auth.hpp"
#include "acl_door_common.hpp"

#include <chrono>
#include <mutex>
#include <unordered_map>

namespace duckdb {
namespace acl {

namespace {

//! An issuer's discovery document as this instance read it, and when (spec 191: kept in the instance's object cache,
//! never the process's - two instances in one process share no cache). Keyed by the issuer AND the CA bundle it was
//! read under (spec 130): an endpoint learned under one trust is never served under another
struct KeptEndpoints {
	oidc::Endpoints endpoints;
	std::chrono::steady_clock::time_point read;
};

idx_t EndpointsBytes(const oidc::Endpoints &ep) {
	return sizeof(KeptEndpoints) + ep.issuer.size() + ep.token_endpoint.size() +
	       ep.device_authorization_endpoint.size() + ep.authorization_endpoint.size() + ep.revocation_endpoint.size() +
	       ep.error.size();
}

} // namespace

oidc::Endpoints DiscoverEndpointsCached(PolicyStore &store, const string &issuer) {
	// spec 071: the node fetches from the network only where the operator allowed - the issuer's
	// discovery document is a fetch like a key document, judged by the same list (and not cached:
	// the list may change)
	// judged as what is fetched - the discovery document's URL, not the bare issuer - so a prefix
	// that names the realm with its trailing slash admits it, exactly as it admits the realm's keys
	auto document = issuer + (StringUtil::EndsWith(issuer, "/") ? "" : "/") + ".well-known/openid-configuration";
	string why;
	if (!store.JwksLocationAllowed(document, why)) {
		oidc::Endpoints refused;
		refused.issuer = issuer;
		refused.error = "the issuer's discovery is not read from here: " + why;
		return refused;
	}
	auto bundle = store.CaBundle();
	auto key = issuer + '\n' + bundle;
	auto instance = store.instance.lock();
	auto kept_now = [&](oidc::Endpoints &endpoints) {
		auto kept =
		    instance ? PoolCacheGet<KeptEndpoints>(instance->GetObjectCache(), "acl_door_discovery", key) : nullptr;
		if (!kept ||
		    std::chrono::steady_clock::now() - kept->read >= std::chrono::seconds(kept->endpoints.Ok() ? 300 : 30)) {
			return false;
		}
		endpoints = kept->endpoints;
		return true;
	};
	oidc::Endpoints known;
	if (kept_now(known)) {
		return known;
	}
	// spec 279: callers nobody knows come here, so one of them reads an issuer at a time, and the others wait for it
	struct Reading {
		PolicyStore &store;
		const string &key;
		bool mine = false;
		~Reading() {
			if (mine) {
				{
					lock_guard<mutex> guard(store.discovery_lock);
					store.discovery_reading.erase(key);
				}
				store.discovery_read.notify_all();
			}
		}
	} reading {store, key};
	{
		std::unique_lock<mutex> guard(store.discovery_lock);
		auto free = [&]() {
			return store.discovery_reading.count(key) == 0;
		};
		if (!store.discovery_read.wait_for(guard, std::chrono::seconds(10), free)) {
			known.issuer = issuer;
			known.error = "the issuer's discovery is still being read - try again";
			return known;
		}
		store.discovery_reading.insert(key);
		reading.mine = true;
	}
	if (kept_now(known)) {
		return known; // what the one before read
	}
	// spec 130: the OIDC core's own client trusts ca_cert_file beside the system's roots, for this call only
	oidc::CaBundleScope trust(bundle);
	auto ep = oidc::Discover(issuer);
	if (instance) {
		PoolCachePut<KeptEndpoints>(
		    instance->GetObjectCache(), "acl_door_discovery", key,
		    make_shared_ptr<const KeptEndpoints>(KeptEndpoints {ep, std::chrono::steady_clock::now()}),
		    TextBytes(key) + EndpointsBytes(ep));
	}
	return ep;
}

//! The document itself; the guard below is what every caller gets. Spec 095: each issuer the node
//! can resolve now, by name and URL, its endpoints, and the clients a driver can run a flow as - a
//! client id is public; a client secret is never here.
static string DoorAuthDocument(PolicyStore &store) {
	string json = "{\"issuers\":[";
	idx_t written = 0;
	for (auto &issuer : store.DoorIssuers()) {
		if (written++ > 0) {
			json += ",";
		}
		json += "{\"name\":" + JsonQuote(issuer.name) + ",\"issuer\":" + JsonQuote(issuer.url);
		// a cluster's own issuer (spec 225) runs no flow a driver could use, and answers only a service account
		auto ep = issuer.kubernetes ? oidc::Endpoints() : DiscoverEndpointsCached(store, issuer.url);
		if (!issuer.kubernetes && ep.Ok()) {
			json += ",\"token_endpoint\":" + JsonQuote(ep.token_endpoint);
			if (!ep.device_authorization_endpoint.empty()) {
				json += ",\"device_authorization_endpoint\":" + JsonQuote(ep.device_authorization_endpoint);
			}
			if (!ep.authorization_endpoint.empty()) {
				json += ",\"authorization_endpoint\":" + JsonQuote(ep.authorization_endpoint);
			}
		}
		json += ",\"clients\":[";
		idx_t listed = 0;
		for (auto &client : issuer.clients) {
			vector<string> flows;
			for (auto &flow : client.flows) {
				if (IsDriverFlow(flow)) {
					flows.push_back(JsonQuote(flow));
				}
			}
			if (flows.empty() || client.client_id.empty()) {
				continue; // nothing a driver can run as: not advertised
			}
			json += string(listed++ ? "," : "") + "{\"name\":" + JsonQuote(client.name) +
			        ",\"client_id\":" + JsonQuote(client.client_id) + ",\"flows\":[" + StringUtil::Join(flows, ",") +
			        "]}";
		}
		json += "]}";
	}
	json += "]}";
	return json;
}

string DoorAuthJson(PolicyStore &store, const char *door) {
	try {
		// cached for a few seconds within one policy version: the callers are unauthenticated, and a
		// document that names secret-held URLs and client ids is a read of the secrets service
		store.Identity(); // the freshness check first, so the version below is the source's, not a stale one
		auto version = store.PolicyVersion();
		auto now = std::chrono::steady_clock::now();
		{
			lock_guard<mutex> guard(store.lock);
			auto &cached = store.door_document;
			if (cached.policy_version == version && now - cached.at < std::chrono::seconds(10)) {
				return cached.document;
			}
		}
		auto document = DoorAuthDocument(store);
		lock_guard<mutex> guard(store.lock);
		store.door_document = {version, now, document};
		return document;
	} catch (std::exception &ex) {
		// the one place both doors build it, so the guard belongs here rather than at each call
		store.AuditDoor(door, "discovery", false, "source_error", ErrorData(ex).RawMessage());
		return "{\"issuers\":[]}";
	}
}

} // namespace acl
} // namespace duckdb
