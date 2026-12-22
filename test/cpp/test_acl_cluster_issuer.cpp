// The cluster's own issuer (spec 225), against a fake API server: an https server on loopback whose certificate a
// private CA signed, serving its discovery document and its keys only to the bearer of the node's service account
// token. Here: a token it signed verifies; the token file is read at each use; a location whose certificate another CA
// signed, a redirect and a cleartext jwks_uri never see the token; no token file and another CA fail closed by the
// setting's name; the token is in no error, event, cache row or policy table; the flag is part of the issuer's
// connection. A library without the core's TLS refuses the clause at use, and that is all it is asked.
// Build + run via `GEN=ninja make test-cpp`.

#ifdef ACL_TEST_OPENSSL
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif
#include "httplib.hpp"

#include "acl_test_util.hpp"

#include <atomic>
#include <fstream>
#include <memory>
#include <mutex>
#include <thread>
#include <unistd.h>

#ifdef ACL_TEST_OPENSSL
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
namespace hl = duckdb_httplib_openssl;
#else
namespace hl = duckdb_httplib;
#endif

using namespace duckdb;
using namespace acl_test;

namespace {

//! {"alg":"ES256","kid":"cluster"} . {"iss":"https://127.0.0.1:1","aud":"acl-nodes","exp":4102444800} . no signature
#define PROBE                                                                                                          \
	"eyJhbGciOiJFUzI1NiIsImtpZCI6ImNsdXN0ZXIifQ."                                                                      \
	"eyJpc3MiOiJodHRwczovLzEyNy4wLjAuMToxIiwiYXVkIjoiYWNsLW5vZGVzIiwiZXhwIjo0MTAyNDQ0ODAwfQ."                          \
	"eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eA"

void WriteFile(const std::string &path, const std::string &content) {
	std::ofstream file(path, std::ios::binary | std::ios::trunc);
	file << content;
}

std::string One(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "ERROR: " + result->GetError();
	}
	return result->RowCount() ? result->Collection().GetValue(0, 0).ToString() : "";
}

#ifdef ACL_TEST_OPENSSL

using KeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using CertPtr = std::unique_ptr<X509, decltype(&X509_free)>;

std::string B64Url(const std::string &in) {
	static const char *ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	std::string out;
	uint32_t bits = 0;
	int have = 0;
	for (unsigned char c : in) {
		bits = (bits << 8) | c;
		have += 8;
		while (have >= 6) {
			have -= 6;
			out += ALPHABET[(bits >> have) & 63];
		}
	}
	if (have > 0) {
		out += ALPHABET[(bits << (6 - have)) & 63];
	}
	return out;
}

void AddExtension(X509 *cert, X509 *issuer, int nid, const char *value) {
	X509V3_CTX ctx;
	X509V3_set_ctx_nodb(&ctx);
	X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
	auto ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
	X509_add_ext(cert, ext, -1);
	X509_EXTENSION_free(ext);
}

//! A CA certificate (issuer null) or a server's for `names`, signed by `issuer_key`
CertPtr Issue(EVP_PKEY *key, const char *cn, X509 *issuer, EVP_PKEY *issuer_key, const char *names) {
	static long serial = 100;
	CertPtr cert(X509_new(), X509_free);
	X509_set_version(cert.get(), 2);
	ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial++);
	X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60);
	X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
	X509_set_pubkey(cert.get(), key);
	auto name = X509_get_subject_name(cert.get());
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(cn), -1, -1, 0);
	X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : name);
	auto signer = issuer ? issuer : cert.get();
	if (!names) {
		AddExtension(cert.get(), signer, NID_basic_constraints, "critical,CA:TRUE");
		AddExtension(cert.get(), signer, NID_key_usage, "critical,keyCertSign,cRLSign");
		AddExtension(cert.get(), signer, NID_subject_key_identifier, "hash");
	} else {
		AddExtension(cert.get(), signer, NID_basic_constraints, "CA:FALSE");
		AddExtension(cert.get(), signer, NID_ext_key_usage, "serverAuth");
		AddExtension(cert.get(), signer, NID_subject_alt_name, names);
	}
	X509_sign(cert.get(), issuer_key ? issuer_key : key, EVP_sha256());
	return cert;
}

std::string CertPem(X509 *cert) {
	std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
	PEM_write_bio_X509(bio.get(), cert);
	char *data = nullptr;
	auto size = BIO_get_mem_data(bio.get(), &data);
	return std::string(data, size_t(size));
}

std::string KeyPem(EVP_PKEY *key) {
	std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
	PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr);
	char *data = nullptr;
	auto size = BIO_get_mem_data(bio.get(), &data);
	return std::string(data, size_t(size));
}

struct PrivateCa {
	KeyPtr key {EVP_EC_gen("P-256"), EVP_PKEY_free};
	CertPtr cert {nullptr, X509_free};
	std::string pem_path;

	PrivateCa(const std::string &dir, const char *cn) {
		cert = Issue(key.get(), cn, nullptr, nullptr, nullptr);
		pem_path = dir + "/" + cn + ".pem";
		WriteFile(pem_path, CertPem(cert.get()));
	}
};

//! What the cluster signs service account tokens with (ES256), and its JWKS
struct SigningKey {
	KeyPtr key {EVP_EC_gen("P-256"), EVP_PKEY_free};

	std::string Coordinate(const char *which) const {
		BIGNUM *number = nullptr;
		EVP_PKEY_get_bn_param(key.get(), which, &number);
		std::string out(32, '\0');
		BN_bn2binpad(number, reinterpret_cast<unsigned char *>(&out[0]), 32);
		BN_free(number);
		return B64Url(out);
	}
	std::string Jwks() const {
		return "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"cluster\",\"alg\":\"ES256\",\"use\":\"sig\","
		       "\"x\":\"" +
		       Coordinate(OSSL_PKEY_PARAM_EC_PUB_X) + "\",\"y\":\"" + Coordinate(OSSL_PKEY_PARAM_EC_PUB_Y) + "\"}]}";
	}
	std::string Token(const std::string &issuer, const std::string &subject) const {
		auto input = B64Url("{\"alg\":\"ES256\",\"kid\":\"cluster\"}") + "." +
		             B64Url("{\"iss\":\"" + issuer + "\",\"aud\":[\"acl-nodes\"],\"exp\":4102444800,\"sub\":\"" +
		                    subject + "\"}");
		std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
		EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get());
		std::string der(256, '\0');
		size_t size = der.size();
		EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char *>(&der[0]), &size,
		               reinterpret_cast<const unsigned char *>(input.data()), input.size());
		auto at = reinterpret_cast<const unsigned char *>(der.data());
		std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(d2i_ECDSA_SIG(nullptr, &at, long(size)),
		                                                          ECDSA_SIG_free);
		std::string raw(64, '\0');
		BN_bn2binpad(ECDSA_SIG_get0_r(sig.get()), reinterpret_cast<unsigned char *>(&raw[0]), 32);
		BN_bn2binpad(ECDSA_SIG_get0_s(sig.get()), reinterpret_cast<unsigned char *>(&raw[32]), 32);
		return input + "." + B64Url(raw);
	}
};

//! A server on loopback that counts what reaches it; the documents only to `Bearer <expected>`, as the API server
struct FakeServer {
	std::unique_ptr<hl::Server> server;
	std::thread thread;
	int port = 0;
	std::string scheme;
	std::atomic<int> hits {0};
	std::mutex mutex;
	std::string expected, jwks_uri, redirect_to, jwks; // under `mutex`
	std::vector<std::string> seen;                     // the Authorization of each request, under `mutex`

	//! `ca` null: a cleartext server
	FakeServer(const std::string &dir, const char *cn, PrivateCa *ca) {
		if (ca) {
			KeyPtr key(EVP_EC_gen("P-256"), EVP_PKEY_free);
			auto cert = Issue(key.get(), cn, ca->cert.get(), ca->key.get(), "IP:127.0.0.1");
			auto base = dir + "/" + cn;
			WriteFile(base + ".crt", CertPem(cert.get()));
			WriteFile(base + ".key", KeyPem(key.get()));
			server.reset(new hl::SSLServer((base + ".crt").c_str(), (base + ".key").c_str()));
			scheme = "https";
		} else {
			server.reset(new hl::Server());
			scheme = "http";
		}
		server->Get(".*", [this](const hl::Request &req, hl::Response &res) {
			std::lock_guard<std::mutex> guard(mutex);
			hits++;
			seen.push_back(req.get_header_value("Authorization"));
			if (req.get_header_value("Authorization") != "Bearer " + expected) {
				res.status = 401;
				return;
			}
			if (req.path == "/.well-known/openid-configuration") {
				if (!redirect_to.empty()) {
					res.set_redirect(redirect_to);
					return;
				}
				res.set_content("{\"issuer\":\"" + Url() + "\",\"jwks_uri\":\"" + jwks_uri +
				                    "\",\"id_token_signing_alg_values_supported\":[\"ES256\"]}",
				                "application/json");
				return;
			}
			// the API server's keys are application/jwk-set+json alone: 406 to who accepts only application/json
			auto accept = req.get_header_value("Accept");
			if (accept.find("application/jwk-set+json") == string::npos && accept.find("*/*") == string::npos) {
				res.status = 406;
				return;
			}
			res.set_content(jwks, "application/jwk-set+json");
		});
		port = server->bind_to_any_port("127.0.0.1");
		thread = std::thread([this] { server->listen_after_bind(); });
		server->wait_until_ready();
	}
	~FakeServer() {
		server->stop();
		thread.join();
	}
	std::string Url() const {
		return scheme + "://127.0.0.1:" + std::to_string(port);
	}
	void Serve(const std::string &token, const std::string &keys_at, const std::string &redirect = "") {
		std::lock_guard<std::mutex> guard(mutex);
		expected = token;
		jwks_uri = keys_at;
		redirect_to = redirect;
	}
};

#endif

} // namespace

int main() {
	return RunMain("the cluster's own issuer (spec 225)", [&] {
		char directory[] = "/tmp/acl-cluster-issuer-XXXXXX";
		if (!mkdtemp(directory)) {
			throw std::runtime_error("setup failed: no temporary directory");
		}
		std::string dir = directory;
		auto token_file = dir + "/token";
		// never a real credential: what the fake API server is told to expect
		const std::string first = "first-node-token-aaaa", second = "second-node-token-bbbb";
		WriteFile(token_file, first + "\n");

		DuckDB db(nullptr);
		Connection con(db);
		Exec(con, "ATTACH ':memory:' AS store");
		Exec(con, "SELECT acl_use_db('store', 'acl', true)");
		Exec(con, "SET GLOBAL acl_allow_anonymous_admin = true");
		Exec(con, "CREATE TABLE orders(id INT)");
		Exec(con, "INSERT INTO orders VALUES (1), (2)");
		Exec(con, "SET GLOBAL acl_audit_level = 'all'");
		Exec(con, "SET GLOBAL acl_kubernetes_token_file = '" + token_file + "'");
		Exec(con, "SET GLOBAL acl_kubernetes_ca_file = '" + dir + "/cluster-ca.pem'");
		ExecEach(con, "ACL ADMIN ",
		         "CREATE VIRTUAL CATALOG c; CREATE VIRTUAL TABLE c.orders AS memory.main.orders; CREATE ROLE svc; "
		         "GRANT CATALOG c TO ROLE svc MAIN;");

		// a library without the core's TLS: refused at use, by the transport's own words
		{
			ExecEach(con, "ACL ADMIN ",
			         "CREATE ISSUER probe URL 'https://127.0.0.1:1' KUBERNETES; "
			         "CREATE CLIENT probe_c ISSUER probe AUDIENCES ('acl-nodes') ROLES CONSTANT ('svc');");
			// {"alg":"ES256","kid":"cluster"} . {"iss":"https://127.0.0.1:1","aud":"acl-nodes","exp":4102444800}
			auto answer = One(con, "ACL TOKEN '" PROBE "' SELECT count(*) FROM orders");
			Check(answer.find("could not read") != std::string::npos, "an unreachable cluster fails closed: " + answer);
			Check(answer.find(first) == std::string::npos, "...without the token");
			ExecEach(con, "ACL ADMIN ", "DROP CLIENT probe_c; DROP ISSUER probe;");
			if (answer.find("TLS-enabled build") != std::string::npos) {
				std::cout << "  this library has no TLS in the OIDC core: nothing more to ask of it\n";
				return;
			}
		}
#ifndef ACL_TEST_OPENSSL
		std::cout << "  SKIP: the build tree has no OpenSSL to serve https with\n";
#else
		PrivateCa cluster_ca(dir, "cluster-ca"), other_ca(dir, "other-ca");
		SigningKey signing;
		FakeServer api(dir, "api", &cluster_ca), stranger(dir, "stranger", &other_ca), cleartext(dir, "clear", nullptr);
		api.jwks = stranger.jwks = cleartext.jwks = signing.Jwks();
		stranger.Serve(first, "");
		cleartext.Serve(first, "");
		auto own_keys = api.Url() + "/openid/v1/jwks";
		api.Serve(first, own_keys);
		std::vector<std::string> answers;

		const std::string subject = "system:serviceaccount:agents:mcp";
		ExecEach(con, "ACL ADMIN ",
		         "CREATE ISSUER cluster URL '" + api.Url() +
		             "' KUBERNETES; CREATE CLIENT mcp ISSUER cluster AUDIENCES ('acl-nodes') REQUIRE (sub = '" + subject +
		             "') ROLES CONSTANT ('svc');");
		auto ask = [&](const std::string &who) {
			answers.push_back(One(con, "ACL TOKEN '" + signing.Token(api.Url(), who) + "' SELECT count(*) FROM orders"));
			return answers.back();
		};
		auto forget = [&] { Exec(con, "SELECT acl_jwks_refresh('cluster')"); };

		Scenario("a service account's token verifies", [&] {
			auto got = ask(subject);
			Check(got == "2", "the workload reads as its role: " + got);
			std::lock_guard<std::mutex> guard(api.mutex);
			Check(api.seen.size() == 2 && api.seen[0] == "Bearer " + first && api.seen[1] == "Bearer " + first,
			      "discovery and the keys were each asked for with the node's token, trimmed");
		});
		Scenario("the client still judges it", [&] {
			auto got = ask("system:serviceaccount:agents:other");
			Check(got.find("ERROR") == 0, "another account of the cluster is no client: " + got);
		});
		Scenario("the token file is read at each use", [&] {
			api.Serve(second, own_keys);
			forget();
			auto got = ask(subject);
			Check(got.find("HTTP 401") != std::string::npos, "the old token is refused, and named so: " + got);
			WriteFile(token_file, second);
			forget();
			got = ask(subject);
			Check(got == "2", "the renewed file is sent with no restart: " + got);
		});
		Scenario("the token goes only to the cluster", [&] {
			api.Serve(second, stranger.Url() + "/jwks");
			forget();
			auto got = ask(subject);
			Check(got.find("ERROR") == 0 && got.find("acl_kubernetes_ca_file") != std::string::npos,
			      "a jwks_uri another CA vouches for is a read error: " + got);
			api.Serve(second, own_keys, stranger.Url() + "/.well-known/openid-configuration");
			forget();
			got = ask(subject);
			Check(got.find("ERROR") == 0, "a redirect is not followed: " + got);
			Check(stranger.hits == 0, "the stranger received no request");
			Exec(con, "SET GLOBAL acl_jwks_locations = 'https://, http://'");
			api.Serve(second, cleartext.Url() + "/jwks");
			forget();
			got = ask(subject);
			Check(got.find("over https only") != std::string::npos, "nor a cleartext jwks_uri, listed or not: " + got);
			Check(cleartext.hits == 0, "the cleartext server received no request");
			Exec(con, "SET GLOBAL acl_jwks_locations = 'https://'");
			api.Serve(second, own_keys);
		});
		Scenario("the cluster's CA is the only one trusted", [&] {
			int before = api.hits;
			for (auto &file : {other_ca.pem_path, dir + "/no-such.pem", std::string()}) {
				Exec(con, "SET GLOBAL acl_kubernetes_ca_file = '" + file + "'");
				forget();
				auto got = ask(subject);
				Check(got.find("ERROR") == 0 && got.find("acl_kubernetes_ca_file") != std::string::npos,
				      "the CA file \"" + file + "\" does not vouch for it: " + got);
			}
			Check(api.hits == before, "no request was sent past a failed check");
			Exec(con, "SET GLOBAL acl_kubernetes_ca_file = '" + cluster_ca.pem_path + "'");
		});
		Scenario("no token, no read", [&] {
			int before = api.hits;
			auto missing = dir + "/absent";
			WriteFile(dir + "/empty", "\n");
			WriteFile(dir + "/two-lines", "a\r\nX-Other: b");
			for (auto &file : {missing, dir + "/empty", dir + "/two-lines", dir}) {
				Exec(con, "SET GLOBAL acl_kubernetes_token_file = '" + file + "'");
				forget();
				auto got = ask(subject);
				Check(got.find("acl_kubernetes_token_file = \"" + file + "\"") != std::string::npos,
				      "the setting and the path are named: " + got);
			}
			Check(api.hits == before, "and nothing was asked without it");
			Exec(con, "SET GLOBAL acl_kubernetes_token_file = '" + token_file + "'");
			forget();
			Check(ask(subject) == "2", "put back, the issuer works again");
		});
		Scenario("the flag is part of the connection", [&] {
			Exec(con, "ACL ADMIN ALTER ISSUER cluster DROP KUBERNETES");
			// no refresh: what the cluster's CA vouched for is not kept as another kind of read's document
			int before = api.hits;
			auto got = ask(subject);
			Check(got.find("ERROR") == 0, "read as any other issuer, the cluster does not answer: " + got);
			{
				std::lock_guard<std::mutex> guard(api.mutex);
				for (size_t i = size_t(before); i < api.seen.size(); i++) {
					Check(api.seen[i].empty(), "...and is sent no token");
				}
			}
			Exec(con, "ACL ADMIN ALTER ISSUER cluster SET KUBERNETES");
			Check(ask(subject) == "2", "set again, it answers");
			Exec(con, "SELECT acl_audit_flush()");
			got = One(con, "SELECT count(*) FROM acl_audit_events() WHERE kind = 'policy' AND detail = "
			               "'connection_changed'");
			Check(got == "2", "each change is a connection_changed event: " + got);
		});
		Scenario("the token is nowhere", [&] {
			Exec(con, "SELECT acl_audit_flush()");
			for (auto &token : {first, second}) {
				for (auto &answer : answers) {
					if (answer.find(token) != std::string::npos) {
						Check(false, "an error carries the token");
					}
				}
				for (auto &place : {"acl_audit_events()", "acl_jwks_cache()", "acl_issuers()", "store.acl.issuers",
				                    "duckdb_secrets()"}) {
					auto got = One(con, std::string("SELECT count(*) FROM ") + place + " t WHERE t::VARCHAR LIKE '%" +
					                        token + "%'");
					Check(got == "0", std::string("not in ") + place + ": " + got);
				}
			}
			Check(One(con, "SELECT count(*) FROM acl_audit_events() WHERE kind = 'keys'") != "0",
			      "(there were events to look in)");
		});
#endif
	});
}
