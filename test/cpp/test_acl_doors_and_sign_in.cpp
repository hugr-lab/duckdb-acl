// spec 273: what an issuer's document may cost a node (its size, a redirect, one read for many tokens), a native user's
// session after the user was changed on another node, what a ticket nobody signed leaves behind, and a statement
// prepared in one view-as mode. Build + run via `GEN=ninja make test-cpp`.

#include "acl_binding.hpp"
#include "acl_door_auth.hpp"
#include "acl_policy.hpp"
#include "acl_test_util.hpp"
#include "acl_users.hpp"

#include "httplib.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace duckdb;
using namespace acl_test;
using duckdb::acl::PolicyStore;

namespace {

std::string Answer(QueryResult &result) {
	if (result.HasError()) {
		return "error: " + result.GetError();
	}
	if (result.RowCount() == 0) {
		return "no rows";
	}
	return result.Collection().GetValue(0, 0).ToString();
}

std::string Ask(Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	return Answer(*result);
}

bool Has(const std::string &text, const std::string &needle) {
	return text.find(needle) != std::string::npos;
}

std::string Base64Url(const std::string &text) {
	static const char *letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	std::string out;
	unsigned bits = 0;
	int count = 0;
	for (unsigned char c : text) {
		bits = (bits << 8) | c;
		count += 8;
		while (count >= 6) {
			count -= 6;
			out += letters[(bits >> count) & 63];
		}
	}
	if (count > 0) {
		out += letters[(bits << (6 - count)) & 63];
	}
	return out;
}

//! Another process's listener that would share its port
struct Listener {
	int sock = -1;
	int port = 0;
	//! On 127.0.0.1, or on the first address of `localhost`, which the door may have two of
	explicit Listener(bool first_of_localhost) {
		if (first_of_localhost) {
			addrinfo hints {};
			hints.ai_socktype = SOCK_STREAM;
			addrinfo *found = nullptr;
			if (getaddrinfo("localhost", nullptr, &hints, &found) == 0) {
				bool six = found->ai_family == AF_INET6;
				freeaddrinfo(found);
				if (six) {
					ListenAtSix();
					return;
				}
			}
		}
		sock = socket(AF_INET, SOCK_STREAM, 0);
		int on = 1;
		setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
		sockaddr_in address {};
		address.sin_family = AF_INET;
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		socklen_t size = sizeof(address);
		auto at = reinterpret_cast<sockaddr *>(&address);
		if (bind(sock, at, size) == 0 && listen(sock, 8) == 0 && getsockname(sock, at, &size) == 0) {
			port = ntohs(address.sin_port);
		}
	}
	void ListenAtSix() {
		sock = socket(AF_INET6, SOCK_STREAM, 0);
		int on = 1;
		setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
		sockaddr_in6 address {};
		address.sin6_family = AF_INET6;
		address.sin6_addr = in6addr_loopback;
		socklen_t size = sizeof(address);
		auto at = reinterpret_cast<sockaddr *>(&address);
		if (bind(sock, at, size) == 0 && listen(sock, 8) == 0 && getsockname(sock, at, &size) == 0) {
			port = ntohs(address.sin6_port);
		}
	}
	~Listener() {
		close(sock);
	}
};

//! An issuer that answers what a scenario puts there, and counts who asks
struct Issuer {
	duckdb_httplib::Server server;
	std::thread thread;
	int port = 0;
	std::atomic<int> discoveries {0}, elsewhere {0}, delay_ms {0};
	std::atomic<bool> hold {false}; // an answer waits for as long as this says
	std::string Url(const std::string &name) const {
		return "http://127.0.0.1:" + std::to_string(port) + "/" + name;
	}
	Issuer() {
		server.Get(R"(/(\w+)/\.well-known/openid-configuration)",
		           [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			           discoveries++;
			           std::string name = req.matches.groups[1].text;
			           std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms.load()));
			           while (hold) {
				           std::this_thread::sleep_for(std::chrono::milliseconds(1));
			           }
			           if (name == "moved") {
				           res.status = 302;
				           res.set_header("Location", "/elsewhere");
			           } else if (name == "broken") {
				           res.status = 500;
			           } else {
				           res.set_content("{\"issuer\":\"" + Url(name) + "\",\"token_endpoint\":\"" + Url(name) +
				                               "/token\",\"jwks_uri\":\"" + Url(name) + "/jwks\",\"pad\":\"" +
				                               std::string(name == "large" ? (2 << 20) : 1, 'x') + "\"}",
				                           "application/json");
			           }
		           });
		server.Get("/elsewhere", [this](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
			elsewhere++;
			res.set_content("{}", "application/json");
		});
		server.Get(R"(/(\w+)/jwks)", [](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
			res.set_content("{\"keys\":[]}", "application/json");
		});
		port = server.bind_to_any_port("127.0.0.1");
		thread = std::thread([this] { server.listen_after_bind(); });
		server.wait_until_ready();
	}
	~Issuer() {
		server.stop();
		thread.join();
	}
	std::string Token(const std::string &name) const {
		return Base64Url("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k\"}") + "." +
		       Base64Url("{\"iss\":\"" + Url(name) + "\",\"aud\":\"a\",\"exp\":4102444800}") + "." + Base64Url("none");
	}
};

void Policy(Connection &con, const std::string &secrets) {
	Exec(con, "SET secret_directory='" + secrets + "'");
	Exec(con, "CREATE TABLE orders(id INTEGER)");
	Exec(con, "INSERT INTO orders VALUES (1), (2)");
	Exec(con, "ATTACH ':memory:' AS store");
	Exec(con, "SELECT acl_use_db('store', 'acl', true)");
	Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
	Exec(con, "ACL ADMIN CREATE VIRTUAL CATALOG c");
	Exec(con, "ACL ADMIN CREATE VIRTUAL TABLE c.orders AS memory.main.orders");
	Exec(con, "ACL ADMIN CREATE ROLE analyst");
	Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN");
	Exec(con, "ACL ADMIN CREATE ROLE viewer");
	Exec(con, "ACL ADMIN GRANT CATALOG c TO ROLE viewer WITH (select) MAIN");
	Exec(con, "ACL ADMIN GRANT ADMIN policy TO ROLE viewer");
	Exec(con, "SELECT acl_define_token('viewer-token', 'viewer', '')");
}

} // namespace

int main(int argc, char *argv[]) {
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	auto tmpdir = std::string(getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	auto secrets = tmpdir + "/acl-doors-" + std::to_string(::getpid());
	return RunMain("sign-in, sessions and keys (spec 273)", [&] {
		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
		config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Exec(con, "LOAD '" + extension + "'");
		Policy(con, secrets);
		auto store = PolicyStore::Of(*db.instance);

		Issuer issuer;
		Exec(con, "SET GLOBAL acl_jwks_locations = 'http://127.0.0.1:'");
		for (auto name : {"good", "large", "moved", "broken", "slow", "down"}) {
			Exec(con, "ACL ADMIN CREATE ISSUER '" + issuer.Url(name) + "' AUDIENCES ('a') ROLE CLAIM 'roles'");
		}
		auto verify = [&](Connection &on, const std::string &name) {
			return Ask(on, "ACL TOKEN '" + issuer.Token(name) + "' SELECT 1");
		};

		Scenario("an issuer's document over http", [&] {
			auto good = verify(con, "good");
			Check(Has(good, "no usable RS256 key"), "one of the usual size is read, and its keys: " + good);
			auto large = verify(con, "large");
			Check(Has(large, "larger than"), "one past the limit is refused: " + large);
			auto moved = verify(con, "moved");
			Check(Has(moved, "redirect") && issuer.elsewhere == 0, "a redirect is not followed: " + moved);
		});

		Scenario("a read that failed is not repeated for the next token", [&] {
			issuer.discoveries = 0;
			auto first = verify(con, "broken");
			Check(Has(first, "HTTP 500"), "it says what the server answered: " + first);
			auto asked = issuer.discoveries.load();
			for (int i = 0; i < 5; i++) {
				Check(Has(verify(con, "broken"), "could not read"), "refused");
			}
			Check(issuer.discoveries == asked, "and nobody asked again: " + std::to_string(issuer.discoveries - asked));
		});

		Scenario("many tokens, one read", [&] {
			issuer.discoveries = 0;
			issuer.delay_ms = 300;
			std::vector<std::thread> callers;
			std::atomic<int> judged {0};
			for (int i = 0; i < 8; i++) {
				callers.emplace_back([&] {
					Connection own(db);
					judged += Has(verify(own, "slow"), "no usable RS256 key") ? 1 : 0;
				});
			}
			for (auto &caller : callers) {
				caller.join();
			}
			issuer.delay_ms = 0;
			Check(judged == 8, "each was judged by the document: " + std::to_string(judged));
			Check(issuer.discoveries == 1, "read once: " + std::to_string(issuer.discoveries));
		});

		Scenario("many callers nobody knows, one read of an issuer's discovery (spec 279)", [&] {
			issuer.discoveries = 0;
			issuer.hold = true;
			std::vector<std::thread> callers;
			std::atomic<int> found {0};
			for (int i = 0; i < 8; i++) {
				callers.emplace_back([&] {
					auto endpoints = acl::DiscoverEndpointsCached(*store, issuer.Url("asked"));
					found += endpoints.Ok() ? 1 : 0;
				});
			}
			while (issuer.discoveries == 0) {
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
			}
			issuer.hold = false;
			for (auto &caller : callers) {
				caller.join();
			}
			Check(found == 8 && issuer.discoveries == 1,
			      std::to_string(found) + " answered of " + std::to_string(issuer.discoveries) + " reads");
		});

		Scenario("a location is a key as it is written", [&] {
			store->jwks_cache["http://Idp/A"].error = "one";
			store->jwks_cache["http://Idp/a"].error = "another";
			Check(store->jwks_cache["http://Idp/A"].error == "one", "two paths that differ in case are two documents");
			store->jwks_cache.erase("http://Idp/A");
			store->jwks_cache.erase("http://Idp/a");
		});

		Scenario("a statement prepared in one view-as mode does not run in another", [&] {
			auto handle = Ask(con, "SELECT acl_session_open('viewer-token')");
			Connection door(db);
			acl::BindSession(*door.context, handle, "quack");
			auto outside = door.Prepare("SELECT count(*) FROM orders");
			Check(!outside->HasError() && Answer(*outside->Execute()) == "2", "prepared and run as the viewer");
			Check(!Has(Ask(door, "SET SESSION VIEW AS ROLE 'analyst'"), "error"), "the mode is on");
			auto refused = Answer(*outside->Execute());
			Check(Has(refused, "error"), "the viewer's own statement is refused in it: " + refused);
			// the mode is the session's: another connection of it may change it
			Connection beside(db);
			acl::BindSession(*beside.context, handle, "quack");
			Check(!Has(Ask(beside, "RESET SESSION VIEW AS"), "error") && Answer(*outside->Execute()) == "2",
			      "out of the mode it runs");
			Ask(beside, "SET SESSION VIEW AS ROLE 'analyst'");
			refused = Answer(*outside->Execute());
			Check(Has(refused, "error"), "put in it beside, refused again: " + refused);
			auto listing = door.Prepare("SELECT count(*) FROM information_schema.tables");
			Check(!listing->HasError() && !Has(Answer(*listing->Execute()), "error"), "a listing prepared in it runs");
			Exec(con, "ACL ADMIN REVOKE ADMIN policy FROM ROLE viewer");
			refused = Answer(*listing->Execute());
			Check(Has(refused, "can no longer be kept"), "but not once the right to it is lost: " + refused);
			Exec(con, "ACL ADMIN GRANT ADMIN policy TO ROLE viewer");
			Check(!Has(Ask(door, "RESET SESSION VIEW AS"), "error"), "the mode is off");
			refused = Answer(*listing->Execute());
			Check(Has(refused, "error"), "and the mode's statement is refused out of it: " + refused);
			Check(Answer(*outside->Execute()) == "2", "the viewer's own runs again");
		});

		if (!acl::NativeUsersBuilt()) {
			std::cout << "  skip: native users need a build with the doors\n";
			return;
		}

		Scenario("a ticket nobody signed leaves little behind", [&] {
			auto forged = [&](const std::string &login) {
				return "acl1." + Base64Url("{\"u\":\"" + login + "\",\"r\":[],\"c\":{},\"iat\":1,\"exp\":4102444800}") +
				       ".AAAA";
			};
			for (int i = 0; i < 1500; i++) {
				acl::Principal none;
				try {
					store->VerifyTicketPrincipal(forged("nobody" + std::to_string(i)), none, false);
					Check(false, "a forged ticket was taken");
				} catch (std::exception &) {
				}
			}
			Check(store->native_misses.size() <= PolicyStore::NATIVE_MISSES && !store->native_misses.empty(),
			      "logins remembered as unknown: " + std::to_string(store->native_misses.size()));
			auto before = store->native_misses.size();
			try {
				acl::Principal none;
				store->VerifyTicketPrincipal(forged(std::string(2000, 'x')), none, false);
			} catch (std::exception &) {
			}
			Check(store->native_misses.size() == before, "one no user could have is not looked for");
		});

		Scenario("a door does not share its port", [&] {
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=false");
			for (auto &door : {std::make_pair("acl_quack_serve", "quack:127.0.0.1:%s', 'server-token"),
			                   std::make_pair("acl_quack_serve", "quack:localhost:%s', 'server-token"),
			                   std::make_pair("acl_flight_serve", "grpc://localhost:%s"),
			                   std::make_pair("acl_flight_serve", "grpc://127.0.0.1:%s")}) {
				std::string serve = door.first;
				if (Ask(con, "SELECT count(*) FROM duckdb_functions() WHERE function_name = '" + serve + "'") == "0") {
					std::cout << "  note: no " << serve << " in this build\n";
					continue;
				}
				Listener taken(Has(door.second, "localhost"));
				Check(taken.port > 0, "another listener is there");
				auto answer = Ask(con, "SELECT " + serve + "('" +
				                           StringUtil::Replace(door.second, "%s", std::to_string(taken.port)) + "')");
				Check(Has(answer, "error: IO Error: " + serve), serve + ": " + answer);
			}
			Exec(con, "SET GLOBAL acl_allow_anonymous_admin=true");
		});

		Scenario("a native user's session ends when the user changes on another node", [&] {
			Exec(con, "ACL ADMIN CREATE USER ann PASSWORD 'one' ROLES (analyst)");
			Exec(con, "ACL ADMIN CREATE USER ben PASSWORD 'one' ROLES (analyst)");
			auto ann = Ask(con, "SELECT acl_session_open(acl_user_sign_in('ann', 'one'))");
			auto ben = Ask(con, "SELECT acl_session_open(acl_user_sign_in('ben', 'one'))");
			// what this node read of a user is a minute old, and the sessions were looked at a while ago
			auto later = [&] {
				store->ForgetNativeUser("ann");
				store->ForgetNativeUser("ben");
				for (auto &entry : store->sessions) {
					entry.second.native_judged_at = 0;
				}
			};
			later();
			Check(store->SessionUse(ann) && store->SessionUse(ben), "both live while nothing changed");
			later();
			Check(store->SessionTouch(ann) && store->SessionTouch(ben), "... and as their clients read");
			// as another node writes them: the secrets alone, nothing told to this one
			Exec(con, "CREATE OR REPLACE PERSISTENT SECRET acl_user_ann IN local_file (TYPE acl_user, LOGIN 'ann', "
			          "PASSWORD 'two', ROLES ['analyst'])");
			Exec(con, "DROP PERSISTENT SECRET acl_user_ben");
			later();
			Check(!store->SessionUse(ann) && store->SessionKilled(ann), "a new password ended ann's session");
			// spec 279: a client that only reads a long result starts no statement
			Check(!store->SessionTouch(ben) && store->SessionKilled(ben),
			      "ben is no user any more, nor is that session");
			auto again = Ask(con, "SELECT acl_session_open(acl_user_sign_in('ann', 'two'))");
			later();
			Check(store->SessionUse(again), "ann signs in with the new one and stays");
			Exec(con, "ACL ADMIN DROP USER ann");
		});
	});
}
