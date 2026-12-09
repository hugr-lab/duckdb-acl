//===----------------------------------------------------------------------===//
// acl_users.hpp — native users (spec 192): a login the node checks itself
//
// A user is a secret of type `acl_user`: a login, an argon2id verifier (never the password), a random key, and the
// roles and claims a token would carry. A user signs in with a password and gets a ticket, the node's own token:
// `acl1.<payload>.<mac>`, the payload its login, roles, claims and times, the mac HMAC-SHA256 under the user's key.
// Any node reading the user's secret verifies it; a new password or a DROP USER replaces the key, so the user's
// tickets stop verifying everywhere. The crypto is OpenSSL's: present where the doors are (ACL_FLIGHT_ENABLED).
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/mutex.hpp"

#include <condition_variable>
#include <unordered_map>

namespace duckdb {
class ExtensionLoader;
class KeyValueSecret;

namespace acl {

constexpr const char *NATIVE_USER_SECRET_TYPE = "acl_user";
constexpr const char *NATIVE_TICKET_PREFIX = "acl1.";
//! The issuer a native user's principal names: no ISSUER of the policy may be named so
constexpr const char *NATIVE_ISSUER = "local";

//! A native user as its secret holds it. The verifier and the key never leave the node.
struct NativeUser {
	string login;
	string verifier;   // a PHC string: $argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>
	string ticket_key; // base64url of 32 random bytes
	vector<string> roles;
	case_insensitive_map_t<string> claims;
	string comment;
	string storage; // where the secret lives: a secrets service, or the node's `local_file`
};

//! A ticket as written, before its mac is judged
struct NativeTicket {
	string login;
	vector<string> roles;
	case_insensitive_map_t<string> claims;
	int64_t issued_at = 0;
	int64_t expires_at = 0;
	string signed_part; // `acl1.<payload>`
	string mac;         // the decoded mac
};

//! Whether this build carries the crypto native users need (OpenSSL: the doors' build)
bool NativeUsersBuilt();
//! The refusal of a build without it
[[noreturn]] void ThrowNativeUsersNotBuilt(const char *what);
//! A user's secret name: one per login, compared as duckdb compares a secret's name
string NativeUserSecretName(const string &login);
//! `acl_nodes_principal` (spec 192's addendum): the secrets service's principal every node of the cluster is -
//! `group:<name>` or `role:<name>`, '' none. Anything else is refused where it is set
void RequireNodesPrincipal(const string &principal);
//! The `acl_user` secret type and its create function (PASSWORD | VERIFIER, LOGIN, ROLES, CLAIMS, COMMENT, TICKET_KEY)
void RegisterNativeUserSecretType(ExtensionLoader &loader);
//! The user a secret of the type holds
NativeUser NativeUserOf(const KeyValueSecret &secret);

//! A salted argon2id verifier of `password`
string MakeVerifier(const string &password);
//! Refuses a verifier this build cannot read (not argon2id, parameters out of bounds)
void RequireVerifier(const string &verifier);
//! Whether `password` matches (the hash compared in constant time)
bool VerifierMatches(const string &verifier, const string &password);
//! A fresh key: 32 bytes of OpenSSL's CSPRNG, base64url
string NewTicketKey();
//! Refuses a key that is not 32 bytes of base64url
void RequireTicketKey(const string &key);

//! The ticket for `user`, issued at `now`, living `lifetime` seconds
string MintTicket(const NativeUser &user, int64_t now, int64_t lifetime);
//! Whether `token` is in the ticket's form (its prefix): the caller then verifies it as one, never as a JWT
bool LooksLikeTicket(const string &token);
//! The ticket's parts and payload, or false when it is malformed
bool ReadTicket(const string &token, NativeTicket &out);
//! Whether the ticket's mac is the one `key` makes (constant time)
bool TicketSigned(const NativeTicket &ticket, const string &key);

//! The roles a spec JSON of acl_create_user / acl_alter_user names (none when it names none)
vector<string> RolesOfUserSpec(const string &spec_json);

struct PolicyStore;
//! spec 192: the secret type, acl_create_user / acl_alter_user / acl_reset_user_password / acl_drop_user,
//! acl_user_sign_in and acl_users()
void RegisterAclNativeUsers(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);

//! The limits on signing in (spec 192), one per node: failures per login within a window, and how many argon2id checks
//! run at once
class SignInLimits {
public:
	static constexpr int64_t WINDOW_SECONDS = 300;
	static constexpr int FAILURES = 5;
	static constexpr idx_t MAX_KEYS = 10000;
	static constexpr int CHECKS = 4;
	static constexpr int64_t CHECK_WAIT_MS = 10000;

	//! Whether `key` may try now: fewer than FAILURES failures inside its window
	bool Allowed(const string &key, int64_t now);
	void Failed(const string &key, int64_t now);
	void Forget(const string &key);
	//! A slot for one check; false when none came free within CHECK_WAIT_MS
	bool Acquire();
	void Release();

private:
	struct Window {
		int64_t start = 0;
		int failures = 0;
	};
	mutex lock;
	std::unordered_map<string, Window> windows;
	std::mutex slots_lock;
	std::condition_variable slot_freed;
	int running = 0;
};

} // namespace acl
} // namespace duckdb
