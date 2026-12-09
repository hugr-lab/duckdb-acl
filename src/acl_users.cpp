// Spec 192: native users. See acl_users.hpp. Here: the `acl_user` secret type, the verifier (argon2id), the ticket
// (HMAC-SHA256 under the user's key), the store's reads and writes of users, the sign-in with its limits, and the
// functions: acl_create_user / acl_alter_user / acl_reset_user_password / acl_drop_user, acl_users(),
// acl_user_sign_in(login, password).

#include "acl_users.hpp"

#include "acl_admin_sql.hpp"
#include "acl_audit_pipeline.hpp"
#include "acl_base64.hpp"
#include "acl_door_common.hpp"
#include "acl_policy.hpp"
#include "acl_rewriter.hpp"
#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/storage/object_cache.hpp"
#include "yyjson.hpp"

#include <chrono>

#ifdef ACL_FLIGHT_ENABLED
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#endif

namespace duckdb {
namespace acl {

namespace {

using duckdb_yyjson::yyjson_doc;
using duckdb_yyjson::yyjson_val;

// OWASP's argon2id baseline: 19 MiB, two passes, one lane
constexpr uint32_t ARGON2_MEMORY_KIB = 19456;
constexpr uint32_t ARGON2_PASSES = 2;
constexpr uint32_t ARGON2_LANES = 1;
constexpr idx_t SALT_BYTES = 16;
constexpr idx_t HASH_BYTES = 32;
constexpr idx_t KEY_BYTES = 32;
constexpr idx_t MAX_TICKET = 8192;
constexpr idx_t MAX_LOGIN = 256;
//! how long a node keeps a user's key for verifying tickets: a new password reaches another node's live sessions
//! within it
constexpr int64_t USER_CACHE_SECONDS = 60;
constexpr const char *USER_CACHE_TYPE = "acl_native_user";

int64_t NowSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

#ifdef ACL_FLIGHT_ENABLED

string RandomBytes(idx_t count) {
	string out(count, '\0');
	if (RAND_bytes(reinterpret_cast<unsigned char *>(&out[0]), static_cast<int>(count)) != 1) {
		throw InternalException("acl: the CSPRNG did not answer");
	}
	return out;
}

bool Argon2id(const string &password, const string &salt, uint32_t memory_kib, uint32_t passes, uint32_t lanes,
              idx_t length, string &out) {
	auto kdf = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
	if (!kdf) {
		return false;
	}
	auto context = EVP_KDF_CTX_new(kdf);
	EVP_KDF_free(kdf);
	if (!context) {
		return false;
	}
	// OSSL_PARAM takes writable buffers: copies, cleansed after
	string secret = password;
	string salted = salt;
	uint32_t threads = 1;
	OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, &secret[0], secret.size()),
	                       OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, &salted[0], salted.size()),
	                       OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes),
	                       OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory_kib),
	                       OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
	                       OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
	                       OSSL_PARAM_construct_end()};
	out.assign(length, '\0');
	auto ok = EVP_KDF_derive(context, reinterpret_cast<unsigned char *>(&out[0]), length, params) == 1;
	EVP_KDF_CTX_free(context);
	if (!secret.empty()) {
		OPENSSL_cleanse(&secret[0], secret.size());
	}
	return ok;
}

string HmacSha256(const string &key, const string &data) {
	unsigned char out[EVP_MAX_MD_SIZE];
	unsigned int length = 0;
	if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
	          reinterpret_cast<const unsigned char *>(data.data()), data.size(), out, &length)) {
		throw InternalException("acl: HMAC-SHA256 failed");
	}
	return string(reinterpret_cast<const char *>(out), length);
}

bool SameBytes(const string &a, const string &b) {
	return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

#endif

//! A verifier's parts: $argon2id$v=19$m=<kib>,t=<passes>,p=<lanes>$<salt>$<hash>, salt and hash standard base64
struct VerifierParts {
	uint32_t memory_kib = 0;
	uint32_t passes = 0;
	uint32_t lanes = 0;
	string salt;
	string hash;
};

bool ReadUint(const string &text, const char *prefix, uint32_t &out) {
	auto length = strlen(prefix);
	if (text.compare(0, length, prefix) != 0 || text.size() == length || text.size() > length + 9) {
		return false;
	}
	uint64_t value = 0;
	for (idx_t i = length; i < text.size(); i++) {
		if (text[i] < '0' || text[i] > '9') {
			return false;
		}
		value = value * 10 + static_cast<uint64_t>(text[i] - '0');
	}
	out = static_cast<uint32_t>(value);
	return value <= 0xFFFFFFFFull;
}

bool ReadVerifier(const string &verifier, VerifierParts &out, string &why) {
	auto parts = StringUtil::Split(verifier.empty() ? verifier : verifier.substr(1), '$');
	if (verifier.empty() || verifier[0] != '$' || parts.size() != 5 || parts[0] != "argon2id" || parts[1] != "v=19") {
		why = "a verifier is an argon2id PHC string: $argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt>$<hash>";
		return false;
	}
	auto params = StringUtil::Split(parts[2], ',');
	if (params.size() != 3 || !ReadUint(params[0], "m=", out.memory_kib) || !ReadUint(params[1], "t=", out.passes) ||
	    !ReadUint(params[2], "p=", out.lanes)) {
		why = "a verifier's parameters are m=<KiB>,t=<passes>,p=<lanes>";
		return false;
	}
	// what a check may cost the node: at least OWASP's floor, at most 256 MiB and 16 passes, one to four lanes
	if (out.memory_kib < 8192 || out.memory_kib > 262144 || out.passes < 1 || out.passes > 16 || out.lanes < 1 ||
	    out.lanes > 4 || out.memory_kib < 8 * out.lanes) {
		why = "a verifier's cost is m 8192..262144 KiB, t 1..16, p 1..4";
		return false;
	}
	if (!Base64Decode(parts[3], out.salt, false) || !Base64Decode(parts[4], out.hash, false) || out.salt.size() < 8 ||
	    out.salt.size() > 64 || out.hash.size() < 16 || out.hash.size() > 64) {
		why = "a verifier's salt (8..64 bytes) and hash (16..64 bytes) are base64 without padding";
		return false;
	}
	return true;
}

string Lowered(const string &text) {
	return StringUtil::Lower(text);
}

void RequireLogin(const string &login, const char *fn) {
	if (login.empty() || login.size() > MAX_LOGIN) {
		throw InvalidInputException("%s: a login is 1..%llu characters", fn,
		                            static_cast<unsigned long long>(MAX_LOGIN));
	}
	for (unsigned char c : login) {
		if (c < 0x20 || c == 0x7f) {
			throw InvalidInputException("%s: a login holds no control character", fn);
		}
	}
	if (login.front() == ' ' || login.back() == ' ') {
		throw InvalidInputException("%s: a login has no space at its ends", fn);
	}
}

Value RolesValue(const vector<string> &roles) {
	vector<Value> items;
	for (auto &role : roles) {
		items.emplace_back(role);
	}
	return Value::LIST(LogicalType::VARCHAR, std::move(items));
}

//! The claims as a MAP, in their names' order: one user, one spelling
Value ClaimsValue(const case_insensitive_map_t<string> &claims) {
	vector<std::pair<string, string>> sorted(claims.begin(), claims.end());
	std::sort(sorted.begin(), sorted.end());
	vector<Value> keys, values;
	for (auto &claim : sorted) {
		keys.emplace_back(claim.first);
		values.emplace_back(claim.second);
	}
	return Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, std::move(keys), std::move(values));
}

//! The option `name` of a create input, or a null value
Value Option(const CreateSecretInput &input, const char *name) {
	auto entry = input.options.find(name);
	return entry == input.options.end() ? Value() : entry->second;
}

string OptionText(const CreateSecretInput &input, const char *name) {
	auto value = Option(input, name);
	return value.IsNull() ? string() : value.ToString();
}

//! The `acl_user` create function: the verifier made from PASSWORD (dropped) or taken as VERIFIER, the key a new one
//! unless TICKET_KEY carries it (a rewrite of the user that keeps their tickets)
unique_ptr<BaseSecret> CreateNativeUserSecret(ClientContext &, CreateSecretInput &input) {
	auto login = OptionText(input, "login");
	RequireLogin(login, "acl_user secret");
	auto expected = NativeUserSecretName(login);
	if (!StringUtil::CIEquals(input.name.GetIdentifierName(), expected)) {
		throw InvalidInputException("acl_user secret: the secret of login \"%s\" is named \"%s\" - "
		                            "users are made by CREATE USER",
		                            login, expected);
	}
	auto password = OptionText(input, "password");
	auto verifier = OptionText(input, "verifier");
	if (password.empty() == verifier.empty()) {
		throw InvalidInputException("acl_user secret: name exactly one of PASSWORD and VERIFIER");
	}
	if (!password.empty()) {
		verifier = MakeVerifier(password);
	} else {
		RequireVerifier(verifier);
	}
	auto key = OptionText(input, "ticket_key");
	if (key.empty()) {
		key = NewTicketKey();
	} else {
		RequireTicketKey(key);
	}
	auto secret = make_uniq<KeyValueSecret>(input.scope, input.type, input.provider, input.name);
	secret->secret_map[Identifier("login")] = Value(login);
	secret->secret_map[Identifier("verifier")] = Value(verifier);
	secret->secret_map[Identifier("ticket_key")] = Value(key);
	auto roles = Option(input, "roles");
	secret->secret_map[Identifier("roles")] = roles.IsNull()
	                                              ? Value::LIST(LogicalType::VARCHAR, vector<Value>())
	                                              : roles.DefaultCastAs(LogicalType::LIST(LogicalType::VARCHAR));
	auto claims = Option(input, "claims");
	secret->secret_map[Identifier("claims")] =
	    claims.IsNull() ? ClaimsValue({})
	                    : claims.DefaultCastAs(LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR));
	secret->secret_map[Identifier("comment")] = Value(OptionText(input, "comment"));
	secret->redact_keys = {"verifier", "ticket_key"};
	return std::move(secret);
}

//! What the object cache keeps of a user for verifying tickets: the user (or none) and when it was read
struct KeptUser {
	bool found = false;
	NativeUser user;
	int64_t read_at = 0;
};

idx_t KeptUserBytes(const KeptUser &kept) {
	idx_t bytes = sizeof(KeptUser) + kept.user.login.size() + kept.user.verifier.size() + kept.user.ticket_key.size() +
	              kept.user.comment.size();
	for (auto &role : kept.user.roles) {
		bytes += sizeof(string) + role.size();
	}
	for (auto &claim : kept.user.claims) {
		bytes += 2 * sizeof(string) + claim.first.size() + claim.second.size();
	}
	return bytes;
}

} // namespace

// --- the crypto
// -------------------------------------------------------------------------------------------------------

bool NativeUsersBuilt() {
#ifdef ACL_FLIGHT_ENABLED
	return true;
#else
	return false;
#endif
}

void ThrowNativeUsersNotBuilt(const char *what) {
	throw NotImplementedException("%s: native users need a build with the doors (OpenSSL) - this one has none", what);
}

string NativeUserSecretName(const string &login) {
	return "acl_user_" + login;
}

void RequireNodesPrincipal(const string &principal) {
	if (principal.empty()) {
		return;
	}
	auto colon = principal.find(':');
	auto kind = colon == string::npos ? string() : principal.substr(0, colon);
	if ((kind != "group" && kind != "role") || colon + 1 >= principal.size()) {
		throw InvalidInputException("acl_nodes_principal: \"%s\" is no principal of a secrets service - write "
		                            "group:<name> or role:<name>",
		                            principal);
	}
	for (unsigned char c : principal) {
		if (c < 0x20 || c == 0x7f) {
			throw InvalidInputException("acl_nodes_principal: a principal holds no control character");
		}
	}
}

string MakeVerifier(const string &password) {
#ifdef ACL_FLIGHT_ENABLED
	if (password.empty()) {
		throw InvalidInputException("acl: a password is never empty");
	}
	auto salt = RandomBytes(SALT_BYTES);
	string hash;
	if (!Argon2id(password, salt, ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES, HASH_BYTES, hash)) {
		throw InternalException("acl: argon2id is not available in this build's OpenSSL");
	}
	return StringUtil::Format("$argon2id$v=19$m=%u,t=%u,p=%u$%s$%s", ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES,
	                          Base64Encode(salt, false), Base64Encode(hash, false));
#else
	ThrowNativeUsersNotBuilt("a password");
#endif
}

void RequireVerifier(const string &verifier) {
	VerifierParts parts;
	string why;
	if (!ReadVerifier(verifier, parts, why)) {
		throw InvalidInputException("acl: %s", why);
	}
}

bool VerifierMatches(const string &verifier, const string &password) {
#ifdef ACL_FLIGHT_ENABLED
	VerifierParts parts;
	string why;
	if (!ReadVerifier(verifier, parts, why) || password.empty()) {
		return false;
	}
	string hash;
	if (!Argon2id(password, parts.salt, parts.memory_kib, parts.passes, parts.lanes, parts.hash.size(), hash)) {
		return false;
	}
	return SameBytes(hash, parts.hash);
#else
	(void)verifier;
	(void)password;
	return false;
#endif
}

string NewTicketKey() {
#ifdef ACL_FLIGHT_ENABLED
	return Base64UrlEncode(RandomBytes(KEY_BYTES));
#else
	ThrowNativeUsersNotBuilt("a user's key");
#endif
}

void RequireTicketKey(const string &key) {
	string bytes;
	if (!Base64UrlDecode(key, bytes) || bytes.size() != KEY_BYTES) {
		throw InvalidInputException("acl: a user's ticket key is 32 bytes, base64url");
	}
}

// --- the ticket
// -------------------------------------------------------------------------------------------------------

string MintTicket(const NativeUser &user, int64_t now, int64_t lifetime) {
#ifdef ACL_FLIGHT_ENABLED
	string key;
	if (!Base64UrlDecode(user.ticket_key, key) || key.size() != KEY_BYTES) {
		throw InvalidInputException("acl: the user's ticket key does not read");
	}
	string roles;
	for (auto &role : user.roles) {
		roles += (roles.empty() ? "" : ",") + JsonQuote(role);
	}
	string claims;
	for (auto &claim : user.claims) {
		claims += (claims.empty() ? "" : ",") + JsonQuote(claim.first) + ":" + JsonQuote(claim.second);
	}
	auto payload = "{\"u\":" + JsonQuote(user.login) + ",\"r\":[" + roles + "],\"c\":{" + claims +
	               "},\"iat\":" + std::to_string(now) + ",\"exp\":" + std::to_string(now + lifetime) + "}";
	auto signed_part = string(NATIVE_TICKET_PREFIX) + Base64UrlEncode(payload);
	return signed_part + "." + Base64UrlEncode(HmacSha256(key, signed_part));
#else
	(void)user;
	(void)now;
	(void)lifetime;
	ThrowNativeUsersNotBuilt("a ticket");
#endif
}

bool LooksLikeTicket(const string &token) {
	return StringUtil::StartsWith(token, NATIVE_TICKET_PREFIX);
}

bool ReadTicket(const string &token, NativeTicket &out) {
	using namespace duckdb_yyjson; // NOLINT: yyjson's iteration macros name its functions unqualified
	if (!LooksLikeTicket(token) || token.size() > MAX_TICKET) {
		return false;
	}
	auto dot = token.rfind('.');
	auto prefix = strlen(NATIVE_TICKET_PREFIX);
	if (dot == string::npos || dot < prefix) {
		return false;
	}
	string payload;
	if (!Base64UrlDecode(token.substr(prefix, dot - prefix), payload) ||
	    !Base64UrlDecode(token.substr(dot + 1), out.mac)) {
		return false;
	}
	out.signed_part = token.substr(0, dot);
	auto doc = duckdb_yyjson::yyjson_read(payload.c_str(), payload.size(), 0);
	if (!doc) {
		return false;
	}
	bool ok = false;
	do {
		auto root = duckdb_yyjson::yyjson_doc_get_root(doc);
		if (!duckdb_yyjson::yyjson_is_obj(root)) {
			break;
		}
		auto login = duckdb_yyjson::yyjson_obj_get(root, "u");
		auto roles = duckdb_yyjson::yyjson_obj_get(root, "r");
		auto claims = duckdb_yyjson::yyjson_obj_get(root, "c");
		auto iat = duckdb_yyjson::yyjson_obj_get(root, "iat");
		auto exp = duckdb_yyjson::yyjson_obj_get(root, "exp");
		if (!duckdb_yyjson::yyjson_is_str(login) || !duckdb_yyjson::yyjson_is_arr(roles) ||
		    !duckdb_yyjson::yyjson_is_obj(claims) || !duckdb_yyjson::yyjson_is_int(iat) ||
		    !duckdb_yyjson::yyjson_is_int(exp)) {
			break;
		}
		out.login = duckdb_yyjson::yyjson_get_str(login);
		out.issued_at = duckdb_yyjson::yyjson_get_sint(iat);
		out.expires_at = duckdb_yyjson::yyjson_get_sint(exp);
		bool items = true;
		size_t index, max;
		yyjson_val *item;
		yyjson_arr_foreach(roles, index, max, item) {
			if (!duckdb_yyjson::yyjson_is_str(item)) {
				items = false;
				break;
			}
			out.roles.emplace_back(duckdb_yyjson::yyjson_get_str(item));
		}
		yyjson_val *name, *value;
		yyjson_obj_foreach(claims, index, max, name, value) {
			if (!duckdb_yyjson::yyjson_is_str(value)) {
				items = false;
				break;
			}
			out.claims[duckdb_yyjson::yyjson_get_str(name)] = duckdb_yyjson::yyjson_get_str(value);
		}
		ok = items && !out.login.empty();
	} while (false);
	duckdb_yyjson::yyjson_doc_free(doc);
	return ok;
}

bool TicketSigned(const NativeTicket &ticket, const string &key) {
#ifdef ACL_FLIGHT_ENABLED
	string bytes;
	if (!Base64UrlDecode(key, bytes) || bytes.size() != KEY_BYTES) {
		return false;
	}
	return SameBytes(HmacSha256(bytes, ticket.signed_part), ticket.mac);
#else
	(void)ticket;
	(void)key;
	return false;
#endif
}

// --- the secret type ------------------------------------------------------------------------------------------------

NativeUser NativeUserOf(const KeyValueSecret &secret) {
	NativeUser user;
	for (auto &field : secret.secret_map) {
		auto name = Lowered(field.first.GetIdentifierName());
		auto &value = field.second;
		if (value.IsNull()) {
			continue;
		}
		if (name == "login") {
			user.login = value.ToString();
		} else if (name == "verifier") {
			user.verifier = value.ToString();
		} else if (name == "ticket_key") {
			user.ticket_key = value.ToString();
		} else if (name == "comment") {
			user.comment = value.ToString();
		} else if (name == "roles" && value.type().id() == LogicalTypeId::LIST) {
			for (auto &role : ListValue::GetChildren(value)) {
				if (!role.IsNull()) {
					user.roles.push_back(role.ToString());
				}
			}
		} else if (name == "claims" && value.type().id() == LogicalTypeId::MAP) {
			for (auto &entry : MapValue::GetChildren(value)) {
				auto &pair = StructValue::GetChildren(entry);
				if (pair.size() == 2 && !pair[0].IsNull() && !pair[1].IsNull()) {
					user.claims[pair[0].ToString()] = pair[1].ToString();
				}
			}
		}
	}
	return user;
}

void RegisterNativeUserSecretType(ExtensionLoader &loader) {
	SecretType type;
	type.name = NATIVE_USER_SECRET_TYPE;
	type.deserializer = KeyValueSecret::Deserialize<KeyValueSecret>;
	type.default_provider = "config";
	type.extension = "acl";
	loader.RegisterSecretType(type);
	CreateSecretFunction function;
	function.secret_type = NATIVE_USER_SECRET_TYPE;
	function.provider = "config";
	function.function = CreateNativeUserSecret;
	for (auto field : {"login", "password", "verifier", "ticket_key", "comment"}) {
		function.named_parameters[field] = LogicalType::VARCHAR;
	}
	function.named_parameters["roles"] = LogicalType::LIST(LogicalType::VARCHAR);
	function.named_parameters["claims"] = LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR);
	loader.RegisterFunction(std::move(function));
}

// --- the limits
// -------------------------------------------------------------------------------------------------------

bool SignInLimits::Allowed(const string &key, int64_t now) {
	lock_guard<mutex> guard(lock);
	auto entry = windows.find(key);
	if (entry == windows.end()) {
		return true;
	}
	if (now - entry->second.start >= WINDOW_SECONDS) {
		windows.erase(entry);
		return true;
	}
	return entry->second.failures < FAILURES;
}

void SignInLimits::Failed(const string &key, int64_t now) {
	lock_guard<mutex> guard(lock);
	if (windows.size() >= MAX_KEYS && windows.find(key) == windows.end()) {
		// bounded: windows that ended go first; a map still full forgets its first entry
		for (auto entry = windows.begin(); entry != windows.end();) {
			entry = now - entry->second.start >= WINDOW_SECONDS ? windows.erase(entry) : std::next(entry);
		}
		if (windows.size() >= MAX_KEYS) {
			windows.erase(windows.begin());
		}
	}
	auto &window = windows[key];
	if (window.failures == 0 || now - window.start >= WINDOW_SECONDS) {
		window.start = now;
		window.failures = 0;
	}
	window.failures++;
}

void SignInLimits::Forget(const string &key) {
	lock_guard<mutex> guard(lock);
	windows.erase(key);
}

bool SignInLimits::Acquire() {
	std::unique_lock<std::mutex> guard(slots_lock);
	if (!slot_freed.wait_for(guard, std::chrono::milliseconds(CHECK_WAIT_MS), [&] { return running < CHECKS; })) {
		return false;
	}
	running++;
	return true;
}

void SignInLimits::Release() {
	{
		std::lock_guard<std::mutex> guard(slots_lock);
		running--;
	}
	slot_freed.notify_one();
}

// --- the store ------------------------------------------------------------------------------------------------------

string PolicyStore::NativeUserStorage(const string &named) {
	if (!named.empty() || SecretServiceAttached()) {
		return SecretService(named);
	}
	if (ClusterNode()) {
		NoteDenyReason(Reason::UNAVAILABLE);
		throw BinderException("acl: a cluster node keeps its users only in its secrets service, and none is attached");
	}
	return "local_file";
}

vector<string> PolicyStore::NativeUserStorages() {
	auto services = SecretServicesAttached();
	if (!services.empty()) {
		return services;
	}
	auto db = instance.lock();
	if (!db || ClusterNode() || !SecretManager::Get(*db).PersistentSecretsEnabled()) {
		return {};
	}
	return {"local_file"};
}

bool PolicyStore::ReadNativeUser(const string &login, NativeUser &out) {
	auto db = instance.lock();
	auto storages = NativeUserStorages();
	if (!db || storages.empty()) {
		return false;
	}
	bool found = false;
	Connection con(*db);
	for (auto &storage : storages) {
		unique_ptr<SecretEntry> entry;
		con.context->RunFunctionInTransaction([&]() {
			auto &manager = SecretManager::Get(*con.context);
			entry = manager.GetSecretByName(CatalogTransaction::GetSystemCatalogTransaction(*con.context),
			                                NativeUserSecretName(login), storage);
		});
		if (!entry || !entry->secret ||
		    !StringUtil::CIEquals(entry->secret->GetType().GetIdentifierName(), NATIVE_USER_SECRET_TYPE)) {
			continue;
		}
		auto user = NativeUserOf(static_cast<const KeyValueSecret &>(*entry->secret));
		if (!StringUtil::CIEquals(user.login, login) || user.verifier.empty() || user.ticket_key.empty()) {
			continue;
		}
		if (found) {
			// one login, one user: two services holding it is no answer, never the first one's
			throw InvalidInputException("acl: user \"%s\" is kept in both %s and %s", login, out.storage, storage);
		}
		out = std::move(user);
		out.storage = storage;
		found = true;
	}
	return found;
}

bool PolicyStore::CachedNativeUser(const string &login, NativeUser &out) {
	auto db = instance.lock();
	if (!db) {
		return false;
	}
	auto &cache = db->GetObjectCache();
	auto key = Lowered(login);
	auto now = NowSeconds();
	auto kept = PoolCacheGet<KeptUser>(cache, USER_CACHE_TYPE, key);
	if (!kept || now - kept->read_at >= USER_CACHE_SECONDS || now < kept->read_at) {
		auto read = make_shared_ptr<KeptUser>();
		read->found = ReadNativeUser(login, read->user);
		read->read_at = now;
		PoolCachePut<KeptUser>(cache, USER_CACHE_TYPE, key, read, KeptUserBytes(*read));
		kept = read;
	}
	if (!kept->found) {
		return false;
	}
	out = kept->user;
	return true;
}

void PolicyStore::ForgetNativeUser(const string &login) {
	auto db = instance.lock();
	if (db) {
		db->GetObjectCache().Delete(string(USER_CACHE_TYPE) + "\x1d" + Lowered(login));
	}
}

void PolicyStore::WriteNativeUser(const NativeUser &user, bool replace, const AclStatementTrace *trace) {
	auto db = instance.lock();
	if (!db) {
		throw InvalidInputException("acl: the database is closing");
	}
	// spec 192's addendum: every node reads a user at a sign-in, as itself, and a secrets service hands a secret's
	// value only to whom it is granted - so a user kept in a service is granted to the nodes' principal, or not written
	bool in_service = user.storage != "local_file";
	auto nodes = in_service ? NodesPrincipal() : string();
	if (in_service && nodes.empty()) {
		throw InvalidInputException(
		    "acl: a user kept in the secrets service %s is read by every node at a sign-in, which the service allows "
		    "only to whom the user is granted - name the nodes' principal there first: SET GLOBAL acl_nodes_principal "
		    "= 'group:<the nodes' group>' (or 'role:<the nodes' role>')",
		    user.storage);
	}
	CreateSecretInput input;
	input.type = Identifier(NATIVE_USER_SECRET_TYPE);
	input.provider = Identifier("config");
	input.storage_type = Identifier(user.storage);
	input.name = Identifier(NativeUserSecretName(user.login));
	input.on_conflict = replace ? OnCreateConflict::REPLACE_ON_CONFLICT : OnCreateConflict::ERROR_ON_CONFLICT;
	input.persist_type = SecretPersistType::PERSISTENT;
	input.options["login"] = Value(user.login);
	input.options["verifier"] = Value(user.verifier);
	input.options["ticket_key"] = Value(user.ticket_key);
	input.options["roles"] = RolesValue(user.roles);
	input.options["claims"] = ClaimsValue(user.claims);
	input.options["comment"] = Value(user.comment);
	Connection con(*db);
	// spec 204: the write and the grant are the calling statement's work - its trace goes on with them
	StatementTraceScope traced(*con.context, trace);
	con.context->RunFunctionInTransaction(
	    [&]() { SecretManager::Get(*con.context).CreateSecret(*con.context, input); });
	ForgetNativeUser(user.login);
	if (in_service) {
		// every write grants it again: a grant the service already holds is the same grant (tresor's is), and a user
		// written before the principal was set is granted at its next write
		auto granted = con.Query(ServiceSecretCall(user.storage, NativeUserSecretName(user.login), nodes, true));
		if (granted->HasError()) {
			throw InvalidInputException("acl: user \"%s\" is written to %s, but granting it to %s failed, so no node "
			                            "can read it until it is granted: %s",
			                            user.login, user.storage, nodes, granted->GetError());
		}
	}
}

bool PolicyStore::DropNativeUser(const string &login, const string &storage, const AclStatementTrace *trace) {
	auto db = instance.lock();
	if (!db) {
		return false;
	}
	Connection con(*db);
	StatementTraceScope traced(*con.context, trace); // spec 204: the calling statement's trace
	con.context->RunFunctionInTransaction([&]() {
		SecretManager::Get(*con.context)
		    .DropSecretByName(*con.context, Identifier(NativeUserSecretName(login)), OnEntryNotFound::THROW_EXCEPTION,
		                      SecretPersistType::PERSISTENT, Identifier(storage));
	});
	ForgetNativeUser(login);
	return true;
}

vector<NativeUser> PolicyStore::NativeUsers() {
	vector<NativeUser> users;
	auto db = instance.lock();
	if (!db || NativeUserStorages().empty()) {
		return users;
	}
	auto storages = NativeUserStorages();
	Connection con(*db);
	vector<SecretEntry> entries;
	con.context->RunFunctionInTransaction([&]() {
		entries =
		    SecretManager::Get(*con.context).AllSecrets(CatalogTransaction::GetSystemCatalogTransaction(*con.context));
	});
	for (auto &entry : entries) {
		bool kept = false;
		for (auto &storage : storages) {
			kept = kept || StringUtil::CIEquals(entry.storage_mode, storage);
		}
		if (!entry.secret || !kept ||
		    !StringUtil::CIEquals(entry.secret->GetType().GetIdentifierName(), NATIVE_USER_SECRET_TYPE)) {
			continue;
		}
		auto user = NativeUserOf(static_cast<const KeyValueSecret &>(*entry.secret));
		user.storage = entry.storage_mode;
		user.verifier.clear();
		user.ticket_key.clear();
		users.push_back(std::move(user));
	}
	std::sort(users.begin(), users.end(),
	          [](const NativeUser &a, const NativeUser &b) { return Lowered(a.login) < Lowered(b.login); });
	return users;
}

string PolicyStore::NodesPrincipal() {
	auto db = instance.lock();
	Value value;
	if (db && db->TryGetCurrentSetting("acl_nodes_principal", value) && !value.IsNull()) {
		return value.ToString();
	}
	return string();
}

int64_t PolicyStore::NativeTicketLifetime() {
	auto db = instance.lock();
	Value value;
	if (db && db->TryGetCurrentSetting("acl_user_ticket_lifetime", value) && !value.IsNull()) {
		return value.GetValue<int64_t>();
	}
	return 43200;
}

void PolicyStore::VerifyTicketPrincipal(const string &ticket, Principal &out, bool ignore_exp, int64_t *expires_at) {
	auto reject = [](const string &why) {
		throw BinderException("acl_rewrite: token rejected: %s", why);
	};
	if (!NativeUsersBuilt()) {
		reject("native users need a build with the doors");
	}
	NativeTicket read;
	if (!ReadTicket(ticket, read)) {
		reject("a ticket that does not read");
	}
	NativeUser user;
	bool found;
	try {
		found = CachedNativeUser(read.login, user);
	} catch (std::exception &ex) {
		NoteDenyReason(Reason::SOURCE_ERROR);
		reject("the users' storage did not answer: " + ErrorData(ex).RawMessage());
	}
	// one answer for a user that is gone and a key that changed: the ticket is not one of a user here
	if (!found || !TicketSigned(read, user.ticket_key)) {
		reject("the ticket is not signed by a user of this node");
	}
	auto now = NowSeconds();
	if (!ignore_exp && now >= read.expires_at + JwtClockSkew()) {
		reject("the ticket has expired");
	}
	out = Principal();
	out.issuer = NATIVE_ISSUER;
	out.subject = user.login;
	out.roles = read.roles;
	out.claims = read.claims;
	if (!catalog) {
		MergeMemoryRoleDefaults(out); // as a JWT's principal gets them; a catalog's are merged by the caller
	}
	if (expires_at) {
		*expires_at = read.expires_at;
	}
}

PolicyStore::SignInResult PolicyStore::NativeSignIn(const string &login, const string &password, const string &door,
                                                    bool unknown_falls_through) {
	SignInResult result;
	auto count = [&](const char *outcome) {
		result.outcome = outcome;
		if (audit) {
			audit->Hooks().Counters().Add("acl.users.sign_in", {{"door", door}, {"outcome", outcome}});
		}
	};
	auto refuse = [&](const char *outcome, const char *code, const string &why) {
		count(outcome);
		result.refusal = why;
		AuditSignInRefused(door, login, code, why);
		return result;
	};
	if (!NativeUsersBuilt()) {
		return refuse("unavailable", "unavailable", "native users need a build with the doors");
	}
	NativeUser user;
	bool known;
	try {
		known = !login.empty() && ReadNativeUser(login, user);
	} catch (std::exception &ex) {
		return refuse("source_error", "source_error", ErrorData(ex).RawMessage());
	}
	if (!known && unknown_falls_through) {
		result.outcome = "unknown"; // the IdP's login: nothing of ours is counted for it
		return result;
	}
	// failures count per login: a front or a NAT gives every client one address, so five anywhere would refuse all
	auto now = NowSeconds();
	auto login_key = Lowered(login);
	if (!sign_in_limits.Allowed(login_key, now)) {
		return refuse("throttled", "principal", "acl: too many failed sign-ins - try again later");
	}
	if (!sign_in_limits.Acquire()) {
		return refuse("at_capacity", "at_capacity", "acl: the node is checking too many sign-ins - try again later");
	}
	// an unknown login costs what a known one does: the answer's time tells nothing
	static const string NO_USER = "$argon2id$v=19$m=19456,t=2,p=1$YWNsLW5vLXVzZXItc2FsdA$"
	                              "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
	bool matches = VerifierMatches(known ? user.verifier : NO_USER, password) && known;
	sign_in_limits.Release();
	if (!matches) {
		sign_in_limits.Failed(login_key, now);
		return refuse("bad_password", "principal", "acl: the login or the password is wrong");
	}
	sign_in_limits.Forget(login_key);
	auto lifetime = NativeTicketLifetime();
	result.ticket = MintTicket(user, now, lifetime);
	result.expires_at = now + lifetime;
	result.principal.issuer = NATIVE_ISSUER;
	result.principal.subject = user.login;
	result.principal.roles = user.roles;
	result.principal.claims = user.claims;
	count("ok");
	return result;
}

// --- the functions
// ----------------------------------------------------------------------------------------------------

namespace {

//! The spec JSON of acl_create_user / acl_alter_user: its fields, each present or not
struct UserSpec {
	bool has_password = false, has_verifier = false, has_roles = false, has_claims = false, has_comment = false;
	string password, verifier, comment, service;
	vector<string> roles;
	case_insensitive_map_t<string> claims;
};

UserSpec ReadUserSpec(const string &json, const char *fn) {
	using namespace duckdb_yyjson; // NOLINT: yyjson's iteration macros name its functions unqualified
	UserSpec spec;
	auto doc = duckdb_yyjson::yyjson_read(json.c_str(), json.size(), 0);
	if (!doc) {
		throw InvalidInputException("%s: the spec is a JSON object", fn);
	}
	auto fail = [&](const string &why) {
		duckdb_yyjson::yyjson_doc_free(doc);
		throw InvalidInputException("%s: %s", fn, why);
	};
	auto root = duckdb_yyjson::yyjson_doc_get_root(doc);
	if (!duckdb_yyjson::yyjson_is_obj(root)) {
		fail("the spec is a JSON object");
	}
	size_t index, max;
	yyjson_val *name, *value;
	yyjson_obj_foreach(root, index, max, name, value) {
		string field = Lowered(duckdb_yyjson::yyjson_get_str(name));
		auto text = [&](string &out) {
			if (!duckdb_yyjson::yyjson_is_str(value)) {
				fail("\"" + field + "\" is text");
			}
			out = duckdb_yyjson::yyjson_get_str(value);
		};
		if (field == "password") {
			spec.has_password = true;
			text(spec.password);
		} else if (field == "verifier") {
			spec.has_verifier = true;
			text(spec.verifier);
		} else if (field == "comment") {
			spec.has_comment = true;
			text(spec.comment);
		} else if (field == "service") {
			text(spec.service);
		} else if (field == "roles") {
			spec.has_roles = true;
			if (!duckdb_yyjson::yyjson_is_arr(value)) {
				fail("\"roles\" is a list of role names");
			}
			size_t i, n;
			yyjson_val *role;
			yyjson_arr_foreach(value, i, n, role) {
				if (!duckdb_yyjson::yyjson_is_str(role) || !*duckdb_yyjson::yyjson_get_str(role)) {
					fail("\"roles\" is a list of role names");
				}
				spec.roles.emplace_back(duckdb_yyjson::yyjson_get_str(role));
			}
		} else if (field == "claims") {
			spec.has_claims = true;
			if (!duckdb_yyjson::yyjson_is_obj(value)) {
				fail("\"claims\" is an object of text values");
			}
			size_t i, n;
			yyjson_val *key, *item;
			yyjson_obj_foreach(value, i, n, key, item) {
				if (!duckdb_yyjson::yyjson_is_str(item)) {
					fail("\"claims\" is an object of text values");
				}
				spec.claims[duckdb_yyjson::yyjson_get_str(key)] = duckdb_yyjson::yyjson_get_str(item);
			}
		} else {
			fail("unknown field \"" + field + "\" (password, verifier, roles, claims, comment, service)");
		}
	}
	duckdb_yyjson::yyjson_doc_free(doc);
	return spec;
}

} // namespace

vector<string> RolesOfUserSpec(const string &spec_json) {
	return ReadUserSpec(spec_json, "acl admin").roles;
}

namespace {

//! spec 204: the trace of the statement calling a user's writer, or null - carried onto the writer's connection
const AclStatementTrace *CallerTrace(ExpressionState &state, AclStatementTrace &out) {
	return CurrentStatementTrace(state.GetContext(), out) ? &out : nullptr;
}

void RequireRoles(PolicyStore &store, const vector<string> &roles, const char *fn) {
	case_insensitive_set_t seen;
	for (auto &role : roles) {
		if (!seen.insert(role).second) {
			throw InvalidInputException("%s: role \"%s\" is named twice", fn, role);
		}
		if (!store.RoleKnown(role)) {
			throw InvalidInputException("%s: role \"%s\" does not exist", fn, role);
		}
	}
}

void RequireBuilt(const char *fn) {
	if (!NativeUsersBuilt()) {
		ThrowNativeUsersNotBuilt(fn);
	}
}

//! acl_create_user(login, spec_json): a user, refused when one of that login exists
void AclCreateUserFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AclStatementTrace caller_trace; // spec 204: the calling statement's trace, read at each write
	RequireBuilt("acl_create_user");
	auto &store = StoreOf(state);
	for (idx_t row = 0; row < args.size(); row++) {
		auto login = RequiredArg(args, 0, row, "acl_create_user", "login");
		RequireLogin(login, "acl_create_user");
		auto spec = ReadUserSpec(RequiredArg(args, 1, row, "acl_create_user", "spec"), "acl_create_user");
		if (spec.has_password == spec.has_verifier) {
			throw InvalidInputException("acl_create_user: name exactly one of password and verifier");
		}
		RequireRoles(store, spec.roles, "acl_create_user");
		NativeUser user;
		user.storage = store.NativeUserStorage(spec.service);
		NativeUser existing;
		if (store.ReadNativeUser(login, existing)) {
			throw InvalidInputException("acl_create_user: user \"%s\" exists", existing.login);
		}
		user.login = login;
		user.verifier = spec.has_password ? MakeVerifier(spec.password) : spec.verifier;
		if (spec.has_verifier) {
			RequireVerifier(user.verifier);
		}
		user.ticket_key = NewTicketKey();
		user.roles = spec.roles;
		user.claims = spec.claims;
		user.comment = spec.comment;
		store.WriteNativeUser(user, false, CallerTrace(state, caller_trace));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

NativeUser RequireUser(PolicyStore &store, const string &login, const char *fn) {
	NativeUser user;
	if (!store.ReadNativeUser(login, user)) {
		throw InvalidInputException("%s: user \"%s\" does not exist", fn, login);
	}
	return user;
}

//! acl_alter_user(login, spec_json): only the roles, claims and comment named change; the key stays, so the user's
//! tickets keep working - a role change counts from the next sign-in (the owner, 2026-12-03)
void AclAlterUserFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AclStatementTrace caller_trace; // spec 204: the calling statement's trace, read at each write
	RequireBuilt("acl_alter_user");
	auto &store = StoreOf(state);
	for (idx_t row = 0; row < args.size(); row++) {
		auto login = RequiredArg(args, 0, row, "acl_alter_user", "login");
		auto spec = ReadUserSpec(RequiredArg(args, 1, row, "acl_alter_user", "spec"), "acl_alter_user");
		if (spec.has_password || spec.has_verifier || !spec.service.empty()) {
			throw InvalidInputException(
			    "acl_alter_user: a password is set by acl_reset_user_password (ALTER USER … SET PASSWORD)");
		}
		if (!spec.has_roles && !spec.has_claims && !spec.has_comment) {
			throw InvalidInputException("acl_alter_user: name roles, claims or comment");
		}
		auto user = RequireUser(store, login, "acl_alter_user");
		if (spec.has_roles) {
			RequireRoles(store, spec.roles, "acl_alter_user");
			user.roles = spec.roles;
		}
		if (spec.has_claims) {
			user.claims = spec.claims;
		}
		if (spec.has_comment) {
			user.comment = spec.comment;
		}
		store.WriteNativeUser(user, true, CallerTrace(state, caller_trace));
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_reset_user_password(login, password[, is_verifier]): a new verifier and a NEW KEY - every ticket of the user
//! stops verifying; this node ends the user's sessions now
void AclResetUserPasswordFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AclStatementTrace caller_trace; // spec 204: the calling statement's trace, read at each write
	RequireBuilt("acl_reset_user_password");
	auto &store = StoreOf(state);
	for (idx_t row = 0; row < args.size(); row++) {
		auto login = RequiredArg(args, 0, row, "acl_reset_user_password", "login");
		auto secret = RequiredArg(args, 1, row, "acl_reset_user_password", "password");
		auto is_verifier = args.ColumnCount() > 2 && !args.data[2].GetValue(row).IsNull() &&
		                   args.data[2].GetValue(row).GetValue<bool>();
		auto user = RequireUser(store, login, "acl_reset_user_password");
		if (is_verifier) {
			RequireVerifier(secret);
			user.verifier = secret;
		} else {
			user.verifier = MakeVerifier(secret);
		}
		user.ticket_key = NewTicketKey();
		store.WriteNativeUser(user, true, CallerTrace(state, caller_trace));
		store.SessionKillPrincipal(NATIVE_ISSUER, user.login);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_drop_user(login[, mode]): `skip` says nothing-to-drop is not an error; this node ends the user's sessions now
void AclDropUserFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	AclStatementTrace caller_trace; // spec 204: the calling statement's trace, read at each write
	RequireBuilt("acl_drop_user");
	auto &store = StoreOf(state);
	for (idx_t row = 0; row < args.size(); row++) {
		auto login = RequiredArg(args, 0, row, "acl_drop_user", "login");
		auto mode = OptionalArg(args, 1, row, "");
		NativeUser user;
		if (!store.ReadNativeUser(login, user)) {
			if (mode == "skip") {
				continue;
			}
			throw InvalidInputException("acl_drop_user: user \"%s\" does not exist", login);
		}
		store.DropNativeUser(user.login, user.storage, CallerTrace(state, caller_trace));
		store.SessionKillPrincipal(NATIVE_ISSUER, user.login);
	}
	result.Reference(Value::BOOLEAN(true), count_t(args.size()));
}

//! acl_user_sign_in(login, password): the ticket, or NULL when the sign-in is refused (the audit says why) - the
//! gateway's form of a door's sign-in, with the same limits
void AclUserSignInFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &store = StoreOf(state);
	for (idx_t row = 0; row < args.size(); row++) {
		auto login = OptionalArg(args, 0, row, "");
		auto password = OptionalArg(args, 1, row, "");
		auto signed_in = store.NativeSignIn(login, password, "gateway");
		result.SetValue(row, signed_in.ticket.empty() ? Value(LogicalType::VARCHAR) : Value(signed_in.ticket));
	}
}

struct UsersInfo : TableFunctionInfo {
	explicit UsersInfo(shared_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	shared_ptr<PolicyStore> store;
};

struct UsersBindData : TableFunctionData {
	shared_ptr<PolicyStore> store;
};

struct UsersState : GlobalTableFunctionState {
	vector<NativeUser> users;
	idx_t next = 0;
};

unique_ptr<FunctionData> UsersBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                   vector<Identifier> &names) {
	auto column = [&](const char *name, const LogicalType &type) {
		names.push_back(Identifier(name));
		return_types.push_back(type);
	};
	column("login", LogicalType::VARCHAR);
	column("roles", LogicalType::LIST(LogicalType::VARCHAR));
	column("claims", LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR));
	column("comment", LogicalType::VARCHAR);
	column("storage", LogicalType::VARCHAR);
	auto bind = make_uniq<UsersBindData>();
	bind->store = input.info->Cast<UsersInfo>().store;
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> UsersInit(ClientContext &, TableFunctionInitInput &input) {
	auto state = make_uniq<UsersState>();
	auto &store = *input.bind_data->Cast<UsersBindData>().store;
	if (NativeUsersBuilt()) {
		state->users = store.NativeUsers();
	}
	return std::move(state);
}

void UsersScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<UsersState>();
	idx_t count = 0;
	while (state.next < state.users.size() && count < STANDARD_VECTOR_SIZE) {
		auto &user = state.users[state.next++];
		output.data[0].SetValue(count, Value(user.login));
		output.data[1].SetValue(count, RolesValue(user.roles));
		output.data[2].SetValue(count, ClaimsValue(user.claims));
		output.data[3].SetValue(count, user.comment.empty() ? Value(LogicalType::VARCHAR) : Value(user.comment));
		output.data[4].SetValue(count, Value(user.storage));
		count++;
	}
	output.SetChildCardinality(count);
}

} // namespace

void RegisterAclNativeUsers(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	RegisterNativeUserSecretType(loader);
	const LogicalType &v = LogicalType::VARCHAR;
	const LogicalType &b = LogicalType::BOOLEAN;
	auto admin = [&](const string &name, vector<vector<LogicalType>> signatures, const scalar_function_t &fn) {
		ScalarFunctionSet set((Identifier(name)));
		for (auto &arguments : signatures) {
			ScalarFunction function(Identifier(name), std::move(arguments), LogicalType::BOOLEAN, fn);
			MarkAclScalar(function, store);
			set.AddFunction(function);
		}
		loader.RegisterFunction(set);
	};
	admin("acl_create_user", {{v, v}}, AclCreateUserFunc);
	admin("acl_alter_user", {{v, v}}, AclAlterUserFunc);
	admin("acl_reset_user_password", {{v, v}, {v, v, b}}, AclResetUserPasswordFunc);
	admin("acl_drop_user", {{v}, {v, v}}, AclDropUserFunc);
	ScalarFunction sign_in(Identifier("acl_user_sign_in"), {v, v}, LogicalType::VARCHAR, AclUserSignInFunc);
	MarkAclScalar(sign_in, store);
	loader.RegisterFunction(sign_in);
	TableFunction users(Identifier("acl_users"), {}, UsersScan, UsersBind, UsersInit);
	users.function_info = make_shared_ptr<UsersInfo>(store);
	loader.RegisterFunction(users);
}

} // namespace acl
} // namespace duckdb
