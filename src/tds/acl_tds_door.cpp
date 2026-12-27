#include "acl_tds_door.hpp"

#include "acl_admin_functions.hpp"
#include "acl_binding.hpp"
#include "acl_door_common.hpp"
#include "acl_name_path.hpp"
#include "acl_policy.hpp"
#include "acl_session_scripts.hpp"

#include "tsql_embedding.hpp"

#include "duckdb/common/error_data.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <algorithm>
#include <atomic>

namespace duckdb {
namespace acl {

namespace {

using tsql::door::TdsCredentialKind;
using tsql::door::TdsPlatform;
using tsql::door::TdsPlatformLogin;
using tsql::door::TdsPlatformSession;
using tsql::door::TdsSessionEnd;
using tsql::door::TdsSignIn;
using tsql::door::TdsTokenSource;
using tsql::door::TdsUsed;

constexpr const char *DOOR = "tds";

//! A client's session: one of acl's, whatever the number of its DuckDB connections - each MARS session that runs
//! beside another has its own. It holds the store weakly: the door outlives the database for a moment
class AclTdsSession final : public TdsPlatformSession {
public:
	AclTdsSession(weak_ptr<PolicyStore> store_p, string handle_p, string name_p)
	    : store(std::move(store_p)), handle(std::move(handle_p)), name(std::move(name_p)) {
	}

	string Name() override {
		return name;
	}

	bool Bind(ClientContext &context, string &why) override {
		auto held = store.lock();
		if (!held) {
			why = "the policy store is gone";
			return false;
		}
		try {
			BindSession(context, handle, DOOR);
			if (PrepareSession(*held, context, handle, DOOR)) {
				return true;
			}
			why = "the session could not be prepared (a session script)";
		} catch (std::exception &ex) {
			why = ErrorData(ex).RawMessage();
		}
		return false;
	}

	bool BeginUse(string &why) override {
		auto held = store.lock();
		if (!held || !held->SessionUse(handle)) {
			why = held ? "the session is gone (" + held->SessionReason(handle) + ")" : "the policy store is gone";
			return false;
		}
		in_use++;
		return true;
	}

	void EndUse(const TdsUsed &) override {
		in_use--;
	}

	bool BeginInternal(ClientContext &context, string &why) override {
		auto binding = AclBinding::Get(context);
		if (!binding) {
			why = "the connection is bound to no session";
			return false;
		}
		binding->EnterInternal();
		return true;
	}

	void EndInternal(ClientContext &context) override {
		if (auto binding = AclBinding::Get(context)) {
			binding->LeaveInternal();
		}
	}

	bool DboSchema(ClientContext &, const string &database, string &schema) override {
		auto held = store.lock();
		if (!held) {
			return false;
		}
		Principal principal;
		string reason;
		if (!held->SessionPrincipal(handle, principal, reason)) {
			return false;
		}
		// a schema of that name is meant by it; a catalog without one has its objects in `main`
		auto written = NamePath::ChildKey(database.empty() ? string() : NamePath::ChildKey(string(), database), "dbo");
		string vcat, path;
		if (held->ResolveHeldSchema(principal, written, vcat, path)) {
			return false;
		}
		schema = "main";
		return true;
	}

	bool Ended(string &why) override {
		auto held = store.lock();
		if (!held) {
			why = "the policy store is gone";
			return true;
		}
		// a client that waits for its answer is no idle one
		if (in_use > 0 ? held->SessionTouch(handle) : held->SessionAlive(handle)) {
			return false;
		}
		why = held->SessionKilled(handle) ? "killed" : held->SessionReason(handle);
		return true;
	}

	void Close(TdsSessionEnd end) override {
		if (auto held = store.lock()) {
			held->SessionClose(handle, end == TdsSessionEnd::STOPPED ? "the door stopped"
			                           : end == TdsSessionEnd::LOGIN ? "the login failed after it"
			                                                         : string());
		}
	}

private:
	weak_ptr<PolicyStore> store;
	const string handle;
	const string name;
	std::atomic<idx_t> in_use {0};
};

//! The node could not judge, or has no room: the client may try again
bool Passing(const string &refusal) {
	return refusal == "at_capacity" || refusal == "source_error" || refusal == "unavailable" || refusal == "draining";
}

class AclTdsPlatform final : public TdsPlatform {
public:
	explicit AclTdsPlatform(const shared_ptr<PolicyStore> &store_p) : store(store_p) {
	}

	TdsSignIn Open(const TdsPlatformLogin &login, shared_ptr<TdsPlatformSession> &session, string &why) override {
		auto held = store.lock();
		if (!held) {
			why = "the policy store is gone";
			return TdsSignIn::REFUSED;
		}
		// as every door before it serves (RefuseUnlessServable): this one may have been opened by tsql_serve
		if (!held->CatalogEnabled() || held->CatalogAnonymousAdminAllowed()) {
			why = "the node may not serve: it has no policy source, or acl_allow_anonymous_admin is on";
			held->AuditSessionRefused(DOOR, "policy_error", why);
			return TdsSignIn::REFUSED;
		}
		string ticket;
		if (login.kind == TdsCredentialKind::PASSWORD) {
			// the node's own users alone: a password never goes on to an IdP from here
			auto left = std::chrono::duration_cast<std::chrono::milliseconds>(login.deadline -
			                                                                  std::chrono::steady_clock::now());
			auto wait = MaxValue<int64_t>(0, MinValue<int64_t>(SignInLimits::CHECK_WAIT_MS, left.count() - 1000));
			auto signed_in = held->NativeSignIn(login.login, login.credential, DOOR, false, wait);
			if (signed_in.ticket.empty()) {
				why = signed_in.refusal;
				return Passing(signed_in.outcome) ? TdsSignIn::BUSY : TdsSignIn::REFUSED;
			}
			ticket = std::move(signed_in.ticket);
		}
		if (std::chrono::steady_clock::now() >= login.deadline) {
			why = "the login took too long"; // no session for a client that hears no answer
			return TdsSignIn::BUSY;
		}
		string placement, refusal;
		auto handle = held->SessionOpen(ticket.empty() ? login.credential : ticket, DOOR, string(), &placement, nullptr,
		                                false, false, &refusal);
		if (handle.empty()) {
			why = placement.empty() ? "no session (" + refusal + ")" : placement;
			return placement.empty() && Passing(refusal) ? TdsSignIn::BUSY : TdsSignIn::REFUSED;
		}
		Principal principal;
		string reason;
		if (!held->SessionPrincipal(handle, principal, reason)) {
			held->SessionClose(handle);
			why = "the session is gone (" + reason + ")";
			return TdsSignIn::REFUSED;
		}
		session = make_shared_ptr<AclTdsSession>(store, std::move(handle), principal.subject);
		return TdsSignIn::OPEN;
	}

	bool TakesTokens() override {
		auto held = store.lock();
		return held && !held->Identity()->issuers.empty();
	}

	//! The policy's client with FLOWS (tds): its issuer is where a driver gets a token, its audience what for
	bool TokenSource(const string &, TdsTokenSource &source, string &why) override {
		auto held = store.lock();
		if (!held) {
			why = "the policy store is gone";
			return false;
		}
		idx_t found = 0;
		for (auto &issuer : held->DoorIssuers()) {
			for (auto &client : issuer.clients) {
				if (std::find(client.flows.begin(), client.flows.end(), "tds") == client.flows.end()) {
					continue;
				}
				found++;
				source.authority = AuthorityOf(issuer.url);
				source.resource = ResourceOf(client);
			}
		}
		if (found != 1) {
			why = found == 0 ? "no client of the policy has FLOWS (tds)"
			                 : "several clients of the policy have FLOWS (tds), and a driver is sent to one";
			return false;
		}
		return true;
	}

private:
	//! A driver appends the paths of the endpoints by itself: Entra's issuer without its version
	static string AuthorityOf(string url) {
		StringUtil::RTrim(url, "/");
		if (StringUtil::EndsWith(url, "/v2.0")) {
			url.resize(url.size() - 5);
		}
		return url;
	}

	//! Entra names an application api://<id>, and writes the bare id as the audience of a v2 token
	static string ResourceOf(const PolicyStore::DoorClient &client) {
		for (auto &audience : client.audiences) {
			if (audience.find("://") != string::npos) {
				return audience;
			}
		}
		auto &id = client.audiences.empty() ? client.client_id : client.audiences[0];
		return id.empty() ? string() : "api://" + id;
	}

	weak_ptr<PolicyStore> store;
};

//! tsql's own function, as the node: what it checks of an address and a certificate it checks there
string AskTsql(ClientContext &context, const char *fn, const string &call) {
	auto binding = AclBinding::Get(context);
	if (binding && binding->door == DOOR) {
		throw BinderException("%s: not through a TDS door - it would wait for this statement to end", fn);
	}
	Connection connection(*context.db);
	auto result = connection.Query("SELECT address FROM " + call);
	if (result->HasError()) {
		result->ThrowError();
	}
	auto chunk = result->Fetch();
	if (!chunk || chunk->size() != 1) {
		throw InternalException("%s: no address", fn);
	}
	return chunk->GetValue(0, 0).ToString();
}

string Quoted(const string &text) {
	return "'" + StringUtil::Replace(text, "'", "''") + "'";
}

void AclTdsServeFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto &store = StoreOf(state);
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto uri = RequiredArg(args, 0, row, "acl_tds_serve", "listen uri");
		auto cert = RequiredArg(args, 1, row, "acl_tds_serve", "certificate");
		auto key = RequiredArg(args, 2, row, "acl_tds_serve", "private key");
		if (cert.find("-----BEGIN") != string::npos || key.find("-----BEGIN") != string::npos) {
			throw BinderException("acl_tds_serve: the certificate and the key are paths of files, not PEM text");
		}
		// the door always encrypts, so any address is the operator's call
		RefuseUnlessServable(context, store, "acl_tds_serve", ListenHost(uri), true, false);
		result.SetValue(row, Value(AskTsql(context, "acl_tds_serve",
		                                   "tsql_serve(" + Quoted(uri) + ", cert := " + Quoted(cert) +
		                                       ", key := " + Quoted(key) + ")")));
	}
}

void AclTdsStopFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto uri = RequiredArg(args, 0, row, "acl_tds_stop", "listen uri");
		result.SetValue(row, Value(AskTsql(state.GetContext(), "acl_tds_stop", "tsql_stop(" + Quoted(uri) + ")")));
	}
}

} // namespace

void RefuseBesideTsql(DatabaseInstance &db) {
	if (tsql::IsLoaded(db)) {
		throw InvalidInputException("acl: the extension tsql is loaded already, and acl has it built in");
	}
}

void RegisterAclTdsDoor(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	tsql::Load(loader, make_shared_ptr<AclTdsPlatform>(store));

	auto text = LogicalType::VARCHAR;
	ScalarFunction serve(Identifier("acl_tds_serve"), {text, text, text}, text, AclTdsServeFunc);
	MarkAclScalar(serve, store);
	loader.RegisterFunction(serve);
	ScalarFunction stop(Identifier("acl_tds_stop"), {text}, text, AclTdsStopFunc);
	MarkAclScalar(stop, store);
	loader.RegisterFunction(stop);
}

} // namespace acl
} // namespace duckdb
