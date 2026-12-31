#include "acl_tds_door.hpp"

#include "acl_admin_functions.hpp"
#include "acl_binding.hpp"
#include "acl_door_certificate.hpp"
#include "acl_door_common.hpp"
#include "acl_name_path.hpp"
#include "acl_policy.hpp"
#include "acl_session_scripts.hpp"
#include "acl_stream_place.hpp"

#include "tsql_dialect.hpp"
#include "tsql_embedding.hpp"

#include "duckdb/common/error_data.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/date.hpp"
#include "duckdb/common/types/time.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/execution/operator/helper/physical_result_collector.hpp"
#include "duckdb/execution/physical_plan_generator.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/prepared_statement_data.hpp"

#include <algorithm>
#include <atomic>
#include <fstream>
#include <sstream>

namespace duckdb {
namespace acl {

//! The statements of clients' requests that run now, each on a connection of its own, and the doors. No lock here is
//! held over a wait or over a call into the door
struct TdsRuns {
	struct Run {
		shared_ptr<tsql::door::TdsTicket> ticket;
		//! What the node counts it as; null until it is planned
		shared_ptr<MemoryPlace> place;
	};

	mutex lock;
	unordered_map<const ClientContext *, Run> runs;
	vector<shared_ptr<tsql::door::TdsDoorControl>> doors;
	//! What looks for a door's renewed certificate, from its start to its stop
	unordered_map<const tsql::door::TdsDoorControl *, unique_ptr<DoorCertificateWatcher>> certificates;
	//! A client that reads by then hears why its answer ends; another one is disconnected, and only that gives the
	//! memory back: the door's thread waits in a write to it
	static constexpr std::chrono::milliseconds PATIENCE {1000};
	std::atomic<int64_t> looked {0};
	std::atomic<int64_t> judged {0};
	//! spec 279: by user, the statement that runs beyond the node's room
	unordered_map<string, weak_ptr<MemoryPlace>> beyond;

	//! A statement beside another must not wait for room, and may go beyond it (spec 273) - one of a user at a time,
	//! however many sessions the user has
	bool TakeBeyond(const string &user, const shared_ptr<MemoryPlace> &place) {
		lock_guard<mutex> guard(lock);
		for (auto entry = beyond.begin(); entry != beyond.end();) {
			entry = entry->second.expired() ? beyond.erase(entry) : std::next(entry);
		}
		return beyond.emplace(user, place).second;
	}

	//! Each session's Ended asks, several times a second; one of them looks, for all. A read whose client takes nothing
	//! for `acl_flight_stream_idle` s is no demand, and gives way when a statement waits for its memory: the longest
	//! forgotten one, one at a look
	void JudgeForgotten(DatabaseInstance &db, PolicyStore &store);
};

namespace {

using tsql::door::TdsCredentialKind;
using tsql::door::TdsDoorControl;
using tsql::door::TdsPlatform;
using tsql::door::TdsPlatformLogin;
using tsql::door::TdsPlatformSession;
using tsql::door::TdsSessionEnd;
using tsql::door::TdsSignIn;
using tsql::door::TdsTicket;
using tsql::door::TdsTokenSource;
using tsql::door::TdsUsed;

constexpr const char *DOOR = "tds";

//! A client's session: one of acl's, whatever the number of its DuckDB connections - each MARS session that runs
//! beside another has its own. It holds the store weakly: the door outlives the database for a moment
class AclTdsSession final : public TdsPlatformSession, public enable_shared_from_this<AclTdsSession> {
public:
	AclTdsSession(weak_ptr<PolicyStore> store_p, shared_ptr<TdsRuns> runs_p, string handle_p, string name_p)
	    : store(std::move(store_p)), runs(std::move(runs_p)), handle(std::move(handle_p)), name(std::move(name_p)) {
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
			if (!PrepareSession(*held, context, handle, DOOR)) {
				why = "the session could not be prepared (a session script)";
				return false;
			}
			// duckdb asks for a result's collector when the statement is planned and no worker has started. The door
			// copies the hook to the session's other connections: it goes by the context it is given
			weak_ptr<AclTdsSession> self = shared_from_this();
			ClientConfig::GetConfig(context).get_result_collector = [self](ClientContext &planned,
			                                                               PreparedStatementData &data) {
				if (auto session = self.lock()) {
					session->Planned(planned, *data.physical_plan);
				}
				return PhysicalResultCollector::GetResultCollector(planned, data);
			};
			return true;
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

	void BeginRun(ClientContext &context, const shared_ptr<TdsTicket> &ticket) override {
		lock_guard<mutex> guard(runs->lock);
		runs->runs[&context] = {ticket, nullptr};
	}

	void EndRun(ClientContext &context) override {
		TdsRuns::Run ended; // its place goes after the lock
		lock_guard<mutex> guard(runs->lock);
		auto entry = runs->runs.find(&context);
		if (entry != runs->runs.end()) {
			ended = std::move(entry->second);
			runs->runs.erase(entry);
		}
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

	bool Ended(string &why) override {
		auto held = store.lock();
		if (!held) {
			why = "the policy store is gone";
			return true;
		}
		try {
			if (auto db = held->instance.lock()) {
				runs->JudgeForgotten(*db, *held);
			}
		} catch (std::exception &) { // NOLINT: looked at again, and no reason to end this session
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
	//! Waits for the memory the plan asks, in the line all doors share (specs 247, 248). A statement without a run
	//! (SET, COMMIT, the door's own) waits for nothing. Beside another request of its session it takes its place at
	//! once: that one may be waiting for the client, who waits for this one
	void Planned(ClientContext &context, PhysicalPlan &plan) {
		auto held = store.lock();
		shared_ptr<TdsTicket> ticket;
		{
			lock_guard<mutex> guard(runs->lock);
			auto entry = runs->runs.find(&context);
			if (entry != runs->runs.end()) {
				ticket = entry->second.ticket;
				entry->second.place.reset();
			}
		}
		if (!held || !ticket) {
			return;
		}
		auto &db = *context.db;
		auto ask = MemoryAskOf(context, plan.Root());
		shared_ptr<MemoryPlace> place;
		auto gone = [&]() {
			return ticket->Cancelled() || context.IsInterrupted();
		};
		if (!ticket->BesideAnother()) {
			auto entered = std::chrono::steady_clock::now();
			string refusal;
			auto outcome = MemoryPlace::Take(
			    db, held, ask, held->QueuePriorityFor(handle), StreamQueueDeadline(db),
			    [&]() { return gone() || ticket->BesideAnother(); }, place, refusal);
			ticket->Waited(
			    std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - entered));
			if (outcome == MemoryPlace::Outcome::REFUSED) {
				held->AuditDoor(DOOR, "stream_refused", false, "at_capacity", refusal, handle);
				// 40501, "busy, try again". The exception's type leaves the client's transaction as it is:
				// nothing has run
				ticket->Refuse(refusal);
				throw Exception(ExceptionType::RESOURCE_IN_USE, refusal);
			}
		}
		if (gone()) {
			throw InterruptException();
		}
		if (!place) {
			bool fits = true;
			place = MemoryPlace::Join(db, held, ask, fits);
			Principal user;
			string reason;
			if (!fits &&
			    !(held->SessionPrincipal(handle, user, reason) && runs->TakeBeyond(PrincipalIdentity(user), place))) {
				place.reset();
				const string refusal = "acl: node at capacity - this user has a statement beyond the node's room "
				                       "already, beside another; take that one's rows, or try again";
				held->AuditDoor(DOOR, "stream_refused", false, "at_capacity", refusal, handle);
				ticket->Refuse(refusal);
				throw Exception(ExceptionType::RESOURCE_IN_USE, refusal);
			}
		}
		LimitReadThreads(plan, place ? place->Threads() : ask.threads, ask.threads); // spec 254
		if (place) {
			place->EndBy([ticket]() -> shared_ptr<void> { // spec 259
				ticket->YieldPlace(TdsRuns::PATIENCE);
				return nullptr;
			});
		}
		lock_guard<mutex> guard(runs->lock);
		auto entry = runs->runs.find(&context);
		if (entry != runs->runs.end()) {
			entry->second.place = std::move(place);
		}
	}

	weak_ptr<PolicyStore> store;
	const shared_ptr<TdsRuns> runs;
	const string handle;
	const string name;
	std::atomic<idx_t> in_use {0};
};

//! The node could not judge, or has no room: the client may try again
bool Passing(const string &refusal) {
	return refusal == "at_capacity" || refusal == "source_error" || refusal == "unavailable" || refusal == "draining";
}

bool ReadFile(const string &path, string &text) {
	std::ifstream in(path, std::ios::binary);
	std::ostringstream all;
	all << in.rdbuf();
	text = all.str();
	return in.good() && !text.empty();
}

string CertificateKey(const TdsDoorControl &door) {
	return string(DOOR) + " " + door.Read().address;
}

class AclTdsPlatform final : public TdsPlatform {
public:
	explicit AclTdsPlatform(const shared_ptr<PolicyStore> &store_p) : store(store_p), runs(store_p->tds_runs) {
	}

	//! As every door before it serves (RefuseUnlessServable): this one may be opened by tsql_serve
	bool DoorStarts(const shared_ptr<TdsDoorControl> &door, string &why) override {
		auto held = store.lock();
		if (!held || !MayServe(*held)) {
			why = held ? NOT_SERVABLE : "the policy store is gone";
			return false;
		}
		auto certificate = Follow(held, door);
		lock_guard<mutex> guard(runs->lock);
		runs->doors.push_back(door);
		if (certificate) {
			runs->certificates[door.get()] = std::move(certificate);
		}
		return true;
	}

	void DoorStopped(const shared_ptr<TdsDoorControl> &door) override {
		unique_ptr<DoorCertificateWatcher> certificate;
		{
			lock_guard<mutex> guard(runs->lock);
			auto &doors = runs->doors;
			doors.erase(std::remove(doors.begin(), doors.end(), door), doors.end());
			auto entry = runs->certificates.find(door.get());
			if (entry != runs->certificates.end()) {
				certificate = std::move(entry->second);
				runs->certificates.erase(entry);
			}
		}
		if (!certificate) {
			return;
		}
		certificate->Stop(); // waits for its thread, after which nothing reports this door
		if (auto held = store.lock()) {
			held->ForgetDoorCertificate(CertificateKey(*door));
		}
	}

	//! As the Flight and the quack door's (spec 140): one interval, one report, one audit event
	bool FollowsCertificates() override {
		return true;
	}

	TdsSignIn Open(const TdsPlatformLogin &login, shared_ptr<TdsPlatformSession> &session, vector<string> &groups,
	               string &why) override {
		auto held = store.lock();
		if (!held) {
			why = "the policy store is gone";
			return TdsSignIn::REFUSED;
		}
		if (!MayServe(*held)) { // the settings may have changed since the door started
			why = NOT_SERVABLE;
			held->AuditSessionRefused(DOOR, "policy_error", why);
			return TdsSignIn::REFUSED;
		}
		string ticket;
		if (login.kind == TdsCredentialKind::PASSWORD) {
			// the node's own users alone: a password never goes on to an IdP from here
			auto left = std::chrono::duration_cast<std::chrono::milliseconds>(login.deadline -
			                                                                  std::chrono::steady_clock::now());
			auto wait = MaxValue<int64_t>(0, MinValue<int64_t>(SignInLimits::CHECK_WAIT_MS, left.count() - 1000));
			auto signed_in = held->NativeSignIn(login.login, login.credential, DOOR, login.address, false, wait);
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
		auto handle = held->SessionOpen(ticket.empty() ? login.credential : ticket, DOOR, string(), &placement, &groups,
		                                false, false, &refusal);
		if (handle.empty()) {
			why = placement.empty() ? "no session (" + refusal + ")" : placement;
			// both come after the login was checked. A front seats the client on another node by them, as quack's
			if (refusal == "wrong_resource_group") {
				return TdsSignIn::OTHER_GROUP;
			}
			if (refusal == "at_capacity") {
				return TdsSignIn::NO_ROOM;
			}
			return Passing(refusal) ? TdsSignIn::BUSY : TdsSignIn::REFUSED;
		}
		Principal principal;
		string reason;
		if (!held->SessionPrincipal(handle, principal, reason)) {
			held->SessionClose(handle);
			why = "the session is gone (" + reason + ")";
			return TdsSignIn::REFUSED;
		}
		session = make_shared_ptr<AclTdsSession>(store, runs, std::move(handle), principal.subject);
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
	static constexpr const char *NOT_SERVABLE =
	    "the node may not serve: it has no policy source, or acl_allow_anonymous_admin is on";
	static bool MayServe(PolicyStore &held) {
		return held.CatalogEnabled() && !held.CatalogAnonymousAdminAllowed();
	}

	//! Null when there is nothing to look at again: a secret, which the door looks at itself, a file of another
	//! machine, or acl_door_certificate_refresh = 0
	static unique_ptr<DoorCertificateWatcher> Follow(const shared_ptr<PolicyStore> &held,
	                                                 const shared_ptr<TdsDoorControl> &door) {
		auto db = held->instance.lock();
		auto refresh = db ? DoorCertificateRefresh(*db) : 0;
		if (refresh == 0 || !IsLocalCertificatePath(door->CertificatePath()) ||
		    !IsLocalCertificatePath(door->KeyPath())) {
			return nullptr;
		}
		auto cert_path = LocalCertificatePath(door->CertificatePath());
		auto key_path = LocalCertificatePath(door->KeyPath());
		// the door has read the files, and they may have changed since: what is read here is handed over. A pair it
		// does not take is none that was seen, so the first look judges it
		string cert, key, why;
		if (!ReadFile(cert_path, cert) || !ReadFile(key_path, key) || !door->UseCertificate(cert, key, why)) {
			cert.clear();
			key.clear();
		}
		weak_ptr<PolicyStore> weak_store = held;
		auto report_key = CertificateKey(*door);
		return make_uniq<DoorCertificateWatcher>(
		    DOOR, cert_path, key_path, refresh, cert, key,
		    [door](const string &renewed_cert, const string &renewed_key) {
			    string refused;
			    return door->UseCertificate(renewed_cert, renewed_key, refused);
		    },
		    [weak_store, report_key](const DoorCertificateStatus &status, bool failed) {
			    auto store_now = weak_store.lock();
			    if (!store_now) {
				    return;
			    }
			    store_now->NoteDoorCertificate(report_key, status);
			    if (failed) {
				    store_now->AuditDoor(DOOR, "certificate_refresh_failed", false, "unavailable",
				                         "acl: the door's renewed certificate was not taken (" + status.error + ")");
			    }
		    });
	}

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
	const shared_ptr<TdsRuns> runs;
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

int64_t NowMillis() {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
	    .count();
}

} // namespace

void TdsRuns::JudgeForgotten(DatabaseInstance &db, PolicyStore &store) {
	static constexpr int64_t LOOK_MS = 200;
	static constexpr int64_t JUDGE_MS = 2000; // nobody waits: only what counts as demand changes
	auto now = NowMillis();
	auto last = looked.load();
	if (now - last < LOOK_MS || !looked.compare_exchange_strong(last, now)) {
		return;
	}
	auto stuck = MemoryLineStuck(db, store);
	if (!stuck && now - judged.load() < JUDGE_MS) {
		return;
	}
	judged = now;
	std::chrono::milliseconds idle = std::chrono::seconds(store.FlightStreamIdleSeconds());
	if (idle.count() <= 0) {
		return;
	}
	vector<Run> placed;
	{
		lock_guard<mutex> guard(lock);
		for (auto &entry : runs) {
			if (entry.second.place && entry.second.place->InLine()) {
				placed.push_back(entry.second);
			}
		}
	}
	shared_ptr<tsql::door::TdsTicket> longest;
	auto most = idle;
	for (auto &run : placed) {
		auto unread = run.ticket->Unread();
		run.place->SetForgotten(unread >= idle);
		if (unread >= most) {
			most = unread;
			longest = run.ticket;
		}
	}
	if (stuck && longest) {
		longest->YieldPlace(PATIENCE);
	}
}

TdsLoad TdsLoadOf(const PolicyStore &store) {
	TdsLoad load;
	if (!store.tds_runs) {
		return load;
	}
	vector<std::pair<shared_ptr<TdsDoorControl>, bool>> doors;
	{
		lock_guard<mutex> guard(store.tds_runs->lock);
		for (auto &door : store.tds_runs->doors) {
			doors.emplace_back(door, store.tds_runs->certificates.count(door.get()) > 0);
		}
	}
	for (auto &entry : doors) {
		auto now = entry.first->Read();
		if (!now.open) {
			continue;
		}
		TdsLoad::Door door;
		door.address = now.address;
		door.connections = now.connections;
		door.running = now.running;
		door.bytes_held = now.bytes_held;
		door.followed = entry.second;
		door.from_secret = entry.first->CertificatePath().empty();
		door.not_after = Date::ToString(Timestamp::GetDate(now.certificate_expires)) + "T" +
		                 Time::ToString(Timestamp::GetTime(now.certificate_expires)) + "Z";
		door.taken_at = Timestamp::GetEpochSeconds(now.certificate_taken);
		door.certificate_error = now.certificate_error;
		load.doors.push_back(std::move(door));
	}
	return load;
}

void RefuseBesideTsql(DatabaseInstance &db) {
	if (tsql::IsLoaded(db)) {
		throw InvalidInputException("acl: the extension tsql is loaded already, and acl has it built in");
	}
}

bool BeginsAtomicText(const SQLStatement &statement) {
	if (statement.type != StatementType::TRANSACTION_STATEMENT) {
		return false;
	}
	auto begin = dynamic_cast<const tsql::parser::TsqlTransactionStatement *>(&statement);
	return begin && begin->of_text;
}

void RegisterAclTdsDoor(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store) {
	store->tds_runs = make_shared_ptr<TdsRuns>();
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
