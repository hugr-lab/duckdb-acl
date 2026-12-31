//===----------------------------------------------------------------------===//
// acl_quack_embed.hpp — the embedded quack door (spec 063, design/016 A2)
//
// quack's server, compiled INTO acl rather than reached through a loopback proxy
// (the spec-062 front this replaces). The protocol machinery is quack's own,
// unchanged (third_party/quack); only the listener is acl-owned (AclQuackServer):
// it binds the PUBLIC address, terminates TLS itself, and answers the
// unauthenticated `/.well-known/quack-auth` discovery document. Everything acl
// registers here is `acl_quack_*`-named, so a standalone quack loaded alongside
// never collides (spec 063, Strategy B).
//
// This is the module's one seam, mirroring src/flight/: two registrations, called
// once at extension load. The server object graph, httplib and the serve/stop API
// (acl_quack_server.hpp) stay inside src/quack_embed/.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_policy.hpp"
#include "duckdb/common/enums/statement_type.hpp"

namespace duckdb {

class ExtensionLoader;
class Connection;
class DatabaseInstance;
class QueryResult;
class PhysicalPlan;
class MemoryStream;
class ClientContext;
class InterruptState;
struct QuackResultStream;
struct QuackConnection;

namespace acl {

class MemoryPlace;
class MemoryRefusalScope;

//! spec 079: the workers a quack client reserves by default - its default read-ahead (64 on 16 cores)
static constexpr idx_t ACL_QUACK_CLIENT_DEPTH_DEFAULT = 64;
//! spec 217: seconds a running statement keeps its connection while the client stays silent (an hour)
static constexpr idx_t ACL_QUACK_RUNNING_SILENCE_MAX_DEFAULT = 3600;
//! `acl_quack_unread_silence_max`'s default (spec 230): seconds a silent client's unread result is kept
static constexpr idx_t ACL_QUACK_UNREAD_SILENCE_MAX_DEFAULT = 300;
//! `acl_quack_heartbeat_max`'s default (spec 269): the longest heartbeat_timeout a client gets, in seconds
static constexpr idx_t ACL_QUACK_HEARTBEAT_MAX_DEFAULT = 300;

//! Register the embedded server's SQL surface: the acl_quack_* server settings the embedded graph
//! reads, and the acl_quack_scan_data drain table function.
void RegisterAclQuackEmbed(ExtensionLoader &loader);

//! Register the door itself (spec 041/063): acl_quack_serve / acl_quack_stop, and the two callbacks
//! the server calls - acl_quack_authenticate per connection, acl_quack_authorize per statement.
void RegisterAclQuackDoor(ExtensionLoader &loader, shared_ptr<PolicyStore> store);

//! A statement the server drove for a client completed: called from the generated server TU (a
//! sync.py patch, see there) with the outcome, on the server's statement thread. What the audit
//! wants from it is the drain of a client's streamed insert - since quack f4328c5 a statement the
//! CLIENT composes (`INSERT ... SELECT * FROM scan_data_from_quack_client(...)`) and the server runs
//! like any other - recorded as the session's ingest with its rows, or why it failed (spec 069).
//! Any other statement is ignored here (its decision was audited by the override). Never throws.
void AclQuackStatementCompleted(Connection &connection, const string &connection_id, const string &sql,
                                QueryResult &result);
//! The server's statement driver, before it submits a statement on a connection (spec 074): decides
//! from the level and the session's trace whether the execution is profiled, and sets the
//! connection's profiler so. A connection nobody bound is left alone. Never throws.
void AclQuackStatementStarting(Connection &connection, const string &connection_id);
//! spec 181: quack's CreateNewConnection (a sync.py patch), after it made the client's connection and before it
//! publishes it: the session bound to `connection_id` runs its scripts there, as the node. False = the session is
//! refused (a script ON ERROR FAIL SESSION failed, or the scripts could not be read) - the audit has why; nothing is
//! published and the handler ends the bound session once (AclQuackConnectionGone with the refusal's note).
//! A connection nobody bound is left alone (true). Never throws.
bool AclQuackSessionOpened(Connection &connection, const string &connection_id);
//! True when `data` is the record a principal's DDL / USE writes (spec 151, `PRAGMA acl_…`). The server's result
//! collector (a sync.py patch) streams a batch's first statement that returns a result, and skips this one, so
//! `CREATE TABLE …; SELECT …` answers the SELECT as a native quack server does. Never throws.
//! (The statement's type and plan root, not the PreparedStatementData: quack declares that a struct and duckdb a class,
//! and MSVC mangles a reference by the kind its TU saw first - the link failed on windows_amd64.)
bool AclQuackRecordStatement(StatementType type, const PhysicalOperator &root);
//! The server's connect, before authentication opens a session (spec 079): true when the door has
//! a seat for one more client - `seated` quack clients each reserving `acl_quack_client_depth` of
//! the `acl_quack_server_max_connections` workers. False with the reason to answer, audited as a
//! `session refused` with `at_capacity`. Never throws.
bool AclQuackAdmit(DatabaseInstance &db, idx_t seated, string &refusal);

//! A seat held for a client while it authenticates (spec 079): admission counts the clients seated
//! AND the ones between the check and their connection's creation, so a burst of connects cannot all
//! pass the check at once. Held for the connect handler's scope - released when the connection is
//! created or refused, an exception included.
//! spec 080: a statement's place in the line of producing quack statements, for as long as it produces -
//! taken in the server's statement driver before Query() (waiting by priority then arrival up to
//! `acl_stream_queue_timeout`), released when production ends. Since spec 187 it is admitted when nothing
//! else produces, or when what it holds at least fits in the streams' budget beside the others' (AclQuackStreamRoom).
//! Throws the refusal when the wait runs out, and an interrupt when the client went away meanwhile; the
//! driver turns either into the stream's error, which the client's PREPARE answers.
class AclQuackStreamSlot {
public:
	AclQuackStreamSlot(Connection &connection, const shared_ptr<QuackResultStream> &stream);
	~AclQuackStreamSlot();
	AclQuackStreamSlot(const AclQuackStreamSlot &) = delete;
	AclQuackStreamSlot &operator=(const AclQuackStreamSlot &) = delete;

	//! spec 247: a statement of the text is planned and has not started (a sync.py patch in the driver's collector
	//! hook): waits here for the memory its plan asks, and limits its read to the threads there is memory for (spec
	//! 254). Throws as the constructor does
	void Planned(ClientContext &context, PhysicalPlan &plan);

private:
	shared_ptr<PolicyStore> store;
	bool admitted = false;
	int64_t priority = 0;
	//! One wait for both lines: the client's own HTTP timeout must not pass first
	std::chrono::steady_clock::time_point deadline;
	shared_ptr<QuackResultStream> stream;
	shared_ptr<MemoryPlace> place;
	//! spec 253: a refusal leaves the client's transaction alive
	unique_ptr<MemoryRefusalScope> refusals;
};

//! spec 085: the resource limits of the session a door connection's statement runs under - put on the
//! server connection by AclQuackStatementStarting, read by the stream slot and the fetch window of
//! that statement. A connection nobody bound carries none (the node's settings apply).
class AclQuackSessionLimits : public ClientContextState {
public:
	static constexpr const char *KEY = "acl_quack_session_limits";
	//! Swapped whole under the lock: a FETCH of the previous statement's stream may read while the
	//! next statement puts its session's limits here
	void Set(ResourceLimits limits_p) {
		auto next = make_shared_ptr<const ResourceLimits>(std::move(limits_p));
		lock_guard<mutex> guard(lock);
		limits = std::move(next);
	}
	shared_ptr<const ResourceLimits> Get() const {
		lock_guard<mutex> guard(lock);
		return limits;
	}

private:
	mutable mutex lock;
	shared_ptr<const ResourceLimits> limits;
};
//! The limits on `context`'s connection now, or null
shared_ptr<const ResourceLimits> AclQuackLimitsOf(ClientContext &context);

//! spec 187: what a statement needs to start producing - a batch (`acl_quack_target_batch_bytes`, or the session's
//! group's) being built on each worker and one sealed for the client - and the bytes the node's streams may hold
//! together in the pool (spec 080's budget: `acl_node_stream_budget`, 0 = half the memory limit), as the settings say
//! now
idx_t AclQuackStreamAdmitBytes(DatabaseInstance &db, const ResourceLimits *limits = nullptr);
idx_t AclNodeStreamBudget(DatabaseInstance &db);
//! spec 187: whether one more stream fits beside `producing` ones - each promised `bytes` (what it holds at least)
//! within the budget. Never throws.
bool AclQuackStreamRoom(DatabaseInstance &db, idx_t bytes, idx_t producing);
class AclQuackPoolGrowth;
//! spec 187: batch `dense_index` of `stream`, sealed into `payload`, takes its bytes (its capacity) from duckdb's
//! pool before the fetch emitter publishes it (a sync.py patch). True = admitted: `payload` (an
//! AclQuackBatchStream) gives them back when it is freed. False = parked: no room, and an earlier batch
//! of the stream is still in its buffer - `interrupt` fires at the next pop or free. The head batch is always
//! admitted. `growth`, the batch's account while it was built, steps aside for the decision and comes back while the
//! batch waits. Without acl state everything is admitted untouched. Never throws.
bool AclQuackPoolAdmit(ClientContext &context, const shared_ptr<QuackResultStream> &stream, idx_t dense_index,
                       unique_ptr<MemoryStream> &payload, optional_ptr<const InterruptState> interrupt,
                       optional_ptr<AclQuackPoolGrowth> growth);
//! spec 187: the server took batch `dense_index` off `stream`'s buffer (a FETCH, PREPARE's inline drain), or the
//! buffer dropped it: it blocks no later batch any more. Never throws.
void AclQuackPoolPopped(ClientContext &context, const shared_ptr<QuackResultStream> &stream, idx_t dense_index);
//! spec 230: `stream` was aborted (its client left, a cancel): the producers waiting for the pool's room are woken and
//! end, as SetError wakes those waiting for the buffer's. Never throws.
void AclQuackPoolClosed(ClientContext &context, const shared_ptr<QuackResultStream> &stream);
//! spec 230: abort `stream` as a cancel does, unless a new statement took its place on the connection (false). The
//! session and the connection stay; a FETCH that comes for it is answered with `reason`. (Defined in the generated
//! acl_embed_server.cpp, beside the abort it uses.)
bool AclQuackAbortStream(QuackConnection &connection, QuackResultStream &stream, const string &reason);
//! spec 230: abort the connection's stream when batches of it wait for a client that has sent nothing - no message, no
//! heartbeat - for `acl_quack_unread_silence_max` seconds. Never throws.
void AclQuackReleaseUnread(DatabaseInstance &db, QuackConnection &connection);
//! spec 247: the same sweep, for a client that is there and takes no rows: past `acl_flight_stream_idle` its statement
//! is no demand, and gives way when another waits for memory. Never throws.
void AclQuackEndForgotten(DatabaseInstance &db, QuackConnection &connection);
//! spec 269: whether the connection's session is still there; `used`: a request of it uses the session, which is its
//! activity (a statement at work, whose rows are taken, is one too). Never throws.
bool AclQuackSessionLives(QuackConnection &connection, bool used = false);

//! spec 273: a connection in the Quack log: the node's label, when its id has one, and a hash of the id
string AclQuackLogId(const string &connection_id);
//! ... and a statement in it: a hash of its text - the same text, the same hash
string AclQuackLogText(const string &query);
//! ... and an error in it: without the lines of the statement duckdb puts under its message, a parser's error only as
//! one
string AclQuackLogError(const string &error);
//! spec 280: a connection closed unread, its address having too many the door does not know: the audit's. Never throws
void AclQuackStrangerRefused(DatabaseInstance &db, const string &address);
//! spec 269: stop the connection's statement, whoever waits for it answered with `reason`
void AclQuackEndStatement(QuackConnection &connection, const string &reason);
//! spec 269: the heartbeat_timeout a client gets for the one it asked for (`acl_quack_heartbeat_max`)
idx_t AclQuackHeartbeatSeconds(DatabaseInstance &db, idx_t asked);
//! How long the door waits before it looks again: a quarter of the bound, 1 s at most
idx_t AclQuackUnreadSweepMs(const weak_ptr<DatabaseInstance> &db);
//! spec 187: the last batch of `stream` found no room in the pool - the FETCH handler keeps its window at one
//! batch (AclFetchWindowPlan::Squeeze) until a batch finds room again. Never throws.
bool AclQuackPoolShort(ClientContext &context, const shared_ptr<QuackResultStream> &stream);
//! spec 187: the bytes of a batch while it is built and until it is admitted (the fetch collector's builder and its
//! prepared batch, a sync.py patch): accounted in the pool without asking - eviction for them happens at the pool's
//! next allocation - and given back when this goes, as the admitted batch takes its own reservation
class AclQuackPoolGrowth {
public:
	AclQuackPoolGrowth(shared_ptr<StreamPool> pool, weak_ptr<DatabaseInstance> db);
	~AclQuackPoolGrowth();
	AclQuackPoolGrowth(const AclQuackPoolGrowth &) = delete;
	AclQuackPoolGrowth &operator=(const AclQuackPoolGrowth &) = delete;
	//! The batch's memory now (its writer's allocation). Never throws.
	void Track(idx_t allocated);
	//! The bytes leave the account for the batch's own decision, nobody woken: no room was made (spec 230). Returns
	//! them. Never throws.
	idx_t StepAside();

private:
	shared_ptr<StreamPool> pool;
	weak_ptr<DatabaseInstance> db;
	idx_t bytes = 0;
};
//! The account for a batch `context`'s producer starts building, or null without acl state. Never throws.
unique_ptr<AclQuackPoolGrowth> AclQuackPoolGrowthFor(ClientContext &context);
//! spec 187: a batch of `stream` ever found no room in the pool - a reconnect cache keeping every payload of it lets
//! them go (the owner, 2026-12-02: not kept, rather than the node's memory). Never throws.
bool AclQuackPoolPressed(ClientContext &context, const shared_ptr<QuackResultStream> &stream);

//! spec 217: how long a client may stay silent (no message - a heartbeat, a request) before its connection closes -
//! its own timeout, or while the connection's statement runs (`query_state` ACTIVE: from its PREPARE to the stream's
//! end) the larger `acl_quack_running_silence_max` (0 = as long as it runs): a starved node's heartbeats - or the
//! client's - may not get through while it works. quack calls the timeout a heartbeat lease. Read under the
//! connection's lease lock; never throws
idx_t AclQuackSilenceSeconds(QuackConnection &connection);
//! spec 217, a test's: `acl_quack_debug_heartbeats_ignored` - a heartbeat counts as no message, as on a node too
//! starved to serve one (its other messages still count)
bool AclQuackHeartbeatIgnored(DatabaseInstance &db, bool heartbeat);

class AclQuackSeatClaim {
public:
	AclQuackSeatClaim(DatabaseInstance &db, idx_t seated, string &refusal);
	~AclQuackSeatClaim();
	AclQuackSeatClaim(const AclQuackSeatClaim &) = delete;
	AclQuackSeatClaim &operator=(const AclQuackSeatClaim &) = delete;
	bool Granted() const {
		return granted;
	}

private:
	DatabaseInstance &db;
	bool granted = false;
	bool counted = false;
};
//! The server dropped a client connection (spec 079): its DISCONNECT (`how` = client) or a heartbeat
//! lease that ran out (`idle`). The acl session bound to it ends now. Never throws.
//! `note`: what the session's `closed` event says beside `how` (spec 181: a session a script refused)
void AclQuackConnectionGone(DatabaseInstance &db, const string &connection_id, const char *how,
                            const string &note = string());
//! spec 096 addendum: the extra info of a CONNECT refused by placement that names the groups serving the
//! principal (x-acl-resource-groups' value), for the HTTP layer to answer as that header
constexpr const char *QUACK_PLACEMENT_INFO = "acl_resource_groups";
//! The groups noted for a CONNECT the authentication callback refused by placement, under its connection id - taken
//! (the note is gone after), '' when none. Never throws.
string AclQuackTakePlacement(DatabaseInstance &db, const string &connection_id);
//! spec 134: what a connection id the server mints starts with - `<acl_node_label>.`, or nothing
//! without a label - so a front routes the connection by its name alone. Never throws.
string AclQuackConnectionIdPrefix(DatabaseInstance &db);

} // namespace acl
} // namespace duckdb
