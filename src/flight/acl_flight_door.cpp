//===----------------------------------------------------------------------===//
// The Arrow Flight SQL door (spec 045).
//
// A door decides nothing. It turns a token into a session handle once, puts `ACL SESSION '<handle>'`
// in front of every statement after that, and lets the rewriter do the rest - the same shape spec 041
// established for quack, on the protocol the ADBC and JDBC drivers speak.
//
// Two seams of `FlightSqlServerBase` carry the whole thing: GetFlightInfoStatement is where a client's
// SQL arrives, and DoGetStatement is where its rows go out.
//===----------------------------------------------------------------------===//

#include "acl_token.hpp"
#include "acl_flight_door.hpp"
#include "acl_binding.hpp"

#include "acl_audit.hpp"
#include "acl_lineage.hpp"
#include "acl_flight_catalog.hpp"
#include "acl_result_rows.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/statement/create_statement.hpp"
#include "duckdb/parser/query_node/list.hpp"
#include "duckdb/parser/statement/delete_statement.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/parser/statement/merge_into_statement.hpp"
#include "duckdb/parser/statement/update_statement.hpp"
#include "duckdb/parser/statement/transaction_statement.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/execution/operator/helper/physical_result_collector.hpp"
#include "duckdb/execution/physical_plan_generator.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/prepared_statement_data.hpp"
#include "duckdb/main/connection_manager.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <random>
#include <grpc/grpc.h>
#include <grpc/grpc_security.h>
#include <grpcpp/security/server_credentials.h>
#include <grpcpp/server_builder.h>
#include <arrow/table.h> // arrow::Schema is complete here, not in the flight headers alone
#include <arrow/array/builder_primitive.h>
#include <arrow/util/byte_size.h>
#include <arrow/util/config.h>
#include <arrow/device.h>     // default_cpu_memory_manager: made before the exit handler (spec 084)
#include <arrow/ipc/writer.h> // SerializeRecordBatch: the writer's statics, made before the exit handler too

#include "duckdb/common/arrow/arrow_appender.hpp"
#include "duckdb/common/arrow/arrow_converter.hpp"
#include "duckdb/common/arrow/arrow_format.hpp"
#include "duckdb/common/arrow/arrow_wrapper.hpp"
#include "duckdb/function/table/arrow.hpp"
#include "duckdb/function/table/arrow/arrow_duck_schema.hpp"
#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "acl_door_auth.hpp"
#include "acl_door_certificate.hpp"
#include "acl_door_common.hpp"
#include "acl_door_port.hpp"
#include "acl_node_label.hpp"
#include "acl_node_load.hpp"
#include "acl_session_scripts.hpp"
#include "acl_placement.hpp"
#include "acl_session_state.hpp"
#include "acl_stranger_count.hpp"
#include "acl_stream_place.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/setting_info.hpp"
#include "duckdb/main/valid_checker.hpp"
#include "mbedtls/sha256.h"
#include "oidc_core.hpp"
#include "acl_profile.hpp"
#include "acl_parser_override.hpp"
#include "acl_admin_sql.hpp"
#include "acl_platform.hpp"
#include "acl_share.hpp"
#include "acl_flight_first_message.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/query_result_stream.hpp"
#include <condition_variable>
#include <thread>

#include <arrow/c/bridge.h>
#include <arrow/flight/server.h>
#include <arrow/flight/middleware.h>
#include <arrow/flight/server_auth.h>
#include <arrow/flight/server_middleware.h>
#include <arrow/flight/sql/server.h>
#include <arrow/record_batch.h>
#include <arrow/status.h>
#include <mutex>
#include <unordered_map>

namespace duckdb {
namespace acl {

namespace {

namespace flight = arrow::flight;
namespace flightsql = arrow::flight::sql;

//! spec 070 / 123: whether the door streams a statement's rows or runs it to completion first. duckdb's own
//! rule (only a SELECT that returns rows streams), with a reader that may stop before the end - a Flight
//! client cancels, a forgotten stream is superseded - so a statement that writes runs to completion
//! instead: a stream abandoned before its end is rolled back, and a write must not depend on being read.
//! `written` is the statement as the client wrote it (an execution reports EXECUTE).
bool StreamsAtDoor(StatementType written, const QueryResult &result) {
	return StreamsByDefault(written, result, false);
}
//! spec 128 (duckdb #27108): a statement that expands into several - a dynamic PIVOT, an ALTER that adds a column
//! with a volatile default, IMPORT DATABASE - is prepared with its result unknown until it runs: its types are a
//! placeholder and its properties describe nothing (they look read-only, whatever it does). duckdb's
//! MetadataAvailable() is false for it with every parameter bound - and false too for an ordinary statement whose
//! parameter type is not resolved yet (spec 112), which this is not
bool ExpandsIntoSeveral(PreparedStatement &stmt) {
	return !stmt.MetadataAvailable() && stmt.GetStatementProperties().bound_all_parameters;
}
//! ... and the same rule judged on the prepared statement, before it runs (Submit or Execute): `written` first - a
//! statement that expands into several is no SELECT as written - and such a statement never streams
bool StreamsAtDoor(StatementType written, PreparedStatement &stmt) {
	if (written != StatementType::SELECT_STATEMENT || ExpandsIntoSeveral(stmt)) {
		return false;
	}
	auto &properties = stmt.GetStatementProperties();
	return properties.return_type == StatementReturnType::QUERY_RESULT && properties.IsReadOnly();
}

//! spec 256: acl_flight_batch_bytes
idx_t FlightBatchBytes(ClientContext &context) {
	Value value;
	if (!context.TryGetCurrentSetting("acl_flight_batch_bytes", value) || value.IsNull()) {
		return FLIGHT_BATCH_BYTES_DEFAULT;
	}
	return NumericCast<idx_t>(value.GetValue<int64_t>());
}

//! spec 256: the format a streamed read is submitted with: the workers that read the rows make them into Arrow.
//! duckdb's ArrowFormat, but a batch ends by its bytes, as the appender counts them: rows say nothing of what each
//! worker holds outside the pool, and a chunk's own size is less than its rows' where a column is one value or a
//! dictionary
class DoorArrowFormat : public ArrowFormat {
public:
	static constexpr const char *NAME = "acl_arrow";

	explicit DoorArrowFormat(idx_t batch_bytes_p) : ArrowFormat(1), batch_bytes(batch_bytes_p) {
	}
	const char *Name() const override {
		return NAME;
	}
	unique_ptr<ResultFormatLocalState> InitLocal(ResultFormatGlobalState &) override {
		return make_uniq<Local>();
	}
	void AppendToUnit(ResultFormatGlobalState &gstate, ResultFormatLocalState &lstate, DataChunk &chunk) override {
		if (chunk.size() == 0) {
			return;
		}
		auto &arrow = gstate.Cast<ArrowFormatGlobalState>();
		auto &local = lstate.Cast<Local>();
		if (!local.appender) {
			local.appender =
			    make_uniq<ArrowAppender>(arrow.Types(), chunk.size(), arrow.Properties(), arrow.ExtensionTypes());
		}
		local.appender->Append(chunk, 0, chunk.size(), chunk.size());
	}
	bool IsUnitFinished(ResultFormatLocalState &lstate) override {
		auto &appender = lstate.Cast<Local>().appender;
		return appender && appender->ByteSize() >= batch_bytes;
	}
	unique_ptr<ResultUnit> FinishUnit(ResultFormatGlobalState &, ResultFormatLocalState &lstate) override {
		auto &appender = lstate.Cast<Local>().appender;
		if (!appender) {
			return nullptr;
		}
		// before Finalize: it hands the buffers to the array, and nothing may throw between the two
		auto unit = make_uniq<Unit>(appender->RowCount(), appender->ByteSize());
		unit->array->arrow_array = appender->Finalize();
		appender.reset();
		return std::move(unit);
	}
	//! duckdb asks for one, and leaves it empty, when a read with no rows ends before the door opened its stream:
	//! nothing had to wait for the consumer's choice
	unique_ptr<RetainedResultCollection> CreateCollection(ClientContext &, ResultFormatGlobalState &gstate,
	                                                      const ResultFormatContext &) override {
		return make_uniq<DefaultRetainedCollection<DoorArrowFormat>>(*this, gstate);
	}
	static unique_ptr<ArrowArrayWrapper> UnpackUnit(unique_ptr<ResultUnit> unit) {
		return unit ? std::move(unit->Cast<Unit>().array) : nullptr;
	}

private:
	struct Local : public ResultFormatLocalState {
		unique_ptr<ArrowAppender> appender;
	};
	struct Unit : public ResultUnit {
		Unit(idx_t rows, idx_t bytes) : ResultUnit(rows, bytes), array(make_uniq<ArrowArrayWrapper>()) {
		}
		unique_ptr<ArrowArrayWrapper> array;
	};
	const idx_t batch_bytes;
};

//! The header a client's JWT arrives in. `authorization: Bearer <jwt>` is what every Flight SQL driver
//! sends when it is given a token, so this is the driver's setting rather than our invention.
constexpr const char *AUTH_HEADER = "authorization";
constexpr const char *BEARER = "bearer ";

//! An opaque, unguessable id - for tickets, for the same reason spec 040 mints one for a session: a
//! Flight ticket is handed to the client, so nothing in it may be a credential of ours.
string MintId() {
	return MintRandomHex(16); // the store's minter, with its deterministic-device guard (spec 040)
}

arrow::Status StatusFromDuck(const string &what, const string &error) {
	return arrow::Status::Invalid(what + ": " + error);
}

//! The exec-context seam (spec 050), held for exactly the Prepare that needs it: the rewriter reads
//! this context to resolve session temp names authoritatively. Set inside the connection's exec
//! lock, on the calling thread - the parse inside Prepare runs synchronously on it, and it is
//! cleared before the lock is released, so no other thread ever observes a value.
struct TempScanScope {
	explicit TempScanScope(ClientContext *context) {
		SetTempScanContext(context);
	}
	~TempScanScope() {
		SetTempScanContext(nullptr);
	}
};

//! The ingest seam (spec 049), held the same way around the one Prepare that composes an ingest:
//! the rewriter takes the factory when it meets the composed `arrow_scan()` under the INGEST
//! prefix. `Taken()` after the Prepare says whether it did.
struct ArrowIngestScope {
	explicit ArrowIngestScope(shared_ptr<TableFunctionInfo> factory) {
		SetArrowIngestFactory(std::move(factory));
	}
	bool Taken() {
		return TakeArrowIngestFactory() == nullptr;
	}
	~ArrowIngestScope() {
		SetArrowIngestFactory(nullptr);
	}
};

//! spec 226: a pull that computes - an aggregate answers its first chunk after minutes - cannot look at its own call.
//! One thread of the door does: it interrupts a pull whose client cancelled or went away and one whose session ended,
//! and touches the session of the others (a client waiting for its result is no idle one).
class PullWatch {
public:
	struct Pull {
		std::mutex lock;
		//! while a chunk is computed; the call's context and the connection are read only then, under `lock`
		const flight::ServerCallContext *call = nullptr;
		ClientContext *context = nullptr;
		//! the session's handle, or "" for a stream no session outlives
		string session;
		std::atomic<bool> cancelled {false};
		std::atomic<bool> session_ended {false};
	};
	//! The pull's side: watched for as long as it is in scope
	struct Scope {
		Scope(Pull &pull_p, const flight::ServerCallContext &call, ClientContext &context) : pull(pull_p) {
			std::lock_guard<std::mutex> guard(pull.lock);
			pull.call = &call;
			pull.context = &context;
		}
		~Scope() {
			std::lock_guard<std::mutex> guard(pull.lock);
			pull.call = nullptr;
			pull.context = nullptr;
		}
		Pull &pull;
	};

	explicit PullWatch(PolicyStore &store_p) : store(store_p) {
	}
	~PullWatch() {
		{
			std::lock_guard<std::mutex> guard(lock);
			stopping = true;
		}
		wake.notify_all();
		if (thread.joinable()) {
			thread.join();
		}
	}
	//! A stream's pulls, watched until the stream drops what this answers
	std::shared_ptr<Pull> Add(string session) {
		auto pull = std::make_shared<Pull>();
		pull->session = std::move(session);
		std::lock_guard<std::mutex> guard(lock);
		if (!thread.joinable()) {
			thread = std::thread([this]() { Run(); });
		}
		pulls.push_back(pull);
		if (pulls.size() == 1) {
			wake.notify_all();
		}
		return pull;
	}

private:
	void Run() {
		std::unique_lock<std::mutex> guard(lock);
		while (!stopping) {
			if (pulls.empty()) {
				wake.wait(guard);
				continue;
			}
			wake.wait_for(guard, std::chrono::milliseconds(100));
			vector<std::shared_ptr<Pull>> open;
			for (auto it = pulls.begin(); it != pulls.end();) {
				if (auto pull = it->lock()) {
					open.push_back(std::move(pull));
					++it;
				} else {
					it = pulls.erase(it);
				}
			}
			guard.unlock(); // a judgement waits for the store's lock: no stream opens behind it
			for (auto &pull : open) {
				try {
					Judge(*pull);
				} catch (std::exception &) { // NOLINT: judged again at the next look
				}
			}
			open.clear();
			guard.lock();
		}
	}
	void Judge(Pull &pull) {
		{
			std::lock_guard<std::mutex> guard(pull.lock);
			if (!pull.call) {
				return;
			}
			if (pull.call->is_cancelled()) {
				pull.cancelled = true;
				pull.context->Interrupt();
				return;
			}
		}
		if (pull.session.empty() || store.SessionTouch(pull.session)) {
			return;
		}
		std::lock_guard<std::mutex> guard(pull.lock);
		pull.session_ended = true;
		if (pull.call) {
			pull.context->Interrupt();
		}
	}

	PolicyStore &store;
	std::mutex lock;
	std::condition_variable wake;
	vector<std::weak_ptr<Pull>> pulls;
	std::thread thread;
	bool stopping = false;
};

//! spec 200: the door's own statement on a session's bound connection - a protocol transaction, a session option -
//! runs as the node, as it always ran (never the principal's: the function gate denies it current_setting)
static unique_ptr<QueryResult> DoorQuery(Connection &con, const string &sql) {
	acl::DoorInternalScope internal(*con.context);
	return con.Query(sql);
}

//! Everything one served instance needs: the database the statements run against, the store that
//! resolves sessions, and the statements whose tickets are outstanding.
struct FlightDoorState {
	explicit FlightDoorState(DatabaseInstance &db_p, shared_ptr<PolicyStore> store_p)
	    : db(db_p), store(std::move(store_p)), watch(*store) {
	}
	~FlightDoorState() {
		StopKeeper();
	}

	DatabaseInstance &db;
	shared_ptr<PolicyStore> store;
	PullWatch watch;

	std::mutex lock;

	//! The session's connection (spec 050): a session IS a duckdb connection, held for as long as
	//! the session lives, so what a connection owns - temp tables, in time a transaction - survives
	//! across the session's RPCs and is visible to nobody else's. ~7KB idle, measured; destroying
	//! the entry reclaims all of it natively.
	//! spec 070: one result stream - the slot its reader and the connection share (see SessionConn).
	//! A submitted statement is a handle (duckdb's unified QueryResult): a QueryResultStream opened
	//! on it drains chunks through a bounded buffer as the reader takes them, so nothing beyond the
	//! chunk in flight is held. Anything else - a count, a write's RETURNING - is read from the handle,
	//! complete by then (spec 123: duckdb streams only a SELECT that returns rows, and a client may stop
	//! reading - a stream abandoned before its end is rolled back, so a statement that writes never
	//! streams here; StreamsAtDoor).
	struct ResultStream {
		//! spec 256: a streamed read's rows, made into Arrow arrays by the query's own tasks
		unique_ptr<QueryResultStream<DoorArrowFormat>> stream;
		unique_ptr<QueryResult> handle;
		bool superseded = false;
		//! spec 223: the session whose statement made it - a pool's record of a user when the pool acted for one, so a
		//! record that ends ends its own stream on the pool's connection, never the pool's
		string owner;
		//! spec 247: its place in the line for memory; goes with the query
		shared_ptr<MemoryPlace> place;
		//! spec 246: ended because nobody pulled it and a statement waited for its memory
		bool gave_way = false;
		//! spec 259: ended because the node was short of memory
		bool out_of_memory = false;

		bool Open() const {
			return stream || handle;
		}
		//! Takes the result a statement just produced: a stream where duckdb can drain it, else the handle
		//! `retained`: a result PreparedStatement::Execute answered (spec 111's statement run at GetFlightInfo,
		//! spec 117's management call among them) - read from the handle, never opened as a stream
		void Take(unique_ptr<QueryResult> result, StatementType written, bool retained = false) {
			if (!retained && StreamsAtDoor(written, *result) && result->HasBufferedData()) {
				stream = make_uniq<QueryResultStream<DoorArrowFormat>>(std::move(result));
			} else {
				handle = std::move(result);
			}
		}
		//! The next rows as an Arrow array; null at the end
		unique_ptr<ArrowArrayWrapper> Fetch(ClientContext &context, const ClientProperties &properties) {
			if (stream) {
				return stream->Fetch();
			}
			auto chunk = handle->Fetch();
			if (!chunk || chunk->size() == 0) {
				return nullptr;
			}
			auto array = make_uniq<ArrowArrayWrapper>();
			ArrowConverter::ToArrowArray(*chunk, &array->arrow_array, properties,
			                             ArrowTypeExtensionData::GetExtensionTypes(context, chunk->GetTypes()));
			return array;
		}
		bool HasError() const {
			return stream ? stream->HasError() : handle->HasError();
		}
		const string &GetError() const {
			return stream ? stream->GetError() : handle->GetError();
		}
		//! Ends the query (idempotent) and drops it: the slot reads as gone from here on
		void Close() {
			if (stream) {
				stream->Close();
			}
			if (handle) {
				handle->Close();
			}
			stream.reset();
			handle.reset();
			place.reset();
		}
	};
	struct SessionConn {
		//! spec 249: the prepared listings last as long as a session does - its metadata calls' connections are short.
		//! Never the door's own: they hold the database, and one served without acl_flight_stop would not close
		shared_ptr<ListingPool> listings;
		unique_ptr<Connection> con;
		//! One execution at a time per connection: neither a Connection nor a PreparedStatement is
		//! a concurrent object, and every reservation of a session now shares this one. A result
		//! stream holds it for its whole life (spec 070), which is what keeps a result stream from
		//! ever seeing another statement's connection state.
		std::mutex exec;
		//! spec 238: its session ended and the door let it go - rolled back, nothing runs on it any more. Guarded by
		//! `exec`
		bool retired = false;
		//! A per-call session's: it ends with its call, and a ticket or a handle made there keeps the connection for
		//! its own redemption. Guarded by the door's `lock`
		bool per_call = false;
		//! The open transaction's id (spec 055), or "" for none. A session's connection holds at most
		//! one transaction - BeginTransaction opens it, EndTransaction ends it, and destroying the
		//! connection (session end) rolls it back natively. Guarded by `exec`, like the connection.
		string txn_id;
		//! spec 135: the open transaction is one the session lost when it moved here - begun here and aborted, it
		//! has no id of this node's: EndTransaction ends it whatever id it names (a COMMIT commits nothing), and
		//! BeginTransaction waits for that. Guarded by `exec`.
		bool moved_txn = false;
		//! spec 181: the temp tables the session's scripts left on the connection - lowered name -> catalog entry oid.
		//! They pin no move (spec 135): the next node's scripts make them again. A table of that name with another oid
		//! (the client dropped it and made its own) is the client's and pins. A script leaves no transaction: each is
		//! committed after it ran (acl_session_scripts.cpp). Written once, before the session is bound; read under
		//! `exec`.
		case_insensitive_map_t<idx_t> script_temps;
		//! Notes what the scripts left, right after they ran (caller holds `exec`)
		void NoteScriptState() {
			for (auto &entry : TempCatalogEntries(*con->context)) {
				script_temps[entry.first] = entry.second;
			}
		}
		//! Whether this temp table is one the scripts made, as they made it (caller holds `exec`)
		bool ScriptTemp(const string &name, idx_t oid) const {
			auto found = script_temps.find(name);
			return found != script_temps.end() && found->second == oid;
		}
		//! spec 070: the result stream open on this connection, REACHABLE FROM HERE rather than owned by
		//! its reader alone - a reader lives as long as its gRPC call, which a client that forgot its
		//! cursor never ends, so the session's next statement must be able to end the stream from its
		//! own thread. The reader pulls one chunk at a time under `exec` and `stream_lock`; a statement
		//! that holds `exec` therefore sees no pull in flight, and one that finds the stream idle past
		//! acl_flight_stream_idle interrupts the query and drops the result - the reader's next pull
		//! (or its end) finds its slot empty and says `superseded`. The slot is the stream's own, so a
		//! newer stream on the connection never overwrites what an older reader will read.
		//! `stream_last_pull` is the idle clock.
		std::mutex stream_lock;
		shared_ptr<ResultStream> stream;
		std::atomic<int64_t> stream_last_pull {0};
		//! Ends the open stream from another thread - the session's next statement, the session's end:
		//! the query is interrupted and closed, the result dropped, and the reader finds `superseded`
		//! in its slot. Caller holds `stream_lock`, so no pull is in flight.
		void EndStreamLocked() {
			if (stream && stream->Open()) {
				CloseResult(*stream, true);
				stream->superseded = true;
			}
			stream.reset();
		}
		//! What ends a query on this connection, whoever ends it: the interrupt stops the pipeline's
		//! tasks where they are, Close() waits for them and RELEASES the active query - the executor
		//! and every operator's intermediate state (a sort's runs, a hash table). The unified
		//! QueryResult's destructor closes too, but the slot outlives its reader by design (a client
		//! holding an idle cookie never sends the next statement), so the query is ended here, the
		//! moment its outcome is known, never left to a destructor that runs who knows when.
		void CloseResult(ResultStream &slot, bool interrupt) {
			if (interrupt) {
				con->context->Interrupt();
			}
			slot.Close();
		}
	};
	std::unordered_map<string, shared_ptr<SessionConn>> session_conns;
	//! spec 238: connections whose session ended, until the keeper let each go (ReleaseEnded)
	struct EndedConn {
		shared_ptr<SessionConn> conn;
		string session;
		int64_t look_at = 0; // NowMillis
		bool waited = false;
	};
	vector<EndedConn> ended_conns;
	std::thread keeper;
	std::condition_variable keeper_wake;
	bool keeper_stopping = false;
	//! spec 207's addendum: the per-call sessions whose call is running, by handle (KeepTransient)
	unordered_map<string, std::weak_ptr<void>> transient_scopes;
	//! spec 223: a pool's records of its users -> the pool session's handle. A record has no connection of its own: a
	//! call that acts for a user runs on the pool's (ConnFor resolves it), and the record is what decides, owns and
	//! touches
	std::unordered_map<string, string> acting_pools;
	int64_t last_conn_sweep = 0;
	//! spec 070: result streams open right now on this door's connections (the gauge)
	std::atomic<int64_t> open_streams {0};

	//! The lock every statement takes on its session's connection (spec 070). A result stream holds
	//! `exec` for as long as its client pulls; a statement arriving behind it waits - a driver that
	//! consumes sequentially never does - unless the stream has sat unpulled for
	//! acl_flight_stream_idle seconds, a cursor somebody forgot: then it is interrupted (duckdb's own
	//! rule, "a new query invalidates the previous stream result", made explicit and bounded), its
	//! reader ends the stream and releases `exec`, and the statement runs. `0` turns the rule off:
	//! the statement waits for the stream's own end, however long.
	std::unique_lock<std::mutex> LockForStatement(SessionConn &conn) {
		for (;;) {
			std::unique_lock<std::mutex> guard(conn.exec);
			{
				std::lock_guard<std::mutex> stream(conn.stream_lock);
				if (!conn.stream || !conn.stream->Open()) {
					return guard; // no stream on this connection: the statement runs
				}
				auto idle = store->FlightStreamIdleSeconds();
				if (idle > 0 && NowMillis() - conn.stream_last_pull.load() >= idle * 1000) {
					// a cursor somebody forgot: ended here, from this thread. The interrupt stops
					// whatever the query still runs, the result goes, and the reader finds it gone on
					// its next pull (if there ever is one)
					conn.EndStreamLocked();
					return guard;
				}
			}
			// being pulled: the reader needs `exec` for its next chunk, so let go and look again
			guard.unlock();
			std::this_thread::sleep_for(std::chrono::milliseconds(20));
		}
	}

	//! The reservation (design 010 §10.3, applied to one instance): a statement PARSED, REWRITTEN
	//! AND BOUND exactly once, held on its session's own connection, redeemable only by the
	//! principal that made it. The ticket the client carries is an opaque id and nothing more - it
	//! is not an authority (the owner check is), and it carries no data (the store does).
	//!
	//! This replaces two earlier shapes at once. The spec-045 ticket held the client's *text* and
	//! recomposed under whoever fetched - the price was parsing and resolving twice, and the reason
	//! ("a stolen ticket answers the thief's own slice") became obsolete the day spec 047 introduced
	//! the stronger rule: a stolen handle earns nothing. The spec-047 prepared record held text too,
	//! and re-prepared per execution - same price, same obsolete reason. One record now serves both:
	//! a statement ticket is a single-use reservation, a prepared handle a reusable one with
	//! parameters.
	//!
	//! What is knowingly accepted: the record holds the statement as rewritten under the owner's
	//! rights at creation - a policy change between creation and redemption is not re-read. Two things bound
	//! it (spec 238, `CurrentReservation`): the session it was prepared on, and acl_flight_prepared_lifetime.
	//! A client's DDL (spec 153, `ddl_text`) is the exception: it is kept as text and decided at each execution.
	struct Reservation {
		//! The session's connection, shared: the map entry may go (a transient session's does at
		//! scope end), but a pending ticket keeps the connection alive for exactly its own
		//! redemption - the shared_ptr is what bridges GetFlightInfo to DoGet.
		shared_ptr<SessionConn> conn;
		unique_ptr<PreparedStatement> stmt;
		string owner; // the creating principal's identity (PrincipalIdentity)
		int64_t last_used = 0;
		bool single_use = false;
		//! shared with a record made again from this one (spec 238): counted in the pool once (spec 266)
		shared_ptr<BoundRows> parameters;
		idx_t ParameterRows() const {
			return parameters ? parameters->rows.size() : 0;
		}
		//! spec 074: the profile note the Prepare left (the decision's seq, the resolved names),
		//! given back to the connection for each execution
		bool has_profile = false;
		acl::ProfileNote profile;
		//! spec 111: a statement that answers only a count (DML, DDL) runs at
		//! GetFlightInfo - Flight SQL's "GetFlightInfo: execute the query" - and its result waits here
		//! for the DoGet, which answers it without running again
		unique_ptr<QueryResult> executed;
		//! the client's statement as it sent it - what spec 111 reads when duckdb could not settle the
		//! statement's properties at Prepare (a parameter it could not type)
		string query;
		//! spec 143: each object its result columns come from, as the principal's listing describes it - read once
		//! at Prepare, so GetFlightInfo's schema and DoGet's say the same (the origins ride on `profile`)
		std::map<std::tuple<string, string, string>, shared_ptr<const PolicyStore::ObjectDescription>> described;
		//! spec 153: a client's DDL, kept as its text (`query`) and run through Query at each execution - no `stmt`
		bool ddl_text = false;
		//! spec 238: the session it was prepared on ("" - a per-call one, which ended with its call), when, in which
		//! mode, and the result it announced
		string session;
		int64_t prepared_at = 0; // NowMillis
		bool native = false;
		vector<LogicalType> types;
		vector<Identifier> names;
		bool counts = false; // it answers its changed rows
	};
	std::unordered_map<string, shared_ptr<Reservation>> reservations;
	//! Refuse a new reservation rather than evict somebody's old one: an evicted one is a mid-flight
	//! failure, a refused create is a clean retry. (The old ticket map cleared itself wholesale at
	//! the cap - that was eviction by another name, and it goes with it.)
	static constexpr idx_t MAX_RESERVATIONS = 4096;
	//! Bound parameters are for parameters; bulk data is spec 049's ingest. Enforced while the
	//! stream is read, not after it sits in RAM.
	static constexpr idx_t MAX_PARAM_ROWS = 65536;

	static int64_t NowSeconds() {
		return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
		    .count();
	}
	//! The idle clock of a result stream (spec 070): milliseconds on the steady clock, so a
	//! two-second idle is two seconds and not "the second changed"
	static int64_t NowMillis() {
		return std::chrono::duration_cast<std::chrono::milliseconds>(
		           std::chrono::steady_clock::now().time_since_epoch())
		    .count();
	}

	//! Drop records nobody used for the session idle timeout - clients that crash close nothing,
	//! and a client whose token expired *cannot* close. spec 044's rule; an in-flight execution is
	//! safe because the map holds shared_ptrs. Caller holds the lock.
	void SweepReservationsLocked(int64_t idle_seconds) {
		if (idle_seconds <= 0) {
			return;
		}
		auto now = NowSeconds();
		for (auto it = reservations.begin(); it != reservations.end();) {
			if (now - it->second->last_used > idle_seconds) {
				store->AuditDoor("flight", "ticket_expired", true, string(), string());
				it = reservations.erase(it);
			} else {
				++it;
			}
		}
	}

	string PutReservation(shared_ptr<Reservation> reservation, int64_t idle_seconds) {
		// spec 134 addendum: a ticket and a prepared statement's handle start with the node's label, as a quack
		// connection id does - a front routes a client that keeps no cookie by it. The random part is unchanged, and
		// the id is redeemed whole: the label is a routing hint, never an authority
		auto id = NodeLabelIdPrefix(NodeLabel(db)) + MintId();
		std::lock_guard<std::mutex> guard(lock);
		if (InLastQuarter(MAX_RESERVATIONS, reservations.size())) {
			SweepReservationsLocked(idle_seconds);
		}
		if (reservations.size() >= MAX_RESERVATIONS) {
			return string();
		}
		// spec 269: the last quarter is for those who hold little
		auto who = reservation->owner.substr(0, reservation->owner.rfind('\x1c'));
		if (InLastQuarter(MAX_RESERVATIONS, reservations.size())) {
			idx_t own = 0;
			for (auto &entry : reservations) {
				auto &owner = entry.second->owner;
				own += owner.compare(0, owner.rfind('\x1c'), who) == 0 ? 1 : 0;
			}
			if (PastOwnShare(MAX_RESERVATIONS, reservations.size(), own)) {
				return string();
			}
		}
		reservation->last_used = NowSeconds();
		reservations[id] = std::move(reservation);
		return id;
	}

	//! The owner is the principal's identity and, after `\x1c`, the session's view-as mode (spec 120.3). The
	//! principal must be the same; the mode too, for a statement still to run - one prepared with the session's own
	//! rights never runs inside the metadata-only view, nor one prepared in the view outside it - while a result
	//! already kept (spec 111: the SET of the mode itself ran at GetFlightInfo) is answered whatever the mode now is
	static bool Owns(const Reservation &reservation, const string &owner, bool to_run) {
		auto split = [](const string &text, string &who, string &mode) {
			auto at = text.rfind('\x1c');
			who = at == string::npos ? text : text.substr(0, at);
			mode = at == string::npos ? string() : text.substr(at + 1);
		};
		string held_who, held_mode, who, mode;
		split(reservation.owner, held_who, held_mode);
		split(owner, who, mode);
		return held_who == who && (!to_run || reservation.executed || held_mode == mode);
	}

	//! Owner-checked: not yours reads exactly like not there - no oracle.
	//! A prepared handle - a single-use ticket is no handle (spec 153: its DDL would run again)
	shared_ptr<Reservation> FindReservation(const string &id, const string &owner) {
		std::lock_guard<std::mutex> guard(lock);
		auto entry = reservations.find(id);
		if (entry == reservations.end() || entry->second->single_use || !Owns(*entry->second, owner, true)) {
			return nullptr;
		}
		entry->second->last_used = NowSeconds();
		return entry->second;
	}

	//! spec 238: a handle's record prepared anew takes the old one's place - replaced, never edited: a call that
	//! still runs the old one holds it by its shared_ptr
	//! False: another took its place meanwhile (its session ended, a second call prepared it) - look the handle up
	//! again
	bool ReplaceReservation(const string &id, const shared_ptr<Reservation> &old, shared_ptr<Reservation> fresh) {
		std::lock_guard<std::mutex> guard(lock);
		auto entry = reservations.find(id);
		if (entry == reservations.end() || entry->second != old) {
			return false;
		}
		fresh->last_used = NowSeconds();
		entry->second = std::move(fresh);
		return true;
	}

	//! Find and erase in one motion: a single-use ticket is redeemed, not looked at. The returned
	//! shared_ptr keeps the record alive for exactly this execution.
	shared_ptr<Reservation> TakeReservation(const string &id, const string &owner) {
		std::lock_guard<std::mutex> guard(lock);
		auto entry = reservations.find(id);
		if (entry == reservations.end() || !Owns(*entry->second, owner, true)) {
			return nullptr;
		}
		auto out = std::move(entry->second);
		reservations.erase(entry);
		return out;
	}

	//! Idempotent, and silent about other people's reservations - the same no-oracle rule.
	void CloseReservation(const string &id, const string &owner) {
		std::lock_guard<std::mutex> guard(lock);
		auto entry = reservations.find(id);
		if (entry != reservations.end() && Owns(*entry->second, owner, false)) {
			reservations.erase(entry);
		}
	}

	//! The session's connection, made on first use. Every execution path of a session goes through
	//! here, which is the whole point: what one statement of a session leaves on the connection, the
	//! next statement of the same session finds, and nobody else can.
	//! spec 223: a record of a pool's user, run on the pool's connection from now on
	void RegisterActing(const string &record, const string &pool) {
		std::lock_guard<std::mutex> guard(lock);
		acting_pools[record] = pool;
	}
	//! spec 223: the pool session a record acts in ("" - not a record)
	string ActingPoolOf(const string &handle) {
		std::lock_guard<std::mutex> guard(lock);
		auto found = acting_pools.find(handle);
		return found == acting_pools.end() ? string() : found->second;
	}

	shared_ptr<SessionConn> ConnFor(const string &handle_p) {
		vector<std::pair<shared_ptr<SessionConn>, string>> ended_records;
		shared_ptr<SessionConn> entry;
		{
			std::lock_guard<std::mutex> guard(lock);
			// spec 223: a record of a pool's user runs on the pool's connection - it never makes one of its own
			auto acting = acting_pools.find(handle_p);
			auto handle = acting == acting_pools.end() ? handle_p : acting->second; // a copy: the sweep below edits
			auto now = NowSeconds();
			if (now - last_conn_sweep >= 60) {
				last_conn_sweep = now;
				// sweep abandoned reservations on the same clock, not only under cap pressure (spec
				// 055 review): one of a per-call session holds its connection
				SweepReservationsLocked(store->SessionIdleTimeout());
				ended_records = SweepActingLocked();
			}
			auto &slot = session_conns[handle];
			if (!slot) {
				slot = make_shared_ptr<SessionConn>();
				slot->con = make_uniq<Connection>(db);
				slot->listings = store->Listings();
				slot->per_call = transient_scopes.count(handle) > 0;
				if (!keeper.joinable() && !keeper_stopping) {
					keeper = std::thread([this]() { Keep(); });
				}
				// spec 200: everything on it is the session's - no text names its principal
				acl::BindSession(*slot->con->context, handle, "flight");
			}
			entry = slot;
		}
		// spec 223: a record that ended ends the stream it opened on its pool's connection - and nothing else there.
		// OUTSIDE the door's lock: ending it waits for a pull in flight (whose Fetch may be a whole sort) and for the
		// query's tasks, and no other session should wait with it
		for (auto &record : ended_records) {
			std::lock_guard<std::mutex> stream(record.first->stream_lock);
			if (record.first->stream && record.first->stream->owner == record.second) {
				record.first->EndStreamLocked();
			}
		}
		return entry;
	}

	//! spec 223: the records whose session ended (idle, expired, killed, their pool's end) leave the map; answers each
	//! with its pool's connection, for the caller to end a stream the record opened there. Caller holds the lock
	vector<std::pair<shared_ptr<SessionConn>, string>> SweepActingLocked() {
		vector<std::pair<shared_ptr<SessionConn>, string>> ended;
		for (auto it = acting_pools.begin(); it != acting_pools.end();) {
			if (store->SessionAlive(it->first)) {
				++it;
				continue;
			}
			auto pool = session_conns.find(it->second);
			if (pool != session_conns.end()) {
				ended.emplace_back(pool->second, it->first);
			}
			it = acting_pools.erase(it);
		}
		return ended;
	}

	//! spec 135: the session's connection if it has one - never made here: what a session holds is read
	//! from the connection it ran on, and a session that ran nothing holds nothing there
	shared_ptr<SessionConn> ConnIfAny(const string &handle_p) {
		std::lock_guard<std::mutex> guard(lock);
		auto acting = acting_pools.find(handle_p);
		auto handle = acting == acting_pools.end() ? handle_p : acting->second;
		auto found = session_conns.find(handle);
		return found == session_conns.end() ? nullptr : found->second;
	}

	//! Drop a session's connection entry. A reservation still holding the shared_ptr keeps the
	//! connection alive for its own pending redemption; nobody new can reach it.
	void DropConn(const string &handle) {
		std::lock_guard<std::mutex> guard(lock);
		session_conns.erase(handle);
	}

	//! spec 207's addendum: a per-call session's close, while its call runs - a stream of the call's result takes it
	//! (HoldTransient) and the session then ends with the stream, not with the call
	void KeepTransient(const string &handle, const std::shared_ptr<void> &scope) {
		std::lock_guard<std::mutex> guard(lock);
		transient_scopes[handle] = scope;
		auto made = session_conns.find(handle); // its scripts ran already
		if (made != session_conns.end()) {
			made->second->per_call = true;
		}
	}
	void ForgetTransient(const string &handle) {
		std::lock_guard<std::mutex> guard(lock);
		transient_scopes.erase(handle);
	}
	std::shared_ptr<void> HoldTransient(const string &handle) {
		std::lock_guard<std::mutex> guard(lock);
		auto found = transient_scopes.find(handle);
		return found == transient_scopes.end() ? nullptr : found->second.lock();
	}

	//! A session that ended by its client's word (its close, another principal on its cookie): its connection goes the
	//! way a killed one's does
	void RetireConn(const string &handle) {
		{
			std::lock_guard<std::mutex> guard(lock);
			auto entry = session_conns.find(handle);
			if (entry == session_conns.end()) {
				return;
			}
			ended_conns.push_back({std::move(entry->second), handle});
			session_conns.erase(entry);
		}
		keeper_wake.notify_all();
	}

	//! spec 238: a session's end is its connection's. The keeper looks whenever a session of the store ended (a fifth
	//! of a second at most), and every minute at them all: an idle or an expired one ends by the clock. It is a thread
	//! of its own because the statement that kills a session may run on that session's own connection. ONE clock rules
	//! both: the session's own liveness. The connection deliberately has no idle clock of its own, because the metadata
	//! RPCs keep a session warm without executing on its connection, and a second clock diverging there dropped temp
	//! tables under a live session (the PR review's finding). SessionAlive bumps nothing - an observer must not keep
	//! the observed alive.
	void Keep() {
		static constexpr auto LOOK = std::chrono::milliseconds(200);
		idx_t seen = 0;
		int64_t last = 0;
		static constexpr int64_t JUDGE_MS = 2000; // a forgotten result leaves the demand; ended only when one waits
		int64_t judged = 0;
		std::unique_lock<std::mutex> guard(lock);
		while (!keeper_stopping) {
			keeper_wake.wait_for(guard, LOOK);
			bool stuck = !keeper_stopping && MemoryLineStuck(db, *store);
			if (!keeper_stopping && (stuck || NowMillis() - judged >= JUDGE_MS)) {
				guard.unlock();
				judged = NowMillis();
				try {
					JudgeForgottenReads(stuck);
				} catch (std::exception &) { // NOLINT: looked at again
				}
				guard.lock();
			}
			auto ended = store->SessionsEnded();
			auto now = NowMillis();
			bool all = ended != seen || now - last >= 60000;
			if (keeper_stopping || (!all && ended_conns.empty())) {
				continue;
			}
			guard.unlock();
			try {
				ReleaseEnded(all);
				if (all) {
					seen = ended;
					last = now;
				}
			} catch (std::exception &) { // NOLINT: looked at again
			}
			guard.lock();
		}
	}

	//! spec 247: a statement waits for memory that open reads were promised (`stuck`). One that nobody has pulled for
	//! acl_flight_stream_idle seconds gives way - the longest forgotten first, and no more than the line needs. A
	//! connection in use (`exec` taken) is no forgotten one. Nobody waits: it is left open, and is no demand meanwhile.
	//! Nothing here waits under the door's `lock`.
	void JudgeForgottenReads(bool stuck) {
		auto idle = store->FlightStreamIdleSeconds();
		vector<std::pair<int64_t, shared_ptr<SessionConn>>> open;
		{
			std::lock_guard<std::mutex> guard(lock);
			for (auto &entry : session_conns) {
				open.emplace_back(entry.second->stream_last_pull.load(), entry.second);
			}
		}
		std::sort(open.begin(), open.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
		for (auto &entry : open) {
			auto &conn = *entry.second;
			std::unique_lock<std::mutex> execution(conn.exec, std::try_to_lock);
			if (!execution.owns_lock()) {
				continue;
			}
			std::lock_guard<std::mutex> stream(conn.stream_lock);
			if (!conn.stream || !conn.stream->place) {
				continue;
			}
			if (conn.stream->place->Ended()) {
				conn.stream->out_of_memory = true;
				conn.EndStreamLocked();
				continue;
			}
			if (!conn.stream->place->InLine()) {
				continue;
			}
			bool forgotten = idle > 0 && NowMillis() - conn.stream_last_pull.load() >= idle * 1000;
			conn.stream->place->SetForgotten(forgotten);
			if (forgotten && stuck) {
				conn.stream->gave_way = true;
				conn.EndStreamLocked();
				stuck = MemoryLineStuck(db, *store);
			}
		}
	}

	void StopKeeper() {
		{
			std::lock_guard<std::mutex> guard(lock);
			keeper_stopping = true;
		}
		keeper_wake.notify_all();
		if (keeper.joinable()) {
			keeper.join();
		}
	}

	//! Lets go of the connections whose session ended: the open stream ends, the transaction is rolled back, and what
	//! the session prepared keeps its text and parameters alone (StrippedOf). A connection busy with a statement is
	//! looked at again; a killed session's statement is interrupted then - one look later, so a session that kills
	//! itself is answered. Nothing here waits under the door's `lock`.
	void ReleaseEnded(bool look_at_all) {
		vector<EndedConn> due;
		vector<shared_ptr<SessionConn>> per_call;
		{
			std::lock_guard<std::mutex> guard(lock);
			for (auto it = session_conns.begin(); look_at_all && it != session_conns.end();) {
				if (store->SessionAlive(it->first)) {
					++it;
					continue;
				}
				if (it->second->per_call) {
					per_call.push_back(std::move(it->second));
				} else {
					ended_conns.push_back({std::move(it->second), it->first});
				}
				it = session_conns.erase(it);
			}
			due.swap(ended_conns);
		}
		for (auto &conn : per_call) {
			std::lock_guard<std::mutex> stream(conn->stream_lock);
			conn->EndStreamLocked();
		}
		vector<EndedConn> again;
		auto now = NowMillis();
		for (auto &ended : due) {
			if (ended.look_at > now || !Release(ended)) {
				again.push_back(std::move(ended));
			}
		}
		std::lock_guard<std::mutex> guard(lock);
		for (auto &ended : again) {
			ended_conns.push_back(std::move(ended));
		}
	}

	//! One of them; false: look at it again
	bool Release(EndedConn &ended) {
		auto &conn = *ended.conn;
		vector<shared_ptr<Reservation>> stripped; // destroyed last: the statements, then the connection
		std::unique_lock<std::mutex> execution(conn.exec, std::try_to_lock);
		if (!execution.owns_lock()) {
			if (ended.waited && store->SessionKilled(ended.session)) {
				conn.con->context->Interrupt();
			}
			ended.waited = true;
			return false;
		}
		if (!conn.retired) {
			{
				std::lock_guard<std::mutex> stream(conn.stream_lock);
				conn.EndStreamLocked();
			}
			conn.retired = true;
			conn.txn_id.clear();
			conn.moved_txn = false;
			if (!conn.con->context->transaction.IsAutoCommit() ||
			    conn.con->context->transaction.HasActiveTransaction()) {
				DoorQuery(*conn.con, "ROLLBACK");
			}
		}
		std::lock_guard<std::mutex> guard(lock);
		bool kept = false;
		for (auto &entry : reservations) {
			if (entry.second->conn != ended.conn) {
				continue;
			}
			if (entry.second->executed) {
				kept = true; // what already ran is still to be answered (spec 111) - never run a second time
				continue;
			}
			auto bare = StrippedOf(*entry.second);
			stripped.push_back(std::move(entry.second));
			entry.second = std::move(bare);
		}
		ended.look_at = NowMillis() + 1000;
		return !kept;
	}

	//! A record without its connection: its text, its parameters and what it announced. The next execution prepares it
	//! again (CurrentReservation). Caller holds the connection's `exec`, which guards the parameters
	static shared_ptr<Reservation> StrippedOf(const Reservation &held) {
		auto bare = make_shared_ptr<Reservation>();
		bare->owner = held.owner;
		bare->last_used = held.last_used;
		bare->single_use = held.single_use;
		bare->parameters = held.parameters;
		bare->query = held.query;
		bare->ddl_text = held.ddl_text;
		bare->session = held.session;
		bare->prepared_at = held.prepared_at;
		bare->native = held.native;
		bare->types = held.types;
		bare->names = held.names;
		bare->counts = held.counts;
		return bare;
	}

	//! What the door's stop does: the server is down and its threads joined, so nothing is mid-use.
	void CloseAllConns() {
		StopKeeper();
		std::lock_guard<std::mutex> guard(lock);
		session_conns.clear();
		ended_conns.clear();
	}
};

//! spec 070: the pull stream behind DoGet. The statement executed with a streaming result under
//! the session connection's `exec`; the result lives in a slot the CONNECTION can reach (`stream`),
//! and this reader turns it into Arrow one chunk per pull - each pull under `exec` and `stream_lock`, so a
//! statement of the session never runs in the middle of one, and the session's next statement can
//! end an idle stream from its own thread (a reader lives as long as its gRPC call, which a client
//! that forgot its cursor never ends). Its end, however it comes, interrupts the query: consumed
//! (the last chunk), cancelled (the client closed or cancelled the call - gRPC destroys the reader,
//! whose destructor interrupts what still runs), superseded (the session's next statement found it
//! idle and ended it, or the session died), capped (acl_max_result_rows), failed (the source). One
//! audit event per stream, with the rows that went out.
class AclResultReader : public arrow::RecordBatchReader {
public:
	AclResultReader(shared_ptr<FlightDoorState> state_p, shared_ptr<FlightDoorState::Reservation> reservation_p,
	                shared_ptr<FlightDoorState::ResultStream> slot_p, std::shared_ptr<arrow::Schema> schema_p,
	                ClientProperties properties_p, const flight::ServerCallContext &context_p, string handle_p,
	                bool durable_p)
	    : state(std::move(state_p)), reservation(std::move(reservation_p)), slot(std::move(slot_p)),
	      schema_(std::move(schema_p)), properties(std::move(properties_p)), context(context_p),
	      handle(std::move(handle_p)), durable(durable_p), cap(state->store->MaxResultRowsFor(handle)) {
		reservation->conn->stream_last_pull.store(FlightDoorState::NowMillis());
		state->open_streams++;
	}
	~AclResultReader() override {
		// a stream gRPC tore down mid-way (a no-op for one that ended itself): the client cancelled
		// it - unless the session's next statement, or the session's end, had already ended it, which
		// End reads off the slot under the lock (a supersede landing right now is still seen)
		End("cancelled");
	}
	//! The caller, holding `exec`, could not hand this reader to gRPC after all (the stream wrapper's
	//! allocation threw): no stream existed. The result stays in the slot for the connection to end
	//! (LockForStatement, at the idle rule) - End here would take `exec` on the caller's thread.
	void Abandon() {
		if (!ended) {
			ended = true;
			state->open_streams--;
		}
	}

	std::shared_ptr<arrow::Schema> schema() const override {
		return schema_;
	}

	arrow::Status ReadNext(std::shared_ptr<arrow::RecordBatch> *batch) override {
		*batch = nullptr;
		if (ended) {
			return arrow::Status::OK();
		}
		if (cap_reached && !rest) {
			// the rows up to the cap went out with the previous batch; this pull is the refusal
			auto message = CapMessage();
			End("capped", message);
			return arrow::Status::Invalid(message);
		}
		if (context.is_cancelled()) {
			End("cancelled");
			return arrow::Status::OK();
		}
		// a pull is the session's activity (its idle clock) - and a session that is gone, killed by
		// the operator or expired, takes its stream with it at the next pull. A per-call session (no
		// cookie) lives as long as this stream (spec 207's addendum: `kept`) and is judged the same way
		if ((durable || kept) && !state->store->SessionTouch(handle)) {
			End("superseded", "acl: the session ended");
			return arrow::Status::Cancelled("acl: the session ended");
		}
		auto &conn = *reservation->conn;
		if (rest) {
			conn.stream_last_pull.store(FlightDoorState::NowMillis());
			*batch = NextPiece();
			return arrow::Status::OK();
		}
		unique_ptr<ArrowArrayWrapper> array;
		string error;
		bool gone = false;
		bool superseded = false;
		bool gave_way = false;
		bool out_of_memory = false;
		{
			std::lock_guard<std::mutex> exec(conn.exec);
			std::lock_guard<std::mutex> stream(conn.stream_lock);
			if (!slot->Open()) {
				gone = true;
				superseded = slot->superseded;
				gave_way = slot->gave_way;
				out_of_memory = slot->out_of_memory;
			} else {
				PullWatch::Scope watched(*pull, context, *conn.con->context); // spec 226
				try {
					array = slot->Fetch(*conn.con->context, properties);
				} catch (std::exception &ex) {
					error = ErrorData(ex).RawMessage(); // an interrupt surfaces here or below
				}
				if (error.empty() && slot->HasError()) {
					error = slot->GetError();
				}
				out_of_memory = !error.empty() && slot->place && slot->place->Ended();
			}
			// the idle clock: time since the last pull RETURNED - a chunk that takes long to compute is
			// not a cursor somebody forgot
			conn.stream_last_pull.store(FlightDoorState::NowMillis());
		}
		if (out_of_memory) {
			auto message = string("Out of Memory Error: ") + NODE_SHORT_OF_MEMORY;
			End("ended", message);
			return StatusFromDuck("acl", message);
		}
		if (gone) {
			// ended from another thread: the session's next statement (idle), or the session's end
			if (gave_way) {
				string message = "acl: the result was not read for acl_flight_stream_idle seconds, and another "
				                 "statement needed its memory - run the statement again";
				End("superseded", message);
				return arrow::Status::Cancelled(message);
			}
			End(superseded ? "superseded" : "cancelled");
			return superseded
			           ? arrow::Status::Cancelled("acl: the stream was superseded by the session's next statement")
			           : arrow::Status::OK();
		}
		if (pull->session_ended) {
			End("superseded", "acl: the session ended");
			return arrow::Status::Cancelled("acl: the session ended");
		}
		if (!error.empty()) {
			if (pull->cancelled || context.is_cancelled()) {
				End("cancelled");
				return arrow::Status::OK();
			}
			End("failed", error);
			return StatusFromDuck("acl", error); // a partial result is an error, never a short one
		}
		if (!array) {
			End("consumed");
			return arrow::Status::OK();
		}
		auto imported = arrow::ImportRecordBatch(&array->arrow_array, schema_);
		if (!imported.ok()) {
			End("failed", imported.status().ToString());
			return imported.status();
		}
		auto taken = *imported;
		// the cap: exactly N rows go out, then the refusal - the batch that crosses the line is cut at it
		if (cap > 0 && rows + taken->num_rows() >= cap) {
			auto keep = cap - rows;
			if (keep <= 0) {
				auto message = CapMessage();
				End("capped", message);
				return arrow::Status::Invalid(message);
			}
			taken = taken->Slice(0, keep);
			cap_reached = true;
		}
		rest = std::move(taken);
		*batch = NextPiece();
		return arrow::Status::OK();
	}

private:
	//! What goes out next of the batch in `rest`: all of it, or as many rows as a client that keeps gRPC's own limit of
	//! a message can take
	std::shared_ptr<arrow::RecordBatch> NextPiece() {
		auto bytes = arrow::util::ReferencedBufferSize(*rest);
		auto count = rest->num_rows();
		auto fit = count;
		if (bytes.ok() && *bytes > FLIGHT_MESSAGE_BYTES) {
			fit = MaxValue<int64_t>(idx_t(double(count) * double(FLIGHT_MESSAGE_BYTES) / double(*bytes)), 1);
		}
		auto piece = fit < count ? rest->Slice(0, fit) : rest;
		rest = fit < count ? rest->Slice(fit) : nullptr;
		rows += piece->num_rows();
		return piece;
	}
	//! Once. Interrupts and closes a query still running for nobody, drops the result off the
	//! connection, and records the stream with what went out.
	void End(string outcome, const string &message = string()) {
		if (ended) {
			return;
		}
		ended = true;
		auto &conn = *reservation->conn;
		{
			std::lock_guard<std::mutex> exec(conn.exec);
			std::lock_guard<std::mutex> stream(conn.stream_lock);
			if (slot->Open()) {
				conn.CloseResult(*slot, outcome != "consumed");
			} else if (slot->superseded && outcome == "cancelled") {
				outcome = "superseded"; // the connection's side ended it first
			}
			if (conn.stream == slot) {
				conn.stream.reset();
			}
		}
		state->open_streams--;
		bool allowed = outcome == "consumed" || outcome == "cancelled" || outcome == "superseded";
		string code = outcome == "capped" || outcome == "ended" ? "at_capacity"
		                                                        : (outcome == "failed" ? "source_error" : string());
		// the source's own error text carries physical names and row values (spec 069): the client
		// gets it as any statement error, the audit keeps its class
		auto reason = outcome == "failed" ? SourceErrorClass(message) : message;
		state->store->AuditDoor("flight", "stream_" + outcome, allowed, code, reason, handle, nullptr, rows);
	}
	string CapMessage() const {
		return "acl: the result exceeds acl_max_result_rows (" + std::to_string(cap) + ")";
	}
	//! Our own refusal from the prefix on; anything else reduced to its class, as AuditIngest does.
	static string SourceErrorClass(const string &error) {
		auto ours = OwnRefusal(error);
		if (!ours.empty()) {
			return ours;
		}
		auto colon = error.find(':');
		auto klass = colon == string::npos ? string("error") : error.substr(0, MinValue<size_t>(colon, 64));
		return "acl: the source failed the read (" + klass + ")";
	}

	shared_ptr<FlightDoorState> state;
	shared_ptr<FlightDoorState::Reservation> reservation;
	shared_ptr<FlightDoorState::ResultStream> slot;
	std::shared_ptr<arrow::Schema> schema_;
	ClientProperties properties;
	const flight::ServerCallContext &context;
	string handle;
	bool durable;
	int64_t cap;
	int64_t rows = 0; // that went out
	//! rows taken from the query that have not gone out yet
	std::shared_ptr<arrow::RecordBatch> rest;
	bool cap_reached = false;
	bool ended = false;

public:
	//! spec 207's addendum: a per-call session ends with its result's stream - the statement executes as the rows
	//! are pulled, and a call in the user's context needs the session (its handle, its secrets service's grant) until
	//! then. Declared last: released (the session closed) after End and before the state goes
	void KeepSession(std::shared_ptr<void> scope) {
		kept = scope != nullptr;
		session = std::move(scope);
		pull = state->watch.Add(durable || kept ? handle : string());
	}

private:
	bool kept = false;
	std::shared_ptr<void> session;
	std::shared_ptr<PullWatch::Pull> pull; // spec 226
};

//! spec 227: a call without a session answers its cause: UNAUTHENTICATED - bring another token, and not why (spec 040);
//! UNAVAILABLE - the node is full, or cannot read its policy or an issuer's keys: another node, or later. `code` is the
//! audit's, which has the reason
arrow::Status SessionRefused(const string &code) {
	if (code == "at_capacity") {
		return flight::MakeFlightError(flight::FlightStatusCode::Unavailable,
		                               "acl: node at capacity - it seats no new session now; try another node");
	}
	if (code == "source_error" || code == "unavailable") {
		return flight::MakeFlightError(flight::FlightStatusCode::Unavailable,
		                               "acl: the node cannot decide now - try again");
	}
	if (code == "door") {
		// spec 251: the token is good, so another one is no help; which roles may is the audit's
		return flight::MakeFlightError(flight::FlightStatusCode::Unauthorized,
		                               "acl: this principal may not use the Flight door");
	}
	return flight::MakeFlightError(flight::FlightStatusCode::Unauthenticated, "acl: authentication failed");
}

//! The session a call was seated in ended while the call was on its way
arrow::Status SessionGone() {
	return arrow::Status::Invalid("acl: this session is no longer usable - reconnect");
}

//! The token a call carries, or "" - read from the headers on every call rather than only at a
//! handshake, because a Flight client is free to open a fresh connection per call and several drivers
//! do exactly that.
//! The statement's trace (spec 069): the call's own `x-correlation-id` / `traceparent` headers
//! first - a driver sets them per request - else whatever the client SET on its session's
//! connection (spec 068's allowlist, or SetSessionOptions).
void TraceOfCall(const flight::ServerCallContext &context, ClientContext &session_context, string &correlation_id,
                 string &traceparent, bool headers_only = false) {
	for (const auto &header : context.incoming_headers()) {
		if (StringUtil::CIEquals(string(header.first), "x-correlation-id")) {
			correlation_id = string(header.second);
		} else if (StringUtil::CIEquals(string(header.first), "traceparent")) {
			traceparent = string(header.second);
		}
	}
	if (headers_only) {
		return; // spec 223: a call acting for a user - never what the pool's connection SET
	}
	string set_correlation_id, set_traceparent;
	TraceFromContext(session_context, set_correlation_id, set_traceparent);
	if (correlation_id.empty()) {
		correlation_id = set_correlation_id;
	}
	if (traceparent.empty()) {
		traceparent = set_traceparent;
	}
}

//! spec 107: the statement's lineage context - the call's `x-openlineage-parent` / `-root-parent` /
//! `-job` headers first (a driver sets them per request, from Spark's config or Airflow's
//! OPENLINEAGE_PARENT_ID), else what the client SET on its session's connection.
//! spec 109: a header with a parent that is not `<namespace>/<job>/<UUID>` is the call's error.
arrow::Status LineageOfCall(const flight::ServerCallContext &context, ClientContext &session_context, string &parent,
                            string &root_parent, string &job, bool headers_only = false) {
	for (const auto &header : context.incoming_headers()) {
		string name(header.first);
		if (StringUtil::CIEquals(name, "x-openlineage-parent")) {
			parent = string(header.second);
		} else if (StringUtil::CIEquals(name, "x-openlineage-root-parent")) {
			root_parent = string(header.second);
		} else if (StringUtil::CIEquals(name, "x-openlineage-job")) {
			job = string(header.second);
		}
	}
	string set_parent, set_root, set_job;
	if (!headers_only) { // spec 223: a call acting for a user - never what the pool's connection SET
		LineageFromContext(session_context, set_parent, set_root, set_job);
	}
	if (parent.empty()) {
		parent = set_parent;
	}
	if (root_parent.empty()) {
		root_parent = set_root;
	}
	if (job.empty()) {
		job = set_job;
	}
	for (auto header :
	     {std::make_pair("x-openlineage-parent", &parent), std::make_pair("x-openlineage-root-parent", &root_parent)}) {
		string error;
		if (!LineageRunRefCheck(*header.second, error)) {
			return arrow::Status::Invalid("acl: ", header.first, ": ", error);
		}
	}
	return arrow::Status::OK();
}

//! spec 223: the token of the user a pool's call acts for (`x-acl-act-as`) - "" none; two different values refuse the
//! call (one call, one user)
arrow::Status ActAsOfCall(const flight::ServerCallContext &context, string &token) {
	token.clear();
	for (const auto &header : context.incoming_headers()) {
		if (!StringUtil::CIEquals(string(header.first), "x-acl-act-as") || header.second.empty()) {
			continue;
		}
		string value(header.second);
		if (value.size() > 7 && StringUtil::CIEquals(value.substr(0, 7), "Bearer ")) {
			value = value.substr(7);
		}
		if (!token.empty() && token != value) {
			return flight::MakeFlightError(flight::FlightStatusCode::Unauthorized,
			                               "acl: act_as - one call acts for one user (x-acl-act-as twice)");
		}
		token = value;
	}
	return arrow::Status::OK();
}

//! spec 201: the call's statement mode - `x-acl-statement-mode: native` (a native connection sends it on every call)
//! makes each statement of the call that its client wrote no marker before NATIVE, and the catalog RPCs list the
//! physical catalog; `data` or none leaves the call plain; any other value refuses it
arrow::Status StatementModeOfCall(const flight::ServerCallContext &context, bool &native) {
	native = false;
	for (const auto &header : context.incoming_headers()) {
		if (!StringUtil::CIEquals(string(header.first), "x-acl-statement-mode")) {
			continue;
		}
		auto mode = StringUtil::Lower(string(header.second));
		if (mode == "native") {
			native = true;
		} else if (mode != "data") {
			return arrow::Status::Invalid("acl: x-acl-statement-mode is data or native");
		}
	}
	return arrow::Status::OK();
}

//! spec 206: which account a password sign-in is. `x-acl-sign-in: native` - a user of the node's own, its password
//! never sent to an IdP; `idp` - an identity provider's account, which the node never judges itself; for that, which
//! of several password clients by `x-acl-issuer` (the door's name for the issuer, or its URL) and `x-acl-client` (the
//! client's name). Naming one is an IdP account. None of them: the node's own user first, then the one password client
//! (specs 064, 192).
struct SignInAccount {
	enum class Kind { ANY, NATIVE, IDP };
	Kind kind = Kind::ANY;
	string issuer;
	string client;
};

arrow::Status SignInAccountOf(const flight::ServerCallContext &context, SignInAccount &account) {
	for (const auto &header : context.incoming_headers()) {
		string name(header.first);
		if (StringUtil::CIEquals(name, "x-acl-sign-in")) {
			auto value = StringUtil::Lower(string(header.second));
			if (value == "native") {
				account.kind = SignInAccount::Kind::NATIVE;
			} else if (value == "idp") {
				account.kind = SignInAccount::Kind::IDP;
			} else {
				return arrow::Status::Invalid("acl: x-acl-sign-in is native or idp");
			}
		} else if (StringUtil::CIEquals(name, "x-acl-issuer")) {
			account.issuer = string(header.second);
		} else if (StringUtil::CIEquals(name, "x-acl-client")) {
			account.client = string(header.second);
		}
	}
	if (!account.issuer.empty() || !account.client.empty()) {
		if (account.kind == SignInAccount::Kind::NATIVE) {
			return arrow::Status::Invalid(
			    "acl: x-acl-issuer and x-acl-client name an identity provider's account, not a user of the node's own");
		}
		account.kind = SignInAccount::Kind::IDP;
	}
	return arrow::Status::OK();
}

//! spec 206: whether an issuer is the one a client named - the door's name for it in any case, or its URL with or
//! without the trailing slash
bool NamesIssuer(const string &named, const PolicyStore::DoorIssuer &issuer) {
	auto bare = [](const string &url) {
		return StringUtil::EndsWith(url, "/") ? url.substr(0, url.size() - 1) : url;
	};
	return StringUtil::CIEquals(named, issuer.name) || bare(named) == bare(issuer.url);
}

string TokenFromHeaders(const flight::ServerCallContext &context) {
	for (const auto &header : context.incoming_headers()) {
		if (!StringUtil::CIEquals(string(header.first), AUTH_HEADER)) {
			continue;
		}
		string value(header.second);
		if (value.size() > strlen(BEARER) && StringUtil::CIEquals(value.substr(0, strlen(BEARER)), BEARER)) {
			return value.substr(strlen(BEARER));
		}
		return value;
	}
	return string();
}

//! The session cookie (spec 050): the client's connection identity, in a cookie we own so a session
//! spans the connection's RPCs. Our own middleware rather than Arrow's ServerSessionMiddleware,
//! whose session store is never evicted (the M1 review's F2) - here the id lives in the ACL's own
//! session_bindings, swept with the sessions (spec 044), so nothing accumulates.
constexpr const char *SESSION_COOKIE = "acl_flight_session_id";
constexpr const char *COOKIE_MIDDLEWARE_KEY = "acl-cookie";

//! A CSPRNG cookie id (F4): every nibble from random_device, not a seeded PRNG - the cookie selects a
//! session that owns client resources, so it is a bearer credential and gets bearer-grade bytes.
string MintCookieId() {
	return MintRandomHex(16); // bearer-grade bytes from the one guarded minter (spec 040)
}

//! Every Cookie header a request carries (HTTP/2 may split one into several).
vector<string> CookieHeadersOf(const flight::ServerCallContext &context) {
	vector<string> cookies;
	for (const auto &header : context.incoming_headers()) {
		if (StringUtil::CIEquals(string(header.first), "cookie")) {
			cookies.emplace_back(header.second);
		}
	}
	return cookies;
}

//! The session cookie a request carries, parsed by NAME from the Cookie header (F1: never a substring
//! of the value). Empty when the client sent none.
string CookieFromHeaders(const vector<string> &cookies) {
	for (auto &header : cookies) {
		string value;
		if (CookieNamed(header, SESSION_COOKIE, value)) {
			return value;
		}
	}
	return string();
}

//! spec 135: the session-state cookie a request carries (empty when none), by name like the session cookie
string StateCookieFromHeaders(const vector<string> &cookies) {
	for (auto &header : cookies) {
		string value;
		if (CookieNamed(header, SESSION_STATE_COOKIE, value)) {
			return value;
		}
	}
	return string();
}

//! The address in gRPC's name of a peer: `ipv4:192.0.2.1:50000`, `ipv6:%5B2001:db8::1%5D:50000`, `unix:...`
string PeerHost(const string &peer) {
	auto scheme = peer.find(':');
	auto port = peer.rfind(':');
	return scheme == string::npos || port <= scheme ? peer : peer.substr(scheme + 1, port - scheme - 1);
}

//! Carries the connection's cookie id for one call and, when it was minted this call, emits it - and
//! (spec 134) the node's label cookie when the request did not carry it already.
class CookieMiddleware : public flight::ServerMiddleware {
public:
	CookieMiddleware(shared_ptr<DatabaseInstance> db_p, string id_p, bool fresh_p, bool emit_p, string node_cookie_p)
	    : db(std::move(db_p)), id(std::move(id_p)), fresh(fresh_p), emit(emit_p),
	      node_cookie(std::move(node_cookie_p)) {
	}
	string name() const override {
		return COOKIE_MIDDLEWARE_KEY;
	}
	void SendingHeaders(flight::AddCallHeaders *outgoing) override {
		if (!outgoing) {
			return;
		}
		if (fresh && emit) {
			outgoing->AddHeader("set-cookie",
			                    string(SESSION_COOKIE) + "=" + id + "; HttpOnly; Path=/; SameSite=Strict");
		}
		if (!node_cookie.empty()) {
			outgoing->AddHeader("set-cookie", node_cookie);
		}
	}
	void CallCompleted(const arrow::Status &) override {
		stranger.Leave();
	}
	//! spec 280: the call's place among those of its address, until its token was judged good or it ends
	StrangerCount::Place stranger;
	shared_ptr<DatabaseInstance> db; // spec 273: the call's instance does not close under it
	string id;
	bool fresh;         // minted this call (client sent none) -> set-cookie, and this call is transient
	bool emit;          // the minted id is handed to the client (not while the node drains, spec 066's addendum)
	string node_cookie; // spec 134: the label's Set-Cookie value, '' when there is none to send
};

class CookieMiddlewareFactory : public flight::ServerMiddlewareFactory {
public:
	CookieMiddlewareFactory(DatabaseInstance &db_p, shared_ptr<PolicyStore> store_p)
	    : db(db_p.shared_from_this()), store(std::move(store_p)) {
	}
	arrow::Status StartCall(const flight::CallInfo &, const flight::ServerCallContext &context,
	                        std::shared_ptr<flight::ServerMiddleware> *middleware) override {
		// spec 273: the first of the middlewares, so before anything of the door reads the instance
		auto instance = db.lock();
		if (!instance) {
			return flight::MakeFlightError(flight::FlightStatusCode::Unavailable, "acl: the database is closed");
		}
		StrangerCount::Place place;
		auto address = PeerHost(context.peer());
		if (!strangers->Take(place, address, MostUnidentifiedPerAddress(*instance))) {
			if (store && strangers->Tells()) {
				store->AuditDoor("flight", "connect_refused", false, "at_capacity", UnidentifiedRefusal(address));
			}
			return flight::MakeFlightError(flight::FlightStatusCode::Unavailable,
			                               "acl: too many calls from this address before a sign-in - try again");
		}
		auto cookies = CookieHeadersOf(context);
		auto incoming = CookieFromHeaders(cookies);
		bool fresh = incoming.empty();
		// spec 066's addendum: a draining node seats a cookie-less call of the node's own rights, and hands out no
		// session cookie - with one, a cookie-keeping client's DoGet would be a connection-long session refused after
		// its GetFlightInfo already ran (a write, a management statement: told "draining", retried elsewhere, done
		// twice)
		bool emit = !store || !store->Draining();
		auto node_cookie = NodeCookie(*instance, cookies);
		auto call = std::make_shared<CookieMiddleware>(std::move(instance), fresh ? MintCookieId() : incoming, fresh,
		                                               emit, std::move(node_cookie));
		call->stranger.TakeOver(place);
		*middleware = std::move(call);
		return arrow::Status::OK();
	}

	//! spec 134: the label is read per call - a change applies to the next response that names it. Never
	//! throws into gRPC: a call without the label cookie still works.
	string NodeCookie(DatabaseInstance &instance, const vector<string> &cookies) {
		try {
			return NodeLabelSetCookie(NodeLabel(instance), cookies);
		} catch (...) { // NOLINT: never into the gRPC handler
			return string();
		}
	}

private:
	weak_ptr<DatabaseInstance> db; // the door's instance: a door nobody stopped outlives it
	shared_ptr<PolicyStore> store; // whether it drains (the session cookie is not handed out then)
	shared_ptr<StrangerCount> strangers = make_shared_ptr<StrangerCount>();
};

//! --- spec 064: auth discovery + the password handshake --------------------------------------------
//! The two things a client without a token needs from the door: WHERE to authenticate (B2) and, for a
//! vanilla Username/Password client, the door running the OAuth password grant for it (B3). The IdP
//! is the gate for B3 - the node carries no flow toggle of its own; an IdP that refuses ROPC refuses
//! this handshake, and that refusal is surfaced as the answer.

//! The Handshake's `authorization` header as a bearer (spec 097: `node-load`), or "". A bare token is
//! read as a bearer, as the door's per-call `TokenFromHeaders` reads it; a Basic header is not one.
string BearerAuthorizationOf(const flight::ServerCallContext &context) {
	for (const auto &header : context.incoming_headers()) {
		if (!StringUtil::CIEquals(string(header.first), AUTH_HEADER)) {
			continue;
		}
		string value(header.second);
		StringUtil::Trim(value);
		if (value.size() > 6 && StringUtil::CIEquals(value.substr(0, 6), "basic ")) {
			return string();
		}
		if (value.size() > 7 && StringUtil::CIEquals(value.substr(0, 7), "bearer ")) {
			return value;
		}
		return value.empty() ? string() : "Bearer " + value;
	}
	return string();
}

//! The door's auth handler: what the Handshake RPC does. A payload-less handshake stays the no-op
//! success of spec 058 (the per-call Bearer header is the real gate, and IsValid refuses nobody);
//! the payload `node-load` answers the load report (spec 079), while `acl_metrics_endpoint` is on;
//! the payload `discover-auth` answers the discovery document - the Handshake is the protocol's own
//! unauthenticated pre-auth exchange, and FlightSqlServerBase seals DoAction against custom actions.
class AclDoorAuthHandler : public flight::ServerAuthHandler {
public:
	explicit AclDoorAuthHandler(shared_ptr<FlightDoorState> state_p) : state(std::move(state_p)) {
	}
	arrow::Status Authenticate(const flight::ServerCallContext &context, flight::ServerAuthSender *outgoing,
	                           flight::ServerAuthReader *incoming) override {
		string payload;
		if (!incoming->Read(&payload).ok()) {
			payload.clear(); // a client that sent nothing is the JDBC/ADBC path: connect, nothing more
		}
		if (payload == "discover-auth") {
			return outgoing->Write(DoorAuthJson(*state->store, "flight"));
		}
		if (payload == "node-load") {
			// spec 079: the load report an orchestrator routes by, behind the same switch as the quack
			// listener's /metrics (`acl_metrics_endpoint`): counts and states, never an identity; spec
			// 097: only to the Handshake's bearer token whose roles hold `observe`
			switch (ObserveAuthorize(state->db, *state->store, BearerAuthorizationOf(context), "flight", "node_load")) {
			case ObserveVerdict::ALLOWED: {
				string report;
				try {
					report = NodeLoadJson(state->db, *state->store);
				} catch (std::exception &) {
					return flight::MakeFlightError(flight::FlightStatusCode::Unavailable,
					                               "acl: the load report is unavailable");
				}
				return outgoing->Write(report);
			}
			case ObserveVerdict::OFF:
				return arrow::Status::NotImplemented("acl: the load report is off (acl_metrics_endpoint)");
			case ObserveVerdict::UNAUTHENTICATED:
				return flight::MakeFlightError(flight::FlightStatusCode::Unauthenticated,
				                               "acl: the load report needs a valid bearer token");
			case ObserveVerdict::FORBIDDEN:
				return flight::MakeFlightError(flight::FlightStatusCode::Unauthorized,
				                               "acl: the load report needs the observe scope");
			case ObserveVerdict::UNAVAILABLE:
			default:
				return flight::MakeFlightError(flight::FlightStatusCode::Unavailable,
				                               "acl: the load report is unavailable");
			}
		}
		return arrow::Status::OK();
	}
	arrow::Status IsValid(const flight::ServerCallContext &, const std::string &, std::string *peer_identity) override {
		peer_identity->clear();
		return arrow::Status::OK();
	}

private:
	shared_ptr<FlightDoorState> state;
};

//! `authorization: Basic <base64 user:password>` on the Handshake, or false. Anywhere else the
//! header is ignored: the exchange runs once per connection, where the drivers send it.
bool BasicFromHeaders(const flight::ServerCallContext &context, string &user, string &password) {
	for (const auto &header : context.incoming_headers()) {
		if (!StringUtil::CIEquals(string(header.first), AUTH_HEADER)) {
			continue;
		}
		string value(header.second);
		constexpr const char *BASIC = "Basic ";
		if (value.size() <= strlen(BASIC) || !StringUtil::CIEquals(value.substr(0, strlen(BASIC)), BASIC)) {
			return false;
		}
		auto encoded = value.substr(strlen(BASIC));
		// spec 089: arrow-go (so ADBC's Go and Python drivers) encodes without the `=` padding
		// (RawStdEncoding), which duckdb's decoder refuses - restore it; a length that is 1 mod 4 is no
		// base64 either way
		if (encoded.size() % 4 == 1) {
			return false;
		}
		encoded.append((4 - encoded.size() % 4) % 4, '=');
		string decoded;
		try {
			string_t blob(encoded.c_str(), NumericCast<uint32_t>(encoded.size()));
			auto size = Blob::FromBase64Size(blob);
			decoded.resize(size);
			Blob::FromBase64(blob, reinterpret_cast<data_ptr_t>(&decoded[0]), size);
		} catch (std::exception &) {
			return false; // not base64 is not an error to act on, it is simply not BasicAuth
		}
		auto colon = decoded.find(':');
		if (colon == string::npos) {
			return false;
		}
		user = decoded.substr(0, colon);
		password = decoded.substr(colon + 1);
		return true;
	}
	return false;
}

//! Carries the bearer the handshake earned back to the client, in the response header the Flight
//! drivers (JDBC, ADBC, pyarrow's authenticate_basic_token) read it from.
class PasswordHandshakeMiddleware : public flight::ServerMiddleware {
public:
	explicit PasswordHandshakeMiddleware(string bearer_p) : bearer(std::move(bearer_p)) {
	}
	void SendingHeaders(flight::AddCallHeaders *outgoing_headers) override {
		outgoing_headers->AddHeader("authorization", "Bearer " + bearer);
	}
	void CallCompleted(const arrow::Status &) override {
	}
	std::string name() const override {
		return "PasswordHandshakeMiddleware";
	}

private:
	string bearer;
};

//! The door's own configuration, said whatever the login is
string NoPasswordClient(const SignInAccount &account) {
	if (!account.issuer.empty() || !account.client.empty()) {
		return "acl: no client here named by x-acl-issuer / x-acl-client runs the password flow (FLOWS (password))";
	}
	return "acl: no client here runs the password flow (FLOWS (password)), so the door cannot run the password grant - "
	       "authenticate with a bearer token instead";
}

string SeveralPasswordClients(const vector<string> &names) {
	return "acl: several clients run the password flow (" + StringUtil::Join(names, ", ") +
	       "), so the door cannot tell whose IdP the password is for - name one with x-acl-issuer / x-acl-client, keep "
	       "FLOWS (password) on one client, or authenticate with a bearer token";
}

//! B3: a BasicAuth Handshake becomes the OAuth password grant, run by the node against the issuer's
//! own token endpoint, as the client_id the admin put on the issuer. The token the IdP answers is
//! verified offline exactly like any Bearer - the node trusts its own verification, never the
//! password - and handed back as the connection's bearer, so every later call takes the normal path.
//! The password crosses this function once and is neither logged nor stored.
class PasswordHandshakeFactory : public flight::ServerMiddlewareFactory {
public:
	PasswordHandshakeFactory(shared_ptr<FlightDoorState> state_p, bool has_tls_p)
	    : state(std::move(state_p)), has_tls(has_tls_p) {
	}
	arrow::Status StartCall(const flight::CallInfo &info, const flight::ServerCallContext &context,
	                        std::shared_ptr<flight::ServerMiddleware> *middleware) override {
		if (info.method != flight::FlightMethod::Handshake) {
			// spec 269: such a call holds a thread until its first message comes. Without a token it is refused as its
			// handler refuses it, and before the wait
			if ((info.method == flight::FlightMethod::DoPut || info.method == flight::FlightMethod::DoExchange) &&
			    TokenFromHeaders(context).empty()) {
				return SessionRefused("principal");
			}
			return arrow::Status::OK();
		}
		string user, password;
		if (!BasicFromHeaders(context, user, password)) {
			return arrow::Status::OK();
		}
		// a draining node refuses before running the grant (spec 066): the handshake exists only to
		// seat a new client, and minting an IdP token for one the node will refuse is waste and noise
		if (state->store->Draining()) {
			state->store->AuditDoor("flight", "handshake", false, "draining",
			                        "acl: node is draining - not accepting new sessions");
			return flight::MakeFlightError(flight::FlightStatusCode::Unavailable,
			                               "acl: node is draining - not accepting new sessions");
		}
		// a cleartext door refuses before anything reads the password: the one thing worse than the
		// node seeing a password is the wire carrying it readable
		if (!has_tls) {
			return flight::MakeFlightError(flight::FlightStatusCode::Unauthenticated,
			                               "acl: the password handshake needs a TLS door "
			                               "(acl_flight_serve with a certificate) - refused over cleartext");
		}
		SignInAccount account;
		auto named = SignInAccountOf(context, account);
		if (!named.ok()) {
			state->store->AuditDoor("flight", "handshake", false, "principal", named.message());
			return flight::MakeFlightError(flight::FlightStatusCode::Unauthenticated, named.message());
		}
		// Every store read below goes to the policy source, and a source fails by throwing a message
		// that can name a DSN or a catalog (spec 040 addendum). This handshake answers a caller who has
		// not authenticated yet - by construction, it is how they try to - so the text stays in the
		// audit and the client gets the same flat refusal a wrong password gets.
		try {
			// spec 095: the ONE client of the node that runs the password flow. A user's password goes to
			// exactly one IdP - never tried at one customer's IdP after another's (a password client per
			// IdP would hand B's users' passwords to A's token endpoint) - so several are refused, and the
			// door says which, unless the client names one (spec 206: x-acl-issuer / x-acl-client). Its
			// client secret, if any, is read from the secrets service for this call only.
			struct Candidate {
				string url;
				PolicyStore::DoorClient client;
			};
			vector<Candidate> candidates;
			if (account.kind != SignInAccount::Kind::NATIVE) {
				for (auto &issuer : state->store->DoorIssuers(true)) {
					if (!account.issuer.empty() && !NamesIssuer(account.issuer, issuer)) {
						continue;
					}
					for (auto &client : issuer.clients) {
						if (!account.client.empty() && !StringUtil::CIEquals(account.client, client.name)) {
							continue;
						}
						if (!client.client_id.empty() &&
						    std::find(client.flows.begin(), client.flows.end(), "password") != client.flows.end()) {
							candidates.push_back({issuer.url, client});
						}
					}
				}
			}
			// spec 192: a native user of that login is the node's to judge - the password never leaves it, a wrong one
			// never goes on to an IdP. An unknown login goes on to the IdP's password client when there is one. Spec
			// 206: a sign-in that names a native user never goes on (an unknown login is a wrong password, in its
			// time); one that names an IdP account is never judged here
			vector<string> names;
			for (auto &candidate : candidates) {
				names.push_back(candidate.client.name);
			}
			PolicyStore::SignInResult native;
			native.outcome = "unknown";
			if (account.kind != SignInAccount::Kind::IDP) {
				native = state->store->NativeSignIn(user, password, "flight", PeerHost(context.peer()),
				                                    account.kind == SignInAccount::Kind::ANY && candidates.size() == 1);
			}
			if (!native.ticket.empty()) {
				*middleware = std::make_shared<PasswordHandshakeMiddleware>(native.ticket);
				state->store->AuditDoor("flight", "handshake", true, string(), string(), string(), &native.principal);
				return arrow::Status::OK();
			}
			if (native.outcome != "unknown") {
				// the sign-in's refusal is audited as a session's; the client hears one sentence for every cause of its
				// own, and that the node could not judge when it could not
				if (native.outcome == "bad_password" && account.kind == SignInAccount::Kind::ANY &&
				    candidates.size() > 1) {
					// said of every login alike: one the node does not know was judged as a wrong password
					return flight::MakeFlightError(flight::FlightStatusCode::Unauthenticated,
					                               SeveralPasswordClients(names));
				}
				if (native.outcome == "throttled" || native.outcome == "at_capacity") {
					return flight::MakeFlightError(flight::FlightStatusCode::Unauthenticated, native.refusal);
				}
				return SessionRefused(native.outcome);
			}
			// what the client hears before the password is judged says nothing of the login; from there on (spec 273)
			// every refusal is the one a native user's wrong password gets, and the audit has the reason
			if (candidates.size() != 1) {
				auto refusal = candidates.empty() ? NoPasswordClient(account) : SeveralPasswordClients(names);
				state->store->AuditDoor("flight", "handshake", false, "principal", refusal);
				return flight::MakeFlightError(flight::FlightStatusCode::Unauthenticated, refusal);
			}
			auto refuse = [&](const char *code, const string &why) {
				state->store->AuditDoor("flight", "handshake", false, code, why);
				return SessionRefused(code);
			};
			// a client that did not say whose the login is must not learn it from an IdP that does not answer
			auto no_answer = account.kind == SignInAccount::Kind::IDP ? "source_error" : "principal";
			auto &candidate = candidates[0];
			auto ep = DiscoverEndpointsCached(*state->store, candidate.url);
			string why;
			if (!ep.Ok()) {
				return refuse(no_answer, "acl: OIDC discovery against " + candidate.url + " failed: " + ep.error);
			}
			if (!state->store->JwksLocationAllowed(ep.token_endpoint, why)) {
				// the password and the client secret go only where the operator lets the node go
				return refuse(no_answer, "acl: the token endpoint of " + candidate.url +
				                             " is not a location this node reads: " + why);
			}
			// spec 273: the IdP sees the node, not who guesses - so the node counts, as it does its own users' failures
			auto &limits = state->store->idp_sign_in_limits;
			auto address = PeerHost(context.peer());
			auto login = SignInLimits::KeyOf(user);
			auto now = FlightDoorState::NowMillis() / 1000;
			switch (limits.Begin(login, address, now)) {
			case SignInLimits::Admission::THROTTLED:
				state->store->AuditDoor("flight", "handshake", false, "principal", SignInLimits::THROTTLED_TEXT);
				return flight::MakeFlightError(flight::FlightStatusCode::Unauthenticated, SignInLimits::THROTTLED_TEXT);
			case SignInLimits::Admission::BUSY:
				return refuse("at_capacity", "acl: too many sign-ins of one login are under way");
			default:
				break;
			}
			SignInLimits::Attempt attempt {limits, login, address, now};
			// spec 130: the grant trusts ca_cert_file beside the system's roots, as the discovery did
			oidc::CaBundleScope trust(state->store->CaBundle());
			auto tokens =
			    oidc::PasswordGrant(ep, candidate.client.client_id, candidate.client.client_secret, user, password);
			if (!tokens.Ok()) {
				// the IdP's own refusal IS the gate: unsupported_grant_type means ROPC is off there. One that did not
				// answer, or failed, judged nothing
				auto judged = !tokens.error_code.empty() || StringUtil::StartsWith(tokens.error, "HTTP 4");
				if (judged) {
					attempt.outcome = SignInLimits::Outcome::FAILED;
				}
				return refuse(judged ? "principal" : no_answer,
				              "acl: the IdP at " + candidate.url + " refused the password grant: " + tokens.error);
			}
			attempt.outcome = SignInLimits::Outcome::MATCHED;
			Principal principal;
			auto code = state->store->JudgeToken(tokens.access_token, principal, why);
			if (code.empty()) {
				*middleware = std::make_shared<PasswordHandshakeMiddleware>(tokens.access_token);
				state->store->AuditDoor("flight", "handshake", true, string(), string(), string(), &principal);
				return arrow::Status::OK();
			}
			if (code == "source_error" || code == "unavailable") {
				return refuse(code.c_str(), why);
			}
			return refuse("principal", "acl: the token the IdP at " + candidate.url +
			                               " answered does not verify against this door's issuers");
		} catch (std::exception &ex) {
			state->store->AuditDoor("flight", "handshake", false, "source_error", ErrorData(ex).RawMessage());
			return SessionRefused("source_error");
		}
	}

private:
	shared_ptr<FlightDoorState> state;
	bool has_tls;
};

class AclFlightSqlServer : public flightsql::FlightSqlServerBase {
public:
	//! spec 200: a client's text as the door runs it - as written, on the session's bound connection - and the call's
	//! context the parse reads there (its trace and lineage: a header, else the session connection's settings)
	struct ClientCall {
		string text;
		acl::BoundCall call;
	};

	explicit AclFlightSqlServer(shared_ptr<FlightDoorState> state_p) : state(std::move(state_p)) {
		// SqlInfo (spec 047): the base class answers GetSqlInfo from this registry - and answers
		// NOT_FOUND from an empty one, which a driver refuses outright while tolerating a server that
		// lacks the RPC entirely. So the registry is filled, with values chosen to be true rather
		// than flattering; a wrong answer here once panicked the Go driver (design/012).
		using Info = flightsql::SqlInfoOptions;
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_NAME, string("duckdb-acl"));
#ifdef EXT_VERSION_ACL
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_VERSION, string(EXT_VERSION_ACL));
#else
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_VERSION, string("dev"));
#endif
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_ARROW_VERSION, string(ARROW_VERSION_STRING));
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_READ_ONLY, false);
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_SQL, true);
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_SUBSTRAIT, false);
		// spec 055: transactions live on the session's held connection - BEGIN/COMMIT/ROLLBACK across
		// RPCs, which is what a driver with autocommit off asks for. Savepoints are a follow-up.
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_TRANSACTION,
		                int32_t(Info::SqlSupportedTransaction::SQL_SUPPORTED_TRANSACTION_TRANSACTION));
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_CANCEL, false);
		// specs 049/051: DoPutCommandStatementIngest below - append, create or replace under the ACL
		RegisterSqlInfo(Info::FLIGHT_SQL_SERVER_BULK_INGESTION, true);
		// spec 115: how a tool builds names and what it may offer. Static facts of the build - no
		// principal and no policy in them. duckdb folds identifiers case-insensitively, quoted or not.
		RegisterSqlInfo(Info::SQL_IDENTIFIER_QUOTE_CHAR, string("\""));
		RegisterSqlInfo(Info::SQL_IDENTIFIER_CASE, int32_t(Info::SQL_CASE_SENSITIVITY_CASE_INSENSITIVE));
		RegisterSqlInfo(Info::SQL_QUOTED_IDENTIFIER_CASE, int32_t(Info::SQL_CASE_SENSITIVITY_CASE_INSENSITIVE));
		RegisterSqlInfo(Info::SQL_CATALOG_TERM, string("catalog"));
		RegisterSqlInfo(Info::SQL_SCHEMA_TERM, string("schema"));
		RegisterSqlInfo(Info::SQL_PROCEDURE_TERM, string("function"));
		RegisterSqlInfo(Info::SQL_CATALOG_AT_START, true);
		RegisterSqlInfo(Info::SQL_SEARCH_STRING_ESCAPE, string("\\"));
		RegisterSqlInfo(Info::SQL_TRANSACTIONS_SUPPORTED, true); // spec 055 - what JDBC's supportsTransactions reads
		RegisterSqlInfo(Info::SQL_KEYWORDS, Keywords());
	}

	//! duckdb's reserved words and the management grammar's own (spec 115: a tool highlights them)
	static std::vector<std::string> Keywords() {
		std::vector<std::string> words;
		for (auto &keyword : Parser::KeywordList()) {
			if (StringUtil::CIEquals(keyword.category, "reserved")) {
				words.push_back(StringUtil::Upper(keyword.name));
			}
		}
		for (auto word : {"ACL", "NATIVE", "VIRTUAL", "ISSUER", "CLIENT", "MAP", "CATALOG", "GRANT", "REVOKE", "DENY",
		                  "ROLE", "CLUSTER", "RESOURCE", "REFERENCE"}) {
			if (std::find(words.begin(), words.end(), word) == words.end()) {
				words.push_back(word);
			}
		}
		std::sort(words.begin(), words.end());
		return words;
	}

	//! A statement's transaction_id, checked against the session's open transaction (spec 055). Empty
	//! is autocommit and always fine; a non-empty id must be the one BeginTransaction handed this
	//! session - a foreign or stale id is refused rather than silently run outside its transaction.
	//! The caller holds `conn->exec`, so the transaction it names cannot be ended underneath the check.
	static arrow::Status ValidateTxnLocked(const FlightDoorState::SessionConn &conn, const string &txn_id) {
		if (!txn_id.empty() && conn.txn_id != txn_id) {
			return arrow::Status::KeyError("acl: unknown transaction - it belongs to no open transaction of "
			                               "this session (begin one, or omit the id for autocommit)");
		}
		return arrow::Status::OK();
	}

	//! spec 135: while the transaction a session lost when it moved is still open (begun here and aborted), the door
	//! answers a client statement itself - duckdb's abort alone turns a COMMIT into a silent rollback, and a node may
	//! run with disable_database_invalidation. ROLLBACK passes; COMMIT rolls back and says nothing was committed;
	//! anything else is refused. Once the transaction ended (autocommit again) the mark goes. Caller holds `exec`.
	static arrow::Status MovedTxnGuardLocked(FlightDoorState::SessionConn &conn, const string &query) {
		if (!conn.moved_txn) {
			return arrow::Status::OK();
		}
		if (conn.con->context->transaction.IsAutoCommit()) {
			conn.moved_txn = false;
			return arrow::Status::OK();
		}
		auto verb = TransactionType::INVALID;
		try {
			Parser parser(ParserOptions::Builtin());
			parser.ParseQuery(query);
			if (parser.statements.size() == 1 && parser.statements[0]->type == StatementType::TRANSACTION_STATEMENT) {
				verb = parser.statements[0]->Cast<TransactionStatement>().info->type;
			}
		} catch (std::exception &) { // NOLINT: what does not parse is no ROLLBACK
		}
		if (verb == TransactionType::ROLLBACK) {
			return arrow::Status::OK();
		}
		if (verb == TransactionType::COMMIT) {
			DoorQuery(*conn.con, "ROLLBACK");
			conn.moved_txn = false;
			return arrow::Status::Invalid("acl: the session moved to another node and lost its open transaction - "
			                              "nothing of it was committed (it is rolled back now)");
		}
		return arrow::Status::Invalid("acl: the session moved to another node and lost its open transaction - ROLLBACK "
		                              "to go on (nothing of it was committed)");
	}

	//! spec 273: the server's description is for a caller of this node, as every other answer
	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoSqlInfo(const flight::ServerCallContext &context, const flightsql::GetSqlInfo &command,
	                     const flight::FlightDescriptor &descriptor) override {
		return UnderSession(context, [&](const string &) {
			return FlightSqlServerBase::GetFlightInfoSqlInfo(context, command, descriptor);
		});
	}
	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetSqlInfo(const flight::ServerCallContext &context, const flightsql::GetSqlInfo &command) override {
		return UnderSession(
		    context, [&](const string &) { return FlightSqlServerBase::DoGetSqlInfo(context, command); }, true);
	}

	//! Begin a transaction on the session's own connection (spec 055): it spans the session's RPCs
	//! because the connection does, and it is rolled back natively if the session ends first. Needs a
	//! connection-long (cookie) session - a per-call one has nowhere to hold it.
	arrow::Result<flightsql::ActionBeginTransactionResult>
	BeginTransaction(const flight::ServerCallContext &context,
	                 const flightsql::ActionBeginTransactionRequest &) override {
		ARROW_RETURN_NOT_OK(RefuseActingSessionRpc(context, "a transaction"));
		return UnderSession(context,
		                    [&](const string &handle) -> arrow::Result<flightsql::ActionBeginTransactionResult> {
			                    if (!ClientSentCookie(context)) {
				                    return arrow::Status::Invalid(
				                        "acl: a transaction needs a connection-long session - echo the door's "
				                        "session cookie (a client has one from its second call on)");
			                    }
			                    auto conn = state->ConnFor(handle);
			                    ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *conn));
			                    if (conn->moved_txn && !conn->con->context->transaction.IsAutoCommit()) {
				                    return arrow::Status::Invalid(
				                        "acl: the transaction this session lost when it moved to another node is still "
				                        "open, aborted - roll it back first (nothing of it was committed)");
			                    }
			                    conn->moved_txn = false;
			                    if (!conn->txn_id.empty()) {
				                    return arrow::Status::Invalid(
				                        "acl: a transaction is already open on this session - commit or roll it "
				                        "back first (savepoints are a follow-up)");
			                    }
			                    auto begun = DoorQuery(*conn->con, "BEGIN TRANSACTION");
			                    if (begun->HasError()) {
				                    return StatusFromDuck("acl", begun->GetError());
			                    }
			                    conn->txn_id = MintId();
			                    flightsql::ActionBeginTransactionResult result;
			                    result.transaction_id = conn->txn_id;
			                    return result;
		                    });
	}

	//! Commit or roll back the session's transaction (spec 055). The id must be the session's own; the
	//! record is cleared whichever way duckdb's own COMMIT/ROLLBACK goes, so a failed commit does not
	//! strand the session in a transaction it can no longer name.
	arrow::Status EndTransaction(const flight::ServerCallContext &context,
	                             const flightsql::ActionEndTransactionRequest &request) override {
		ARROW_RETURN_NOT_OK(RefuseActingSessionRpc(context, "a transaction"));
		auto ended = UnderSession(context, [&](const string &handle) -> arrow::Result<bool> {
			auto conn = state->ConnFor(handle);
			ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *conn));
			if (conn->moved_txn && !conn->con->context->transaction.IsAutoCommit()) {
				// spec 135: the transaction it lost when it moved - its id was the other node's; it ends here, rolled
				// back whichever way, and a commit is told so
				conn->moved_txn = false;
				DoorQuery(*conn->con, "ROLLBACK");
				if (request.action == flightsql::ActionEndTransactionRequest::kCommit) {
					return arrow::Status::Invalid("acl: the session moved to another node and lost its open "
					                              "transaction - nothing of it was committed");
				}
				return true;
			}
			conn->moved_txn = false;
			if (conn->txn_id.empty() || conn->txn_id != request.transaction_id) {
				return arrow::Status::KeyError("acl: unknown transaction");
			}
			const char *verb =
			    request.action == flightsql::ActionEndTransactionRequest::kCommit ? "COMMIT" : "ROLLBACK";
			auto done = DoorQuery(*conn->con, verb);
			conn->txn_id.clear();
			if (done->HasError()) {
				return StatusFromDuck("acl", done->GetError());
			}
			return true;
		});
		return ended.status();
	}

	//! Where a client's SQL arrives. Nothing about the policy is decided here: the statement is
	//! prefixed with the caller's session and handed on, exactly as quack's authorization callback
	//! does. A caller without a live session is refused, and refused is the default.
	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoStatement(const flight::ServerCallContext &context, const flightsql::StatementQuery &command,
	                       const flight::FlightDescriptor &descriptor) override {
		return UnderSession(context, [&](const string &handle) -> arrow::Result<std::unique_ptr<flight::FlightInfo>> {
			ARROW_ASSIGN_OR_RAISE(auto owner, OwnerOf(handle));
			auto conn = state->ConnFor(handle);
			string traceparent;
			ARROW_ASSIGN_OR_RAISE(auto prefixed, Composed(context, handle, *conn, command.query, traceparent));
			if (acl::ClientTextIsDdl(*state->store->grammar, command.query)) {
				return DdlTicketInfo(handle, owner, conn, command.query, prefixed, traceparent, command.transaction_id,
				                     descriptor);
			}
			// Parsed, rewritten and bound ONCE, right here, while the session of this very call is
			// alive - and kept. A refusal surfaces now, with the client still on GetFlightInfo; the
			// schema comes from the same binder that will produce the rows; and DoGet has nothing
			// left to do but execute.
			auto reservation = make_shared_ptr<FlightDoorState::Reservation>();
			reservation->conn = conn;
			reservation->query = command.query; // spec 111
			{
				ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *reservation->conn));
				ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*reservation->conn, command.query));
				ARROW_RETURN_NOT_OK(ValidateTxnLocked(*reservation->conn, command.transaction_id));
				TempScanScope temp_scan(reservation->conn->con->context.get());
				{
					LineagePrepareScope preparing(*reservation->conn->con->context);
					reservation->stmt = PrepareCall(*reservation->conn->con, prefixed);
				}
				ProfileOfPrepare(*reservation);
			}
			if (reservation->stmt->HasError()) {
				return StatusFromDuck("acl", reservation->stmt->GetError());
			}
			DescribeResult(handle, *reservation);
			SeatReservation(handle, prefixed, *reservation, ClientSentCookie(context));
			std::shared_ptr<arrow::Schema> schema;
			ARROW_ASSIGN_OR_RAISE(schema, SchemaOf(*reservation->stmt));
			ARROW_ASSIGN_OR_RAISE(schema, Described(schema, *reservation));
			reservation->owner = owner;
			reservation->single_use = true;
			auto held = reservation;
			auto ticket_id = state->PutReservation(std::move(reservation), state->store->SessionIdleTimeout());
			if (ticket_id.empty()) {
				return arrow::Status::Invalid("acl: too many open tickets - fetch or retry later");
			}
			// spec 111: a count is the statement's whole answer - it runs now, its ticket already held (a
			// full ticket map refuses above, before anything is written); a failure takes the ticket back
			{
				auto locked = LockLive(handle, *held->conn);
				auto ran = locked.status();
				if (ran.ok()) {
					ran = MovedTxnGuardLocked(*held->conn, held->query);
				}
				if (ran.ok()) {
					// again: the transaction it was prepared in may have ended since (spec 273)
					ran = ValidateTxnLocked(*held->conn, command.transaction_id);
				}
				if (ran.ok()) {
					ran = ExecuteCountNow(handle, *held, nullptr);
				}
				if (!ran.ok()) {
					state->CloseReservation(ticket_id, owner);
					return ran;
				}
				if (held->executed) {
					// run now, its schema is its result's (spec 128)
					ARROW_ASSIGN_OR_RAISE(schema, SchemaFor(held->executed->GetTypes(), held->executed->GetNames()));
					ARROW_ASSIGN_OR_RAISE(schema, Described(schema, *held));
				}
			}
			state->store->AuditDoor("flight", "ticket_issued", true, string(), string(), handle);
			ARROW_ASSIGN_OR_RAISE(auto ticket, flightsql::CreateStatementQueryTicket(ticket_id));
			std::vector<flight::FlightEndpoint> endpoints {
			    flight::FlightEndpoint {flight::Ticket {std::move(ticket)}, {}, std::nullopt, {}}};
			ARROW_ASSIGN_OR_RAISE(auto info, flight::FlightInfo::Make(*schema, descriptor, endpoints, -1, -1, false));
			return std::make_unique<flight::FlightInfo>(std::move(info));
		});
	}

	//! spec 153: a client's DDL at GetFlightInfo - run now as text (spec 111 runs every count here), its answer kept on
	//! a single-use ticket for the DoGet. The ticket is held first: a full map refuses before anything runs
	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	DdlTicketInfo(const string &handle, const string &owner, shared_ptr<FlightDoorState::SessionConn> conn,
	              const string &query, const ClientCall &prefixed, const string &traceparent,
	              const string &transaction_id, const flight::FlightDescriptor &descriptor) {
		auto reservation = make_shared_ptr<FlightDoorState::Reservation>();
		reservation->conn = conn;
		reservation->query = query;
		reservation->ddl_text = true;
		reservation->owner = owner;
		reservation->single_use = true;
		auto held = reservation;
		auto ticket_id = state->PutReservation(std::move(reservation), state->store->SessionIdleTimeout());
		if (ticket_id.empty()) {
			return arrow::Status::Invalid("acl: too many open tickets - fetch or retry later");
		}
		auto ran = [&]() -> arrow::Status {
			ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *conn));
			ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*conn, query));
			ARROW_RETURN_NOT_OK(ValidateTxnLocked(*conn, transaction_id));
			ARROW_ASSIGN_OR_RAISE(held->executed, RunDdlText(handle, *conn, prefixed, traceparent));
			return arrow::Status::OK();
		}();
		if (!ran.ok()) {
			state->CloseReservation(ticket_id, owner);
			return ran;
		}
		std::shared_ptr<arrow::Schema> schema;
		ARROW_ASSIGN_OR_RAISE(schema, SchemaFor(held->executed->GetTypes(), held->executed->GetNames()));
		state->store->AuditDoor("flight", "ticket_issued", true, string(), string(), handle);
		ARROW_ASSIGN_OR_RAISE(auto ticket, flightsql::CreateStatementQueryTicket(ticket_id));
		std::vector<flight::FlightEndpoint> endpoints {
		    flight::FlightEndpoint {flight::Ticket {std::move(ticket)}, {}, std::nullopt, {}}};
		ARROW_ASSIGN_OR_RAISE(auto info, flight::FlightInfo::Make(*schema, descriptor, endpoints, -1, -1, false));
		return std::make_unique<flight::FlightInfo>(std::move(info));
	}

	//! Where the rows go out. The statement behind this ticket was prefixed when the ticket was made,
	//! so the ACL has already had its say; what is left is running it and handing over Arrow.
	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetStatement(const flight::ServerCallContext &context, const flightsql::StatementQueryTicket &command) override {
		// The ticket is an id; the statement behind it is already parsed, rewritten and bound under
		// its owner. What DoGet does is verify the caller IS that owner - a stolen ticket earns
		// nothing, spec 047's rule - and execute. No second parse, no second resolution.
		return UnderSession(
		    context,
		    [&](const string &caller) -> arrow::Result<std::unique_ptr<flight::FlightDataStream>> {
			    ARROW_ASSIGN_OR_RAISE(auto owner, OwnerOf(caller));
			    auto reservation = state->TakeReservation(string(command.statement_handle), owner);
			    if (!reservation) {
				    // a ticket of somebody else's reads exactly like none (no oracle) - and is
				    // the one event here worth a denial: a stolen ticket presented (spec 047)
				    state->store->AuditDoor("flight", "ticket_foreign", false, "principal",
				                            "acl: unknown or already fetched ticket", caller);
				    return arrow::Status::KeyError("acl: unknown or already fetched ticket");
			    }
			    ARROW_ASSIGN_OR_RAISE(auto execution, LockCurrent(context, caller, owner, string(), reservation, true));
			    state->store->AuditDoor("flight", "ticket_redeemed", true, string(), string(), caller);
			    ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*reservation->conn, reservation->query));
			    vector<Value> values;
			    return StreamStatement(context, std::move(reservation), values, caller);
		    },
		    true);
	}

	//! Text DML via DoPut - the path JDBC's executeUpdate speaks (spec 048). The statement path's
	//! twin: same session, same composition, same rewriter, same verbatim refusals; the count comes
	//! back as the protocol wants. Multi-statement strings keep duckdb's own refusal at Prepare.
	arrow::Result<int64_t> DoPutCommandStatementUpdate(const flight::ServerCallContext &context,
	                                                   const flightsql::StatementUpdate &command) override {
		return UnderSession(context, [&](const string &handle) -> arrow::Result<int64_t> {
			auto conn = state->ConnFor(handle);
			string traceparent;
			ARROW_ASSIGN_OR_RAISE(auto prefixed, Composed(context, handle, *conn, command.query, traceparent));
			ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *conn));
			ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*conn, command.query));
			ARROW_RETURN_NOT_OK(ValidateTxnLocked(*conn, command.transaction_id));
			// spec 153: a DDL runs as text; a DDL with a catalog record answers 0 (its answer is the record's)
			if (acl::ClientTextIsDdl(*state->store->grammar, command.query)) {
				ARROW_ASSIGN_OR_RAISE(auto answered, RunDdlText(handle, *conn, prefixed, traceparent));
				return CountOf(*answered);
			}
			TempScanScope temp_scan(conn->con->context.get());
			ArmProfile(handle, *conn, nullptr, traceparent); // the Prepare's note serves the Execute
			unique_ptr<PreparedStatement> stmt;
			{
				LineagePrepareScope preparing(*conn->con->context);
				stmt = PrepareCall(*conn->con, prefixed);
			}
			if (stmt->HasError()) {
				acl::ClearProfileNotes();
				return StatusFromDuck("acl", stmt->GetError());
			}
			vector<Value> values;
			auto result = stmt->Execute(values);
			if (result->HasError()) {
				return StatusFromDuck("acl", result->GetError());
			}
			return CountOf(*result);
		});
	}

	//! --- bulk ingestion (spec 049) ---------------------------------------------------------------

	//! The client's Flight stream as a C ArrowArrayStream: get_next pulls the reader directly, so a
	//! load never sits in server RAM whole, and the row cap refuses *while reading*. The state lives
	//! on the DoPut frame, which outlives the one statement that scans it - release is a no-op.
	//! spec 174: Arrow's FlightMessageReader::Next blocks until the client sends, half-closes or the call dies, and
	//! nothing in Flight's API interrupts it. So one thread reads, on request, and the scan waits for its answer
	//! with a clock: a wait that ends without a batch fails the load, which rolls back and lets the session go,
	//! while the read itself goes on until the client acts - its thread joined only after the lock is released.
	struct IngestPump {
		explicit IngestPump(flight::FlightMessageReader *reader_p) : reader(reader_p) {
			thread = std::thread([this]() { Run(); });
		}
		~IngestPump() {
			{
				std::lock_guard<std::mutex> guard(lock);
				stop = true;
			}
			changed.notify_all();
			thread.join();
		}
		void Run() {
			std::unique_lock<std::mutex> guard(lock);
			for (;;) {
				changed.wait(guard, [&]() { return wanted || stop; });
				if (stop) {
					return;
				}
				wanted = false;
				guard.unlock();
				auto next = reader->Next();
				guard.lock();
				chunk = std::move(next);
				ready = true;
				changed.notify_all();
			}
		}
		flight::FlightMessageReader *reader;
		std::mutex lock;
		std::condition_variable changed;
		bool wanted = false;
		bool ready = false;
		bool stop = false;
		arrow::Result<flight::FlightStreamChunk> chunk = arrow::Status::UnknownError("acl: no batch read");
		std::thread thread;
	};

	//! spec 188: a received batch is the buffer pool's (tag EXTENSION) from the read until duckdb lets go of its last
	//! array - the scan keeps it while its rows are written, zero-copy columns included. Its bytes are known only once
	//! it arrived, so nothing waits: the pool evicts for it, and a batch it has no room for is counted all the same
	//! (`forced`)
	struct IngestCounted {
		IngestCounted(const shared_ptr<DatabaseInstance> &instance, shared_ptr<PoolCount> count_p, idx_t bytes_p)
		    : db(instance), count(std::move(count_p)), bytes(bytes_p) {
			if (!PoolReserve(*instance, bytes)) {
				PoolForce(*instance, bytes);
				count->forced++;
			}
			count->held += NumericCast<int64_t>(bytes);
		}
		~IngestCounted() {
			if (auto instance = db.lock()) {
				PoolFree(*instance, bytes);
			}
			count->held -= NumericCast<int64_t>(bytes);
		}
		weak_ptr<DatabaseInstance> db;
		shared_ptr<PoolCount> count;
		idx_t bytes;
	};
	struct IngestStreamState {
		flight::FlightMessageReader *reader = nullptr;
		std::shared_ptr<arrow::Schema> schema;
		int64_t cap = 0;
		int64_t rows = 0;
		std::string error;
		//! spec 070: the call, asked before every batch whether its client is still there
		const flight::ServerCallContext *context = nullptr;
		bool cancelled = false;
		//! spec 173: a load by key numbers the stream's rows (the column `__acl_ingest_row`, after the client's)
		//! so the merge keeps each key's last row; `finished` = the scan read the stream to its end
		bool number_rows = false;
		bool finished = false;
		//! spec 266: a numbered batch is handed on in parts: a client says how many rows a batch has, and rows of
		//! nothing but NULLs cost it nothing, while their numbers are the door's own memory
		std::shared_ptr<arrow::RecordBatch> pending;
		int64_t pending_at = 0;
		shared_ptr<IngestCounted> pending_counted;
		//! spec 174: the stream read on a thread of its own, so a wait for the next batch can end - at
		//! acl_flight_ingest_idle, or when the session is killed. Destroyed after the session's lock goes (the
		//! state is declared before it): a client that stalled keeps its handler, never its session
		unique_ptr<IngestPump> pump;
		PolicyStore *store = nullptr;
		string handle;
		int64_t idle_seconds = 0;
		//! why the wait ended without a batch: the stream sat idle, or the session ended under it
		bool idle = false;
		bool session_ended = false;
		//! spec 188: where a received batch's bytes are counted while duckdb holds it
		weak_ptr<DatabaseInstance> db;
		shared_ptr<PoolCount> pool_count;
	};
	struct IngestPooledArray {
		ArrowArray inner;
		shared_ptr<IngestCounted> counted;
	};
	static void IngestPooledRelease(struct ArrowArray *array) {
		unique_ptr<IngestPooledArray> pooled(static_cast<IngestPooledArray *>(array->private_data));
		if (pooled->inner.release) {
			pooled->inner.release(&pooled->inner);
		}
		array->release = nullptr;
	}
	//! The array's own release is wrapped - the consumer reads the same buffers and children
	static void IngestPool(shared_ptr<IngestCounted> counted, struct ArrowArray *out) {
		if (!counted) {
			return;
		}
		auto pooled = make_uniq<IngestPooledArray>();
		pooled->inner = *out;
		pooled->counted = std::move(counted);
		out->private_data = pooled.release();
		out->release = IngestPooledRelease;
	}
	//! The numbers of a part's rows: duckdb's memory, the pool's
	struct IngestNumbers : public arrow::Buffer {
		explicit IngestNumbers(AllocatedData data_p)
		    : arrow::Buffer(data_p.get(), NumericCast<int64_t>(data_p.GetSize())), data(std::move(data_p)) {
		}
		AllocatedData data;
	};
	static constexpr int64_t INGEST_PART_ROWS = 122880;
	//! The next part of the pending batch, its rows numbered
	static arrow::Result<std::shared_ptr<arrow::RecordBatch>> IngestNumberedPart(IngestStreamState &ingest) {
		auto rows = MinValue<int64_t>(ingest.pending->num_rows() - ingest.pending_at, INGEST_PART_ROWS);
		auto part = ingest.pending->Slice(ingest.pending_at, rows);
		auto instance = ingest.db.lock();
		if (!instance) {
			return arrow::Status::Cancelled("acl: the database is closing");
		}
		std::shared_ptr<arrow::Buffer> buffer;
		try {
			auto data = BufferAllocator::Get(*instance).Allocate(NumericCast<idx_t>(rows) * sizeof(int64_t));
			auto numbers = reinterpret_cast<int64_t *>(data.get());
			auto first = ingest.rows - ingest.pending->num_rows() + ingest.pending_at;
			for (int64_t i = 0; i < rows; i++) {
				numbers[i] = first + i;
			}
			buffer = std::make_shared<IngestNumbers>(std::move(data));
		} catch (std::exception &ex) {
			return arrow::Status::OutOfMemory("acl: ", ErrorData(ex).RawMessage());
		}
		ingest.pending_at += rows;
		return part->AddColumn(part->num_columns(), arrow::field(INGEST_ROW_COLUMN, arrow::int64()),
		                       std::make_shared<arrow::Int64Array>(rows, std::move(buffer)));
	}
	static constexpr const char *INGEST_ROW_COLUMN = "__acl_ingest_row";
	static int IngestGetSchema(struct ArrowArrayStream *stream, struct ArrowSchema *out) {
		auto &ingest = *reinterpret_cast<IngestStreamState *>(stream->private_data);
		auto schema = ingest.schema;
		if (ingest.number_rows) {
			auto added = schema->AddField(schema->num_fields(), arrow::field(INGEST_ROW_COLUMN, arrow::int64()));
			if (!added.ok()) {
				ingest.error = added.status().ToString();
				return EINVAL;
			}
			schema = *added;
		}
		auto status = arrow::ExportSchema(*schema, out);
		if (!status.ok()) {
			ingest.error = status.ToString();
			return EINVAL;
		}
		return 0;
	}
	//! The next batch, from the pump when there is one (spec 174): the wait is asked every 200 ms whether the call
	//! was cancelled, the session ended (operator kill, expiry) or the stream sat idle past its limit
	static arrow::Result<flight::FlightStreamChunk> IngestNextChunk(IngestStreamState &ingest) {
		if (!ingest.pump) {
			return ingest.reader->Next();
		}
		auto &pump = *ingest.pump;
		std::unique_lock<std::mutex> guard(pump.lock);
		pump.ready = false;
		pump.wanted = true;
		pump.changed.notify_all();
		auto since = std::chrono::steady_clock::now();
		while (!pump.ready) {
			pump.changed.wait_for(guard, std::chrono::milliseconds(200));
			if (pump.ready) {
				break;
			}
			if (ingest.context && ingest.context->is_cancelled()) {
				return arrow::Status::Cancelled("acl: the client cancelled the ingest"); // named by the caller
			}
			if (ingest.store && !ingest.store->SessionAlive(ingest.handle)) {
				return IngestSessionEnded(ingest);
			}
			// in seconds: a limit meant as "forever" (INT64_MAX) must not overflow a nanosecond duration
			auto waited = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - since);
			if (ingest.idle_seconds > 0 && waited.count() >= ingest.idle_seconds) {
				ingest.idle = true;
				ingest.error = "acl: the ingest stream sent nothing for " + std::to_string(ingest.idle_seconds) +
				               " s (acl_flight_ingest_idle)";
				return arrow::Status::Cancelled(ingest.error);
			}
		}
		auto chunk = std::move(pump.chunk);
		pump.chunk = arrow::Status::UnknownError("acl: no batch read");
		// a batch is the session's activity (its idle clock) - and a session killed while the client keeps sending
		// ends the load here, at the next batch, as it would a silent one
		if (chunk.ok() && chunk->data && ingest.store && !ingest.store->SessionTouch(ingest.handle)) {
			return IngestSessionEnded(ingest);
		}
		return chunk;
	}
	static arrow::Status IngestSessionEnded(IngestStreamState &ingest) {
		ingest.session_ended = true;
		ingest.error = "acl: the session ended during the ingest";
		return arrow::Status::Cancelled(ingest.error);
	}
	static int IngestGetNext(struct ArrowArrayStream *stream, struct ArrowArray *out) {
		auto &ingest = *reinterpret_cast<IngestStreamState *>(stream->private_data);
		// a client that cancelled the call is heard here, between batches, rather than as whatever
		// the reader says once gRPC tears the call down (spec 070): the scan fails, the INSERT with
		// it, the load rolls back - one batch, one outcome (spec 049)
		if (!ingest.error.empty()) {
			// spec 174: the load is over - every scan thread asks once more, and none may wait again (nor write over
			// the first reason: a cap, a reader's error, the limit, the kill, the client's cancel)
			return EINVAL;
		}
		if (ingest.context && ingest.context->is_cancelled()) {
			ingest.error = "acl: the client cancelled the ingest";
			ingest.cancelled = true;
			return EINVAL;
		}
		if (ingest.pending) {
			return IngestNextPart(ingest, out);
		}
		auto chunk = IngestNextChunk(ingest);
		if (ingest.idle || ingest.session_ended) {
			return EINVAL;
		}
		if (!chunk.ok()) {
			// a client that vanished mid-stream may surface as the reader's error before the call
			// reads as cancelled: the same outcome, named the same way
			if (ingest.context && ingest.context->is_cancelled()) {
				ingest.error = "acl: the client cancelled the ingest";
				ingest.cancelled = true;
				return EINVAL;
			}
			ingest.error = chunk.status().ToString();
			return EINVAL;
		}
		if (!chunk->data) {
			// the stream ended - by the client's half-close (a finished load), or because the call was
			// torn down under it: a client that died mid-load reads as a clean end of stream here, and
			// only the call's own cancelled flag tells the two apart. Committing what arrived before the
			// death would make a partial load - so it is the cancel, and the rollback
			if (ingest.context && ingest.context->is_cancelled()) {
				ingest.error = "acl: the client cancelled the ingest";
				ingest.cancelled = true;
				return EINVAL;
			}
			out->release = nullptr; // end of stream
			ingest.finished = true;
			return 0;
		}
		auto batch = chunk->data;
		if (batch->num_rows() > NumericLimits<int64_t>::Maximum() - ingest.rows) {
			ingest.error = "acl: the ingest has more rows than can be counted";
			return EINVAL;
		}
		ingest.rows += batch->num_rows();
		if (ingest.cap > 0 && ingest.rows > ingest.cap) {
			ingest.error = "acl: the ingest exceeds acl_max_ingest_rows (" + std::to_string(ingest.cap) + ")";
			return EINVAL;
		}
		auto size = arrow::util::TotalBufferSize(*batch);
		auto instance = ingest.db.lock();
		shared_ptr<IngestCounted> counted;
		if (instance && ingest.pool_count && size > 0) {
			counted = make_shared_ptr<IngestCounted>(instance, ingest.pool_count, NumericCast<idx_t>(size));
		}
		auto status = CheckClientBatch(*batch); // spec 266
		if (!status.ok()) {
			ingest.error = status.message();
			return EINVAL;
		}
		if (ingest.number_rows && batch->num_rows() > 0) {
			ingest.pending = std::move(batch);
			ingest.pending_at = 0;
			ingest.pending_counted = std::move(counted);
			return IngestNextPart(ingest, out);
		}
		return IngestExport(ingest, *batch, std::move(counted), out);
	}
	static int IngestExport(IngestStreamState &ingest, const arrow::RecordBatch &batch,
	                        shared_ptr<IngestCounted> counted, struct ArrowArray *out) {
		auto status = arrow::ExportRecordBatch(batch, out);
		if (!status.ok()) {
			ingest.error = status.ToString();
			return EINVAL;
		}
		IngestPool(std::move(counted), out);
		return 0;
	}
	static int IngestNextPart(IngestStreamState &ingest, struct ArrowArray *out) {
		auto part = IngestNumberedPart(ingest);
		if (!part.ok()) {
			ingest.error = part.status().message();
			return EINVAL;
		}
		auto counted = ingest.pending_counted;
		if (ingest.pending_at >= ingest.pending->num_rows()) {
			ingest.pending.reset();
			ingest.pending_counted.reset();
		}
		return IngestExport(ingest, **part, std::move(counted), out);
	}
	static const char *IngestLastError(struct ArrowArrayStream *stream) {
		auto &ingest = *reinterpret_cast<IngestStreamState *>(stream->private_data);
		return ingest.error.empty() ? nullptr : ingest.error.c_str();
	}
	//! spec 174: a load the door ended - the door event, and the status the client reads (never CANCELLED: a driver
	//! takes that for its own cancel): the limit is a timeout, a killed session unavailable
	arrow::Status IngestEndedStatus(const IngestStreamState &ingest, const string &handle) {
		state->store->AuditDoor("flight", ingest.idle ? "ingest_idle" : "ingest_session_ended", false, "unavailable",
		                        ingest.error, handle);
		return flight::MakeFlightError(
		    ingest.idle ? flight::FlightStatusCode::TimedOut : flight::FlightStatusCode::Unavailable, ingest.error);
	}
	static void IngestRelease(struct ArrowArrayStream *stream) {
		stream->release = nullptr; // owned by the DoPut frame
	}
	//! What arrow_scan wants around the DoPut stream (the ParamRowsFrom pattern; duckdb #25726 makes
	//! it process-local bind input on the composed ref): the schema is the stream's own, and produce
	//! moves the C stream into duckdb's wrapper - once per scan, the source spent after it.
	struct IngestScanFactory : public ArrowScanFactory {
		explicit IngestScanFactory(ArrowArrayStream &stream_p) : stream(stream_p) {
		}
		void GetSchema(ArrowSchema &schema) override {
			stream.get_schema(&stream, &schema);
		}
		unique_ptr<ArrowArrayStreamWrapper> ProduceStream(ArrowStreamParameters &) override {
			auto wrapper = make_uniq<ArrowArrayStreamWrapper>();
			wrapper->arrow_array_stream = stream;
			stream.release = nullptr;
			return wrapper;
		}
		ArrowArrayStream &stream;
	};

	//! Flight SQL bulk ingestion (spec 049): the client streams batches at a named table, the server
	//! composes `INSERT INTO <target>(<the stream's own column names>) SELECT ... FROM arrow_scan(...)`
	//! under the ACL INGEST prefix - a prefix only this code composes - and the rewriter enforces it
	//! as any other INSERT: caps, the grant's predicate where the row is written, injections. One
	//! statement, atomic on duckdb's own terms: a refusal anywhere stores nothing.
	arrow::Result<int64_t> DoPutCommandStatementIngest(const flight::ServerCallContext &context,
	                                                   const flightsql::StatementIngest &command,
	                                                   flight::FlightMessageReader *reader) override {
		return UnderSession(context, [&](const string &handle) -> arrow::Result<int64_t> {
			if (command.transaction_id.has_value() && !command.transaction_id->empty()) {
				// ingest runs the load in a transaction it owns (the row-count cross-check must decide
				// before commit, spec 049); joining a client's transaction would hand it the rollback
				return arrow::Status::Invalid(
				    "acl: bulk ingest runs in its own transaction - do not run it inside one");
			}
			if (command.temporary && !state->ActingPoolOf(handle).empty()) {
				// spec 227: said here - an append composed below would answer "no access" to a table nobody named
				state->store->AuditSessionRefused("flight", handle, "act_as", "act_as: a temporary ingest target");
				return arrow::Status::Invalid(ACT_AS_NO_TEMP);
			}
			using NotExist = flightsql::TableDefinitionOptionsTableNotExistOption;
			using Exists = flightsql::TableDefinitionOptionsTableExistsOption;
			auto not_exist = command.table_definition_options.if_not_exist;
			auto if_exists = command.table_definition_options.if_exists;
			bool create_form = false;
			bool replace_form = false;
			// spec 173: the protocol's modes as it defines them, and one backend option of ours - a load by the
			// target's declared key; an `acl.` option this door does not know is refused by name
			enum class ByKey { NONE, MERGE, REMOVE } by_key = ByKey::NONE;
			for (auto &option : command.options) {
				if (!StringUtil::StartsWith(StringUtil::Lower(option.first), "acl.")) {
					continue; // not ours
				}
				if (!StringUtil::CIEquals(option.first, "acl.mode")) {
					return arrow::Status::Invalid("acl: unknown ingest option \"" + option.first +
					                              "\" - the one option of ours is acl.mode (merge | remove)");
				}
				if (by_key != ByKey::NONE) {
					return arrow::Status::Invalid("acl: acl.mode is given twice");
				}
				if (StringUtil::CIEquals(option.second, "merge")) {
					by_key = ByKey::MERGE;
				} else if (StringUtil::CIEquals(option.second, "remove")) {
					by_key = ByKey::REMOVE;
				} else {
					return arrow::Status::Invalid("acl: acl.mode is merge or remove, not \"" + option.second + "\"");
				}
			}
			if (by_key != ByKey::NONE) {
				if (command.temporary) {
					return arrow::Status::Invalid("acl: acl.mode loads by the target's declared key, and a temporary "
					                              "target declares none - stage, then MERGE with SQL");
				}
				if (not_exist != NotExist::kFail || if_exists != Exists::kAppend) {
					return arrow::Status::Invalid("acl: acl.mode writes into a table that exists - ingest with mode "
					                              "append (if_not_exist FAIL, if_exists APPEND)");
				}
			}
			if (command.temporary) {
				// spec 050, completing spec 049 milestone 2: the staging target is a native temp
				// table on the session's own connection - which only exists for a connection-long
				// (cookie) session. The composed CREATE goes through the same rewriter gate as a
				// client's own: the temp capability, the anti-shadow rule, and the arrow_scan
				// exemption only the ACL INGEST prefix carries.
				if (!ClientSentCookie(context)) {
					return arrow::Status::Invalid(
					    "acl: a temporary ingest target lives in the session, and this call carries "
					    "none - a client that echoes the door's session cookie has one from its "
					    "second call on");
				}
				if ((command.catalog.has_value() && !command.catalog->empty() &&
				     !StringUtil::CIEquals(*command.catalog, "temp")) ||
				    (command.schema.has_value() && !command.schema->empty() &&
				     !StringUtil::CIEquals(*command.schema, "main") &&
				     !StringUtil::CIEquals(*command.schema, "temp"))) {
					return arrow::Status::Invalid(
					    "acl: a temporary target has no catalog or schema of its own - name the table alone");
				}
				if (not_exist == NotExist::kCreate && if_exists == Exists::kAppend) {
					return arrow::Status::Invalid("acl: mode create_append is ambiguous for a temporary target - "
					                              "ingest with mode create, replace or append");
				}
				replace_form = if_exists == Exists::kReplace;
				create_form = replace_form || not_exist == NotExist::kCreate;
				// mode append falls through: the INSERT below aims at the session's temp catalog,
				// and a target that was never created is the bind's own honest error
			} else {
				// spec 051: create and replace land in a physical home through the same rewriter
				// gate as a CREATE the principal typed - because the composed statement is one; the
				// create capability prices CREATE, and drop prices the REPLACE. Only the two-faced
				// mode keeps a refusal of its own.
				if (not_exist == NotExist::kCreate && if_exists == Exists::kAppend) {
					return arrow::Status::Invalid(
					    "acl: mode create_append is ambiguous - ingest with mode create, replace or append");
				}
				replace_form = if_exists == Exists::kReplace;
				create_form = replace_form || not_exist == NotExist::kCreate;
				if (!create_form && if_exists == Exists::kFail) {
					return arrow::Status::AlreadyExists("acl: if_exists = FAIL asks to fail when the target exists, "
					                                    "and an append target here always exists");
				}
			}
			ARROW_ASSIGN_OR_RAISE(auto schema, reader->GetSchema());
			if (schema->num_fields() == 0) {
				return arrow::Status::Invalid("acl: the ingest stream declares no columns");
			}
			// the client's own field names, quoted: the rewriter and duckdb check them by name and
			// width, so a stream that does not match the writable set is an error, never a shifted row
			auto quote = [](const string &name) {
				return "\"" + StringUtil::Replace(name, "\"", "\"\"") + "\"";
			};
			string target;
			if (command.catalog.has_value() && !command.catalog->empty()) {
				target += quote(*command.catalog) + ".";
			}
			if (command.schema.has_value() && !command.schema->empty()) {
				target += quote(*command.schema) + ".";
			}
			target += quote(command.table);
			string columns;
			for (int i = 0; i < schema->num_fields(); i++) {
				if (by_key != ByKey::NONE && StringUtil::CIEquals(schema->field(i)->name(), INGEST_ROW_COLUMN)) {
					return arrow::Status::Invalid(string("acl: the ingest stream names \"") + INGEST_ROW_COLUMN +
					                              "\", the door's own column of a load by key");
				}
				columns += (i ? ", " : "") + quote(schema->field(i)->name());
			}
			IngestStreamState ingest;
			ingest.reader = reader;
			ingest.schema = schema;
			ingest.cap = state->store->MaxIngestRows();
			ingest.context = &context; // spec 070: a cancelled call is heard between batches
			ingest.number_rows = by_key == ByKey::MERGE;
			ingest.store = state->store.get();
			ingest.handle = handle;
			ingest.idle_seconds = state->store->FlightIngestIdleSeconds();
			ArrowArrayStream stream;
			stream.get_schema = IngestGetSchema;
			stream.get_next = IngestGetNext;
			stream.get_last_error = IngestLastError;
			stream.release = IngestRelease;
			stream.private_data = &ingest;
			// the stream travels as process-local bind input on the arrow_scan ref (duckdb #25726 -
			// the POINTER parameters went with it), set on this thread for the Prepare below and
			// attached by the rewriter under the INGEST prefix; the statement carries no parameters
			// at all, so the golden rule stands: the rewriter adds none, no user numbering exists
			string sql;
			if (create_form) {
				// one composition for both homes: the session's temp catalog (spec 050) or the
				// granted physical schema the rewriter resolves (spec 051)
				sql = string("CREATE ") + (replace_form ? "OR REPLACE " : "") +
				      (command.temporary ? "TEMP TABLE " + quote(command.table) : "TABLE " + target) +
				      " AS SELECT * FROM arrow_scan()";
			} else if (by_key == ByKey::MERGE) {
				// spec 173: `acl_ingest_key()` is the rewriter's - the target's declared key, expanded under this
				// prefix only; per key the stream's last row (the door numbers them), the key's columns never SET
				string sets;
				string values;
				for (int i = 0; i < schema->num_fields(); i++) {
					auto column = quote(schema->field(i)->name());
					sets += (i ? ", " : "") + column + " = __acl_ingest." + column;
					values += (i ? ", " : "") + string("__acl_ingest.") + column;
				}
				sql = "MERGE INTO " + target + " AS __acl_target USING (SELECT " + columns +
				      " FROM arrow_scan() QUALIFY row_number() OVER (PARTITION BY acl_ingest_key() ORDER BY \"" +
				      INGEST_ROW_COLUMN +
				      "\" DESC) = 1) AS __acl_ingest ON acl_ingest_key() WHEN MATCHED THEN UPDATE SET " + sets +
				      " WHEN NOT MATCHED THEN INSERT (" + columns + ") VALUES (" + values + ")";
			} else if (by_key == ByKey::REMOVE) {
				sql = "DELETE FROM " + target + " AS __acl_target USING (SELECT " + columns +
				      " FROM arrow_scan()) AS __acl_ingest WHERE acl_ingest_key()";
			} else {
				if (command.temporary) {
					// append into the session's own staging table, never anywhere else
					target = "temp.main." + quote(command.table);
				}
				sql = "INSERT INTO " + target + " (" + columns + ") SELECT " + columns + " FROM arrow_scan()";
			}
			auto conn = state->ConnFor(handle);
			ingest.db = conn->con->context->db;
			ingest.pool_count = state->store->ingest_pool;
			// spec 112 §4: an ingest is a write like any other - its run has the call's lineage
			// context (the headers, else the session's SET), checked as spec 109 checks a statement's
			// spec 200: the door's own load - its exemption the door's to set on the bound connection, never a text's
			ClientCall prefixed;
			prefixed.text = sql;
			prefixed.call.ingest = true;
			bool acting = ActingInto(handle, prefixed.call);
			if (!state->store->SessionUse(handle)) {
				return SessionGone();
			}
			ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *conn));
			ARROW_RETURN_NOT_OK(LineageOfCall(context, *conn->con->context, prefixed.call.lineage_parent,
			                                  prefixed.call.lineage_root, prefixed.call.lineage_job, acting));
			ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*conn, string())); // a load is no ROLLBACK
			TempScanScope temp_scan(conn->con->context.get());
			auto &con = *conn->con;
			unique_ptr<PreparedStatement> stmt;
			bool source_attached = false;
			ArmProfile(handle, *conn, nullptr, string()); // no trace rides on an ingest: `all` profiles it
			{
				ArrowIngestScope ingest_scan(make_shared_ptr<IngestScanFactory>(stream));
				LineagePrepareScope preparing(*con.context);
				stmt = PrepareCall(con, prefixed);
				source_attached = ingest_scan.Taken();
			}
			if (stmt->HasError()) {
				acl::ClearProfileNotes();
				return StatusFromDuck("acl", stmt->GetError());
			}
			if (!source_attached) {
				// the rewriter never met the composed arrow_scan: not a shape this code writes
				return arrow::Status::Invalid("acl: the ingest statement lost its source");
			}
			vector<Value> values;
			// the row cross-check has to decide BEFORE the write commits, or a false mismatch reports
			// failure on data that already landed and a retry double-loads (the review's finding). So
			// the load runs in a transaction this call OWNS. A held connection means a client's own
			// SQL `BEGIN` really does span RPCs now (as it always has on quack) - and joining such a
			// transaction would hand the rollback decision to the client, whose COMMIT would keep a
			// partial load. Refusing to load inside a transaction we would not own keeps "one batch,
			// one outcome" structural rather than conditional (the PR review's finding).
			if (con.HasActiveTransaction()) {
				return arrow::Status::Invalid(
				    "acl: ingest inside an open transaction is not supported - commit or roll back first");
			}
			// spec 174: from here the stream is read on a thread of its own - started before the BEGIN, so a thread
			// that cannot start leaves no transaction behind
			ingest.pump = make_uniq<IngestPump>(reader);
			// the note the Prepare left (spec 074 / 107): the BEGIN below is a parse nobody decided, which
			// ends what the connection kept - so it is taken first and given back to the execution
			ProfileNote note;
			bool noted = TakeConnectionProfileNote(*con.context, note);
			auto begun = DoorQuery(con, "BEGIN TRANSACTION");
			if (begun->HasError()) {
				return StatusFromDuck("acl", begun->GetError());
			}
			if (noted) {
				SetConnectionProfileNote(*con.context, std::move(note));
			}
			// `audit_text` is the RAW error, not the status the client gets: the audit keeps only our
			// own refusals whole and reduces a source's error to its class (spec 069)
			auto fail = [&](arrow::Status status, const string &audit_text,
			                const char *reason_code = nullptr) -> arrow::Status {
				DoorQuery(con, "ROLLBACK");
				state->store->AuditIngest(handle, -1, audit_text, reason_code);
				return status;
			};
			auto result = stmt->Execute(values);
			if (ingest.idle || ingest.session_ended) {
				// spec 174: the load waited for a batch that never came, or the session went under it - rolled back,
				// the session free once this frame lets go of its lock; the read ends when the client acts
				return fail(IngestEndedStatus(ingest, handle), ingest.error, "unavailable");
			}
			if (ingest.cancelled) {
				// the client stopped sending (spec 070): the scan refused the next batch and the INSERT
				// failed with it - the load rolls back, the door says which side stopped, and the ingest
				// event is `unavailable` (the client was not there to finish it), not a write policy
				state->store->AuditDoor("flight", "ingest_cancelled", false, "unavailable", ingest.error, handle);
				return fail(arrow::Status::Cancelled(ingest.error), ingest.error, "unavailable");
			}
			if (result->HasError()) {
				return fail(StatusFromDuck("acl", result->GetError()), result->GetError());
			}
			int64_t total = 0;
			auto chunk = result->Fetch();
			if (chunk && chunk->size() > 0 && chunk->ColumnCount() == 1) {
				auto count = chunk->GetValue(0, 0);
				if (!count.IsNull() && count.type().id() == LogicalTypeId::BIGINT) {
					total = count.GetValue<int64_t>();
				}
			}
			if (by_key != ByKey::NONE) {
				// spec 173: a load by key writes a row per key it finds, so its count is no check of the stream -
				// that the stream was read to its end is: a join that needed no more of it leaves the rest, read here
				while (!ingest.finished && ingest.error.empty()) {
					ArrowArray rest;
					if (IngestGetNext(&stream, &rest) != 0 || !rest.release) {
						break;
					}
					rest.release(&rest);
				}
				if (ingest.idle || ingest.session_ended) {
					return fail(IngestEndedStatus(ingest, handle), ingest.error, "unavailable");
				}
				if (ingest.cancelled) {
					state->store->AuditDoor("flight", "ingest_cancelled", false, "unavailable", ingest.error, handle);
					return fail(arrow::Status::Cancelled(ingest.error), ingest.error, "unavailable");
				}
			}
			if (!ingest.error.empty()) {
				return fail(arrow::Status::Invalid(ingest.error), ingest.error);
			}
			// the GizmoSQL lesson: a partial load must be an error, never a silent success - and now it
			// is caught before commit, so nothing of a mismatched load is stored
			if (by_key == ByKey::NONE && total != ingest.rows) {
				auto mismatch = "acl: the target took " + std::to_string(total) + " rows of the " +
				                std::to_string(ingest.rows) + " the stream delivered";
				return fail(arrow::Status::Invalid(mismatch), mismatch);
			}
			// spec 174: a session killed after the stream's last batch (or during the statement's own work after it)
			// must not have the load committed under it - the last look before the write stands
			if (!state->store->SessionAlive(handle)) {
				ingest.session_ended = true;
				ingest.error = "acl: the session ended during the ingest";
				return fail(IngestEndedStatus(ingest, handle), ingest.error, "unavailable");
			}
			auto committed = DoorQuery(con, "COMMIT");
			if (committed->HasError()) {
				state->store->AuditIngest(handle, -1, committed->GetError());
				return StatusFromDuck("acl", committed->GetError());
			}
			state->store->AuditIngest(handle, total, string()); // rows written - a number, never data
			return total;
		});
	}

	//! --- prepared statements (spec 047; how long one runs as it was decided: spec 238) ------------
	//!
	//! The ticket rule, applied to a handle: the record holds the client's own SQL, every call
	//! re-verifies the token, and execution composes under whoever calls - a stolen handle earns its
	//! holder exactly what their own token earns them. The client's parameters are the only
	//! parameters in the composed statement (the rewriter adds none - the golden rule), so the bound
	//! values map onto it one to one.

	arrow::Result<flightsql::ActionCreatePreparedStatementResult>
	CreatePreparedStatement(const flight::ServerCallContext &context,
	                        const flightsql::ActionCreatePreparedStatementRequest &request) override {
		return UnderSession(
		    context, [&](const string &handle) -> arrow::Result<flightsql::ActionCreatePreparedStatementResult> {
			    ARROW_ASSIGN_OR_RAISE(auto owner, OwnerOf(handle));
			    auto conn = state->ConnFor(handle);
			    string traceparent;
			    ARROW_ASSIGN_OR_RAISE(auto prefixed, Composed(context, handle, *conn, request.query, traceparent));
			    auto reservation = make_shared_ptr<FlightDoorState::Reservation>();
			    reservation->conn = conn;
			    reservation->query = request.query; // spec 111
			    if (acl::ClientTextIsDdl(*state->store->grammar, request.query)) {
				    // spec 153: a DDL keeps its text - decided at each execution, announced as an update (an
				    // empty dataset schema, no parameters)
				    {
					    ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *reservation->conn));
					    ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*reservation->conn, request.query));
					    ARROW_RETURN_NOT_OK(ValidateTxnLocked(*reservation->conn, request.transaction_id));
				    }
				    reservation->ddl_text = true;
				    reservation->owner = owner;
				    reservation->conn.reset(); // each execution runs on its caller's connection: none is pinned
				    flightsql::ActionCreatePreparedStatementResult result;
				    result.dataset_schema = arrow::schema(arrow::FieldVector {});
				    result.parameter_schema = arrow::schema(arrow::FieldVector {});
				    auto id = state->PutReservation(std::move(reservation), state->store->SessionIdleTimeout());
				    if (id.empty()) {
					    return arrow::Status::Invalid("acl: too many open prepared statements - close some");
				    }
				    result.prepared_statement_handle = std::move(id);
				    return result;
			    }
			    {
				    ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *reservation->conn));
				    ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*reservation->conn, request.query));
				    ARROW_RETURN_NOT_OK(ValidateTxnLocked(*reservation->conn, request.transaction_id));
				    TempScanScope temp_scan(reservation->conn->con->context.get());
				    LineagePrepareScope preparing(*reservation->conn->con->context);
				    reservation->stmt = PrepareCall(*reservation->conn->con, prefixed);
				    ProfileOfPrepare(*reservation);
			    }
			    if (reservation->stmt->HasError()) {
				    return StatusFromDuck("acl", reservation->stmt->GetError());
			    }
			    DescribeResult(handle, *reservation);
			    SeatReservation(handle, prefixed, *reservation, ClientSentCookie(context));
			    flightsql::ActionCreatePreparedStatementResult result;
			    {
				    ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *reservation->conn));
				    ARROW_RETURN_NOT_OK(SchemasFromStatement(*reservation->conn->con->context, *reservation->stmt,
				                                             nullptr, result.dataset_schema, result.parameter_schema));
			    }
			    ARROW_ASSIGN_OR_RAISE(result.dataset_schema, Described(result.dataset_schema, *reservation));
			    auto kind = KindOfClientStatement(request.query);
			    if (kind != ClientStatementKind::MANAGEMENT && AnswersOnlyCount(*reservation, kind)) {
				    // spec 111: a statement that answers only a count is announced as an update - JDBC reads
				    // an empty dataset schema as one and executes it through DoPut, in one call (the field
				    // Flight SQL added for this, is_update, is set once the Arrow pin carries it). A management
				    // statement answers its (ok, message) row (spec 179): announced with its schema, it still runs at
				    // GetFlightInfo and the DoGet reads the kept answer - JDBC took it as an update and lost the
				    // answer (found by acl-clients 010)
				    result.dataset_schema = arrow::schema(arrow::FieldVector {});
			    }
			    reservation->owner = owner;
			    auto id = state->PutReservation(std::move(reservation), state->store->SessionIdleTimeout());
			    if (id.empty()) {
				    return arrow::Status::Invalid("acl: too many open prepared statements - close some");
			    }
			    result.prepared_statement_handle = std::move(id);
			    return result;
		    });
	}

	arrow::Status ClosePreparedStatement(const flight::ServerCallContext &context,
	                                     const flightsql::ActionClosePreparedStatementRequest &request) override {
		auto closed = UnderSession(
		    context,
		    [&](const string &handle) -> arrow::Result<bool> {
			    ARROW_ASSIGN_OR_RAISE(auto owner, OwnerOf(handle));
			    state->CloseReservation(request.prepared_statement_handle, owner);
			    return true;
		    },
		    true);
		return closed.status();
	}

	arrow::Status DoPutPreparedStatementQuery(const flight::ServerCallContext &context,
	                                          const flightsql::PreparedStatementQuery &command,
	                                          flight::FlightMessageReader *reader,
	                                          flight::FlightMetadataWriter *writer) override {
		auto bound = UnderSession(
		    context,
		    [&](const string &handle) -> arrow::Result<bool> {
			    ARROW_ASSIGN_OR_RAISE(auto owner, OwnerOf(handle));
			    auto reservation = state->FindReservation(command.prepared_statement_handle, owner);
			    if (!reservation) {
				    return arrow::Status::KeyError("acl: unknown prepared statement");
			    }
			    ARROW_ASSIGN_OR_RAISE(auto bound_rows, ParamRowsFrom(*state->ConnFor(handle)->con->context, *reader,
			                                                         FlightDoorState::MAX_PARAM_ROWS));
			    if (reservation->ddl_text) {
				    // spec 153: nothing to bind, and a DDL's reservation is never written
				    ARROW_RETURN_NOT_OK(RefuseDdlParameters(bound_rows->rows));
				    return true;
			    }
			    ARROW_ASSIGN_OR_RAISE(
			        auto execution,
			        LockCurrent(context, handle, owner, command.prepared_statement_handle, reservation, false));
			    reservation->parameters = std::move(bound_rows);
			    reservation->executed.reset(); // spec 111: a count kept for the old parameters is not this one's
			    return true;
		    },
		    true);
		return bound.status();
	}

	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoPreparedStatement(const flight::ServerCallContext &context,
	                               const flightsql::PreparedStatementQuery &command,
	                               const flight::FlightDescriptor &descriptor) override {
		return UnderSession(
		    context,
		    [&](const string &handle) -> arrow::Result<std::unique_ptr<flight::FlightInfo>> {
			    ARROW_ASSIGN_OR_RAISE(auto owner, OwnerOf(handle));
			    auto reservation = state->FindReservation(command.prepared_statement_handle, owner);
			    if (!reservation) {
				    return arrow::Status::KeyError("acl: unknown prepared statement");
			    }
			    if (reservation->ddl_text) {
				    // spec 153: the DDL runs now, decided now, on the calling session, and answers through a
				    // single-use ticket of its own: the handle's reservation holds the text alone and is never written
				    auto conn = state->ConnFor(handle);
				    string traceparent;
				    ARROW_ASSIGN_OR_RAISE(auto prefixed,
				                          Composed(context, handle, *conn, reservation->query, traceparent));
				    return DdlTicketInfo(handle, owner, conn, reservation->query, prefixed, traceparent, string(),
				                         descriptor);
			    }
			    std::shared_ptr<arrow::Schema> dataset_schema;
			    std::shared_ptr<arrow::Schema> parameter_schema;
			    {
				    ARROW_ASSIGN_OR_RAISE(
				        auto execution,
				        LockCurrent(context, handle, owner, command.prepared_statement_handle, reservation, false));
				    ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*reservation->conn, reservation->query));
				    auto acting = ActingRun(handle, *reservation->conn);
				    auto bound = reservation->ParameterRows() == 0 ? nullptr : &reservation->parameters->rows.front();
				    ARROW_RETURN_NOT_OK(SchemasFromStatement(*reservation->conn->con->context, *reservation->stmt,
				                                             bound, dataset_schema, parameter_schema));
				    // spec 111: GetFlightInfo IS the execution of a count; the next DoGet answers it (not before
				    // the declared parameters are bound: then it answers the schema, as before, and DoGet runs)
				    if (reservation->ParameterRows() <= 1 && (bound || reservation->stmt->GetParameterCount() == 0)) {
					    ARROW_RETURN_NOT_OK(ExecuteCountNow(handle, *reservation, bound));
					    if (reservation->executed) {
						    // its schema is its result's: before it ran, duckdb may have known a placeholder only (a
						    // statement that expands into several, spec 128; a write not settled until it is bound)
						    ARROW_ASSIGN_OR_RAISE(dataset_schema, SchemaFor(reservation->executed->GetTypes(),
						                                                    reservation->executed->GetNames()));
					    }
				    }
			    }
			    ARROW_ASSIGN_OR_RAISE(dataset_schema, Described(dataset_schema, *reservation));
			    // the ticket is the protocol's own command, which carries the handle - nothing is
			    // remembered between the two calls that is not already in the reservation
			    std::vector<flight::FlightEndpoint> endpoints {
			        flight::FlightEndpoint {flight::Ticket {descriptor.cmd}, {}, std::nullopt, {}}};
			    ARROW_ASSIGN_OR_RAISE(auto info,
			                          flight::FlightInfo::Make(*dataset_schema, descriptor, endpoints, -1, -1, false));
			    return std::make_unique<flight::FlightInfo>(std::move(info));
		    },
		    true);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetPreparedStatement(const flight::ServerCallContext &context,
	                       const flightsql::PreparedStatementQuery &command) override {
		return UnderSession(
		    context,
		    [&](const string &caller) -> arrow::Result<std::unique_ptr<flight::FlightDataStream>> {
			    ARROW_ASSIGN_OR_RAISE(auto owner, OwnerOf(caller));
			    auto reservation = state->FindReservation(command.prepared_statement_handle, owner);
			    if (!reservation) {
				    return arrow::Status::KeyError("acl: unknown prepared statement");
			    }
			    if (reservation->ddl_text) {
				    // spec 153: a DoGet on the handle itself runs the DDL now, on the calling session, through a
				    // single-use reservation of its own - the handle's is never written. A client redeems the ticket
				    // its GetFlightInfo answered (that run's result); one that DoGets the handle after it runs it again
				    auto once = make_shared_ptr<FlightDoorState::Reservation>();
				    once->conn = state->ConnFor(caller);
				    once->query = reservation->query;
				    once->ddl_text = true;
				    once->owner = owner;
				    once->single_use = true;
				    string traceparent;
				    ARROW_ASSIGN_OR_RAISE(auto prefixed,
				                          Composed(context, caller, *once->conn, once->query, traceparent));
				    ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(caller, *once->conn));
				    ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*once->conn, once->query));
				    ARROW_ASSIGN_OR_RAISE(once->executed, RunDdlText(caller, *once->conn, prefixed, traceparent));
				    vector<Value> values;
				    return StreamStatement(context, std::move(once), values, caller);
			    }
			    ARROW_ASSIGN_OR_RAISE(
			        auto execution,
			        LockCurrent(context, caller, owner, command.prepared_statement_handle, reservation, true));
			    ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*reservation->conn, reservation->query));
			    if (reservation->ParameterRows() > 1) {
				    // answering from the first row alone is a silently wrong result; batches are
				    // the update path's business
				    return arrow::Status::Invalid("acl: a query executes one parameter row - " +
				                                  std::to_string(reservation->ParameterRows()) + " are bound");
			    }
			    vector<Value> values;
			    if (reservation->ParameterRows() > 0) {
				    values = reservation->parameters->rows.front();
			    }
			    return StreamStatement(context, std::move(reservation), values, caller);
		    },
		    true);
	}

	arrow::Result<int64_t> DoPutPreparedStatementUpdate(const flight::ServerCallContext &context,
	                                                    const flightsql::PreparedStatementUpdate &command,
	                                                    flight::FlightMessageReader *reader) override {
		return UnderSession(
		    context,
		    [&](const string &caller) -> arrow::Result<int64_t> {
			    ARROW_ASSIGN_OR_RAISE(auto owner, OwnerOf(caller));
			    auto reservation = state->FindReservation(command.prepared_statement_handle, owner);
			    if (!reservation) {
				    return arrow::Status::KeyError("acl: unknown prepared statement");
			    }
			    ARROW_ASSIGN_OR_RAISE(auto bound_rows, ParamRowsFrom(*state->ConnFor(caller)->con->context, *reader,
			                                                         FlightDoorState::MAX_PARAM_ROWS));
			    auto &rows = bound_rows->rows;
			    if (reservation->ddl_text) {
				    // spec 153: the DDL runs once, decided now, on the calling session - no parameter row to run it per
				    ARROW_RETURN_NOT_OK(RefuseDdlParameters(rows));
				    auto conn = state->ConnFor(caller);
				    ARROW_ASSIGN_OR_RAISE(auto answered, RunPreparedDdl(context, caller, *conn, reservation->query));
				    return CountOf(*answered);
			    }
			    ARROW_ASSIGN_OR_RAISE(
			        auto execution,
			        LockCurrent(context, caller, owner, command.prepared_statement_handle, reservation, false));
			    ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*reservation->conn, reservation->query));
			    reservation->executed
			        .reset(); // spec 111: this call executes; a count an earlier GetFlightInfo kept goes
			    // executemany semantics, DBAPI's: once per parameter row. Zero rows with declared
			    // parameters is zero executions - not one; only a parameterless statement runs once.
			    if (rows.empty()) {
				    if (reservation->stmt->GetParameterCount() > 0) {
					    return int64_t(0);
				    }
				    rows.push_back({});
			    }
			    // One batch, one outcome (the review's lesson): a mid-batch refusal rolls the whole
			    // batch back, so a retry cannot duplicate rows. When the client already holds an explicit
			    // transaction (spec 055), the batch joins it rather than nesting a second BEGIN - the
			    // client owns the commit then, and a mid-batch failure surfaces without us rolling back
			    // work that is now the client's to keep or discard.
			    auto &con = *reservation->conn->con;
			    bool owns_txn = !con.HasActiveTransaction();
			    if (owns_txn) {
				    auto begun = DoorQuery(con, "BEGIN TRANSACTION");
				    if (begun->HasError()) {
					    return StatusFromDuck("acl", begun->GetError());
				    }
			    }
			    auto acting = ActingRun(caller, *reservation->conn);
			    ArmProfile(caller, *reservation->conn, reservation.get(), string()); // one note, every row's execution
			    // spec 112 §2: the rows are one run - ended before the transaction is, so a commit hands
			    // it on and a rollback aborts it
			    auto &context = *con.context;
			    LineageBatchScope batch(context); // ends on every way out - an exception too
			    int64_t total = 0;
			    for (auto &row : rows) {
				    auto result = reservation->stmt->Execute(row);
				    if (result->HasError()) {
					    batch.End();
					    if (owns_txn) {
						    DoorQuery(con, "ROLLBACK");
					    }
					    return StatusFromDuck("acl", result->GetError());
				    }
				    total += CountOf(*result); // only a DML's count column is a count
			    }
			    batch.End();
			    if (owns_txn) {
				    auto committed = DoorQuery(con, "COMMIT");
				    if (committed->HasError()) {
					    return StatusFromDuck("acl", committed->GetError());
				    }
			    }
			    return total;
		    },
		    true);
	}

	//! spec 238: what bounds a reservation's life, noted once it is prepared
	static void SeatReservation(const string &handle, const ClientCall &call, FlightDoorState::Reservation &reservation,
	                            bool durable) {
		reservation.session = durable ? handle : string();
		reservation.prepared_at = FlightDoorState::NowMillis();
		reservation.native = call.call.native;
		reservation.types = reservation.stmt->GetTypes();
		reservation.names = reservation.stmt->GetNames();
		reservation.counts =
		    reservation.stmt->GetStatementProperties().return_type == StatementReturnType::CHANGED_ROWS;
	}

	//! spec 238: the same result. Before its parameters are bound duckdb may answer one UNKNOWN column for the whole of
	//! it: nothing was promised then; and a count stays a count when a filter's write check made it such
	static bool SameResult(const FlightDoorState::Reservation &held, const FlightDoorState::Reservation &fresh) {
		auto settled = [](const FlightDoorState::Reservation &reservation) {
			return std::none_of(reservation.types.begin(), reservation.types.end(),
			                    [](const LogicalType &type) { return type.id() == LogicalTypeId::UNKNOWN; });
		};
		if (!settled(held)) {
			return true;
		}
		if (!settled(fresh) && held.counts) {
			return true;
		}
		return held.types == fresh.types && held.names == fresh.names;
	}

	//! spec 238: the reservation as it may run now. A prepared statement runs as it was decided, whatever the policy
	//! became - as long as the session it was prepared on lives and it is younger than acl_flight_prepared_lifetime.
	//! Past either its text is prepared again, under the policy of now, and keeps the bound parameters; a refusal is
	//! this call's answer, and the next call tries again. `answers`: the call hands out what already ran (spec 111),
	//! which nothing decides again. `id`: the handle to keep the new one under ("" - a ticket, taken already). Null:
	//! the handle's record changed meanwhile
	arrow::Result<shared_ptr<FlightDoorState::Reservation>>
	CurrentReservation(const flight::ServerCallContext &context, const string &caller, const string &id,
	                   shared_ptr<FlightDoorState::Reservation> held, bool answers) {
		if (held->ddl_text) {
			return held;
		}
		bool durable = ClientSentCookie(context);
		bool alive = held->conn && !held->session.empty() && state->store->SessionAlive(held->session);
		// a handle made by a client's first call - a per-call session, before it had the cookie - becomes its
		// session's at first use: else it would outlive every session of the client
		bool ended = !held->conn || (held->session.empty() ? durable && !held->single_use : !alive);
		auto lifetime = state->store->FlightPreparedLifetimeSeconds();
		bool old = lifetime > 0 && (FlightDoorState::NowMillis() - held->prepared_at) / 1000 >= lifetime;
		if (!ended && !old) {
			return held;
		}
		auto fresh = make_shared_ptr<FlightDoorState::Reservation>();
		if (held->conn) {
			auto execution = state->LockForStatement(*held->conn);
			if (answers && held->executed) {
				return held;
			}
			fresh->parameters = held->parameters;
		} else {
			fresh->parameters = held->parameters; // a stripped record is never written
		}
		auto session = alive ? held->session : caller;
		fresh->conn = alive ? held->conn : state->ConnFor(caller);
		fresh->query = held->query;
		fresh->owner = held->owner;
		fresh->single_use = held->single_use;
		string traceparent;
		ARROW_ASSIGN_OR_RAISE(auto prefixed, Composed(context, session, *fresh->conn, fresh->query, traceparent));
		prefixed.call.native = held->native;
		{
			ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(session, *fresh->conn));
			ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(*fresh->conn, fresh->query));
			TempScanScope temp_scan(fresh->conn->con->context.get());
			LineagePrepareScope preparing(*fresh->conn->con->context);
			fresh->stmt = PrepareCall(*fresh->conn->con, prefixed);
			ProfileOfPrepare(*fresh);
		}
		if (fresh->stmt->HasError()) {
			return StatusFromDuck("acl", fresh->stmt->GetError());
		}
		DescribeResult(session, *fresh);
		SeatReservation(session, prefixed, *fresh, alive || durable);
		if (!SameResult(*held, *fresh)) {
			return arrow::Status::Invalid(
			    "acl: the statement's result changed since it was prepared - prepare it again");
		}
		if (!id.empty() && !state->ReplaceReservation(id, held, fresh)) {
			return shared_ptr<FlightDoorState::Reservation>();
		}
		return fresh;
	}

	//! spec 238: the reservation as it may run now, and its connection's lock. The record under the handle and the one
	//! that runs are the same: what a call ran on a record nobody finds again would run once more at its DoGet
	arrow::Result<std::unique_lock<std::mutex>> LockCurrent(const flight::ServerCallContext &context,
	                                                        const string &caller, const string &owner, const string &id,
	                                                        shared_ptr<FlightDoorState::Reservation> &reservation,
	                                                        bool answers) {
		for (idx_t look = 0; look < 5; look++) {
			if (look > 0 && !id.empty()) {
				reservation = state->FindReservation(id, owner);
				if (!reservation) {
					return arrow::Status::KeyError("acl: unknown prepared statement");
				}
			}
			ARROW_ASSIGN_OR_RAISE(auto current, CurrentReservation(context, caller, id, reservation, answers));
			if (!current) {
				continue;
			}
			reservation = std::move(current);
			auto execution = state->LockForStatement(*reservation->conn);
			if (answers && reservation->executed) {
				return execution; // it ran: its answer is what is left
			}
			auto &session = reservation->session.empty() ? caller : reservation->session;
			if (!reservation->conn->retired && state->store->SessionAlive(session)) {
				return execution;
			}
		}
		return arrow::Status::Invalid("acl: the session ended while the statement waited - run it again");
	}

	//! spec 273: the lock a statement of `session` runs under - and the session is still one: it may have been ended
	//! while the statement waited for the connection
	arrow::Result<std::unique_lock<std::mutex>> LockLive(const string &session, FlightDoorState::SessionConn &conn) {
		auto execution = state->LockForStatement(conn);
		if (conn.retired || !state->store->SessionAlive(session)) {
			return SessionGone();
		}
		return execution;
	}

	//! The caller's fingerprint, from the live session this call already opened.
	arrow::Result<string> OwnerOf(const string &session_handle) {
		Principal principal;
		string reason;
		if (!state->store->SessionPrincipal(session_handle, principal, reason)) {
			return SessionGone();
		}
		// spec 120.3: the session's view-as mode rides on the owner - see FlightDoorState::Owns
		PolicyStore::SessionRef ref;
		auto mode = state->store->SessionRefOf(session_handle, ref) ? state->store->SessionViewAsOf(ref.id) : string();
		if (!mode.empty()) {
			// judged again on every redemption: a statement prepared in the mode is not run once the right is lost
			auto lost = state->store->ViewAsRefusal(state->store->AdminRightsOf(principal), mode);
			if (!lost.empty()) {
				return arrow::Status::Invalid("acl: the view-as mode can no longer be kept (" + lost +
				                              ") - connect again");
			}
		}
		if (!principal.actor.Empty()) {
			// spec 223: the user (with its issuer) on this pool, acting - not the user's own session, not another pool,
			// not the pool without the header; the same across the records of one user. Before the mode, which Owns
			// takes for the last part
			return PrincipalIdentity(principal) +
			       "\x1c"
			       "act_as"
			       "\x1c" +
			       principal.actor.session + "\x1c" + mode;
		}
		return PrincipalIdentity(principal) + "\x1c" + mode;
	}

	//! spec 223: a call on a pool's record of a user - its statements are decided as the user's (`acting`), keyed by
	//! the user for the decided-text gate. A record whose session ended still sets `acting`: the decision then refuses
	//! it, never runs it as the pool. Answers whether the handle is a record
	bool ActingInto(const string &handle, acl::BoundCall &call) {
		if (state->ActingPoolOf(handle).empty()) {
			return false;
		}
		call.acting = handle;
		PolicyStore::SessionRef ref;
		call.acting_key =
		    state->store->SessionRefOf(handle, ref) ? ref.principal.issuer + "\x1f" + ref.principal.subject : handle;
		return true;
	}

	//! spec 223: the record of the user a pool's call acts for - found or opened by the store, then run on the pool's
	//! connection. Refusals: PERMISSION_DENIED with the store's words (never a role of the user's), UNAVAILABLE
	//! "draining" (a front seats the pool elsewhere)
	arrow::Result<string> ActingFor(const flight::ServerCallContext &context, const string &pool, const string &token) {
		if (state->store->SessionInViewAs(pool)) {
			state->store->AuditSessionRefused("flight", pool, "act_as", "act_as: the pool's session views as a role");
			return flight::MakeFlightError(flight::FlightStatusCode::Unauthorized,
			                               "acl: act_as - a pool's session in view-as mode acts for nobody");
		}
		string why;
		auto record = state->store->SessionActing(pool, token, acl::JwtClient(TokenFromHeaders(context)), why);
		if (record.empty()) {
			if (why.find("draining") != string::npos) {
				return flight::MakeFlightError(flight::FlightStatusCode::Unavailable,
				                               "acl: node is draining - not accepting new sessions");
			}
			if (why.find("no longer usable") != string::npos) {
				return arrow::Status::Invalid(why);
			}
			return flight::MakeFlightError(flight::FlightStatusCode::Unauthorized,
			                               why.empty() ? string("acl: act_as - refused") : "acl: " + why);
		}
		state->RegisterActing(record, pool);
		return record;
	}

	//! spec 223: a session RPC (a transaction, a session option, the session's close) is the pool session's - a call
	//! that acts for a user is refused it
	static arrow::Status RefuseActingSessionRpc(const flight::ServerCallContext &context, const char *what) {
		string token;
		auto read = ActAsOfCall(context, token);
		if (!read.ok() || !token.empty()) {
			return flight::MakeFlightError(flight::FlightStatusCode::Unauthorized,
			                               string("acl: act_as - ") + what + " is the pool session's");
		}
		return arrow::Status::OK();
	}

	//! spec 226: what runs for a user on its pool's connection runs as that user's call - a statement duckdb binds
	//! again (a parameter's type known at last) is asked for again, and the gate knows it by the user. Null for a
	//! session's own. The caller holds the connection's `exec`
	unique_ptr<acl::BoundCallScope> ActingRun(const string &handle, FlightDoorState::SessionConn &conn) {
		acl::BoundCall call;
		if (!ActingInto(handle, call)) {
			return nullptr;
		}
		return make_uniq<acl::BoundCallScope>(*conn.con->context, std::move(call));
	}

	//! A result column whose type rides on a parameter that is not bound yet. When the predicate of a grant reads the
	//! value written, a write is one: duckdb answers a single placeholder column until its parameters are bound
	static bool Unresolved(PreparedStatement &stmt) {
		for (auto &type : stmt.GetTypes()) {
			if (type.id() == LogicalTypeId::UNKNOWN) {
				return true;
			}
		}
		return false;
	}

	//! Judged by what the binder says it modifies, not by the statement kind alone: a SELECT whose CTE is an
	//! INSERT … RETURNING writes too (the review's finding)
	static bool Writes(PreparedStatement &stmt) {
		auto kind = stmt.GetStatementType();
		return !stmt.GetStatementProperties().IsReadOnly() || kind == StatementType::INSERT_STATEMENT ||
		       kind == StatementType::UPDATE_STATEMENT || kind == StatementType::DELETE_STATEMENT ||
		       kind == StatementType::MERGE_INTO_STATEMENT;
	}

	//! Prepare under the caller and hand back both schemas the protocol wants: the result's, and the
	//! parameters' - the latter from duckdb's own binder, ordered by parameter position, so the
	//! client binds exactly what the composed statement will accept.
	//! Both schemas the protocol wants, from an already-prepared statement: the result's (a
	//! parameter-riding UNKNOWN resolved by *planning* with the bound row when one exists - planning
	//! executes nothing) and the parameters', from duckdb's own binder, ordered by position.
	arrow::Status SchemasFromStatement(ClientContext &context, PreparedStatement &stmt, const vector<Value> *bound_row,
	                                   std::shared_ptr<arrow::Schema> &dataset_schema,
	                                   std::shared_ptr<arrow::Schema> &parameter_schema) {
		// a write is never submitted for its schema (spec 112): with its parameters unbound duckdb has not
		// settled it as a count, and a submitted INSERT runs on the workers - closing it unread does not
		// promise it wrote nothing. Its schema is its own (a count, or RETURNING's), from the statement.
		if (Unresolved(stmt) && bound_row && !Writes(stmt) && StreamsAtDoor(stmt.GetStatementType(), stmt)) {
			// a submitted handle carries the types the binder resolved with the row, and is closed
			// unread; a statement the door does not stream is never submitted for its schema - its
			// types never ride on a parameter anyway. The probe is no execution: the
			// connection's note (spec 074 / 107) is kept off it and given back for the real one.
			ProfileNote note;
			bool noted = TakeConnectionProfileNote(context, note);
			vector<Value> values = *bound_row;
			auto submitted = stmt.Submit(values);
			auto probed =
			    !submitted->HasError() ? SchemaFor(submitted->GetTypes(), submitted->GetNames()) : SchemaOf(stmt);
			submitted->Close();
			if (noted) {
				SetConnectionProfileNote(context, std::move(note)); // given back on every way out
			}
			ARROW_ASSIGN_OR_RAISE(dataset_schema, std::move(probed));
		} else {
			ARROW_ASSIGN_OR_RAISE(dataset_schema, SchemaOf(stmt));
		}

		vector<std::pair<idx_t, std::pair<string, LogicalType>>> ordered;
		for (auto &entry : stmt.GetNamedParameterMap()) {
			LogicalType type = LogicalType::UNKNOWN;
			stmt.TryGetParameterType(entry.first, type);
			ordered.emplace_back(entry.second, std::make_pair(entry.first.GetIdentifierName(), type));
		}
		std::sort(ordered.begin(), ordered.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
		vector<LogicalType> types;
		vector<Identifier> names;
		for (auto &entry : ordered) {
			names.emplace_back(entry.second.first);
			// an unresolved parameter type binds as anything; VARCHAR is the honest wire default
			types.push_back(entry.second.second.id() == LogicalTypeId::UNKNOWN ? LogicalType::VARCHAR
			                                                                   : entry.second.second);
		}
		ARROW_ASSIGN_OR_RAISE(parameter_schema, SchemaFor(types, names));
		return arrow::Status::OK();
	}

	//! A finished result as one Flight stream - the tail every data-returning RPC shares. (The
	//! statement path predates it and still carries its own copy; folding that is cleanup, not now.)
	//! spec 070: the rows go out as duckdb produces them. The statement executes with a streaming
	//! result, and gRPC pulls one chunk per batch through AclResultReader, which owns the execution
	//! - the reservation, the connection's `exec` lock, the result - for exactly as long as the
	//! client pulls. Its end, however it comes, interrupts the query: nothing is computed for a client
	//! that stopped listening, and nothing is held in RAM beyond the chunk in flight.
	//! spec 074: what a Prepare leaves for its executions - the override's note, kept on the
	//! connection past the PREPARE (whose tree is its own), taken into the reservation so another
	//! Prepare on the session cannot replace it. A Prepare that failed before it began (several
	//! statements) left its notes on the thread: dropped, nothing executes them.
	static void ProfileOfPrepare(FlightDoorState::Reservation &reservation) {
		if (reservation.stmt->HasError()) {
			acl::ClearProfileNotes();
			reservation.has_profile = false;
			return;
		}
		reservation.has_profile = acl::TakeConnectionProfileNote(*reservation.conn->con->context, reservation.profile);
	}

	//! spec 143: the objects a prepared statement's result columns come from (the origins the rewriter noted on its
	//! profile note), each described by the session principal's listing. Outside the session's `exec`: a listing
	//! runs on the store's own connection. A description that cannot be read leaves the names only.
	void DescribeResult(const string &handle, FlightDoorState::Reservation &reservation) {
		if (!reservation.has_profile || reservation.profile.origins.empty() || reservation.stmt->HasError()) {
			return;
		}
		Principal principal;
		string reason;
		if (!state->store->SessionPrincipal(handle, principal, reason)) {
			return;
		}
		for (auto &origin : reservation.profile.origins) {
			auto key = std::make_tuple(origin.catalog, origin.schema, origin.table);
			if (origin.table.empty() || reservation.described.count(key)) {
				continue;
			}
			shared_ptr<const PolicyStore::ObjectDescription> described;
			try {
				described = state->store->DescribeObject(principal, origin.catalog, origin.schema, origin.table);
			} catch (std::exception &) { // NOLINT: a description is a hint; the result is not refused for it
			}
			reservation.described[key] = described;
		}
	}

	//! spec 143: a result schema with what its columns' origins say (WithOrigins)
	arrow::Result<std::shared_ptr<arrow::Schema>> Described(const std::shared_ptr<arrow::Schema> &schema,
	                                                        const FlightDoorState::Reservation &reservation) {
		if (!reservation.has_profile || reservation.profile.origins.empty()) {
			return schema;
		}
		return WithOrigins(schema, reservation.profile.origins, [&](const ResultOrigin &origin) {
			auto found = reservation.described.find(std::make_tuple(origin.catalog, origin.schema, origin.table));
			return found == reservation.described.end() ? nullptr : found->second;
		});
	}

	//! spec 074: before an execution on the session's connection - the reservation's note back on
	//! the connection (the execution takes it: its text is the prepared one) and the profiler set
	//! for the session's principal by the level and the trace the note carries.
	void ArmProfile(const string &handle, FlightDoorState::SessionConn &conn,
	                optional_ptr<FlightDoorState::Reservation> reservation, const string &traceparent) {
		auto &context = *conn.con->context;
		PolicyStore::SessionRef ref;
		bool known = state->store->SessionRefOf(handle, ref);
		string trace = traceparent;
		if (reservation && reservation->has_profile) {
			if (known) {
				// the note was written at Prepare: the execution is judged by the switch as it is now
				reservation->profile.session_profile_override = ref.profile_override;
				reservation->profile.trace_until_us = ref.trace_until_us; // spec 222: and the trace
				// ...and it runs under the session of the call that executes it (spec 066's addendum): a
				// cookie-less client's GetFlightInfo session ended with that call, and the statement its
				// DoGet runs - on the workers, the handle submitted - names the DoGet's own session, the live
				// one, to its AclConnection (the call's own session left out of acl_drain() / node_load /
				// platform.sessions; a secrets service acting for the session, spec 078)
				if (!reservation->profile.proto.session.empty()) {
					reservation->profile.proto.session = ref.id;
					reservation->profile.session_opened_at = ref.opened_at;
					reservation->profile.session_expires_at = ref.expires_at;
				}
			}
			acl::SetConnectionProfileNote(context, reservation->profile);
			if (trace.empty()) {
				trace = reservation->profile.proto.traceparent;
			}
		}
		if (!known) {
			return;
		}
		acl::ProfileConnectionFor(context, state->store->audit, ref.principal, "flight", trace, ref.profile_override,
		                          ref.trace_until_us > Timestamp::GetCurrentTimestamp().value);
	}

	//! spec 153: run a client's DDL (acl::ClientTextIsDdl) as text, through Query on `conn` - the caller holds its
	//! `exec` and has run the transaction guards. The parse decides it, as on a gateway; a DDL with a catalog record
	//! (spec 151) is two statements, and its answer is the record's
	arrow::Result<unique_ptr<QueryResult>> RunDdlText(const string &handle, FlightDoorState::SessionConn &conn,
	                                                  const ClientCall &prefixed, const string &traceparent) {
		TempScanScope temp_scan(conn.con->context.get());
		ArmProfile(handle, conn, nullptr, traceparent);
		acl::BoundCallScope call(*conn.con->context, prefixed.call);
		auto result = conn.con->Query(prefixed.text);
		if (result->HasError()) {
			return StatusFromDuck("acl", result->GetError());
		}
		return result;
	}

	//! spec 153: a prepared DDL at an execution - on the CALLING session and its connection (a handle is the
	//! principal's, and another session of it - a cookie-less client's next call - may run it), decided now
	arrow::Result<unique_ptr<QueryResult>> RunPreparedDdl(const flight::ServerCallContext &context,
	                                                      const string &caller, FlightDoorState::SessionConn &conn,
	                                                      const string &query) {
		string traceparent;
		ARROW_ASSIGN_OR_RAISE(auto prefixed, Composed(context, caller, conn, query, traceparent));
		ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(caller, conn));
		ARROW_RETURN_NOT_OK(MovedTxnGuardLocked(conn, query));
		return RunDdlText(caller, conn, prefixed, traceparent);
	}

	//! spec 153: a DDL runs once, with nothing to bind
	static arrow::Status RefuseDdlParameters(const vector<vector<Value>> &rows) {
		for (auto &row : rows) {
			if (!row.empty()) {
				return arrow::Status::Invalid("acl: a DDL statement takes no parameters");
			}
		}
		return arrow::Status::OK();
	}

	//! A DML's count from its result: one BIGINT column, one row - anything else is no count
	static int64_t CountOf(QueryResult &result) {
		auto chunk = result.Fetch();
		if (chunk && chunk->size() > 0 && chunk->ColumnCount() == 1) {
			auto count = chunk->GetValue(0, 0);
			if (!count.IsNull() && count.type().id() == LogicalTypeId::BIGINT) {
				return count.GetValue<int64_t>();
			}
		}
		return 0;
	}

	//! The call's context for a client's text, its session judged usable first
	arrow::Result<ClientCall> Composed(const flight::ServerCallContext &context, const string &handle,
	                                   FlightDoorState::SessionConn &conn, const string &query, string &traceparent) {
		ClientCall result;
		result.text = query;
		bool acting = ActingInto(handle, result.call);
		std::unique_lock<std::mutex> settings; // spec 273: what the client SET is read as no SET of it is running
		if (!acting) {
			settings = std::unique_lock<std::mutex>(conn.exec);
		}
		TraceOfCall(context, *conn.con->context, result.call.correlation_id, traceparent, acting);
		result.call.traceparent = traceparent;
		ARROW_RETURN_NOT_OK(LineageOfCall(context, *conn.con->context, result.call.lineage_parent,
		                                  result.call.lineage_root, result.call.lineage_job, acting));
		if (settings.owns_lock()) {
			settings.unlock();
		}
		ARROW_RETURN_NOT_OK(StatementModeOfCall(context, result.call.native));
		if (!state->store->SessionUse(handle)) {
			return SessionGone();
		}
		return result;
	}

	//! A client's text prepared on its session's connection, the call's context read by its parse (caller holds `exec`)
	static unique_ptr<PreparedStatement> PrepareCall(Connection &con, const ClientCall &client) {
		acl::BoundCallScope call(*con.context, client.call);
		return con.Prepare(client.text);
	}

	//! What a client's text is to the door: a management statement (the grammar, or a top-level platform.<op>(…)
	//! call - a change that answers its (ok, message) row, spec 179), a command that answers nothing but a count, or a
	//! query
	enum class ClientStatementKind { QUERY, COMMAND, MANAGEMENT };

	ClientStatementKind KindOfClientStatement(const string &query) {
		// spec 117: a management statement - the grammar, bare or after the `ACL` marker - is a change, not
		// a query, whatever call it compiles to: run where Flight SQL says a statement runs
		string rest; // the client's statement past the markers it wrote itself (TRACE '…', LINEAGE …, ACL NATIVE)
		if (acl::ClientTextIsMgmt(*state->store->grammar, query, rest)) {
			return ClientStatementKind::MANAGEMENT; // (GRANT / REVOKE SECRET open with a management phrase too)
		}
		try {
			Parser parser(ParserOptions::Builtin());
			parser.ParseQuery(UseSchemaAsSet(*state->store->grammar, rest)); // `USE SCHEMA s` is the SET it compiles to
			if (parser.statements.size() != 1) {
				return ClientStatementKind::QUERY;
			}
			// spec 117: a top-level platform.<op>(…) call is one change too - but a read function in FROM
			// (`SELECT * FROM platform.check_catalog(…)`, effective_rights, exposures) answers rows: a query, whose
			// prepared form must announce its rows' schema (found by acl-clients 007.3: JDBC read an empty schema as
			// an update and got no result set)
			unique_ptr<SQLStatement> compiled;
			try {
				if (acl::CompilePlatformCall(*parser.statements[0], compiled)) {
					auto &statement = *parser.statements[0];
					if (statement.type == StatementType::SELECT_STATEMENT) {
						auto &node = *statement.Cast<SelectStatement>().node;
						if (node.type == QueryNodeType::SELECT_NODE && node.Cast<SelectNode>().from_table &&
						    node.Cast<SelectNode>().from_table->type == TableReferenceType::TABLE_FUNCTION) {
							return ClientStatementKind::QUERY;
						}
					}
					return ClientStatementKind::MANAGEMENT;
				}
			} catch (std::exception &) {
				return ClientStatementKind::QUERY; // a call written wrongly: refused where it is decided, not here
			}
			switch (parser.statements[0]->type) {
			case StatementType::SET_STATEMENT:
			case StatementType::DROP_STATEMENT:
			case StatementType::ALTER_STATEMENT:
				return ClientStatementKind::COMMAND;
			case StatementType::CREATE_STATEMENT: {
				auto &info = parser.statements[0]->Cast<CreateStatement>().info;
				return info && info->type != CatalogType::SECRET_ENTRY ? ClientStatementKind::COMMAND
				                                                       : ClientStatementKind::QUERY;
			}
			default:
				return ClientStatementKind::QUERY;
			}
		} catch (std::exception &) {
			return ClientStatementKind::QUERY;
		}
	}

	//! spec 128: a statement that expands into several (ExpandsIntoSeveral) runs at GetFlightInfo, as a count does
	//! (spec 111), and its schema is its result's
	static bool Expands(PreparedStatement &stmt) {
		return ExpandsIntoSeveral(stmt);
	}

	bool AnswersOnlyCount(const FlightDoorState::Reservation &reservation) {
		return AnswersOnlyCount(reservation, KindOfClientStatement(reservation.query));
	}

	//! spec 111: a statement that returns no rows - DML answers its changed rows (CHANGED_ROWS), DDL
	//! nothing - as duckdb knows it once bound, parameters or not (the result eagerness of a prepared
	//! statement is not settled until it runs). `INSERT ... RETURNING` returns rows: not one of these. It runs at
	//! GetFlightInfo, and so does a management statement (it writes: a client that never fetches its answer must not
	//! lose the write)
	static bool AnswersOnlyCount(const FlightDoorState::Reservation &reservation, ClientStatementKind kind) {
		auto &stmt = *reservation.stmt;
		// a client's USE / SET / CREATE / DROP / ALTER answers no rows, whatever the rewrite made of it: a
		// USE or a CREATE VIEW becomes the record's `PRAGMA acl_…(…)` (a query result to duckdb, spec 151), and
		// left to the DoGet a client that never fetches it - ADBC's execute - would lose it (spec 114)
		if (kind != ClientStatementKind::QUERY) {
			return true;
		}
		auto properties = stmt.GetStatementProperties();
		if (properties.bound_all_parameters) {
			return properties.return_type != StatementReturnType::QUERY_RESULT;
		}
		// a parameter duckdb could not type (a grant's predicate wraps the VALUES: spec 024) leaves the
		// properties unsettled until the parameters bind - then the statement's kind and the client's
		// own text decide: a DML without RETURNING answers a count, anything else is a query
		switch (stmt.GetStatementType()) {
		case StatementType::INSERT_STATEMENT:
		case StatementType::UPDATE_STATEMENT:
		case StatementType::DELETE_STATEMENT:
		case StatementType::MERGE_INTO_STATEMENT:
			break;
		default:
			return false;
		}
		try {
			Parser parser(ParserOptions::Builtin());
			parser.ParseQuery(reservation.query);
			if (parser.statements.size() != 1) {
				return false;
			}
			auto &parsed = *parser.statements[0];
			switch (parsed.type) {
			case StatementType::INSERT_STATEMENT:
				return parsed.Cast<InsertStatement>().node->returning_list.empty();
			case StatementType::UPDATE_STATEMENT:
				return parsed.Cast<UpdateStatement>().node->returning_list.empty();
			case StatementType::DELETE_STATEMENT:
				return parsed.Cast<DeleteStatement>().node->returning_list.empty();
			case StatementType::MERGE_INTO_STATEMENT:
				return parsed.Cast<MergeIntoStatement>().node->returning_list.empty();
			default:
				return false;
			}
		} catch (std::exception &) {
			return false; // not ours to judge: it stays a query, executed lazily as before
		}
	}

	//! spec 111: run a statement whose whole answer is a count right away,
	//! under the caller's statement lock, and keep the result for the DoGet; a statement that streams
	//! rows is left for DoGet to submit. A write whose answer's columns are known only once it is bound runs now too,
	//! RETURNING included: it cannot be submitted for its schema (spec 112), and a client refuses the rows of another
	//! schema than the one announced - after they were written. A failure is the caller's answer now.
	arrow::Status ExecuteCountNow(const string &handle, FlightDoorState::Reservation &reservation,
	                              const vector<Value> *bound) {
		auto &stmt = *reservation.stmt;
		if (!AnswersOnlyCount(reservation) && !Expands(stmt) && !(Unresolved(stmt) && Writes(stmt))) {
			return arrow::Status::OK();
		}
		ArmProfile(handle, *reservation.conn, &reservation, string());
		vector<Value> values;
		if (bound) {
			values = *bound;
		}
		auto result = stmt.Execute(values);
		if (result->HasError()) {
			reservation.executed.reset();
			return StatusFromDuck("acl", result->GetError());
		}
		reservation.executed = std::move(result);
		return arrow::Status::OK();
	}

	//! spec 247: submits a statement whose result streams. duckdb plans it on this thread and asks for its result's
	//! collector before a worker starts: there the plan says what memory the statement asks, and it waits for it in the
	//! line both doors share. The caller holds the connection's `exec`: a session's statements run one by one
	arrow::Result<unique_ptr<QueryResult>> SubmitStream(const flight::ServerCallContext &call,
	                                                    FlightDoorState::SessionConn &conn, const string &handle,
	                                                    PreparedStatement &stmt, vector<Value> &values,
	                                                    shared_ptr<MemoryPlace> &place) {
		auto outcome = MemoryPlace::Outcome::TAKEN;
		string refusal;
		// a client that waits is at work: its session does not end of idleness meanwhile
		auto gone = [&]() {
			return call.is_cancelled() || conn.con->context->IsInterrupted() || !state->store->SessionTouch(handle);
		};
		unique_ptr<QueryResult> result;
		{
			auto &hook = ClientConfig::GetConfig(*conn.con->context).get_result_collector;
			struct Unhook {
				get_result_collector_t &hook;
				~Unhook() {
					hook = nullptr;
				}
			} unhook {hook};
			MemoryRefusalScope scope(*conn.con->context);
			hook = [&](ClientContext &context, PreparedStatementData &data) {
				auto ask = MemoryAskOf(context, data.physical_plan->Root());
				outcome = MemoryPlace::Take(state->db, state->store, ask, state->store->QueuePriorityFor(handle),
				                            StreamQueueDeadline(state->db), gone, place, refusal);
				if (outcome != MemoryPlace::Outcome::TAKEN) {
					scope.Refuse(refusal.empty() ? "acl: the wait for memory ended" : refusal);
				}
				LimitReadThreads(*data.physical_plan, place ? place->Threads() : ask.threads, ask.threads);
				if (place) {
					// spec 259: the reader's next pull says why; a result nobody pulls is closed by the keeper
					weak_ptr<ClientContext> running = context.shared_from_this();
					place->EndBy([running]() -> shared_ptr<void> {
						auto client = running.lock();
						if (client) {
							client->Interrupt();
						}
						return client;
					});
				}
				return PhysicalResultCollector::GetResultCollector(context, data);
			};
			auto format = make_shared_ptr<DoorArrowFormat>(FlightBatchBytes(*conn.con->context));
			result = stmt.Submit(values, QueryParameters(std::move(format)));
		}
		switch (outcome) {
		case MemoryPlace::Outcome::TAKEN:
			return result;
		case MemoryPlace::Outcome::INTERRUPTED:
			return arrow::Status::Cancelled("acl: the call or its session ended while its statement waited for room");
		case MemoryPlace::Outcome::REFUSED:
			break;
		}
		state->store->AuditDoor("flight", "stream_refused", false, "at_capacity", refusal, handle);
		return flight::MakeFlightError(flight::FlightStatusCode::Unavailable, refusal);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	StreamStatement(const flight::ServerCallContext &context, shared_ptr<FlightDoorState::Reservation> reservation,
	                vector<Value> &values, const string &handle) {
		// under the caller's `exec`: the statement executes here; its result goes onto the connection,
		// where the reader pulls it and the session's next statement can end it (spec 070)
		// a statement the door does not stream (a count, a write - StreamsAtDoor) runs to completion
		// here; a read is submitted, and the reader drains it chunk by chunk
		unique_ptr<QueryResult> result;
		shared_ptr<MemoryPlace> place;
		bool retained = false;
		if (reservation->executed) {
			result = std::move(reservation->executed); // spec 111: it ran at GetFlightInfo
			retained = true;
		} else {
			auto &stmt = *reservation->stmt;
			auto acting = ActingRun(handle, *reservation->conn);
			ArmProfile(handle, *reservation->conn, reservation.get(), string());
			if (StreamsAtDoor(stmt.GetStatementType(), stmt)) {
				ARROW_ASSIGN_OR_RAISE(result, SubmitStream(context, *reservation->conn, handle, stmt, values, place));
			} else {
				result = stmt.Execute(values);
			}
		}
		if (result->HasError()) {
			if (place && place->Ended()) { // spec 259: before its first row
				return StatusFromDuck("acl", string("Out of Memory Error: ") + NODE_SHORT_OF_MEMORY);
			}
			return StatusFromDuck("acl", result->GetError());
		}
		auto written = reservation->stmt ? reservation->stmt->GetStatementType() : result->GetStatementType();
		// the session connection's own properties, read once (under `exec`) and used for the schema AND
		// every batch: the two must agree on the layout (arrow_large_buffer_size, string views - GLOBAL
		// settings an admin may change while the stream lives), and a per-pull read would race a SET
		// of the session's own (spec 068) on the same config
		auto properties = reservation->conn->con->context->GetClientProperties();
		std::shared_ptr<arrow::Schema> schema;
		ARROW_ASSIGN_OR_RAISE(schema, SchemaFor(result->GetTypes(), result->GetNames(), properties));
		ARROW_ASSIGN_OR_RAISE(schema, Described(schema, *reservation));
		auto slot = make_shared_ptr<FlightDoorState::ResultStream>();
		slot->Take(std::move(result), written, retained);
		slot->place = std::move(place);
		slot->owner = handle; // spec 223: a record's own, on its pool's connection
		{
			auto &conn = *reservation->conn;
			std::lock_guard<std::mutex> stream(conn.stream_lock);
			conn.stream = slot; // LockForStatement let this statement in: no live stream sits here
		}
		auto reader =
		    std::make_shared<AclResultReader>(state, std::move(reservation), std::move(slot), std::move(schema),
		                                      std::move(properties), context, handle, ClientSentCookie(context));
		try {
			reader->KeepSession(state->HoldTransient(handle));
			return std::make_unique<flight::RecordBatchStream>(reader);
		} catch (...) {
			reader->Abandon(); // its destructor must not take `exec`, which this thread holds
			throw;
		}
	}

	//! --- the catalog RPCs (spec 046) -------------------------------------------------------------
	//!
	//! Every one of them is a statement the principal could have written. The door composes SQL over
	//! the surfaces spec 035 already replaces, runs it through the same session prefix, and reshapes
	//! the rows into the schema the protocol fixes. It holds a mapping, not a policy - so no bug here
	//! can widen what a role sees, because there is no path from here to the physical catalog.

	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoCatalogs(const flight::ServerCallContext &context,
	                      const flight::FlightDescriptor &descriptor) override {
		return CatalogInfo(context, flightsql::SqlSchema::GetCatalogsSchema(), descriptor);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetCatalogs(const flight::ServerCallContext &context) override {
		return CatalogStream(context, flightsql::SqlSchema::GetCatalogsSchema(),
		                     BuildCatalogListing(CatalogListing::CATALOGS, CatalogFilter()));
	}

	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoSchemas(const flight::ServerCallContext &context, const flightsql::GetDbSchemas &command,
	                     const flight::FlightDescriptor &descriptor) override {
		return CatalogInfo(context, flightsql::SqlSchema::GetDbSchemasSchema(), descriptor);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetDbSchemas(const flight::ServerCallContext &context, const flightsql::GetDbSchemas &command) override {
		return CatalogStream(context, flightsql::SqlSchema::GetDbSchemasSchema(),
		                     BuildCatalogListing(CatalogListing::DB_SCHEMAS, FilterFrom(command)));
	}

	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoTables(const flight::ServerCallContext &context, const flightsql::GetTables &command,
	                    const flight::FlightDescriptor &descriptor) override {
		return CatalogInfo(context,
		                   command.include_schema ? flightsql::SqlSchema::GetTablesSchemaWithIncludedSchema()
		                                          : flightsql::SqlSchema::GetTablesSchema(),
		                   descriptor);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>> DoGetTables(const flight::ServerCallContext &context,
	                                                                     const flightsql::GetTables &command) override {
		auto filter = FilterFrom(command);
		if (!command.include_schema) {
			return CatalogStream(context, flightsql::SqlSchema::GetTablesSchema(),
			                     BuildCatalogListing(CatalogListing::TABLES, filter));
		}
		// With schemas: two statements, not one per table. The second is the columns listing under the
		// same filters, which describes what the role actually reads - so a hidden column is absent
		// from the schema a client is promised, and a masked one carries the mask's type (spec 026).
		auto schema = flightsql::SqlSchema::GetTablesSchemaWithIncludedSchema();
		return CatalogStream(
		    context, schema, [&](const string &handle) -> arrow::Result<std::shared_ptr<arrow::RecordBatch>> {
			    // on the session's own connection (spec 050): a listing composed here goes through
			    // the same rewriter with the executing context set, so the session's temp tables
			    // appear in GetTables exactly as they do in SHOW TABLES
			    auto conn = state->ConnFor(handle);
			    ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *conn));
			    TempScanScope temp_scan(conn->con->context.get());
			    auto mode_call = CallMode(context);
			    ActingInto(handle, mode_call);
			    acl::BoundCallScope mode(*conn->con->context, mode_call);
			    ARROW_ASSIGN_OR_RAISE(
			        auto tables, WatchedCatalogQuery(context, *conn, handle,
			                                         BuildCatalogListing(CatalogListing::DESCRIBED_TABLES, filter)));
			    ARROW_ASSIGN_OR_RAISE(
			        auto columns,
			        WatchedCatalogQuery(context, *conn, handle, BuildCatalogListing(CatalogListing::COLUMNS, filter)));
			    // spec 143: the objects' tags, read for the listed objects alone by the principal's own listing
			    // (information_schema keeps duckdb's shape; duckdb_tables' costs a planner pass per call)
			    std::map<std::tuple<string, string, string>, Value> tags;
			    Principal principal;
			    string reason;
			    if (state->store->SessionPrincipal(handle, principal, reason)) {
				    ResultRows rows(*tables);
				    vector<std::tuple<string, string, string>> objects;
				    for (idx_t row = 0; row < rows.Count(); row++) {
					    objects.emplace_back(rows.GetValue(0, row).ToString(), rows.GetValue(1, row).ToString(),
					                         rows.GetValue(2, row).ToString());
				    }
				    try {
					    tags = state->store->ObjectTags(principal, objects);
				    } catch (std::exception &) { // NOLINT: tags are a description; the listing is not refused for them
				    }
			    }
			    if (context.is_cancelled()) {
				    return CatalogCancelled();
			    }
			    Connection con(state->db);
			    ARROW_ASSIGN_OR_RAISE(auto serialized, SchemasFor(*con.context, *tables, *columns, tags));
			    return BatchFrom(schema, *tables, &serialized, 1);
		    });
	}

	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoTableTypes(const flight::ServerCallContext &context,
	                        const flight::FlightDescriptor &descriptor) override {
		return CatalogInfo(context, flightsql::SqlSchema::GetTableTypesSchema(), descriptor);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetTableTypes(const flight::ServerCallContext &context) override {
		return CatalogStream(context, flightsql::SqlSchema::GetTableTypesSchema(),
		                     BuildCatalogListing(CatalogListing::TABLE_TYPES, CatalogFilter()));
	}

	// spec 115: the type list a tool offers (JDBC getTypeInfo, ADBC) - static facts of the build, still
	// answered under the caller's session like every catalog RPC
	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoXdbcTypeInfo(const flight::ServerCallContext &context, const flightsql::GetXdbcTypeInfo &command,
	                          const flight::FlightDescriptor &descriptor) override {
		return CatalogInfo(context, flightsql::SqlSchema::GetXdbcTypeInfoSchema(), descriptor);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetXdbcTypeInfo(const flight::ServerCallContext &context, const flightsql::GetXdbcTypeInfo &command) override {
		return CatalogStream(context, flightsql::SqlSchema::GetXdbcTypeInfoSchema(),
		                     [&](const string &) { return XdbcTypeInfoBatch(command.data_type); });
	}

	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoPrimaryKeys(const flight::ServerCallContext &context, const flightsql::GetPrimaryKeys &command,
	                         const flight::FlightDescriptor &descriptor) override {
		return CatalogInfo(context, flightsql::SqlSchema::GetPrimaryKeysSchema(), descriptor);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetPrimaryKeys(const flight::ServerCallContext &context, const flightsql::GetPrimaryKeys &command) override {
		// spec 048: the *declared* key, from the same acl_keys() surface a principal reads - still
		// never a physical fact (spec 035's rule stands; the declaration is the virtual object's own); a native
		// connection's is the node's own constraint (spec 201)
		auto table = TableRefFrom(command.table_ref);
		return CatalogStream(context, flightsql::SqlSchema::GetPrimaryKeysSchema(),
		                     CallMode(context).native ? BuildNativePrimaryKeyListing(table)
		                                              : BuildPrimaryKeyListing(table));
	}

	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoImportedKeys(const flight::ServerCallContext &context, const flightsql::GetImportedKeys &command,
	                          const flight::FlightDescriptor &descriptor) override {
		return CatalogInfo(context, flightsql::SqlSchema::GetImportedKeysSchema(), descriptor);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetImportedKeys(const flight::ServerCallContext &context, const flightsql::GetImportedKeys &command) override {
		return CatalogStream(context, flightsql::SqlSchema::GetImportedKeysSchema(),
		                     Keys(context, KeyListing::IMPORTED, TableRefFrom(command.table_ref), CatalogTableRef()));
	}

	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoExportedKeys(const flight::ServerCallContext &context, const flightsql::GetExportedKeys &command,
	                          const flight::FlightDescriptor &descriptor) override {
		return CatalogInfo(context, flightsql::SqlSchema::GetExportedKeysSchema(), descriptor);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetExportedKeys(const flight::ServerCallContext &context, const flightsql::GetExportedKeys &command) override {
		return CatalogStream(context, flightsql::SqlSchema::GetExportedKeysSchema(),
		                     Keys(context, KeyListing::EXPORTED, TableRefFrom(command.table_ref), CatalogTableRef()));
	}

	arrow::Result<std::unique_ptr<flight::FlightInfo>>
	GetFlightInfoCrossReference(const flight::ServerCallContext &context, const flightsql::GetCrossReference &command,
	                            const flight::FlightDescriptor &descriptor) override {
		return CatalogInfo(context, flightsql::SqlSchema::GetCrossReferenceSchema(), descriptor);
	}

	arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	DoGetCrossReference(const flight::ServerCallContext &context,
	                    const flightsql::GetCrossReference &command) override {
		return CatalogStream(
		    context, flightsql::SqlSchema::GetCrossReferenceSchema(),
		    Keys(context, KeyListing::CROSS, TableRefFrom(command.pk_table_ref), TableRefFrom(command.fk_table_ref)));
	}

	//! The key listing of a call: a plain connection's are the virtual catalog's declared references (spec 048), a
	//! native connection's the node's own foreign keys (spec 201)
	static CatalogQuery Keys(const flight::ServerCallContext &context, KeyListing listing, const CatalogTableRef &table,
	                         const CatalogTableRef &second) {
		return CallMode(context).native ? BuildNativeKeyListing(listing, table, second)
		                                : BuildKeyListing(listing, table, second);
	}

private:
	//! A catalog answer needs no SQL to describe itself: its schema is a protocol constant. So this
	//! authenticates - nobody lists anything without a live token - and leaves the work to `DoGet`.
	//!
	//! The endpoint carries **no location**, and that is a decision rather than an omission. Flight's
	//! own words are that an empty location list means the ticket "can only be redeemed on the current
	//! service where the ticket was generated", which is right for a listing: every ready node answers
	//! it identically, so redirecting one would buy a round trip and change nothing. The ticket is the
	//! command itself - it names no session and grants nothing - so nothing is remembered between the
	//! two calls and no ticket registry is touched.
	arrow::Result<std::unique_ptr<flight::FlightInfo>> CatalogInfo(const flight::ServerCallContext &context,
	                                                               const std::shared_ptr<arrow::Schema> &schema,
	                                                               const flight::FlightDescriptor &descriptor) {
		return UnderSession(context, [&](const string &) -> arrow::Result<std::unique_ptr<flight::FlightInfo>> {
			std::vector<flight::FlightEndpoint> endpoints {
			    flight::FlightEndpoint {flight::Ticket {descriptor.cmd}, {}, std::nullopt, {}}};
			ARROW_ASSIGN_OR_RAISE(auto info, flight::FlightInfo::Make(*schema, descriptor, endpoints, -1, -1, false));
			return std::make_unique<flight::FlightInfo>(std::move(info));
		});
	}

	//! A catalog answer: whatever `produce` builds under the caller's session, as one stream in the
	//! protocol's schema. The two-statement `include_schema` path and the one-statement everything
	//! else share this skeleton rather than each carrying a copy of the open-run-close discipline.
	template <class Produce>
	arrow::Result<std::unique_ptr<flight::FlightDataStream>> CatalogStream(const flight::ServerCallContext &context,
	                                                                       const std::shared_ptr<arrow::Schema> &schema,
	                                                                       Produce produce) {
		return UnderSession(context,
		                    [&](const string &handle) -> arrow::Result<std::unique_ptr<flight::FlightDataStream>> {
			                    ARROW_ASSIGN_OR_RAISE(std::shared_ptr<arrow::RecordBatch> batch, produce(handle));
			                    return StreamOf(schema, std::move(batch));
		                    });
	}

	static arrow::Status CatalogCancelled() {
		return arrow::Status::Cancelled("acl: the client cancelled the call");
	}

	//! spec 241: a catalog statement of a client that left is interrupted, as a result's pull is (spec 226), and the
	//! next one of its call is not begun. Under the connection's `exec`, as the statement itself
	arrow::Result<unique_ptr<QueryResult>> WatchedCatalogQuery(const flight::ServerCallContext &context,
	                                                           FlightDoorState::SessionConn &conn, const string &handle,
	                                                           const CatalogQuery &query) {
		if (context.is_cancelled()) {
			return CatalogCancelled();
		}
		auto pull = state->watch.Add(string()); // the call's own: RunCatalogQuery judges the session
		PullWatch::Scope watched(*pull, context, *conn.con->context);
		auto rows = RunCatalogQuery(*state->store, *conn.con, handle, query);
		if (pull->cancelled) {
			return CatalogCancelled();
		}
		return rows;
	}

	//! One statement, under the caller's own session, shaped into the protocol's schema.
	arrow::Result<std::unique_ptr<flight::FlightDataStream>> CatalogStream(const flight::ServerCallContext &context,
	                                                                       const std::shared_ptr<arrow::Schema> &schema,
	                                                                       const CatalogQuery &query) {
		return CatalogStream(context, schema,
		                     [&](const string &handle) -> arrow::Result<std::shared_ptr<arrow::RecordBatch>> {
			                     auto conn = state->ConnFor(handle);
			                     ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *conn));
			                     TempScanScope temp_scan(conn->con->context.get());
			                     auto mode_call = CallMode(context);
			                     ActingInto(handle, mode_call);
			                     acl::BoundCallScope mode(*conn->con->context, mode_call);
			                     ARROW_ASSIGN_OR_RAISE(auto rows, WatchedCatalogQuery(context, *conn, handle, query));
			                     return BatchFrom(schema, *rows, nullptr);
		                     });
	}

	static arrow::Result<std::unique_ptr<flight::FlightDataStream>>
	StreamOf(const std::shared_ptr<arrow::Schema> &schema, std::shared_ptr<arrow::RecordBatch> batch) {
		// spec 147: a catalog answer in messages a client takes - GetTables with its schemas over 10,000 tables was ONE
		// message of 28 MB, past the 16 MiB a Go ADBC client receives (gRPC's own default is 4 MiB). Slices of at most
		// 2 MiB and a duckdb chunk's rows; a slice shares the batch's buffers, and the IPC writer sends only its part
		constexpr int64_t TARGET_BYTES = 2 << 20;
		constexpr int64_t MAX_ROWS = STANDARD_VECTOR_SIZE;
		std::vector<std::shared_ptr<arrow::RecordBatch>> batches;
		auto rows = batch->num_rows();
		auto bytes = arrow::util::TotalBufferSize(*batch);
		auto per = rows <= 0 || bytes <= TARGET_BYTES ? rows : std::max<int64_t>(1, rows * TARGET_BYTES / bytes);
		per = std::min<int64_t>(std::max<int64_t>(per, 1), MAX_ROWS);
		if (rows <= per) {
			batches.push_back(std::move(batch));
		} else {
			for (int64_t offset = 0; offset < rows; offset += per) {
				batches.push_back(batch->Slice(offset, std::min<int64_t>(per, rows - offset)));
			}
		}
		ARROW_ASSIGN_OR_RAISE(auto reader, arrow::RecordBatchReader::Make(std::move(batches), schema));
		return std::make_unique<flight::RecordBatchStream>(std::move(reader));
	}

	//! spec 181: a session SessionFor opened and has not bound yet - closed with its connection on the way out unless
	//! released (a throw from ConnFor or a script, a refusal: no session left for the idle sweep alone to find)
	struct OpeningSession {
		OpeningSession(FlightDoorState &state_p, string handle_p) : state(state_p), handle(std::move(handle_p)) {
		}
		~OpeningSession() {
			if (!armed) {
				return;
			}
			try {
				state.store->SessionClose(handle, note);
				state.DropConn(handle);
			} catch (...) { // NOLINT: a destructor; the idle sweep still ends it
			}
		}
		void Release() {
			armed = false;
		}
		FlightDoorState &state;
		string handle;
		string note;
		bool armed = true;
	};

	//! A session that closes itself, whichever way the call leaves. Sessions here are opened and closed
	//! inside one RPC (see SessionFor); the one way to leak one was a C++ exception between the two,
	//! and this is what makes that impossible rather than merely unlikely.
	struct SessionScope {
		SessionScope(FlightDoorState &state_p, string handle_p) : state(state_p), handle(std::move(handle_p)) {
		}
		~SessionScope() {
			state.store->SessionClose(handle);
			// a transient session's connection goes with it; a pending ticket's shared_ptr is what
			// bridges its GetFlightInfo to its DoGet
			state.DropConn(handle);
		}
		FlightDoorState &state;
		string handle;
	};

	//! The boundary every RPC crosses: authenticate, run `body` under the session, close the session,
	//! and let no C++ exception out.
	//!
	//! The last clause is the reason this exists. duckdb reports through exceptions and gRPC's handler
	//! catches everything into one message - "Unexpected error in RPC handling" - which tells a client
	//! nothing and used to skip SessionClose on the way past. Not every throw is ours to avoid: the
	//! Arrow converters throw on a type they do not carry, a policy source that fails answers through
	//! an exception (SessionOpen has caught its own since spec 069 - a JWKS document that cannot be
	//! read is `authentication failed` to the client and a `session refused` event with the reason).
	//! Every RPC now runs inside one try, so what escapes is a Status that names itself, and
	//! the session is closed by the scope's destructor either way. This is the same boundary the
	//! statement RPCs of spec 045 needed and did not have.
	//!
	//! `redeems`: the call redeems a reservation (a ticket, a prepared statement) - a cookie-less client's per-call
	//! session for it opens on a draining node too (spec 134's addendum), the reservation's owner rule judging it.
	template <class Body>
	auto UnderSession(const flight::ServerCallContext &context, Body body, bool redeems = false)
	    -> decltype(body(string())) {
		string handle;
		bool durable = false;
		Takeover moving;
		try {
			bool transient = false;
			// spec 223: the user a pool's call acts for - read first, so a call naming two refuses before anything
			string act_token;
			ARROW_RETURN_NOT_OK(ActAsOfCall(context, act_token));
			ARROW_ASSIGN_OR_RAISE(handle, SessionFor(context, transient, moving, redeems));
			if (!transient) {
				// a connection-long session (spec 050): the sweeper, exp, CloseSession or the door's
				// stop end it - an RPC boundary does not
				durable = true;
				if (!act_token.empty()) {
					// spec 223: one mode per call - judged before the view-as mode could be put on the pool's session
					bool native = false;
					(void)StatementModeOfCall(context, native);
					if (!DeclaredRole(context).empty() || native) {
						if (moving.read != SessionStateRead::ABSENT) {
							AbandonTakeover(handle, moving);
						}
						state->store->AuditSessionRefused("flight", handle, "act_as",
						                                  "act_as: declared with view-as or native");
						return flight::MakeFlightError(flight::FlightStatusCode::Unauthorized,
						                               "acl: act_as - a call acts for a user in no other mode "
						                               "(x-acl-view-as, x-acl-statement-mode)");
					}
				}
				auto declared = DeclaredViewAs(context, handle);
				if (moving.read != SessionStateRead::ABSENT) {
					// spec 135: a session this node did not know - its context restored, or the call refused once
					auto taken = declared.ok() ? TakeOverState(context, handle, moving) : declared;
					if (!moving.done) {
						AbandonTakeover(handle, moving);
						return taken;
					}
					moving.hold.unlock();
					if (!taken.ok()) {
						SendState(context, handle);
						return taken;
					}
				}
				ARROW_RETURN_NOT_OK(declared);
				ARROW_RETURN_NOT_OK(DeclaredNative(context, handle));
				if (!act_token.empty()) {
					// spec 223: the body runs as the user, on the pool's connection; the state going out is the
					// pool session's, never the user's
					string acting;
					ARROW_ASSIGN_OR_RAISE(acting, ActingFor(context, handle, act_token));
					auto answer = body(acting);
					SendState(context, handle);
					return answer;
				}
				auto answer = body(handle);
				// spec 135: what the call left the session holding goes out with this very response
				SendState(context, handle);
				return answer;
			}
			// a per-call session ends with its call - or, when the call hands out a stream of its result, with the
			// stream (spec 207's addendum: HoldTransient)
			auto scope = std::make_shared<SessionScope>(*state, handle);
			state->KeepTransient(handle, scope);
			struct Forget {
				FlightDoorState &doors;
				const string &key;
				~Forget() {
					doors.ForgetTransient(key);
				}
			} forget {*state, handle};
			state->store->SessionMarkPerCall(handle);
			if (!act_token.empty()) {
				// spec 223: a pool acts from a session of its own - a per-call one ends with the call, and the user's
				// record (and tresor's grant) with it
				return flight::MakeFlightError(flight::FlightStatusCode::Unauthorized,
				                               "acl: act_as - a pool acts from a session of its own: echo the door's "
				                               "session cookie (a client has one from its second call on)");
			}
			ARROW_RETURN_NOT_OK(DeclaredViewAs(context, handle));
			ARROW_RETURN_NOT_OK(DeclaredNative(context, handle));
			return body(handle);
		} catch (std::exception &ex) {
			if (moving.conn && !moving.done) {
				AbandonTakeover(handle, moving);
			} else if (durable) {
				SendState(context, handle); // what the call changed before it threw still goes out
			}
			// duckdb's what() is a JSON envelope; ErrorData gives the message a person wrote
			return StatusFromDuck("acl", ErrorData(ex).Message());
		}
	}

	//! spec 135: whose a session's state is - a tag of the principal's fingerprint (sha-256, 16 hex digits),
	//! never the fingerprint: a state carries over only to a session of the same principal
	static string PrincipalTag(const Principal &principal) {
		auto fingerprint = PrincipalIdentity(principal);
		unsigned char hash[32];
		if (mbedtls_sha256(reinterpret_cast<const unsigned char *>(fingerprint.data()), fingerprint.size(), hash, 0) !=
		    0) {
			return string();
		}
		static const char *hex = "0123456789abcdef";
		string out;
		for (idx_t i = 0; i < 8; i++) {
			out += hex[hash[i] >> 4];
			out += hex[hash[i] & 15];
		}
		return out;
	}

	//! spec 135: what the session holds now - its USE and view-as from the record, the settings its client SET, an
	//! open transaction and temp tables from its connection. False = say nothing this call: the session went away
	//! during it (a kill, a sweep, a swap - its state is not this node's to clear), it ran nothing on this node,
	//! or a statement or a pull holds its connection (that call's own response says what it changed).
	bool CurrentState(const string &handle, SessionState &out) {
		PolicyStore::SessionRef ref;
		if (!state->store->SessionRefOf(handle, ref)) {
			return false;
		}
		auto conn = state->ConnIfAny(handle);
		if (!conn) {
			return false;
		}
		out.principal = PrincipalTag(ref.principal);
		state->store->SessionUseOf(ref.id, out.use_catalog, out.use_schema);
		bool view_as = !state->store->SessionViewAsOf(ref.id).empty();
		std::unique_lock<std::mutex> guard(conn->exec, std::try_to_lock);
		if (!guard.owns_lock()) {
			return false;
		}
		auto &client = *conn->con->context;
		for (auto name : PORTABLE_SETTINGS) {
			Value value;
			auto found = client.TryGetCurrentSetting(Identifier(name), value);
			if (!found || found.GetScope() != SettingScope::LOCAL || value.IsNull()) {
				continue;
			}
			// only what differs from what a fresh session of this node reads (its GLOBAL, else the option's default): a
			// RESET writes the default as a LOCAL value, and the node's own values are never carried
			Value fresh;
			if (DatabaseInstance::GetDatabase(client).TryGetCurrentSetting(Identifier(name), fresh) && fresh == value) {
				continue;
			}
			out.settings.emplace_back(name, value.ToString());
		}
		// duckdb's own word, whoever began it (BeginTransaction, SQL BEGIN, a moved one): ended by COMMIT/ROLLBACK
		// on any path, it is autocommit again
		if (!client.transaction.IsAutoCommit()) {
			out.pinned.emplace_back("transaction");
		}
		// spec 181: a temp table the session's scripts made pins nothing - the next node's scripts make it again (the
		// rows the client wrote into it do not carry); one the client made, or dropped and made again, pins
		for (auto &entry : TempCatalogEntries(client)) {
			if (!conn->ScriptTemp(entry.first, entry.second)) {
				out.pinned.emplace_back("temp");
				break;
			}
		}
		if (view_as) {
			out.pinned.emplace_back("view_as");
		}
		return true;
	}

	//! spec 135: the session-state cookie of the response, when the state differs from what the request carried.
	//! Called after the call's work, before its response goes out (ServerCallContext::AddHeader: a middleware's
	//! headers are sent before the handler runs). Never fails the call; a state it cannot read is not sent.
	void SendState(const flight::ServerCallContext &context, const string &handle) {
		try {
			SessionState now;
			if (!CurrentState(handle, now)) {
				return;
			}
			auto encoded = EncodeSessionState(now);
			if (encoded != StateCookieFromHeaders(CookieHeadersOf(context))) {
				context.AddHeader("set-cookie", SessionStateSetCookie(encoded));
			}
		} catch (std::exception &) { // NOLINT: the cookie is a convenience of the client's, never the call's outcome
		}
	}

	//! spec 135: what SessionFor read of a cookie this node did not know, for UnderSession to finish once the call's
	//! own mode (x-acl-view-as) is in place
	struct Takeover {
		SessionStateRead read = SessionStateRead::ABSENT;
		SessionState carried;
		//! another principal's state (a stolen or shared jar, or the same subject's roles changed): nothing of it
		//! carries, but a pin it states still refuses once - and a transaction it states is aborted
		bool foreign = false;
		//! the new session's connection, held from before its binding to the cookie until the takeover is done: a
		//! concurrent call on the cookie waits for it, never runs on a session not yet restored
		shared_ptr<FlightDoorState::SessionConn> conn;
		std::unique_lock<std::mutex> hold;
		//! the takeover finished (restored, refused or both); a session bound but not finished is ended, so the next
		//! call reads the state again
		bool done = false;
	};

	//! spec 135: a session this node did not know, opened for a client whose state cookie is its principal's. The
	//! portable part is restored through the client's own paths - USE as `SET schema`, each setting as a SET, under
	//! the session's prefix, so each is judged as if the client sent it now - pinned or not. A lost transaction is
	//! begun here and aborted (duckdb's own state: every statement refused until ROLLBACK, a COMMIT commits nothing),
	//! so no part of it runs in autocommit. Anything not carried - a pin, an item that did not restore, an unreadable
	//! state - refuses this call, once, naming all of it; the connection works on.
	arrow::Status TakeOverState(const flight::ServerCallContext &context, const string &handle, Takeover &moving) {
		auto &conn = *moving.conn; // held (moving.hold) since before the session was bound to the cookie
		auto refuse = [&](const char *code, const string &what) {
			state->store->AuditSessionMove("flight", handle, true, code, what);
			return arrow::Status::Invalid("acl: the session moved to another node and " + what +
			                              "; the statement did not run, the connection works on");
		};
		auto &carried = moving.carried;
		bool declared = !DeclaredRole(context).empty();
		bool unreadable = moving.read == SessionStateRead::UNREADABLE;
		vector<string> lost;
		if (unreadable) {
			// what it held is unknown - a transaction among it, perhaps: aborted as one would be (fail closed)
			lost = {"context", "transaction"};
		}
		for (auto &pin : carried.pinned) {
			// a call that declares the view-as mode was put in it again (DeclaredViewAs): that pin is answered; another
			// principal's is no mode of the caller's
			if (!(pin == "view_as" && (declared || moving.foreign))) {
				lost.push_back(pin);
			}
		}
		bool transaction = std::find(lost.begin(), lost.end(), "transaction") != lost.end();
		vector<string> restored, failed;
		TempScanScope temp_scan(conn.con->context.get());
		auto restore = [&](const string &what, const string &sql) {
			// through the client's own paths: the bound connection runs it as the session's principal (spec 200)
			bool ok = state->store->SessionUse(handle);
			if (ok) {
				// a USE's record that wrote nothing is an error (spec 151)
				ok = !conn.con->Query(sql)->HasError();
			}
			(ok ? restored : failed).push_back(what);
		};
		if (!unreadable && !moving.foreign) {
			// in the view-as mode a USE is not the client's to make (metadata only): the declared mode is the context
			if (!declared && !carried.use_catalog.empty()) {
				auto path = carried.use_schema.empty() ? carried.use_catalog
				                                       : NamePath::JoinKeys(carried.use_catalog, carried.use_schema);
				restore("USE", "SET schema = '" + StringUtil::Replace(path, "'", "''") + "'");
			} else if (!declared && !carried.use_schema.empty()) {
				restore("USE", "SET acl_use_schema = '" + StringUtil::Replace(carried.use_schema, "'", "''") + "'");
			}
			for (auto &setting : carried.settings) {
				// the codec admits the list's names only: the name below is never the client's text
				restore(setting.first,
				        "SET \"" + setting.first + "\" = '" + StringUtil::Replace(setting.second, "'", "''") + "'");
			}
		}
		if (transaction) {
			// begun here and aborted: duckdb refuses its statements until ROLLBACK, and the door's own guard
			// (MovedTxnGuardLocked) answers a COMMIT - no part of it runs in autocommit
			auto begun = DoorQuery(*conn.con, "BEGIN TRANSACTION");
			if (begun->HasError()) {
				return refuse("session_pinned", "lost its open transaction"); // not done: the session ends
			}
			ValidChecker::Invalidate(conn.con->context->ActiveTransaction(),
			                         "the session moved to another node and lost its open transaction");
			conn.moved_txn = true;
		}
		moving.done = true;
		if (!lost.empty() || !failed.empty()) {
			string what;
			if (unreadable) {
				what = "lost its session context (ROLLBACK to go on: if a transaction was open, nothing of it was "
				       "committed)";
			} else {
				if (!lost.empty()) {
					what = "lost " + SessionStateLost(lost);
				}
				if (!failed.empty()) {
					what += (what.empty() ? "" : " and ") + string("could not restore its ") +
					        StringUtil::Join(failed, ", ");
				}
				if (transaction) {
					what += " (ROLLBACK to go on: nothing of it was committed)";
				}
			}
			return refuse(unreadable     ? "session_unreadable"
			              : lost.empty() ? "session_unrestorable"
			                             : "session_pinned",
			              what);
		}
		if (!restored.empty()) {
			state->store->AuditSessionMove("flight", handle, false, "", StringUtil::Join(restored, ", "));
		}
		return arrow::Status::OK();
	}

	//! spec 135: a takeover that did not finish leaves no session behind: the next call on the cookie reads the state
	//! again, rather than running on a session bound but never restored
	void AbandonTakeover(const string &handle, Takeover &moving) {
		if (moving.hold.owns_lock()) {
			moving.hold.unlock();
		}
		state->store->SessionClose(handle);
		state->DropConn(handle);
	}

	//! spec 280: the call's token was judged good
	static void Identified(const flight::ServerCallContext &context) {
		if (auto *raw = context.GetMiddleware(COOKIE_MIDDLEWARE_KEY)) {
			static_cast<CookieMiddleware *>(raw)->stranger.Leave();
		}
	}
	//! The connection's cookie id, from our own middleware (empty if unavailable).
	string CookieOf(const flight::ServerCallContext &context) {
		auto *raw = context.GetMiddleware(COOKIE_MIDDLEWARE_KEY);
		return raw ? static_cast<CookieMiddleware *>(raw)->id : string();
	}
	//! Did the client actually send the cookie back - the difference between a connection-long session
	//! and a per-call one. A freshly minted cookie (client sent none) is transient.
	bool ClientSentCookie(const flight::ServerCallContext &context) {
		auto *raw = context.GetMiddleware(COOKIE_MIDDLEWARE_KEY);
		return raw && !static_cast<CookieMiddleware *>(raw)->fresh;
	}
	//! Verify a token without opening a session and without learning why a bad one is bad.
	//! ignore_exp: spec 059's 'connect' binding - re-verifying the bearer of an EXISTING session
	//! tolerates a past exp (the session was established with a fresh one); signature, issuer,
	//! audience, nbf and roles are still enforced, so the token remains the cryptographic proof of
	//! identity F9 asks for - only its staleness is forgiven, and only against a live session of the
	//! same fingerprint. Establishment (SessionOpen) never ignores exp, under either binding.
	//! "" = verified; else the refusal's code (spec 227): the token was refused, or could not be judged.
	string VerifyQuietly(const string &token, Principal &out, string &reason, bool ignore_exp = false,
	                     int64_t *expires_at = nullptr) {
		return state->store->JudgeToken(token, out, reason, ignore_exp, expires_at);
	}

	//! The role a call declares (x-acl-view-as, percent-encoded): the last non-empty value; empty = none. The one
	//! reading both the guard in SessionFor and DeclaredViewAs use.
	static string DeclaredRole(const flight::ServerCallContext &context) {
		string role;
		for (const auto &header : context.incoming_headers()) {
			if (StringUtil::CIEquals(string(header.first), "x-acl-view-as") && !header.second.empty()) {
				role = StringUtil::URLDecode(string(header.second));
			}
		}
		return role;
	}

	//! spec 120.3 addendum: a connection that views the catalog as a role says so on every call (`x-acl-view-as:
	//! <role>`, percent-encoded), and the call runs in that mode - judged as `SET SESSION VIEW AS` is - or not at
	//! all. The mode is the connection's, not only the session's: a session the door seats afresh (an idle death, a
	//! node restart, another node behind a front) is put in it again, never left as the viewer's own.
	arrow::Status DeclaredViewAs(const flight::ServerCallContext &context, const string &handle) {
		auto role = DeclaredRole(context);
		if (role.empty()) {
			return arrow::Status::OK();
		}
		Principal viewer;
		string reason;
		PolicyStore::SessionRef ref;
		if (!state->store->SessionPrincipal(handle, viewer, reason) || !state->store->SessionRefOf(handle, ref)) {
			return SessionGone();
		}
		auto why = state->store->ViewAsRefusal(state->store->AdminRightsOf(viewer), role);
		if (!why.empty()) {
			// the reason, not the client's value: a role name the client sent stays out of the event
			state->store->AuditSessionRefused("flight", handle, "view_as", "x-acl-view-as refused");
			return arrow::Status::Invalid("acl: x-acl-view-as: " + why);
		}
		state->store->SessionMarkDeclaredViewAs(handle);
		if (state->store->SessionViewAsOf(ref.id) != role) {
			state->store->SessionViewAs(ref.id, role);
		}
		return arrow::Status::OK();
	}

	//! spec 201: a connection that sees the node's physical catalog as it is says so on every call
	//! (`x-acl-statement-mode: native`, what the JDBC driver's acl.mode=native sends) - judged on every call, so the
	//! connect of a principal without passthrough is refused, and one that lost it is refused at its next call
	arrow::Status DeclaredNative(const flight::ServerCallContext &context, const string &handle) {
		bool native = false;
		ARROW_RETURN_NOT_OK(StatementModeOfCall(context, native));
		if (!native) {
			return arrow::Status::OK();
		}
		Principal principal;
		string reason;
		if (!state->store->SessionPrincipal(handle, principal, reason)) {
			return SessionGone();
		}
		if (!state->store->AdminRightsOf(principal).passthrough) {
			state->store->AuditSessionRefused("flight", handle, "native", "x-acl-statement-mode refused");
			return arrow::Status::Invalid("acl: x-acl-statement-mode: native needs the passthrough scope - a native "
			                              "connection sees the node's physical catalog as it is");
		}
		return arrow::Status::OK();
	}

	//! spec 201: the door's own listing on a session runs in the call's mode - the physical catalog on a native
	//! connection
	static acl::BoundCall CallMode(const flight::ServerCallContext &context) {
		acl::BoundCall call;
		(void)StatementModeOfCall(context, call.native); // judged by DeclaredNative before the call ran
		return call;
	}

	//! What a session is bound to by a client's cookie: the doors share the store's bindings, each under keys of its
	//! own (spec 273)
	static string BindingOf(const string &cookie) {
		return "flight:" + cookie;
	}

	//! The caller's session (spec 050): the client's connection, identified by the cookie our
	//! middleware set. A call that returns the cookie reuses the connection's session - which is what
	//! lets a session own resources across calls - and only a session of the SAME principal; a call
	//! without the cookie gets a per-call session, closed on the way out (the cookie-less degradation:
	//! single-call RPCs still work, a session resource honestly refuses on the next call). The token
	//! is the authority of every call, verified BEFORE the session's idle clock is touched (F9); an
	//! unverifiable token falls through to the honest refusal it always earned, cookie or not.
	arrow::Result<string> SessionFor(const flight::ServerCallContext &context, bool &transient, Takeover &moving,
	                                 bool redeems = false) {
		auto token = TokenFromHeaders(context);
		if (token.empty()) {
			return SessionRefused("principal");
		}
		auto cookie = CookieOf(context);
		transient = !ClientSentCookie(context);
		string replacing; // the connection's session a swap ends - once, and only if, the new one opens
		if (!transient) {
			string handle;
			if (state->store->SessionHandleFor(BindingOf(cookie), handle)) {
				Principal caller;
				// under 'connect' the existing session's bearer may be stale; everything else about
				// it must still verify, and the fingerprint match below still gates (spec 059)
				string why;
				int64_t expires_at = 0;
				auto refused = VerifyQuietly(token, caller, why, !state->store->SessionExpEveryUse(), &expires_at);
				if (!refused.empty()) {
					state->store->AuditSessionRefused("flight", refused.c_str(), why);
					return SessionRefused(refused);
				}
				Identified(context);
				Principal current;
				string reason;
				if (state->store->SessionPrincipal(handle, current, reason)) {
					if (PrincipalIdentity(caller) == PrincipalIdentity(current)) {
						// the connection's own live session, same principal; a renewed token reaches who acts for it
						// before this call runs anything (spec 229)
						state->store->SessionRenewed(handle, token, expires_at);
						return handle;
					}
					// Re-authenticating as somebody else is a SWAP: open the new session FIRST, then
					// end this one (SessionBind below). Whatever refuses the new one - a drain (spec
					// 066), a cap, a group of another node (spec 096), a source down - leaves this one
					// alone: closing it first gave the client neither, and the old principal keeps
					// working until it leaves by itself.
					replacing = handle;
				}
			}
		}
		// spec 120.3 addendum: a connection that viewed the catalog as a role is never carried on by a fresh
		// session - one that died in the mode (idle, killed) or a swap away from it would run the client's
		// next statement as the viewer under the client's view-as label. A new connection sets the
		// mode again.
		// (A client that declares the mode on every call - x-acl-view-as, below - is put in it again instead; this
		// guards one that only SET it, and only while this node remembers: its memory, for a day.)
		if (!transient && !replacing.empty() && state->store->SessionInViewAs(replacing)) {
			state->store->AuditSessionRefused("flight", replacing, "view_as", "a swap on a view-as connection");
			return arrow::Status::Invalid("acl: this connection views the catalog as a role - another principal's "
			                              "token needs a connection of its own");
		}
		if (!transient && DeclaredRole(context).empty() && state->store->SessionViewAsEnded(BindingOf(cookie))) {
			state->store->AuditSessionRefused("flight", "view_as", "a view-as connection's session is gone");
			return arrow::Status::Invalid("acl: this connection's session viewed the catalog as a role and is gone - "
			                              "connect again");
		}
		// spec 135: a cookie this node does not know carries the session's state. Only its own principal's counts
		// (a stolen or shared jar is another principal's: nothing of it carries, as on a swap), and a connection
		// that viewed as a role and only SET the mode is not seated afresh - the 120.3 addendum's rule, across nodes
		if (!transient && replacing.empty()) {
			moving.read = DecodeSessionState(StateCookieFromHeaders(CookieHeadersOf(context)), moving.carried);
			if (moving.read == SessionStateRead::OK) {
				Principal caller;
				string why;
				auto refused = VerifyQuietly(token, caller, why);
				if (!refused.empty()) {
					state->store->AuditSessionRefused("flight", refused.c_str(), why);
					return SessionRefused(refused);
				}
				auto &pins = moving.carried.pinned;
				if (moving.carried.principal != PrincipalTag(caller)) {
					// another principal's state: nothing of it carries (only its pins, which still refuse once)
					moving.foreign = true;
					moving.carried.use_catalog.clear();
					moving.carried.use_schema.clear();
					moving.carried.settings.clear();
					pins.erase(std::remove(pins.begin(), pins.end(), "view_as"), pins.end());
					if (pins.empty()) {
						moving.read = SessionStateRead::ABSENT;
					}
				} else if (DeclaredRole(context).empty() &&
				           std::find(pins.begin(), pins.end(), "view_as") != pins.end()) {
					// not seated afresh: the pin in the client's own jar refuses each call until it connects anew. No
					// record is kept of it - a state the client writes never grows the node's memory
					state->store->AuditSessionRefused("flight", "view_as", "a moved view-as connection");
					return arrow::Status::Invalid("acl: this connection's session viewed the catalog as a role and is "
					                              "gone - connect again");
				}
			}
		}
		// Whoever reaches this point is new: no live session of their own resolved above. A draining
		// node seats nobody new (spec 066) - but a call without a cookie of a principal who holds the node's rights
		// (the addendum: SessionOpen decides, `per_call`) - and says WHY to everyone it refuses: a load balancer and a
		// driver both treat UNAVAILABLE as "go elsewhere", where a generic auth failure would read as bad credentials.
		// A cookie-less call redeeming what it holds is no NEW client (spec 134's addendum): its ticket or prepared
		// statement was minted here before the drain, and a connection-long session would keep working too
		auto despite_drain = transient && redeems;
		string placement;
		string refusal;
		vector<string> placement_groups;
		auto handle = state->store->SessionOpen(token, "flight", replacing, &placement, &placement_groups,
		                                        despite_drain, transient, &refusal);
		if (handle.empty()) {
			if (placement.empty() && state->store->Draining() && !despite_drain) {
				// what a draining node refuses answers as the drain: a connection-long session, a cookie-less call of a
				// principal who may not resume the node or whose token did not verify, and an operator's call refused
				// for the node's cap or its policy source. A node of another resource group says so below, to an
				// operator too.
				return flight::MakeFlightError(flight::FlightStatusCode::Unavailable,
				                               "acl: node is draining - not accepting new sessions");
			}
			if (!placement.empty()) {
				// spec 096: this node serves another resource group - UNAVAILABLE, like a drain, so a
				// front or a driver goes elsewhere; the sentence names groups and nothing else, and the
				// addendum's trailer names them for a front to seat the call there
				if (!placement_groups.empty()) {
					context.AddTrailer(RESOURCE_GROUPS_HEADER, ResourceGroupsHeader(placement_groups));
				}
				return flight::MakeFlightError(flight::FlightStatusCode::Unavailable, placement);
			}
			return SessionRefused(refusal);
		}
		Identified(context);
		// until the session is bound, a throw (ConnFor, the scripts, the bind) or a refusal leaves no session behind -
		// nobody else holds the handle, and the idle sweep would be its only end
		OpeningSession opening(*state, handle);
		if (!transient && moving.read != SessionStateRead::ABSENT) {
			// spec 135: held before it is bound - a concurrent call on the cookie finds the session and waits for its
			// connection until the takeover is done
			moving.conn = state->ConnFor(handle);
			moving.hold = std::unique_lock<std::mutex>(moving.conn->exec);
		}
		// spec 181: the session's scripts, as the node, on its own connection before its first statement - and before
		// a takeover restores what the client carried (UnderSession), so the client's own SETs override the
		// administrator's. A per-call session is a session too: it runs them each call. A session with none, on a node
		// with no limit of its own for the operators (spec 254), makes no connection here (a session that ran nothing
		// holds nothing on one - spec 135).
		vector<SessionScript> scripts;
		auto prepared = SessionScriptsOf(*state->store, handle, "flight", scripts);
		if (prepared && (!scripts.empty() || NodeHasOperatorLimit(state->db))) {
			auto conn = moving.conn ? moving.conn : state->ConnFor(handle);
			std::unique_lock<std::mutex> running;
			if (!moving.hold.owns_lock()) {
				running = std::unique_lock<std::mutex>(conn->exec);
			}
			prepared = RunSessionScripts(*state->store, *conn->con->context, handle, scripts, "flight");
			if (prepared) {
				conn->NoteScriptState(); // what they left pins no move (spec 135)
			}
		}
		if (!prepared) {
			// the session is not served: it ends here (the guard), before anyone holds it - the one it replaces
			// stays, as on any refusal of a new session (the audit has why: a `session` event, reason session_script)
			if (moving.hold.owns_lock()) {
				moving.hold.unlock();
			}
			moving.conn.reset();
			opening.note = "refused by a session script (spec 181)";
			return arrow::Status::UnknownError("acl: the session could not be prepared");
		}
		if (!transient) {
			state->store->SessionBind(BindingOf(cookie), handle); // ends the session it replaces, if any
		}
		opening.Release(); // bound (or the call's own, for a per-call one): UnderSession owns its end from here
		if (!replacing.empty()) {
			state->RetireConn(replacing); // and the old principal's connection with it
		}
		// spec 135: the state read above is restored by UnderSession, after the call's own mode is in place. A swap
		// is another principal: nothing of the old one's context is carried, and the response clears it (SendState)
		return handle;
	}

	//! Client-local settings over the protocol (spec 068): what a driver sets with session options
	//! (ADBC's `adbc.flight.sql.session.option.<name>`) lands as SQL SET on the session's own
	//! connection, through the same allowlist the SQL gate applies - so the two paths can never
	//! disagree. A per-call session has no connection to keep a setting on, so it is refused like
	//! any other session resource (spec 050).
	arrow::Result<flight::SetSessionOptionsResult>
	SetSessionOptions(const flight::ServerCallContext &context,
	                  const flight::SetSessionOptionsRequest &request) override {
		ARROW_RETURN_NOT_OK(RefuseActingSessionRpc(context, "a session option"));
		return UnderSession(context, [&](const string &handle) -> arrow::Result<flight::SetSessionOptionsResult> {
			if (!ClientSentCookie(context)) {
				return arrow::Status::Invalid("acl: a session option needs a connection-long session - echo the "
				                              "door's session cookie (a client has one from its second call on)");
			}
			auto conn = state->ConnFor(handle);
			ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *conn));
			flight::SetSessionOptionsResult result;
			for (auto &option : request.session_options) {
				if (!ClientSettingAllowed(option.first)) {
					result.errors[option.first] = {flight::SetSessionOptionErrorValue::kInvalidName};
					continue;
				}
				auto *text = std::get_if<std::string>(&option.second);
				bool erase = std::holds_alternative<std::monostate>(option.second);
				if (!text && !erase) {
					result.errors[option.first] = {flight::SetSessionOptionErrorValue::kInvalidValue};
					continue;
				}
				auto sql = erase ? "RESET \"" + option.first + "\""
				                 : "SET \"" + option.first + "\" = '" + StringUtil::Replace(*text, "'", "''") + "'";
				auto applied = DoorQuery(*conn->con, sql);
				if (applied->HasError()) {
					result.errors[option.first] = {flight::SetSessionOptionErrorValue::kInvalidValue};
				}
			}
			return result;
		});
	}

	//! The listed settings as this session currently renders them. Read through current_setting on
	//! the session's own connection - the door's, never the principal's (the function gate denies a
	//! principal current_setting, spec 052).
	arrow::Result<flight::GetSessionOptionsResult>
	GetSessionOptions(const flight::ServerCallContext &context, const flight::GetSessionOptionsRequest &) override {
		ARROW_RETURN_NOT_OK(RefuseActingSessionRpc(context, "a session option"));
		return UnderSession(context, [&](const string &handle) -> arrow::Result<flight::GetSessionOptionsResult> {
			flight::GetSessionOptionsResult result;
			if (!ClientSentCookie(context)) {
				return result; // a per-call session holds nothing
			}
			auto conn = state->ConnFor(handle);
			ARROW_ASSIGN_OR_RAISE(auto execution, LockLive(handle, *conn));
			for (const char *name : {"TimeZone", "Calendar"}) {
				auto value = DoorQuery(*conn->con, string("SELECT current_setting('") + name + "')");
				if (!value->HasError() && value->RowCount() == 1 && !value->Collection().GetValue(0, 0).IsNull()) {
					result.session_options[name] = value->Collection().GetValue(0, 0).ToString();
				}
			}
			return result;
		});
	}

	//! The driver's own end-of-connection signal (spec 050): closes our session when the token speaks
	//! for it - a stolen cookie alone ends nothing. Idempotent.
	arrow::Result<flight::CloseSessionResult> CloseSession(const flight::ServerCallContext &context,
	                                                       const flight::CloseSessionRequest &) override {
		ARROW_RETURN_NOT_OK(RefuseActingSessionRpc(context, "the session's close"));
		try {
			auto token = TokenFromHeaders(context);
			auto cookie = CookieOf(context);
			if (!token.empty() && !cookie.empty()) {
				string handle;
				if (state->store->SessionHandleFor(BindingOf(cookie), handle)) {
					Principal current, caller;
					string reason;
					if (state->store->SessionPrincipal(handle, current, reason) &&
					    VerifyQuietly(token, caller, reason, !state->store->SessionExpEveryUse()).empty() &&
					    PrincipalIdentity(caller) == PrincipalIdentity(current)) {
						state->store->SessionClose(handle); // also drops the cookie binding
						state->RetireConn(handle);
					}
				}
			}
			return flight::CloseSessionResult {flight::CloseSessionStatus::kClosed};
		} catch (std::exception &ex) {
			return StatusFromDuck("acl", ErrorData(ex).Message());
		}
	}

	arrow::Result<std::shared_ptr<arrow::Schema>> SchemaOf(PreparedStatement &prepared) {
		return SchemaFor(prepared.GetTypes(), prepared.GetNames());
	}

	//! duckdb names columns with `Identifier`; the Arrow converter takes plain strings, so the one
	//! conversion happens here rather than at both call sites.
	arrow::Result<std::shared_ptr<arrow::Schema>> SchemaFor(const vector<LogicalType> &types_p,
	                                                        const vector<Identifier> &names) {
		Connection con(state->db);
		return SchemaFor(types_p, names, con.context->GetClientProperties());
	}
	//! ... with the properties the arrays will be built with: schema and batches must agree on the
	//! layout (spec 070 - a stream lives long enough for a GLOBAL arrow setting to change under it)
	arrow::Result<std::shared_ptr<arrow::Schema>>
	SchemaFor(const vector<LogicalType> &types_p, const vector<Identifier> &names, ClientProperties properties) {
		// A type the binder could not resolve at prepare - a parameter, or a DML whose injected
		// write-check rides on one (spec 024) - arrives here as UNKNOWN, which Arrow cannot spell.
		// The promise degrades to VARCHAR, the wire default; what a fetch actually streams is built
		// from the *executed* result, which is always concretely typed. Found by a real driver
		// preparing an INSERT under an RLS grant: the result column of the rewritten statement was
		// UNKNOWN and the promised-schema conversion threw.
		vector<LogicalType> types = types_p;
		for (auto &type : types) {
			if (type.id() == LogicalTypeId::UNKNOWN) {
				type = LogicalType::VARCHAR;
			}
		}
		vector<string> plain;
		plain.reserve(names.size());
		for (auto &name : names) {
			plain.push_back(name.GetIdentifierName());
		}
		ArrowSchema schema;
		// a GEOMETRY's coordinate system goes into the field's geoarrow metadata, and is looked up in the catalog: in
		// the statement's transaction where one runs
		auto &context = *properties.client_context;
		auto convert = [&]() {
			ArrowConverter::ToArrowSchema(&schema, types, plain, properties);
		};
		if (context.transaction.HasActiveTransaction()) {
			convert();
		} else {
			context.RunFunctionInTransaction(convert);
		}
		ARROW_ASSIGN_OR_RAISE(auto imported, arrow::ImportSchema(&schema));
		return WithTypeNames(imported, types, {}); // spec 115: the type a tool shows
	}

	shared_ptr<FlightDoorState> state;
};

//! spec 140: the pair a watched Flight door serves. gRPC asks its certificate-config fetcher at the server's
//! start and for new handshakes, and takes a new config only when this hands one out (RELOAD_NEW); the
//! watcher sets a renewed pair only once it checked, so gRPC never sees a broken one and keeps the last it
//! took. The pair stays in memory - no copy of the key on disk.
struct FlightCertificateFeed {
	std::mutex lock;
	string cert_pem;
	string key_pem;
	uint64_t generation = 0; // pairs set
	uint64_t taken = 0;      // the generation gRPC holds

	void Set(const string &cert, const string &key) {
		std::lock_guard<std::mutex> guard(lock);
		cert_pem = cert;
		key_pem = key;
		generation++;
	}

	static grpc_ssl_certificate_config_reload_status Fetch(void *self, grpc_ssl_server_certificate_config **config) {
		auto *feed = static_cast<FlightCertificateFeed *>(self);
		std::lock_guard<std::mutex> guard(feed->lock);
		if (feed->taken == feed->generation) {
			return GRPC_SSL_CERTIFICATE_CONFIG_RELOAD_UNCHANGED;
		}
		grpc_ssl_pem_key_cert_pair pair {feed->key_pem.c_str(), feed->cert_pem.c_str()};
		*config = grpc_ssl_server_certificate_config_create(nullptr, &pair, 1);
		if (!*config) {
			return GRPC_SSL_CERTIFICATE_CONFIG_RELOAD_FAIL; // gRPC keeps the config it holds
		}
		feed->taken = feed->generation;
		return GRPC_SSL_CERTIFICATE_CONFIG_RELOAD_NEW;
	}
};

//! gRPC's C++ credentials wrap C ones only through a protected constructor; the fetcher's are C ones
class FetchedServerCredentials final : public grpc::ServerCredentials {
public:
	explicit FetchedServerCredentials(grpc_server_credentials *credentials) : grpc::ServerCredentials(credentials) {
	}
};

std::shared_ptr<grpc::ServerCredentials> FeedCredentials(FlightCertificateFeed &feed) {
	grpc_init(); // the C calls below before any C++ object holds the library; balanced at the end
	auto *options = grpc_ssl_server_credentials_create_options_using_config_fetcher(
	    GRPC_SSL_DONT_REQUEST_CLIENT_CERTIFICATE, &FlightCertificateFeed::Fetch, &feed);
	auto *credentials = options ? grpc_ssl_server_credentials_create_with_options(options) : nullptr;
	std::shared_ptr<grpc::ServerCredentials> wrapped;
	if (credentials) {
		wrapped = std::make_shared<FetchedServerCredentials>(credentials);
	}
	grpc_shutdown();
	return wrapped;
}

//! A door that is listening: the server, the thread serving it, and the state its calls share.
struct ServedDoor {
	//! spec 140: first, so it outlives the server whose fetcher reads it
	shared_ptr<FlightCertificateFeed> feed;
	std::unique_ptr<AclFlightSqlServer> server;
	std::thread thread;
	shared_ptr<FlightDoorState> state;
	//! The database instance that opened it. The registry is per process and keyed by uri, so
	//! without this another instance could stop this door - and close ITS OWN sessions for the
	//! privilege (the 2026-09-03 review); and an instance that closed without acl_flight_stop left
	//! a door nobody could reclaim. The quack door has held the same since spec 063.
	weak_ptr<DatabaseInstance> owner;
	//! spec 140: the watcher of a door served from local files - it judges each renewal, sets a good one
	//! on the feed and reports it (the load report, a refusal's event). Declared last: it is stopped first
	//! when the door goes.
	unique_ptr<DoorCertificateWatcher> certificate;
};

//! spec 140: a directory only this process's user may enter, for the unix socket Arrow's own location
//! needs while the public port is ours (the builder hook's); removed with the socket right after Init
string MakeAnchorDirectory() {
	std::random_device random;
	auto base = std::filesystem::temp_directory_path();
	for (int attempt = 0; attempt < 8; attempt++) {
		auto name = "acl-flight-" + std::to_string(random()) + std::to_string(random());
		auto path = base / name;
		std::error_code error;
		if (std::filesystem::create_directory(path, error)) {
			std::filesystem::permissions(path, std::filesystem::perms::owner_all,
			                             std::filesystem::perm_options::replace, error);
			if (error) {
				std::filesystem::remove(path, error);
				break;
			}
			return path.string();
		}
	}
	throw IOException("acl_flight_serve: could not make a private directory for the door's internal socket");
}

void RemoveAnchor(const string &directory) {
	if (directory.empty()) {
		return;
	}
	std::error_code error;
	std::filesystem::remove_all(directory, error);
}

//! One server per listen uri, per process. Kept here rather than in the store: the store is policy,
//! and a listening socket is not.
//!
//! Never destroyed (spec 084's addendum, as the quack door's registry). A door nobody stopped is a serving
//! thread still joinable in its entry, and a static registry destroyed it among the static destructors:
//! std::terminate - the CLI that served a door and exited without acl_flight_stop aborted. A door is torn
//! down only by acl_flight_stop or by the reclaim of a later serve on its uri, both unchanged.
struct ServedDoors {
	std::mutex lock;
	std::unordered_map<string, ServedDoor> doors;

	static ServedDoors &Get() {
		static auto *doors = new ServedDoors();
		return *doors;
	}
};

//! At exit a door still serving stops (spec 084's addendum): its calls are cancelled, Serve() returns and
//! the serving thread is joined, before the static destructors run - gRPC's threads must not outlive the
//! statics they use. The doors are taken out of the registry under its lock and stopped outside it (a call
//! being cancelled may read the doors' gauges), and nothing is destroyed: the instance behind a door is left
//! as the process leaves it, as the quack door's is. Not on Windows: a loadable extension's exit handlers
//! run at DLL_PROCESS_DETACH, after the process has terminated every other thread, and gRPC's shutdown would
//! wait on threads that are gone; nothing runs past them there.
#ifndef _WIN32
void StopDoorsAtExit() {
	//! never destroyed, as the registry: what the handler takes out of it or locks - a door, its instance, the
	//! instance's connections - is kept, so no last reference is dropped here and nothing is torn down at exit
	struct Stopping {
		vector<ServedDoor> doors;
		vector<shared_ptr<DatabaseInstance>> instances;
		vector<shared_ptr<ClientContext>> contexts;
	};
	auto *stopping = new Stopping();
	{
		auto &doors = ServedDoors::Get();
		std::lock_guard<std::mutex> guard(doors.lock);
		for (auto &entry : doors.doors) {
			stopping->doors.push_back(std::move(entry.second));
		}
		doors.doors.clear();
	}
	for (auto &door : stopping->doors) {
		try {
			if (door.certificate) {
				door.certificate->Stop();
			}
			// every statement of the door's instance is interrupted, so a call executing one returns and the
			// shutdown is not held by it - a per-call session's connection too, which the door keeps in no list
			if (auto db = door.owner.lock()) {
				for (auto &context : db->GetConnectionManager().GetConnectionList()) {
					context->Interrupt();
					stopping->contexts.push_back(std::move(context));
				}
				stopping->instances.push_back(std::move(db));
			}
			auto now = std::chrono::system_clock::now();
			(void)door.server->Shutdown(&now);
			if (door.thread.joinable()) {
				door.thread.join();
			}
		} catch (...) { // NOLINT: nothing may escape an exit handler
		}
	}
}

//! Registered once, when the first door is up - not before: exit handlers and static destructors run in the
//! reverse order of their registration, so a static made after the handler (Arrow's default memory pool, made
//! at its first use) is destroyed BEFORE the handler stops the doors, while a call may still use it ("cannot
//! create default memory pool", abort). The server is up by then, and what a call uses is made here first: the
//! pool, the CPU memory manager every DoGet batch is serialized through (`Buffer::ViewOrCopy`), and the IPC
//! writer's null buffer (a function-static of `RecordBatchSerializer::VisitArray`, put in every array without a
//! validity bitmap) - made at the first DoGet, both were gone while a stream still wrote: a SIGSEGV at exit in
//! CPUMemoryManager::ViewBufferFrom, or in ~FlightPayload releasing the null buffer's copy.
void RegisterDoorsExitStop() {
	static std::once_flag once;
	std::call_once(once, [] {
		(void)arrow::default_memory_pool();
		(void)arrow::default_cpu_memory_manager();
		arrow::Int64Builder column;
		std::shared_ptr<arrow::Array> values;
		if (column.Append(0).ok() && column.Finish(&values).ok()) {
			auto batch = arrow::RecordBatch::Make(arrow::schema({arrow::field("x", arrow::int64())}), 1, {values});
			(void)arrow::ipc::SerializeRecordBatch(*batch, arrow::ipc::IpcWriteOptions::Defaults());
		}
		std::atexit(StopDoorsAtExit);
	});
}
#else
void RegisterDoorsExitStop() {
}
#endif

//! `grpc://host:port`, or a bare `host:port` for convenience. Returned by value because everything
//! after this point needs the host to decide whether serving it in the clear is acceptable.
arrow::Result<flight::Location> ParseListenUri(const string &uri, string &host_out, int &port_out) {
	auto text = StringUtil::Contains(uri, "://") ? uri : "grpc://" + uri;
	ARROW_ASSIGN_OR_RAISE(auto location, flight::Location::Parse(text));
	// Read back from the parsed form rather than from what was passed in: `Location` normalises, and
	// the host is what decides below whether serving this address in the clear is acceptable.
	auto normalised = location.ToString();
	auto host_start = normalised.find("://");
	host_start = host_start == string::npos ? 0 : host_start + 3;
	// A bracketed IPv6 literal (`[::1]:port`) carries colons inside the host, so the port is the
	// colon AFTER the closing bracket - splitting on the first colon would take one from inside the
	// address (the review's finding, which the `any address` promise now invites).
	size_t host_end;
	if (host_start < normalised.size() && normalised[host_start] == '[') {
		auto close = normalised.find(']', host_start);
		host_out = normalised.substr(host_start, close == string::npos ? string::npos : close - host_start + 1);
		host_end = (close != string::npos) ? normalised.find(':', close) : string::npos;
	} else {
		host_end = normalised.find(':', host_start);
		host_out = normalised.substr(host_start, host_end == string::npos ? string::npos : host_end - host_start);
	}
	port_out = host_end == string::npos ? 0 : std::atoi(normalised.c_str() + host_end + 1);
	return location;
}

//! acl_flight_serve(uri): start the Flight SQL door in this process.
void AclFlightServeFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		if (FlatVector::IsNull(args.data[0], row)) {
			throw BinderException("acl_flight_serve: the listen uri is required");
		}
		auto uri = FlatVector::GetData<string_t>(args.data[0])[row].GetString();
		auto &store = StoreOf(state);

		// spec 053: a cert+key turn the door to TLS - read as inline PEM or through duckdb's own
		// filesystem (a path, or an object-store URI over httpfs). Both or neither: a key without a
		// cert cannot serve, and saying so beats a cryptic gRPC init error.
		bool has_cert = args.ColumnCount() > 1 && !FlatVector::IsNull(args.data[1], row);
		bool has_key = args.ColumnCount() > 2 && !FlatVector::IsNull(args.data[2], row);
		if (has_cert != has_key) {
			throw BinderException("acl_flight_serve: TLS needs both a certificate and a key - "
			                      "acl_flight_serve(uri, cert, key)");
		}
		bool has_tls = has_cert && has_key;

		string host;
		int port = 0;
		auto location = ParseListenUri(uri, host, port);
		if (!location.ok()) {
			throw BinderException("acl_flight_serve: %s", location.status().ToString());
		}
		// the preconditions both doors share (acl_door_common): a cleartext Flight door has no
		// explicit cleartext mode, so without a certificate it is loopback-only, full stop
		RefuseUnlessServable(context, store, "acl_flight_serve", host, has_tls, false);
		if (has_tls) {
			// build the location as grpc+tls whatever scheme was written: the certificate is the
			// intent, and a plain grpc:// location would start a cleartext listener beside the certs
			auto tls_location = flight::Location::ForGrpcTls(host, port);
			if (!tls_location.ok()) {
				throw BinderException("acl_flight_serve: %s", tls_location.status().ToString());
			}
			location = tls_location;
		}
		// spec 140: a pair given as local files is watched - Arrow builds its credentials from PEM once, so
		// the public port is added by the builder hook with credentials gRPC refetches (the feed below), and
		// Arrow's location becomes a unix socket nothing can reach (its path is unlinked after Init)
		string cert_arg, key_arg;
		if (has_tls) {
			cert_arg = FlatVector::GetData<string_t>(args.data[1])[row].GetString();
			key_arg = FlatVector::GetData<string_t>(args.data[2])[row].GetString();
		}
		auto refresh = DoorCertificateRefresh(*context.db);
		bool watch = has_tls && refresh > 0 && IsLocalCertificatePath(cert_arg) && IsLocalCertificatePath(key_arg);
		string anchor;
		auto public_location = *location;
		// a door never fails to serve for being watched: no private directory (a read-only root and no writable
		// TMPDIR), no unix socket, gRPC refusing the credentials or the anchor's Init - each serves as before spec
		// 140, the pair read once, and the load report says why (anchor_unavailable)
		bool anchor_unavailable = false;
		if (watch) {
			try {
				anchor = MakeAnchorDirectory();
				auto unix_location = flight::Location::ForGrpcUnix(anchor + "/flight.sock");
				if (unix_location.ok()) {
					location = unix_location;
				} else {
					RemoveAnchor(anchor);
					anchor.clear();
					anchor_unavailable = true;
				}
			} catch (std::exception &) {
				anchor_unavailable = true;
			}
			watch = !anchor_unavailable;
		}

		auto &doors = ServedDoors::Get();
		// Reclaim a door left behind by an instance that closed without acl_flight_stop, BEFORE
		// binding, so its port is actually free; a live instance's door on this uri is refused,
		// untouched. The teardown runs outside the registry lock, as the quack door's does.
		{
			ServedDoor zombie;
			bool reclaim = false;
			{
				std::lock_guard<std::mutex> guard(doors.lock);
				auto entry = doors.doors.find(uri);
				if (entry != doors.doors.end()) {
					if (!entry->second.owner.expired()) {
						throw BinderException("acl_flight_serve: a door is already listening on %s", uri);
					}
					zombie = std::move(entry->second);
					doors.doors.erase(entry);
					reclaim = true;
				}
			}
			if (reclaim) {
				(void)zombie.server->Shutdown();
				if (zombie.thread.joinable()) {
					zombie.thread.join();
				}
			}
		}
		std::lock_guard<std::mutex> guard(doors.lock);
		if (doors.doors.count(uri) > 0) {
			throw BinderException("acl_flight_serve: a door is already listening on %s", uri);
		}

		ServedDoor door;
		door.owner = context.db;
		door.state = make_shared_ptr<FlightDoorState>(*context.db, SharedStoreOf(state));
		door.server = std::make_unique<AclFlightSqlServer>(door.state);
		flight::FlightServerOptions options(*location);
		// spec 058: the Arrow Flight SQL JDBC driver (DBeaver) opens a connection by calling the
		// Handshake RPC, and a server with no auth_handler answers it "This service does not have an
		// authentication mechanism enabled" - so the driver cannot even connect, though pyarrow and
		// ADBC, which never handshake, work. The door's handler keeps that a no-op success (the real
		// gate is the per-call `authorization: Bearer` header every RPC still carries), and spec 064
		// adds the two pre-auth answers: the `discover-auth` payload reads the discovery document,
		// and a BasicAuth handshake runs the IdP-gated password grant (the middleware below).
		options.auth_handler = std::make_shared<AclDoorAuthHandler>(door.state);
		string cert_pem, key_pem;
		if (has_tls) {
			try {
				cert_pem = ReadPemArg(context, cert_arg, "certificate", "acl_flight_serve");
				key_pem = ReadPemArg(context, key_arg, "key", "acl_flight_serve");
			} catch (...) {
				RemoveAnchor(anchor);
				throw;
			}
		}
		if (watch) {
			// the pair is judged here, as Arrow's Init judged it: gRPC takes the feed's first pair as it is
			string not_after, error_class;
			if (!CheckCertificatePair(cert_pem, key_pem, not_after, error_class)) {
				RemoveAnchor(anchor);
				throw IOException("acl_flight_serve: the certificate and key are not a pair (%s)", error_class);
			}
			door.feed = make_shared_ptr<FlightCertificateFeed>();
			door.feed->Set(cert_pem, key_pem);
			auto credentials = FeedCredentials(*door.feed);
			if (credentials) {
				auto public_address = host + ":" + std::to_string(port);
				options.builder_hook = [credentials, public_address](void *raw) {
					static_cast<grpc::ServerBuilder *>(raw)->AddListeningPort(public_address, credentials);
				};
			} else {
				RemoveAnchor(anchor);
				anchor.clear();
				door.feed.reset();
				watch = false;
				anchor_unavailable = true;
				options.location = public_location;
				options.tls_certificates.push_back(flight::CertKeyPair {cert_pem, key_pem});
			}
		} else if (has_tls) {
			options.tls_certificates.push_back(flight::CertKeyPair {cert_pem, key_pem});
		}
		// spec 188: Arrow lifts gRPC's bound on a received message (SetMaxReceiveMessageSize(-1)) before it runs
		// the hook, and a client's batch is held whole while it is read - so the door bounds it again
		Value max_message_value;
		int max_message = -1;
		if (context.TryGetCurrentSetting("acl_flight_max_message_bytes", max_message_value) &&
		    !max_message_value.IsNull() && max_message_value.GetValue<int64_t>() > 0) {
			max_message = NumericCast<int>(max_message_value.GetValue<int64_t>());
		}
		auto first_messages = std::make_shared<FlightFirstMessages>(); // spec 269
		auto bound_messages = [max_message, first_messages](std::function<void(void *)> then) {
			return [max_message, first_messages, then](void *raw) {
				auto &builder = *static_cast<grpc::ServerBuilder *>(raw);
				builder.SetMaxReceiveMessageSize(max_message);
				// spec 273: a port another process listens on is refused, not shared with it
				builder.AddChannelArgument(GRPC_ARG_ALLOW_REUSEPORT, 0);
				std::vector<std::unique_ptr<grpc::experimental::ServerInterceptorFactoryInterface>> interceptors;
				interceptors.push_back(std::make_unique<FlightFirstMessageFactory>(first_messages));
				builder.experimental().SetInterceptorCreators(std::move(interceptors));
				if (then) {
					then(raw);
				}
			};
		};
		options.builder_hook = bound_messages(options.builder_hook);
		// spec 050: the cookie identifies a client connection, which is what lets a session persist
		std::shared_ptr<flight::ServerMiddlewareFactory> cookie_factory =
		    std::make_shared<CookieMiddlewareFactory>(door.state->db, door.state->store);
		options.middleware.emplace_back(string(COOKIE_MIDDLEWARE_KEY), std::move(cookie_factory));
		// spec 064: a BasicAuth Handshake becomes the IdP-gated password grant; TLS-only by refusal
		options.middleware.emplace_back(string("acl-password-handshake"),
		                                std::make_shared<PasswordHandshakeFactory>(door.state, has_tls));
		try {
			RequirePortFree(host, port, "acl_flight_serve");
		} catch (...) {
			RemoveAnchor(anchor);
			throw;
		}
		auto init = door.server->Init(options);
		// spec 140: the anchor's path goes either way - after Init its listener holds the socket, and no
		// path is left to connect to
		RemoveAnchor(anchor);
		if (!init.ok() && watch) {
			// a platform whose gRPC binds no unix socket, or the public port refused: once more as before
			// spec 140 - Arrow's own TLS on the public address, the pair read once - so a door never fails to
			// serve for being watched. A port in use fails this second Init too, and says so.
			auto fallback = options;
			fallback.location = public_location;
			fallback.builder_hook = bound_messages(nullptr);
			fallback.tls_certificates = {flight::CertKeyPair {cert_pem, key_pem}};
			door.server = std::make_unique<AclFlightSqlServer>(door.state);
			init = door.server->Init(fallback);
			watch = false;
			anchor_unavailable = true;
			door.feed.reset();
		}
		if (!init.ok()) {
			// Init binds the listen address (and loads the TLS material): what fails here is the
			// environment - a port in use, an address that is not ours - not the policy, so it is an
			// IO error (the error contract, website/docs/security.md section 8)
			throw IOException("acl_flight_serve: %s", init.ToString());
		}
		if (has_tls) {
			// spec 140: what the load report says of the door's certificate; a watched door's watcher keeps
			// saying it (it judges each renewal, sets a good one on the feed gRPC fetches, reports a refusal)
			weak_ptr<PolicyStore> weak_store = door.state->store;
			auto key = "flight " + uri;
			auto report = [weak_store, key](const DoorCertificateStatus &status, bool failed) {
				auto store_now = weak_store.lock();
				if (!store_now) {
					return;
				}
				store_now->NoteDoorCertificate(key, status);
				if (failed) {
					store_now->AuditDoor("flight", "certificate_refresh_failed", false, "unavailable",
					                     "acl: the door's renewed certificate was not taken (" + status.error + ")");
				}
			};
			if (watch) {
				auto feed = door.feed;
				door.certificate = make_uniq<DoorCertificateWatcher>(
				    "flight", LocalCertificatePath(cert_arg), LocalCertificatePath(key_arg), refresh, cert_pem, key_pem,
				    [feed](const string &cert, const string &key) {
					    feed->Set(cert, key); // gRPC takes it at its next fetch, a new handshake
					    return true;
				    },
				    report);
			} else {
				DoorCertificateStatus status;
				status.door = "flight";
				status.refreshed_at = std::chrono::duration_cast<std::chrono::seconds>(
				                          std::chrono::system_clock::now().time_since_epoch())
				                          .count();
				string error_class;
				CheckCertificatePair(cert_pem, key_pem, status.not_after, error_class);
				if (anchor_unavailable) {
					status.error = "anchor_unavailable"; // watched it would be, but it reads its pair once
				}
				report(status, false);
			}
		}
		// Serve() blocks for the life of the door, so it gets a thread of its own; Shutdown() is what
		// ends it, and acl_flight_stop is the only thing that calls that.
		auto *serving = door.server.get();
		door.thread = std::thread([serving]() { (void)serving->Serve(); });
		doors.doors.emplace(uri, std::move(door));
		RegisterDoorsExitStop();

		result.SetValue(row, Value(uri));
	}
}

//! acl_flight_stop(uri): close it, and end the sessions it served - a door is the only thing that
//! knows it closed (spec 041's reasoning, unchanged here).
void AclFlightStopFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (idx_t row = 0; row < args.size(); row++) {
		auto uri = FlatVector::GetData<string_t>(args.data[0])[row].GetString();
		auto &doors = ServedDoors::Get();
		ServedDoor door;
		{
			std::lock_guard<std::mutex> guard(doors.lock);
			auto entry = doors.doors.find(uri);
			if (entry == doors.doors.end()) {
				throw BinderException("acl_flight_stop: no door of ours is listening on %s", uri);
			}
			// another instance's door is not ours to stop: the sessions closed below would be
			// THIS instance's, and the door that died would be theirs
			if (entry->second.owner.lock().get() != state.GetContext().db.get()) {
				throw BinderException("acl_flight_stop: the door on %s belongs to another database instance", uri);
			}
			door = std::move(entry->second);
			doors.doors.erase(entry);
		}
		door.certificate.reset(); // spec 140: its watcher first, then what it reported
		StoreOf(state).ForgetDoorCertificate("flight " + uri);
		auto shutdown = door.server->Shutdown();
		if (door.thread.joinable()) {
			door.thread.join();
		}
		door.state->CloseAllConns();
		auto closed = StoreOf(state).SessionCloseAll();
		result.SetValue(row, Value(uri + " (" + std::to_string(closed) + " session(s) closed)" +
		                           (shutdown.ok() ? "" : " [" + shutdown.ToString() + "]")));
	}
}

} // namespace

void RegisterAclFlightDoor(ExtensionLoader &loader, shared_ptr<PolicyStore> store) {
	// the door's state gauge (spec 069): doors of this instance serving right now. Through the
	// registry in the object cache, which exists before the pipeline is attached.
	{
		auto &db = loader.GetDatabaseInstance();
		auto hooks = store->hooks; // the instance's registry, or the private one (AuditHooks::Reach)
		weak_ptr<DatabaseInstance> weak_db = db.shared_from_this();
		hooks->Gauges().Register("acl.door.state", {{"door", "flight"}}, "{door}", "doors serving right now",
		                         [weak_db]() -> int64_t {
			                         auto locked = weak_db.lock();
			                         if (!locked) {
				                         return 0;
			                         }
			                         auto &doors = ServedDoors::Get();
			                         std::lock_guard<std::mutex> guard(doors.lock);
			                         int64_t count = 0;
			                         for (auto &entry : doors.doors) {
				                         if (entry.second.owner.lock().get() == locked.get()) {
					                         count++;
				                         }
			                         }
			                         return count;
		                         });
		// spec 070: result streams open right now, across this instance's doors - a fleet of
		// forgotten cursors shows here before it shows as a session that will not run its next statement
		hooks->Gauges().Register("acl.door.streams_open", {{"door", "flight"}}, "{stream}",
		                         "result streams being pulled right now", [weak_db]() -> int64_t {
			                         auto locked = weak_db.lock();
			                         if (!locked) {
				                         return 0;
			                         }
			                         auto &doors = ServedDoors::Get();
			                         std::lock_guard<std::mutex> guard(doors.lock);
			                         int64_t open = 0;
			                         for (auto &entry : doors.doors) {
				                         if (entry.second.owner.lock().get() == locked.get() && entry.second.state) {
					                         open += entry.second.state->open_streams.load();
				                         }
			                         }
			                         return open;
		                         });
	}
	auto v = LogicalType::VARCHAR;
	auto register_door = [&](const string &name, vector<vector<LogicalType>> signatures, const scalar_function_t &fn,
	                         bool special_nulls) {
		ScalarFunctionSet set((Identifier(name)));
		for (auto &arguments : signatures) {
			ScalarFunction function(Identifier(name), std::move(arguments), v, fn);
			MarkAclScalar(function, store);
			// the serve body must run even when a cert/key argument is NULL, or duckdb's default null
			// propagation returns NULL without ever reaching the cert-without-key guard - a served
			// door that silently does not start (the review's finding)
			if (special_nulls) {
				function.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
			}
			set.AddFunction(function);
		}
		loader.RegisterFunction(set);
	};
	// spec 053: acl_flight_serve(uri) serves in the clear on localhost; (uri, cert, key) serves TLS
	// and may bind any address.
	register_door("acl_flight_serve", {{v}, {v, v, v}}, AclFlightServeFunc, true);
	register_door("acl_flight_stop", {{v}}, AclFlightStopFunc, false);
}

} // namespace acl
} // namespace duckdb
