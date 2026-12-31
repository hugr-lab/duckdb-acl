#!/usr/bin/env python3
"""Regenerate the acl-owned rename copies of quack server TUs (spec 063).

The embedded quack server (third_party/quack, pinned) reads a handful of `quack_*`
extension settings and drains client streams through a `scan_data_from_quack_client`
table function. For a clean co-load with a standalone quack (Strategy B, spec 063)
everything acl registers is `acl_quack_*`-named — so the embedded server must READ the
acl_-prefixed names. These few TUs carry those literals; this script copies them from
the submodule and rewrites ONLY those exact literals, leaving all logic untouched.

Run after bumping the `third_party/quack` submodule:  python3 src/quack_embed/sync.py
It overwrites src/quack_embed/<file> and fails loudly if an expected literal is gone
(upstream moved it — re-audit the read sites before trusting the rename).

When duckdb carries patches for quack (`.github/patches/extensions/quack/`, applied to the loadable
client through APPLY_PATCHES in its quack.cmake), the embedded server - the same commit, built against
the same duckdb - takes them too: the copies come from a scratch copy of the submodule's `src` with
those patches applied first, the two never diverge, and a patch that stops applying fails the sync.
A pin duckdb builds without patches (v2.0.0's) is copied as it is.
PATCHES below are the embed's own: two calls around quack's statement driver - spec 074's profile
arming before the statement, spec 069's audit hook after it - and spec 077's fetch window in the
FETCH handler. (From 2026-09-17 to 2026-09-22 the driver itself was ours, while duckdb ended a
failing delegated query twice - #25887, fixed in #25978.) PRISTINE_GUARDS name quack text acl
repeats rather than patches (the wire options of the window's empty batch): a change fails the sync.

The http server (acl_quack_http_server.cpp) is NOT generated here: it carries real
logic changes (TLS, /.well-known, public bind, registry) and is hand-maintained.
"""
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SUB = ROOT / "third_party" / "quack" / "src"
OUT = ROOT / "src" / "quack_embed"
DUCKDB_PATCHES = ROOT / "duckdb" / ".github" / "patches" / "extensions" / "quack"
DUCKDB_QUACK_CONFIG = ROOT / "duckdb" / ".github" / "config" / "extensions" / "quack.cmake"

# Exact literal renames applied to every generated file. Setting names and the drain
# function name only — never a blanket quack_ -> acl_quack_ (that would corrupt error
# messages, wire tags and class-name strings).
RENAMES = {
    '"quack_authentication_function"': '"acl_quack_authentication_function"',
    '"quack_authorization_function"': '"acl_quack_authorization_function"',
    '"quack_prepare_inline_rows"': '"acl_quack_prepare_inline_rows"',
    '"quack_debug_emit_delay_ms"': '"acl_quack_debug_emit_delay_ms"',
    '"quack_target_batch_bytes"': '"acl_quack_target_batch_bytes"',
    '"quack_rebalance_buffer_bytes"': '"acl_quack_rebalance_buffer_bytes"',
    # quack 536effa renamed its quack_fetch_producer_buffer_bytes; acl's setting keeps its name (spec 133)
    '"quack_server_stream_buffer_bytes"': '"acl_quack_fetch_producer_buffer_bytes"',
    '"quack_enable_reconnects"': '"acl_quack_enable_reconnects"',
    '"quack_cache_max_rows"': '"acl_quack_cache_max_rows"',
    '"quack_result_ttl"': '"acl_quack_result_ttl"',
    # bare token (unquoted): the drain name appears inside an "INSERT ... FROM <name>(%s)"
    # format string, in the function registration, and in error text — rename all, consistently.
    'scan_data_from_quack_client': 'acl_quack_scan_data',
}

# Exact-text patches applied after the renames: acl's own hooks into the server's logic, each
# guarded like a rename - an anchor that is gone fails the sync, so an upstream change of the
# patched site is re-audited rather than silently dropped. Keep these few and small.
PATCHES = {
    # spec 245: a client's batch waits as it came, and the scan decodes one chunk of it at a time
    "quack_scan_from_client.cpp": [
        (
            "\t                                                    QuackServerStreamBufferBytes(*context.db));\n",
            "\t                                                    acl::AclQuackStreamBufferBytes(context));\n",
        ),
        (
            '#include "quack_insert_stream.hpp"\n',
            '#include "acl_quack_load.hpp"\n#include "quack_insert_stream.hpp"\n',
        ),
        (
            "\tvector<unique_ptr<DataChunk>> batch_buffer;\n\tsize_t batch_pos = 0;\n"
            "\tunique_ptr<DataChunk> current_chunk; // keeps the referenced chunk alive between scan calls\n",
            "\tvector<unique_ptr<DataChunk>> batch_buffer;\n"
            "\tacl::AclQuackLoadReader batch_reader; // keeps the referenced chunk alive between scan calls\n",
        ),
        (
            "\t\tif (local_state.batch_pos < local_state.batch_buffer.size()) {\n"
            "\t\t\tlocal_state.current_chunk = std::move(local_state.batch_buffer[local_state.batch_pos++]);\n"
            "\t\t\toutput.Reference(*local_state.current_chunk);\n"
            "\t\t\treturn;\n"
            "\t\t}\n"
            "\t\tlocal_state.batch_buffer.clear();\n"
            "\t\tlocal_state.batch_pos = 0;\n",
            "\t\tif (auto next = local_state.batch_reader.Next(context, bind_data.types)) {\n"
            "\t\t\toutput.Reference(*next);\n"
            "\t\t\treturn;\n"
            "\t\t}\n",
        ),
        (
            "\t\tcase QuackScanBatchResult::BATCH:\n\t\t\tcontinue;\n",
            "\t\tcase QuackScanBatchResult::BATCH:\n"
            "\t\t\tacl::AclQuackLoadPopped(context, stream, local_state.current_batch_index);\n"
            "\t\t\tlocal_state.batch_reader.Open(std::move(local_state.batch_buffer));\n"
            "\t\t\tcontinue;\n",
        ),
    ],
    "quack_server.cpp": [
        # spec 273: a connection's id is what its client is known by, and a statement's text may hold a secret: the log
        # names the connection by a hash and leaves the text out
        (
            "\t\trecord->connection_id = header.connection_id;\n",
            "\t\trecord->connection_id = acl::AclQuackLogId(header.connection_id);\n",
        ),
        (
            "\t\trecord->query = ExtractQuery(*received_message);\n",
            "\t\trecord->query = acl::AclQuackLogText(ExtractQuery(*received_message));\n",
        ),
        # spec 279: an error of duckdb's quotes the statement it is about
        (
            "\t\t\terror = response.Cast<ErrorResponse>().ErrorMessage();\n",
            "\t\t\terror = acl::AclQuackLogError(response.Cast<ErrorResponse>().ErrorMessage());\n",
        ),
        # spec 273: what broke the database is the operator's to read (the log, the audit), not a client's
        (
            "\t\t                                \"restarted before it can be used again. Original error: \\\"%s\\\"\",\n"
            "\t\t                                ValidChecker::Get(db).InvalidatedMessage());\n",
            "\t\t                                \"restarted before it can be used again\");\n",
        ),
        # spec 269: a connection taken out while its PREPARE was starting: whoever took it out stopped what it saw
        (
            "\t\tAbortDetachedStatement(connection, std::move(superseded), \"superseded by a new query\");\n"
            "\n"
            "\t\tif (!stream->WaitBound()) {\n",
            "\t\tAbortDetachedStatement(connection, std::move(superseded), \"superseded by a new query\");\n"
            "\t\tif (GetConnection(connection.connection_id).get() != connection_p.get()) {\n"
            "\t\t\tCleanupExpiredConnection(connection);\n"
            "\t\t}\n"
            "\n"
            "\t\tif (!stream->WaitBound()) {\n",
        ),
        # spec 266: a client's numbers are its word - its inline rows are at most the server's, its index does not wrap
        (
            "\t\t        ? prepare_request_message.InlineRows().GetIndex()\n"
            "\t\t        : QuackGetUBigintSetting(db, \"acl_quack_prepare_inline_rows\", QUACK_PREPARE_INLINE_ROWS_DEFAULT);\n",
            "\t\t        ? prepare_request_message.InlineRows().GetIndex()\n"
            "\t\t        : DConstants::INVALID_INDEX;\n"
            "\t\tmax_inline_rows = MinValue<idx_t>(\n"
            "\t\t    max_inline_rows,\n"
            "\t\t    QuackGetUBigintSetting(db, \"acl_quack_prepare_inline_rows\", QUACK_PREPARE_INLINE_ROWS_DEFAULT));\n",
        ),
        (
            "\t\tauto dense_index = fetch_request_message.BatchIndex() + stream->prepare_batches;\n",
            "\t\tauto dense_index = acl::AclQuackDenseIndex(fetch_request_message.BatchIndex(), stream->prepare_batches);\n",
        ),
        # spec 266: a statement that waits for its client's data answers before it is planned: its planner may be writing
        # the types then, and they are read only once Bound() says it has
        (
            "\t\treturn make_uniq<PrepareResponseMessage>(stream->types, stream->names, std::move(results), needs_more_fetch,\n",
            "\t\tauto bound = stream->Bound();\n"
            "\t\treturn make_uniq<PrepareResponseMessage>(bound ? stream->types : vector<LogicalType>(),\n"
            "\t\t                                         bound ? stream->names : vector<string>(), std::move(results),\n"
            "\t\t                                         needs_more_fetch,\n",
        ),
        # spec 246: a stream's buffer keeps within the session's own memory limit too
        (
            "make_shared_ptr<QuackResultStream>(QuackServerStreamBufferBytes(db));\n",
            "make_shared_ptr<QuackResultStream>(\n"
            "\t\t    acl::AclQuackStreamBufferBytes(*connection.duckdb_connection->context));\n",
        ),
        # spec 245: the rows of a bulk load stay in the request's body, counted in the pool
        (
            "\tauto received_message = QuackMessage::DeserializeMessage(deserializer, header);\n",
            "\tauto received_message = header.type == MessageType::SEND_DATA_REQUEST\n"
            "\t                            ? acl::AclQuackReadSendData(read_stream, deserializer, header)\n"
            "\t                            : QuackMessage::DeserializeMessage(deserializer, header);\n",
        ),
        (
            "\t\t\t\tbatch_bytes += chunk->GetAllocationSize();\n",
            "\t\t\t\tbatch_bytes += acl::AclQuackLoadBytes(*chunk);\n",
        ),
        (
            "\t\t\t// The claim buffer drops a duplicate index, so a retry of the same batch is safe.\n",
            "\t\t\tacl::AclQuackLoadAdmit(*connection.duckdb_connection->context, stream,\n"
            "\t\t\t                       static_cast<acl::AclQuackSendData &>(send_data_message));\n"
            "\t\t\t// The claim buffer drops a duplicate index, so a retry of the same batch is safe.\n",
        ),
        # spec 244: the driver's own answer (a statement with no result set) is written as a batch is
        (
            "\t\t\tunique_ptr<QuackChunkPayloadWriter> writer;\n",
            "\t\t\tunique_ptr<acl::AclQuackPayloadWriter> writer;\n",
        ),
        (
            "\t\t\t\t\twriter = make_uniq<QuackChunkPayloadWriter>(0);\n",
            "\t\t\t\t\twriter = make_uniq<acl::AclQuackPayloadWriter>(*connection.duckdb_connection->context, 0);\n",
        ),
        # spec 230: the door's sweep aborts one stream by name - not the one a new statement put in its place - with the
        # abort every other path takes
        (
            "static void AbortStatement(QuackConnection &connection, const string &reason) {\n"
            "\tDetachedResultStream detached;\n"
            "\t{\n"
            "\t\tannotated_lock_guard<annotated_mutex> guard(connection.statement.lock);\n",
            "static bool AbortStatement(QuackConnection &connection, const string &reason,\n"
            "                           optional_ptr<QuackResultStream> only = nullptr) {\n"
            "\tDetachedResultStream detached;\n"
            "\t{\n"
            "\t\tannotated_lock_guard<annotated_mutex> guard(connection.statement.lock);\n"
            "\t\tif (only && connection.statement.stream.get() != only.get()) {\n"
            "\t\t\treturn false;\n"
            "\t\t}\n",
        ),
        (
            "\tAbortDetachedStatement(connection, std::move(detached), reason);\n"
            "}\n",
            "\tAbortDetachedStatement(connection, std::move(detached), reason);\n"
            "\treturn true;\n"
            "}\n\n"
            "bool acl::AclQuackAbortStream(QuackConnection &connection, QuackResultStream &stream, const string &reason) {\n"
            "\treturn AbortStatement(connection, reason, &stream);\n"
            "}\n",
        ),
        # spec 230: an abort wakes the producers that wait for the pool's room too (SetError wakes the buffer's)
        (
            "\t\tif (!was_finished && connection.duckdb_connection) {\n"
            "\t\t\tconnection.duckdb_connection->Interrupt();\n",
            "\t\tif (connection.duckdb_connection) {\n"
            "\t\t\tacl::AclQuackPoolClosed(*connection.duckdb_connection->context, detached.stream);\n"
            "\t\t}\n"
            "\t\tif (!was_finished && connection.duckdb_connection) {\n"
            "\t\t\tconnection.duckdb_connection->Interrupt();\n",
        ),
        (
            '#include "duckdb/main/client_config.hpp"\n',
            '#include "duckdb/main/client_config.hpp"\n'
            '#include "duckdb/execution/physical_plan_generator.hpp"\n'
            '#include "acl_quack_embed.hpp"\n'
            '#include "acl_quack_batch.hpp"\n'
            '#include "acl_quack_load.hpp"\n'
            '#include "acl_quack_fetch_window.hpp"\n',
        ),
        # The driver is quack's own: MakeQuackFetchCollector, delegated through get_result_collector,
        # carries the first result into the stream from the executor's own sink - parallel, and a full
        # buffer parks the producing TASK (backpressure without a thread held; the stream's capacity is
        # acl_quack_fetch_producer_buffer_bytes, at most a quarter of the memory limit). From duckdb
        # #25477 to #25978 (2026-09-17..22) a delegated submission that failed ended its query twice
        # (our #25887) and the driver was ours; since the fix it is quack's again, measured by
        # test/bench/door_stream.py (spec 063). What stays ours is two calls around the statement:
        # spec 074's profile arming before it (the profiler starts at plan), spec 069's audit hook
        # after it - the outcome of every statement the server drives, a client's streamed-insert
        # drain among them (an INSERT is not claimed by the collector: its count comes back through
        # the default sink, buffered since #25978).
        (
            "\t\tunique_ptr<QueryResult> result;\n"
            "\t\ttry {\n"
            "\t\t\tresult = connection.duckdb_connection->Query(sql);\n"
            "\t\t} catch (...) {\n"
            "\t\t\t// leave no collector hook on the connection's config\n"
            "\t\t\tconfig.get_result_collector = nullptr;\n"
            "\t\t\tthrow;\n"
            "\t\t}\n"
            "\t\tconfig.get_result_collector = nullptr;\n"
            "\t\tif (result->HasError()) {\n",
            "\t\t// acl (spec 074): whether this statement is profiled is decided before it runs\n"
            "\t\tacl::AclQuackStatementStarting(*connection.duckdb_connection, connection.connection_id);\n"
            "\t\tunique_ptr<QueryResult> result;\n"
            "\t\ttry {\n"
            "\t\t\t// acl (spec 080): a place in the node's stream budget while the statement produces - it\n"
            "\t\t\t// waits here for room (the client's PREPARE waits with it), fails with the reason\n"
            "\t\t\tacl::AclQuackStreamSlot acl_stream_slot(*connection.duckdb_connection, stream);\n"
            "\t\t\t// acl (spec 247): and, once a statement is planned, for the memory its plan asks\n"
            "\t\t\tconfig.get_result_collector = [stream, &acl_stream_slot](ClientContext &ctx, PreparedStatementData &data) {\n"
            "\t\t\t\tacl_stream_slot.Planned(ctx, *data.physical_plan);\n"
            "\t\t\t\treturn MakeQuackFetchCollector(ctx, data, stream);\n"
            "\t\t\t};\n"
            "\t\t\tresult = connection.duckdb_connection->Query(sql);\n"
            "\t\t} catch (...) {\n"
            "\t\t\t// leave no collector hook on the connection's config\n"
            "\t\t\tconfig.get_result_collector = nullptr;\n"
            "\t\t\tthrow;\n"
            "\t\t}\n"
            "\t\tconfig.get_result_collector = nullptr;\n"
            "\t\t// acl (spec 069): the outcome of every statement the server drives\n"
            "\t\tacl::AclQuackStatementCompleted(*connection.duckdb_connection, connection.connection_id, sql, *result);\n"
            "\t\tif (result->HasError()) {\n",
        ),
        # spec 077, the fetch window: a quack client keeps 64 FETCHes in flight and waits for all of
        # them before it cancels an early stop, so past `acl_quack_fetch_window` batches above its ack
        # an index is answered at once by an empty batch (acl_quack_fetch_window.hpp has the plan). The
        # handler asks the plan which produced batch an index gets - the retry path (`served`), the
        # pop, the header and the retain stay quack's - and the terminal total counts the empties.
        (
            "\t\tauto dense_ack = fetch_request_message.AckIndex() + stream->prepare_batches;\n",
            "\t\tauto dense_ack = acl::AclQuackDenseIndex(fetch_request_message.AckIndex(), stream->prepare_batches);\n"
            "\t\t// acl (spec 077): past the client's window an index is answered by an empty batch\n"
            "\t\tauto window = acl::AclQuackFetchWindowFor(*connection.duckdb_connection->context, stream, db);\n",
        ),
        (
            "\t\t\tshared_ptr<MemoryStream> served_batch;\n"
            "\t\t\tidx_t served_start = 0;\n"
            "\t\t\t{\n",
            "\t\t\tshared_ptr<MemoryStream> served_batch;\n"
            "\t\t\tidx_t served_start = 0;\n"
            "\t\t\t// acl (spec 077): the produced batch this index gets, and the empties the total counts\n"
            "\t\t\tidx_t source_index = dense_index;\n"
            "\t\t\tidx_t empty_batches = 0;\n"
            "\t\t\tauto refused = acl::AclFetchWindowPlan::Kind::BATCH;\n"
            "\t\t\tauto hold = acl::AclFetchWindowPlan::Hold::NONE;\n"
            "\t\t\t{\n",
        ),
        (
            "\t\t\t\t} else {\n"
            "\t\t\t\t\tstatus = stream->buffer.TryPopClaimed(dense_index, entry);\n",
            "\t\t\t\t} else {\n"
            "\t\t\t\t\t// acl (spec 187): a stream short of room in the pool keeps one batch in flight\n"
            "\t\t\t\t\tif (acl::AclQuackPoolShort(*connection.duckdb_connection->context, stream)) {\n"
            "\t\t\t\t\t\twindow->plan.Squeeze();\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t\tauto answer = window->plan.Decide(dense_index, dense_ack, stream->prepare_batches);\n"
            "\t\t\t\t\tif (answer.kind == acl::AclFetchWindowPlan::Kind::GONE ||\n"
            "\t\t\t\t\t    answer.kind == acl::AclFetchWindowPlan::Kind::TOO_FAR) {\n"
            "\t\t\t\t\t\trefused = answer.kind;\n"
            "\t\t\t\t\t} else if (answer.kind == acl::AclFetchWindowPlan::Kind::EMPTY) {\n"
            "\t\t\t\t\t\t// acl (spec 244): a failed stream answers its error - the batches below may never be produced\n"
            "\t\t\t\t\t\tbool failed = stream->buffer.HasError();\n"
            "\t\t\t\t\t\tif (!failed) {\n"
            "\t\t\t\t\t\t\thold = acl::AclQuackEmptyHold(*window, *stream, dense_index);\n"
            "\t\t\t\t\t\t}\n"
            "\t\t\t\t\t\tif (failed) {\n"
            "\t\t\t\t\t\t\tstatus = QuackClaimPopStatus::ERRORED;\n"
            "\t\t\t\t\t\t} else if (hold == acl::AclFetchWindowPlan::Hold::NONE) {\n"
            "\t\t\t\t\t\t\tserved_batch = acl::AclQuackEmptyBatch(*window, *stream, fetch_request_message.BatchIndex(),\n"
            "\t\t\t\t\t\t\t                                      served_start);\n"
            "\t\t\t\t\t\t\tstream->served.emplace(dense_index,\n"
            "\t\t\t\t\t\t\t                       QuackResultStream::RetainedPayload {served_batch, served_start, 0});\n"
            "\t\t\t\t\t\t} else {\n"
            "\t\t\t\t\t\t\t// held (see the plan): for production, until any pop or the end - never a produced\n"
            "\t\t\t\t\t\t\t// index this one does not own; for an acknowledgement, a few ms at a time\n"
            "\t\t\t\t\t\t\tsource_index = DConstants::INVALID_INDEX;\n"
            "\t\t\t\t\t\t}\n"
            "\t\t\t\t\t} else {\n"
            "\t\t\t\t\t\tsource_index = answer.source;\n"
            "\t\t\t\t\t\tstatus = stream->buffer.TryPopClaimed(source_index, entry);\n"
            "\t\t\t\t\t\tif (status == QuackClaimPopStatus::BATCH) {\n"
            "\t\t\t\t\t\t\t// acl (spec 187): the batch no longer keeps a later one out of the pool\n"
            "\t\t\t\t\t\t\tacl::AclQuackPoolPopped(*connection.duckdb_connection->context, stream, source_index);\n"
            "\t\t\t\t\t\t}\n"
            "\t\t\t\t\t\tif (status == QuackClaimPopStatus::BATCH || status == QuackClaimPopStatus::FINISHED) {\n"
            "\t\t\t\t\t\t\twindow->plan.Answered(dense_index);\n"
            "\t\t\t\t\t\t}\n"
            "\t\t\t\t\t\tif (status == QuackClaimPopStatus::FINISHED) {\n"
            "\t\t\t\t\t\t\t// the terminal answer's total counts the empties: no more of them\n"
            "\t\t\t\t\t\t\twindow->plan.Close();\n"
            "\t\t\t\t\t\t}\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t\tempty_batches = window->plan.EmptyBatches();\n",
        ),
        (
            "\t\t\tif (served_batch) {\n"
            "\t\t\t\t// outside serve_lock, because the connection's state lock guards the cache\n",
            "\t\t\tif (refused == acl::AclFetchWindowPlan::Kind::GONE) {\n"
            "\t\t\t\treturn make_uniq<ErrorResponse>(\"FETCH_REQUEST names a batch the client already acknowledged\");\n"
            "\t\t\t}\n"
            "\t\t\tif (refused == acl::AclFetchWindowPlan::Kind::TOO_FAR) {\n"
            "\t\t\t\treturn make_uniq<ErrorResponse>(\"FETCH_REQUEST names a batch too far ahead of its acknowledgement\");\n"
            "\t\t\t}\n"            "\t\t\tif (hold == acl::AclFetchWindowPlan::Hold::ACKNOWLEDGEMENT) {\n"
            "\t\t\t\tstd::this_thread::sleep_for(std::chrono::milliseconds(2));\n"
            "\t\t\t\tcontinue;\n"
            "\t\t\t}\n"
            "\t\t\tif (served_batch) {\n"
            "\t\t\t\t// outside serve_lock, because the connection's state lock guards the cache\n",
        ),
        (
            "\t\t\t\t\tresponse->SetTotalBatches(stream->announced_total.GetIndex() - stream->prepare_batches);\n",
            "\t\t\t\t\tresponse->SetTotalBatches(stream->announced_total.GetIndex() - stream->prepare_batches +\n"
            "\t\t\t\t\t                          empty_batches);\n",
        ),
        (
            "\t\t\tstream->buffer.WaitForBatch(dense_index);\n",
            "\t\t\tstream->buffer.WaitForBatch(source_index);\n",
        ),
        # spec 187, the streams in duckdb's pool: PREPARE's inline drain pops batches too (the fetch emitter's
        # patch below admits them), and a reconnect cache that keeps every payload lets them go once a batch
        # of its stream got in only as its head - the owner, 2026-12-02: not kept, rather than the node's memory
        (
            "\t\t\t\tconsumed++;\n"
            "\t\t\t\tinline_rows += entry.rows;\n",
            "\t\t\t\tconsumed++;\n"
            "\t\t\t\t// acl (spec 187): the batch no longer keeps a later one out of the pool\n"
            "\t\t\t\tacl::AclQuackPoolPopped(*connection.duckdb_connection->context, stream, consumed);\n"
            "\t\t\t\tinline_rows += entry.rows;\n",
        ),
        (
            "\tif (max_cache_rows != 0 && cache->retained_rows > max_cache_rows) {\n",
            "\t// acl (spec 187): or the pool had no room for its stream\n"
            "\tif ((max_cache_rows != 0 && cache->retained_rows > max_cache_rows) ||\n"
            "\t    acl::AclQuackPoolPressed(*connection.duckdb_connection->context, cache->stream)) {\n",
        ),
        # spec 079, the node's seats: a quack client reserves its read-ahead of the door's workers
        # (a thread per keep-alive connection), so past acl_quack_server_max_connections /
        # acl_quack_client_depth seated clients a connect is refused HERE, with the reason - before
        # authentication opens a session, and instead of the pool shedding a socket mid-query. The
        # connections whose heartbeat lease ran out are swept first (quack only notices them when
        # they send again), so a client that vanished frees its seat.
        (
            "\t\tstring connection_id = GenerateConnectionId();\n"
            "\t\tauto auth = EvaluateAuthQuery(\n",
            "\t\t// acl (spec 269): a silence of any length would keep the seat for that long\n"
            "\t\theartbeat_timeout_seconds = acl::AclQuackHeartbeatSeconds(db, heartbeat_timeout_seconds);\n"
            "\t\t// acl (spec 079): the node's seats, decided before a session is opened\n"
            "\t\tidx_t acl_seated = 0;\n"
            "\t\t{\n"
            "\t\t\tvector<shared_ptr<QuackConnection>> lapsed;\n"
            "\t\t\t{\n"
            "\t\t\t\tstd::lock_guard<std::mutex> guard(active_connections_mutex);\n"
            "\t\t\t\tauto now = steady_clock::now();\n"
            "\t\t\t\tfor (auto entry = active_connections.begin(); entry != active_connections.end();) {\n"
            "\t\t\t\t\tbool expired;\n"
            "\t\t\t\t\t{\n"
            "\t\t\t\t\t\tannotated_lock_guard<annotated_mutex> lease(entry->second->lease_lock);\n"
            "\t\t\t\t\t\texpired = entry->second->LeaseExpiredLocked(now);\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t\tif (expired) {\n"
            "\t\t\t\t\t\tlapsed.push_back(std::move(entry->second));\n"
            "\t\t\t\t\t\tentry = active_connections.erase(entry);\n"
            "\t\t\t\t\t} else {\n"
            "\t\t\t\t\t\tacl_seated++;\n"
            "\t\t\t\t\t\t++entry;\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t\tfor (auto &connection : lapsed) {\n"
            "\t\t\t\tCleanupExpiredConnection(*connection);\n"
            "\t\t\t\tacl::AclQuackConnectionGone(db, connection->connection_id, \"idle\");\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t\t// held until this handler returns: the connection below is created or refused by then\n"
            "\t\tstring acl_refusal;\n"
            "\t\tacl::AclQuackSeatClaim acl_seat(db, acl_seated, acl_refusal);\n"
            "\t\tif (!acl_seat.Granted()) {\n"
            "\t\t\treturn make_uniq<ErrorResponse>(acl_refusal);\n"
            "\t\t}\n"
            "\t\tstring connection_id = GenerateConnectionId();\n"
            "\t\tauto auth = EvaluateAuthQuery(\n",
        ),
        # spec 096 addendum: a CONNECT refused by placement names the groups that serve the principal, for a front
        # to seat the client on one of them - in the answer's extra info, which the HTTP layer (ours) answers as the
        # x-acl-resource-groups header; the sentence is the same
        (
            "\t\tif (auth.Denied()) {\n"
            "\t\t\treturn auth.Failure(\"Authentication\");\n"
            "\t\t}\n",
            "\t\tif (auth.Denied()) {\n"
            "\t\t\tauto acl_groups = acl::AclQuackTakePlacement(db, connection_id);\n"
            "\t\t\tif (!acl_groups.empty()) {\n"
            "\t\t\t\treturn make_uniq<ErrorResponse>(ErrorData(InvalidInputException(\n"
            "\t\t\t\t    {{acl::QUACK_PLACEMENT_INFO, acl_groups}}, \"Authentication callback failed: \" + auth.error)));\n"
            "\t\t\t}\n"
            "\t\t\treturn auth.Failure(\"Authentication\");\n"
            "\t\t}\n",
        ),
        # spec 181: a session's scripts run on the connection the session is bound to, before its first statement.
        # The client's connection is made, scripted, and only then published into active_connections: no request
        # can reach it and no lease sweep can end it while the scripts run, and its heartbeat lease starts when they
        # are done (the QuackConnection is made after them). The scripts run outside active_connections_mutex; the
        # seat claim the CONNECT handler holds counts the client as authenticating meanwhile. An empty id back =
        # the session is refused: the handler ends it (once) and answers the door's one sentence
        (
            "\tstd::lock_guard<std::mutex> lock(active_connections_mutex);\n"
            "\n"
            "\tD_ASSERT(active_connections.find(connection_id) == active_connections.end());\n"
            "\n"
            "\tauto db = db_ptr.lock();\n"
            "\tif (!db) {\n"
            "\t\tthrow InternalException(\"Database was closed\");\n"
            "\t}\n"
            "\tauto new_connection = make_shared_ptr<QuackConnection>(connection_id, heartbeat_timeout_seconds);\n"
            "\tnew_connection->client_id_hash = client_id_hash;\n"
            "\tnew_connection->live_caches = live_caches;\n"
            "\tnew_connection->duckdb_connection = make_uniq<Connection>(*db);\n"
            "\tauto &connection_context = *new_connection->duckdb_connection->context;\n",
            "\tauto db = db_ptr.lock();\n"
            "\tif (!db) {\n"
            "\t\tthrow InternalException(\"Database was closed\");\n"
            "\t}\n"
            "\t// acl (spec 181): made, scripted, then published - see acl::AclQuackSessionOpened\n"
            "\tauto acl_duckdb_connection = make_uniq<Connection>(*db);\n"
            "\tauto &connection_context = *acl_duckdb_connection->context;\n",
        ),
        (
            "\tconnection_context.config.enable_progress_bar = false;\n"
            "\t// new_connection->duckdb_connection->context->config.streaming_buffer_size = 10 * 1000000; // 10 MB\n"
            "\tactive_connections[connection_id] = std::move(new_connection);\n"
            "\treturn connection_id;\n",
            "\tconnection_context.config.enable_progress_bar = false;\n"
            "\t// new_connection->duckdb_connection->context->config.streaming_buffer_size = 10 * 1000000; // 10 MB\n"
            "\tif (!acl::AclQuackSessionOpened(*acl_duckdb_connection, connection_id)) {\n"
            "\t\treturn string();\n"
            "\t}\n"
            "\tauto new_connection = make_shared_ptr<QuackConnection>(connection_id, heartbeat_timeout_seconds);\n"
            "\tnew_connection->client_id_hash = client_id_hash;\n"
            "\tnew_connection->live_caches = live_caches;\n"
            "\tnew_connection->duckdb_connection = std::move(acl_duckdb_connection);\n"
            "\tstd::lock_guard<std::mutex> lock(active_connections_mutex);\n"
            "\tD_ASSERT(active_connections.find(connection_id) == active_connections.end());\n"
            "\tactive_connections[connection_id] = std::move(new_connection);\n"
            "\treturn connection_id;\n",
        ),
        (
            "\t\treturn make_uniq<ConnectionResponseMessage>(\n"
            "\t\t    CreateNewConnection(connection_id, client_id_hash, heartbeat_timeout_seconds), heartbeat_timeout_seconds);\n",
            "\t\tauto acl_connection_id = CreateNewConnection(connection_id, client_id_hash, heartbeat_timeout_seconds);\n"
            "\t\tif (acl_connection_id.empty()) {\n"
            "\t\t\t// acl (spec 181): a session script refused the session - it ends here, and nothing was published\n"
            "\t\t\tacl::AclQuackConnectionGone(db, connection_id, \"client\", \"refused by a session script (spec 181)\");\n"
            "\t\t\treturn make_uniq<ErrorResponse>(\"acl: the session could not be prepared\");\n"
            "\t\t}\n"
            "\t\treturn make_uniq<ConnectionResponseMessage>(acl_connection_id, heartbeat_timeout_seconds);\n",
        ),
        # spec 134: the node's label in front of every connection id it mints - the id stays opaque to
        # quack and to the client, the random part after the label is unchanged (the connection's secret)
        (
            "string QuackServer::GenerateConnectionId() {\n"
            "\tauto db = db_ptr.lock();\n"
            "\tif (!db) {\n"
            "\t\tthrow InternalException(\"Database was closed\");\n"
            "\t}\n"
            "\treturn QuackRandomToken(*db);\n"
            "}\n",
            "string QuackServer::GenerateConnectionId() {\n"
            "\tauto db = db_ptr.lock();\n"
            "\tif (!db) {\n"
            "\t\tthrow InternalException(\"Database was closed\");\n"
            "\t}\n"
            "\t// acl (spec 134): the node's label first, so a front routes the connection by its name\n"
            "\treturn acl::AclQuackConnectionIdPrefix(*db) + QuackRandomToken(*db);\n"
            "}\n",
        ),
        # spec 135: a connection id this node does not know is answered so a client can tell it - a node it left
        # (a roll, a drain) or a lease that ran out: quack authenticates only at CONNECT, so the move is the
        # client's reconnect (hugr_node's federation client does it by itself when it holds nothing pinned)
        (
            "\t\tif (!connection) {\n"
            "\t\t\treturn make_uniq<ErrorResponse>(\"Invalid connection id\");\n"
            "\t\t}\n",
            "\t\tif (!connection) {\n"
            "\t\t\treturn make_uniq<ErrorResponse>(\"acl: this connection is not known on this node - connect "
            "again\");\n"
            "\t\t}\n",
        ),
        # spec 135: a client silent past its timeout (quack's "heartbeat lease" that ran out) but not swept yet is the same
        # case to a client: connect again. spec 217: a test's starved node - a heartbeat counts as no message
        # (acl_quack_debug_heartbeats_ignored)
        (
            "\t\tif (!RenewConnectionLease(header.connection_id, connection)) {\n"
            "\t\t\treturn make_uniq<ErrorResponse>(\"Connection heartbeat lease expired\");\n"
            "\t\t}\n",
            "\t\tif (!acl::AclQuackHeartbeatIgnored(db, received_message->Type() == MessageType::HEARTBEAT_REQUEST) &&\n"
            "\t\t    !RenewConnectionLease(header.connection_id, connection)) {\n"
            "\t\t\treturn make_uniq<ErrorResponse>(\"acl: this connection's lease ran out on this node - connect "
            "again\");\n"
            "\t\t}\n"
            "\t\t// acl (spec 269): a result is read, and a load sent, while the session lives - and is its activity\n"
            "\t\tif ((header.type == MessageType::FETCH_REQUEST || header.type == MessageType::SEND_DATA_REQUEST) &&\n"
            "\t\t    !acl::AclQuackSessionLives(*connection, true)) {\n"
            "\t\t\tif (DisconnectConnection(header.connection_id)) {\n"
            "\t\t\t\tCleanupExpiredConnection(*connection);\n"
            "\t\t\t}\n"
            "\t\t\treturn make_uniq<ErrorResponse>(\"acl: the session has ended on this node - connect again\");\n"
            "\t\t}\n",
        ),
        # spec 217: a request counts as a sign of life as it ends too - the client waited for it, so a long one is not
        # followed by a silence it did not keep (quack's latched expiry stays: an expired connection is not revived)
        (
            "\tunique_ptr<QuackMessage> response;\n"
            "\ttry {\n"
            "\t\tresponse = HandleMessageInternal(db, *received_message, connection);\n"
            "\t} catch (std::exception &ex) {\n"
            "\t\tresponse = make_uniq<ErrorResponse>(ErrorData(ex));\n"
            "\t}\n"
            "\n"
            "\treturn response;\n",
            "\tunique_ptr<QuackMessage> response;\n"
            "\ttry {\n"
            "\t\tresponse = HandleMessageInternal(db, *received_message, connection);\n"
            "\t} catch (std::exception &ex) {\n"
            "\t\tresponse = make_uniq<ErrorResponse>(ErrorData(ex));\n"
            "\t}\n"
            "\t// acl (spec 217): a request ending is a sign of life too - not a heartbeat a test's starved node ignores\n"
            "\tif (connection && !acl::AclQuackHeartbeatIgnored(db, received_message->Type() == MessageType::HEARTBEAT_REQUEST)) {\n"
            "\t\tannotated_lock_guard<annotated_mutex> lease(connection->lease_lock);\n"
            "\t\tif (!connection->lease_expired) {\n"
            "\t\t\tconnection->lease_last_renewed_at = steady_clock::now();\n"
            "\t\t}\n"
            "\t}\n"
            "\n"
            "\treturn response;\n",
        ),
        # spec 217: a statement in flight (query_state ACTIVE, PREPARE to the stream's end) keeps its connection through
        # the client's silence, up to acl_quack_running_silence_max - the lazy check and the CONNECT seat sweep read this
        (
            "\tif (!lease_expired && LeaseTimeoutElapsed(lease_last_renewed_at, now, heartbeat_timeout_seconds)) {\n",
            "\t// acl (spec 217): a statement in flight keeps its connection through the client's silence (acl_quack_running_silence_max)\n"
            "\tif (!lease_expired && LeaseTimeoutElapsed(lease_last_renewed_at, now, acl::AclQuackSilenceSeconds(*this))) {\n",
        ),
        # spec 079: a connection the server drops ends its acl session at once - quack's own DISCONNECT
        # and a heartbeat lease noticed expired - instead of the session waiting out
        # acl_session_idle_timeout (15 min) with no client behind it
        (
            "\t\tif (!DisconnectConnection(connection.connection_id)) {\n"
            "\t\t\treturn make_uniq<ErrorResponse>(\"Connection does not exist / already disconnected\");\n"
            "\t\t}\n",
            "\t\tif (!DisconnectConnection(connection.connection_id)) {\n"
            "\t\t\treturn make_uniq<ErrorResponse>(\"Connection does not exist / already disconnected\");\n"
            "\t\t}\n"
            "\t\t// acl (spec 269): and its statement, which a request still in its handler would keep running\n"
            "\t\tCleanupExpiredConnection(connection);\n"
            "\t\t// acl (spec 079): the session bound to the connection ends with it\n"
            "\t\tacl::AclQuackConnectionGone(db, connection.connection_id, \"client\");\n",
        ),
        (
            "\tCleanupExpiredConnection(*expired_connection);\n"
            "\treturn false;\n",
            "\tCleanupExpiredConnection(*expired_connection);\n"
            "\t// acl (spec 079): the session bound to the lapsed connection ends with it\n"
            "\tif (auto db = db_ptr.lock()) {\n"
            "\t\tacl::AclQuackConnectionGone(*db, connection_id, \"idle\");\n"
            "\t}\n"
            "\treturn false;\n",
        ),
    ],
    # spec 151: the record a principal's DDL / USE writes (`PRAGMA acl_…`) is no result of the client's batch:
    # the stream goes to the next statement that returns one, or with none the driver sends the last one's Success
    "quack_fetch_collector.cpp": [
        (
            '#include "quack_fetch_collector.hpp"\n',
            '#include "quack_fetch_collector.hpp"\n'
            '#include "acl_quack_batch.hpp"\n'
            '#include "acl_quack_embed.hpp"\n',
        ),
        # spec 244: a batch is written into memory of the database's allocator (acl_quack_batch.hpp)
        (
            "\texplicit QuackFetchFragmentBuilder(idx_t size_hint) : writer(make_uniq<QuackChunkPayloadWriter>(size_hint)) {\n",
            "\tQuackFetchFragmentBuilder(ClientContext &context, idx_t size_hint)\n"
            "\t    : writer(make_uniq<acl::AclQuackPayloadWriter>(context, size_hint)) {\n",
        ),
        (
            "\t\treturn make_uniq<QuackFetchFragmentBuilder>(size_hint);\n",
            "\t\treturn make_uniq<QuackFetchFragmentBuilder>(context, size_hint);\n",
        ),
        (
            "\tunique_ptr<QuackChunkPayloadWriter> writer;\n",
            "\tunique_ptr<acl::AclQuackPayloadWriter> writer;\n",
        ),
        (
            "\tif (data.properties.return_type != StatementReturnType::QUERY_RESULT || stream->Bound()) {\n",
            "\tif (data.properties.return_type != StatementReturnType::QUERY_RESULT || stream->Bound() ||\n"
            "\t    acl::AclQuackRecordStatement(data.statement_type, data.physical_plan->Root())) {\n",
        ),
        # spec 187: a batch is in the pool's account while it is built and until it is admitted (no refusal: a builder
        # cannot wait) - the producers see it against the budget and park sooner
        (
            "struct QuackPreparedFetchBatch : public QuackPreparedBatch {\n"
            "\tQuackFetchPayload entry;\n",
            "struct QuackPreparedFetchBatch : public QuackPreparedBatch {\n"
            "\tQuackFetchPayload entry;\n"
            "\t// acl (spec 187): the batch's bytes in the pool until it is admitted\n"
            "\tunique_ptr<acl::AclQuackPoolGrowth> acl_growth;\n",
        ),
        (
            "\t\tstager.Append(chunk, [&](DataChunk &full) { writer->AppendChunk(full); });\n"
            "\t}\n",
            "\t\tstager.Append(chunk, [&](DataChunk &full) { writer->AppendChunk(full); });\n"
            "\t\t// acl (spec 187): the batch's bytes in the pool while it is built\n"
            "\t\tif (!acl_growth) {\n"
            "\t\t\tacl_growth = acl::AclQuackPoolGrowthFor(context);\n"
            "\t\t}\n"
            "\t\tif (acl_growth) {\n"
            "\t\t\tacl_growth->Track(writer->AllocatedBytes());\n"
            "\t\t}\n"
            "\t}\n",
        ),
        (
            "\t\tprepared->entry.rows = rows;\n",
            "\t\tprepared->entry.rows = rows;\n"
            "\t\tprepared->acl_growth = std::move(acl_growth);\n"
            "\t\tif (prepared->acl_growth) {\n"
            "\t\t\tprepared->acl_growth->Track(prepared->entry.payload->GetCapacity());\n"
            "\t\t}\n",
        ),
        (
            "\tQuackChunkStager stager;\n"
            "\tidx_t rows = 0;\n"
            "};\n",
            "\tQuackChunkStager stager;\n"
            "\tidx_t rows = 0;\n"
            "\tunique_ptr<acl::AclQuackPoolGrowth> acl_growth;\n"
            "};\n",
        ),
        # spec 187: a sealed batch takes its bytes from duckdb's pool before it is published - no room parks the
        # producing task as a full stream buffer does (the batch the client waits for next always gets in), and the
        # payload gives the bytes back when it is freed; a batch the buffer drops no longer counts as pending
        (
            "\t\tauto bytes = entry.payload_size;\n"
            "\t\tif (stream->buffer.TryPushBatch(dense_index, entry, bytes, interrupt) == QuackPushStatus::NO_CAPACITY) {\n"
            "\t\t\treturn false;\n"
            "\t\t}\n",
            "\t\t// acl (spec 187): the batch's bytes come from duckdb's pool first\n"
            "\t\tauto &acl_growth = static_cast<QuackPreparedFetchBatch &>(*batch).acl_growth;\n"
            "\t\tif (!acl::AclQuackPoolAdmit(context, stream, dense_index, entry.payload, interrupt, acl_growth.get())) {\n"
            "\t\t\treturn false;\n"
            "\t\t}\n"
            "\t\t// the admitted batch carries its own reservation now\n"
            "\t\tacl_growth.reset();\n"
            "\t\tauto bytes = entry.payload_size;\n"
            "\t\tauto pushed = stream->buffer.TryPushBatch(dense_index, entry, bytes, interrupt);\n"
            "\t\tif (pushed == QuackPushStatus::NO_CAPACITY) {\n"
            "\t\t\treturn false;\n"
            "\t\t}\n"
            "\t\tif (pushed == QuackPushStatus::DROPPED) {\n"
            "\t\t\tacl::AclQuackPoolPopped(context, stream, dense_index);\n"
            "\t\t}\n",
        ),
    ],
}

# Text that must stay as it is in quack's PRISTINE sources, because acl repeats it: the empty batch
# of spec 077 is a chunk blob serialized with quack's wire options (file-static in quack_message.cpp).
PRISTINE_GUARDS = {
    "serialize_quack_message.cpp": [
        # spec 245: acl_quack_load.cpp reads the message's fields itself
        "\tdeserializer.ReadPropertyWithDefault<string>(1, \"stream_id\", result->stream_id);\n"
        "\tdeserializer.ReadPropertyWithExplicitDefault<idx_t>(2, \"chunk_count\", result->chunk_count, 0);\n"
        "\tdeserializer.ReadPropertyWithExplicitDefault<optional_idx>(3, \"total_batches\", result->total_batches,\n"
        "\t                                                           optional_idx());\n"
        "\tdeserializer.ReadPropertyWithExplicitDefault<optional_idx>(4, \"batch_index\", result->batch_index, "
        "optional_idx());\n"
        "\treturn result;\n",
    ],
    "quack_message.cpp": [
        "static SerializationOptions QuackWireSerializationOptions() {\n"
        "\tSerializationOptions options;\n"
        "\toptions.storage_compatibility = StorageCompatibility::FromIndex(StorageVersion::V2_0_0);\n"
        "\treturn options;\n"
        "}\n",
        # spec 245: ... and how a message and its chunks are read
        "\tdeserializer.Begin();\n"
        "\tauto result = Deserialize(deserializer, header.type);\n"
        "\tresult->SetHeader(std::move(header));\n"
        "\tdeserializer.End();\n",
        "\t\tdeserializer.Begin();\n"
        "\t\tchunk->Deserialize(deserializer);\n"
        "\t\tdeserializer.End();\n",
        # spec 244: acl_quack_batch.cpp repeats the writer over the database's allocator
        "QuackChunkPayloadWriter::QuackChunkPayloadWriter(idx_t capacity_hint) {\n"
        "\tauto capacity = NextPowerOfTwo(MaxValue<idx_t>(capacity_hint, 65536));\n"
        "\tstream = make_uniq<MemoryStream>(Allocator::DefaultAllocator(), capacity);\n"
        "\t// The blob starts after the header space. The header itself is written at emit time.\n"
        "\tstream->SetPosition(QUACK_PAYLOAD_HEADER_BYTES);\n"
        "\tserializer = make_uniq<BinarySerializer>(*stream, QuackWireSerializationOptions());\n"
        "}\n",
        "\tserializer->Begin();\n"
        "\tchunk.Serialize(*serializer);\n"
        "\tserializer->End();\n"
        "\tchunk_count++;\n",
        "\tresult.payload_size = stream->GetPosition();\n"
        "\tresult.chunk_count = chunk_count;\n"
        "\tsealed_size = result.payload_size;\n"
        "\tresult.payload = std::move(stream);\n"
        "\treturn result;\n",
    ],
}

# file -> the subset of RENAMES that MUST appear in it (guard against silent drift)
FILES = {
    "quack_server.cpp": [
        '"quack_authentication_function"', '"quack_authorization_function"',
        '"quack_prepare_inline_rows"', 'scan_data_from_quack_client',
    ],
    # quack ef9231a/536effa: the stream buffer's getter moved here
    "quack_settings.cpp": ['"quack_server_stream_buffer_bytes"'],
    "quack_result_cache.cpp": [
        '"quack_enable_reconnects"', '"quack_cache_max_rows"', '"quack_result_ttl"',
    ],
    "quack_fetch_collector.cpp": ['"quack_debug_emit_delay_ms"'],
    "quack_rebalancer_sink.cpp": ['"quack_target_batch_bytes"', '"quack_rebalance_buffer_bytes"'],
    "quack_scan_from_client.cpp": ['"scan_data_from_quack_client"'],
}

BANNER = (
    "//===----------------------------------------------------------------------===//\n"
    "// GENERATED by src/quack_embed/sync.py from third_party/quack — DO NOT EDIT.\n"
    "// acl-owned rename copy (spec 063): the embedded quack server reads acl_quack_*\n"
    "// settings and drains through acl_quack_scan_data so a standalone quack can be\n"
    "// co-loaded without a registration clash. Regenerate after a submodule bump.\n"
    "//===----------------------------------------------------------------------===//\n"
)


def duckdb_patches_quack() -> bool:
    """Whether duckdb's own pin of quack carries patches (APPLY_PATCHES in its quack.cmake): v2.0.0's carries none."""
    if not DUCKDB_QUACK_CONFIG.exists():
        sys.exit(f"SYNC FAILED: no {DUCKDB_QUACK_CONFIG} - is the duckdb submodule checked out?")
    return "APPLY_PATCHES" in DUCKDB_QUACK_CONFIG.read_text()


def patched_source() -> pathlib.Path:
    """A scratch copy of the submodule's `src` with duckdb's quack patches applied (the caller removes it)."""
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="acl-quack-sync-"))
    shutil.copytree(SUB, scratch / "src")
    patches = sorted(DUCKDB_PATCHES.glob("*.patch"))
    if not duckdb_patches_quack():
        # duckdb builds this quack as it is: so does the embed, and a patch left in duckdb's tree is not applied there
        if patches:
            sys.exit(f"SYNC FAILED: duckdb's quack.cmake applies no patches, yet {DUCKDB_PATCHES} holds some")
        print("duckdb carries no patches for this quack: the copies are its src as it is")
        return scratch / "src"
    if not patches:
        # a copy made without them would compile against the wrong duckdb and pass the sync
        sys.exit(f"SYNC FAILED: duckdb's quack.cmake applies patches, and none are under {DUCKDB_PATCHES}")
    applied = 0
    for patch in patches:
        # the scratch holds quack's `src` only: a patch that touches nothing under it (a test of
        # quack's own, 0003 of 2026-09-22) is not ours to apply - skipped, and said so. A patch that
        # touches `src` and something else is applied to the part we carry, and must apply cleanly.
        targets = re.findall(r"^\+\+\+ b/(\S+)", patch.read_text(), flags=re.M)
        if targets and not any(t.startswith("src/") for t in targets):
            print(f"skipped {patch.relative_to(ROOT)} (touches only {', '.join(targets)})")
            continue
        subprocess.run(["patch", "-p1", "-s", "-N", "-d", str(scratch), "-i", str(patch)], check=True)
        print(f"applied {patch.relative_to(ROOT)}")
        applied += 1
    if applied == 0:
        sys.exit(f"SYNC FAILED: none of the patches under {DUCKDB_PATCHES} touches quack's src")
    return scratch / "src"


def main():
    failures = []
    source = patched_source()
    for name, required in FILES.items():
        src = source / name
        if not src.exists():
            failures.append(f"{name}: source missing at {src}")
            continue
        text = src.read_text()
        for lit in required:
            if lit not in text:
                failures.append(f"{name}: expected literal {lit} not found (upstream moved it?)")
        out = text
        for a, b in RENAMES.items():
            out = out.replace(a, b)
        for anchor, patched in PATCHES.get(name, []):
            if out.count(anchor) != 1:
                failures.append(f"{name}: patch anchor {anchor!r} found {out.count(anchor)} times, expected 1")
                continue
            out = out.replace(anchor, patched)
        dest = OUT / ("acl_embed_" + name[len("quack_"):] if name.startswith("quack_") else name)
        dest.write_text(BANNER + out)
        # quack is formatted with its own duckdb pin's .clang-format, which differs from ours just
        # enough that a few files fail the CI check. Normalise to OUR pinned clang-format (11.0.1) so
        # the generated files stay clean on every regeneration.
        if shutil.which("clang-format"):
            subprocess.run(["clang-format", "-i", str(dest)], check=True)
        print(f"generated {dest.relative_to(ROOT)}")
    for name, texts in PRISTINE_GUARDS.items():
        text = (source / name).read_text() if (source / name).exists() else ""
        for guarded in texts:
            if guarded not in text:
                failures.append(f"{name}: acl repeats {guarded.splitlines()[0]!r} and quack changed it - re-audit")
    shutil.rmtree(source.parent, ignore_errors=True)
    if failures:
        print("\nSYNC FAILED:", file=sys.stderr)
        for f in failures:
            print("  -", f, file=sys.stderr)
        sys.exit(1)
    print("ok")


if __name__ == "__main__":
    main()
