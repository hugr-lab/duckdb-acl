//===----------------------------------------------------------------------===//
// acl_quack_embed.cpp — registration for the embedded quack door (spec 063)
//
// The acl_quack_* server settings the embedded (renamed) graph reads, and the
// acl_quack_scan_data drain table function the server INSERTs through. Auth/authz
// (acl_quack_authenticate / acl_quack_authorize) are scalar functions registered
// by acl_admin_functions.cpp; the two settings below simply default to them, so a
// plain acl_quack_serve needs no SET. Everything is acl_quack_*-named, so a
// standalone quack loaded alongside registers its own quack_* names without clash.
//===----------------------------------------------------------------------===//

#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/config.hpp"

#include "acl_stream_place.hpp"
#include "acl_quack_embed.hpp"
#include "acl_quack_fetch_window.hpp"

#include "quack_scan_from_client.hpp"
#include "quack_rebalancer_sink.hpp"
#include "quack_settings.hpp"

namespace duckdb {

//! The embedded door's wire batch (see the registration below for why it is not quack's 32 MiB)
static constexpr idx_t ACL_QUACK_TARGET_BATCH_BYTES_DEFAULT = 8ULL * 1024ULL * 1024ULL;
namespace acl {

void RegisterAclQuackEmbed(ExtensionLoader &loader) {
	auto &config = DBConfig::GetConfig(loader.GetDatabaseInstance());

	// The two callback names the embedded server resolves per request; default straight to acl's own
	// scalars so acl_quack_serve needs no wiring. GLOBAL, like every server-wide knob.
	config.AddExtensionOption("acl_quack_authentication_function",
	                          "acl embedded door: authentication callback the server SELECTs per connection",
	                          LogicalType::VARCHAR, Value("acl_quack_authenticate"), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_quack_authorization_function",
	                          "acl embedded door: authorization callback the server SELECTs per statement",
	                          LogicalType::VARCHAR, Value("acl_quack_authorize"), nullptr, SetScope::GLOBAL);

	// Server tunables (mirrors quack's own defaults; values from quack_rebalancer_sink.hpp so a bump
	// carries them along). Non-GLOBAL where quack left them session-scoped.
	config.AddExtensionOption("acl_quack_server_max_connections",
	                          "acl embedded door: max concurrent connections the server accepts", LogicalType::UBIGINT,
	                          Value::UBIGINT(1024), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_quack_server_keep_alive_timeout",
	                          "acl embedded door: seconds an idle keep-alive connection is kept open",
	                          LogicalType::UBIGINT, Value::UBIGINT(300), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_quack_prepare_inline_rows",
	                          "acl embedded door: rows returned inline in a PREPARE response before FETCH",
	                          LogicalType::UBIGINT, Value::UBIGINT(QUACK_PREPARE_INLINE_ROWS_DEFAULT));
	config.AddExtensionOption("acl_quack_debug_emit_delay_ms",
	                          "acl embedded door: DEBUG max random ms delay before the collector publishes a batch",
	                          LogicalType::UBIGINT, Value::UBIGINT(0));
	// 8 MiB, not quack's 32: a quack client keeps 64 FETCHes in flight and, on a LIMIT met or a
	// cursor closed early, waits for all of them before its CANCEL - so the first answer of a big
	// result costs the server 64 batches whatever the client wanted. Measured on the delegated
	// collector (test/bench/door_stream.py, spec 063): LIMIT 1 over 1B rows 2.4 s and +2.3 GiB at
	// 32 MiB, 0.66 s and +0.5 GiB at 8; the full read keeps its speed and its per-thread fragments
	// shrink with the batch (+215 MiB -> +56 MiB on 300M rows). The client's own cost is larger still
	// (7.9 GiB resident at 32 MiB on stock quack): duckdb-quack #277. Once that is fixed in the pinned
	// quack, re-measure and go back to 32 MiB (spec 063's follow-up).
	config.AddExtensionOption("acl_quack_target_batch_bytes",
	                          "acl embedded door: target in-memory size of one rebalanced wire batch",
	                          LogicalType::UBIGINT, Value::UBIGINT(ACL_QUACK_TARGET_BATCH_BYTES_DEFAULT));
	config.AddExtensionOption("acl_quack_rebalance_buffer_bytes",
	                          "acl embedded door: pending bytes the rebalancer buffers before gating producers",
	                          LogicalType::UBIGINT, Value::UBIGINT(QUACK_REBALANCE_BUFFER_BYTES_DEFAULT));
	config.AddExtensionOption("acl_quack_fetch_producer_buffer_bytes",
	                          "acl embedded door: server-side cap on bytes the fetch collector buffers ahead",
	                          LogicalType::UBIGINT, Value::UBIGINT(QUACK_SERVER_STREAM_BUFFER_BYTES_DEFAULT));
	// spec 077: what the server does about #277 itself - past the window's batches with rows above the
	// client's ack, a FETCH is answered at once with an empty batch, so an early stop costs the window;
	// the window doubles while the client keeps reading, up to the max
	config.AddExtensionOption("acl_quack_fetch_window",
	                          "acl embedded door: batches with rows a quack client may have in flight when its "
	                          "result starts; its further FETCHes are answered with empty batches (0 = no window)",
	                          LogicalType::UBIGINT, Value::UBIGINT(acl::ACL_QUACK_FETCH_WINDOW_DEFAULT), nullptr,
	                          SetScope::GLOBAL);
	config.AddExtensionOption("acl_quack_fetch_window_max",
	                          "acl embedded door: the most the fetch window grows to while a client keeps reading "
	                          "(0 = no cap)",
	                          LogicalType::UBIGINT, Value::UBIGINT(acl::ACL_QUACK_FETCH_WINDOW_MAX_DEFAULT), nullptr,
	                          SetScope::GLOBAL);
	// spec 079: the workers one quack client reserves - its read-ahead, one keep-alive connection per
	// FETCH in flight (64 = quack's default on 16 cores); the door seats max_connections / this many
	// clients and refuses the next at connect. 0 = no seat accounting.
	config.AddExtensionOption("acl_quack_client_depth",
	                          "acl embedded door: workers a quack client reserves (its read-ahead); the door seats "
	                          "acl_quack_server_max_connections / this many clients (0 = no seat accounting)",
	                          LogicalType::UBIGINT, Value::UBIGINT(acl::ACL_QUACK_CLIENT_DEPTH_DEFAULT), nullptr,
	                          SetScope::GLOBAL);
	// spec 217: a statement in flight keeps its connection while the client stays silent - up to this many seconds
	// (a client that died mid-stream leaves its statement active: the bound frees its seat and stream)
	config.AddExtensionOption("acl_quack_running_silence_max",
	                          "acl embedded door: seconds a running statement keeps its connection while the client "
	                          "sends nothing (0 = as long as it runs)",
	                          LogicalType::UBIGINT, Value::UBIGINT(acl::ACL_QUACK_RUNNING_SILENCE_MAX_DEFAULT), nullptr,
	                          SetScope::GLOBAL);
	// spec 230: a client that died mid-read leaves its result in the node's memory - released after this silence
	config.AddExtensionOption("acl_quack_unread_silence_max",
	                          "acl embedded door: seconds a silent client's unread result is kept; its connection "
	                          "stays (0 = as long as the connection)",
	                          LogicalType::UBIGINT, Value::UBIGINT(acl::ACL_QUACK_UNREAD_SILENCE_MAX_DEFAULT), nullptr,
	                          SetScope::GLOBAL);
	// spec 269: the silence a client asks for is its seat's: a client that vanished keeps it for that long
	config.AddExtensionOption("acl_quack_heartbeat_max",
	                          "acl embedded door: the longest heartbeat_timeout a quack client gets, in seconds; a "
	                          "longer one it asks for is lowered to it (0 = whatever it asks for)",
	                          LogicalType::UBIGINT, Value::UBIGINT(acl::ACL_QUACK_HEARTBEAT_MAX_DEFAULT), nullptr,
	                          SetScope::GLOBAL);
	config.AddExtensionOption("acl_quack_debug_statement_delay_ms",
	                          "acl embedded door, for tests: milliseconds a statement waits before it runs, its "
	                          "connection active meanwhile",
	                          LogicalType::UBIGINT, Value::UBIGINT(0), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_quack_debug_heartbeats_ignored",
	                          "acl embedded door, for tests: a heartbeat counts as no message (a node too starved to "
	                          "serve one)",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false), nullptr, SetScope::GLOBAL);
	// spec 080 / 187: the bytes the node's quack streams may hold together in duckdb's pool, and how long a
	// statement waits for room before it fails with the reason (25 s: the quack client's own HTTP timeout is
	// duckdb's http_timeout, 30 s, and the refusal must reach it first)
	config.AddExtensionOption("acl_node_stream_budget",
	                          "acl: bytes the node's quack streams may hold together in the buffer pool (0 = half of "
	                          "memory_limit)",
	                          LogicalType::UBIGINT, Value::UBIGINT(0), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption(
	    "acl_stream_queue_timeout",
	    "acl: seconds a statement waits for room for its stream and for memory before it is refused "
	    "(0 = refused at once)",
	    LogicalType::UBIGINT, Value::UBIGINT(acl::STREAM_QUEUE_TIMEOUT_DEFAULT), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_quack_enable_reconnects",
	                          "acl embedded door: cache the last result until acknowledged (reconnect support)",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false));
	config.AddExtensionOption("acl_quack_cache_max_rows",
	                          "acl embedded door: max rows the server retains in the result cache (0 = unlimited)",
	                          LogicalType::UBIGINT, Value::UBIGINT(100000), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("acl_quack_result_ttl",
	                          "acl embedded door: seconds an idle cached result is kept (0 = never)",
	                          LogicalType::UBIGINT, Value::UBIGINT(3600), nullptr, SetScope::GLOBAL);

	// The drain: the server runs INSERT ... SELECT * FROM acl_quack_scan_data('<stream>'). Internal;
	// principals are barred from calling it directly by the function gate (denylist, acl_policy.cpp).
	loader.RegisterFunction(QuackScanFromClientFunction::GetFunction());
}

} // namespace acl
} // namespace duckdb
