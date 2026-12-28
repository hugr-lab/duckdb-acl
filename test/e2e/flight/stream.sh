#!/usr/bin/env bash
# The Flight door streams (spec 070), end to end: a pyarrow client pulls a result the way a driver
# does and stops the way a client stops, and the server side - read through the serving process's own
# stdin - says what it heard: the first batch before the last, a cancel that interrupts, a forgotten
# cursor superseded, the row cap, a full read, and a bulk load whose client dies mid-stream.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT" # spec 095: the fixture issuers (test/idp/) are read relative to the repository root
HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build/release}"
DUCKDB="${DUCKDB_BIN:-$BUILD/duckdb}"
ACL_EXT="${ACL_EXT:-$BUILD/extension/acl/acl.duckdb_extension}"
PORT="${ACL_E2E_PORT:-31740}"
URI="grpc://127.0.0.1:$PORT"

fail() { echo "FAIL: $*" >&2; exit 1; }

[ -x "$DUCKDB" ] || { echo "SKIP: no duckdb CLI at $DUCKDB"; exit 0; }
[ -f "$ACL_EXT" ] || { echo "SKIP: no acl extension at $ACL_EXT"; exit 0; }
have="$(echo "LOAD '$ACL_EXT'; SELECT count(*) FROM duckdb_functions() WHERE function_name='acl_flight_serve';" \
        | "$DUCKDB" -unsigned -noheader -list 2>/dev/null | tail -1 | tr -d ' ')"
[ "$have" != "0" ] || { echo "SKIP: this build has no Flight door"; exit 0; }
python3 -c "import pyarrow.flight" 2>/dev/null || { echo "SKIP: pyarrow is not installed"; exit 0; }

TMP="$(mktemp -d)"
SERVER_PID=""
cleanup() {
	local rc=$?
	if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -rf "$TMP"
	exit $rc
}
trap cleanup EXIT INT TERM

{
	echo "LOAD '$ACL_EXT';"
	# spec 188: the largest message the door receives - read when the door is served, so set before the bootstrap
	echo "SET GLOBAL acl_flight_max_message_bytes = 4194304;"
	sed "s|\${ACL_E2E_URI}|$URI|g" "$HERE/bootstrap.sql"
	# the result the tests pull from: 200M rows nobody stores, each with a cast to make the scan cost
	# something - a full materialization would take seconds and gigabytes, a stream answers at once
	echo "SET GLOBAL acl_allow_anonymous_admin=true;"
	echo "ACL ADMIN CREATE VIRTUAL VIEW c.big AS SELECT i, i::VARCHAR AS s FROM range(200000000) t(i);"
	# spec 256: columns whose Arrow type is an extension - a GEOMETRY with a coordinate system among them
	echo "CREATE TABLE memory.main.extended AS SELECT 'POINT(1 2)'::GEOMETRY AS g, 'POINT(1 2)'::GEOMETRY('OGC:CRS84') AS g_crs, ['POINT(1 2)'::GEOMETRY] AS g_list, md5(i::VARCHAR)::UUID AS u, to_json(i) AS j, i % 2 = 0 AS b, i::HUGEINT AS h FROM range(5000) t(i);"
	echo "ACL ADMIN CREATE VIRTUAL TABLE c.extended AS memory.main.extended;"
	echo "ACL ADMIN CREATE VIRTUAL VIEW c.mid AS SELECT i FROM range(2000000) t(i);"
	echo "SET GLOBAL acl_allow_anonymous_admin=false;"
	# spec 123: a write's RETURNING the client stops reading (the stage schema is the analyst's home)
	echo "CREATE TABLE memory.staging.returned(i BIGINT);"
	echo "SET GLOBAL acl_audit_level='all';"
	echo "SET GLOBAL acl_profile_level='all';"
	echo "SET GLOBAL acl_flight_stream_idle=2;"
	echo ".mode csv"
	echo ".headers off"
	echo "SELECT 'ready';"
} >"$TMP/server.sql"
FIFO="$TMP/ctl"
mkfifo "$FIFO"
"$DUCKDB" -unsigned <"$FIFO" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
exec 3>"$FIFO"
cat "$TMP/server.sql" >&3

ready=""
for _ in $(seq 1 60); do
	kill -0 "$SERVER_PID" 2>/dev/null || { cat "$TMP/server.log" >&2; fail "the server exited before serving"; }
	if python3 "$HERE/stream_client.py" "$URI" consume "SELECT 1 AS ok" 2>/dev/null | grep -q "'rows': 1"; then
		ready=1; break
	fi
	sleep 0.5
done
[ -n "$ready" ] || { cat "$TMP/server.log" >&2; fail "the door never came up on $URI"; }

# Ask the serving process itself (its stdin is ours): flush the audit, run one query with a marker, and
# read the marked lines back from its log. The marker keeps every check's answer apart.
server_says() { # <sql> -> the csv lines of that answer
	# a marker unique per call (this runs in a command substitution, so a counter would not persist)
	local mark="m$$_$RANDOM$RANDOM"
	echo "SELECT acl_audit_flush();" >&3
	echo "SELECT '$mark' AS m, * FROM ($1);" >&3
	local i
	for i in $(seq 1 100); do
		if grep -q "^$mark," "$TMP/server.log"; then
			sleep 0.2 # the rest of the answer, if it is more than one line
			grep "^$mark," "$TMP/server.log" | cut -d, -f2- | tr -d '\r '  # csv: no CR, no padding
			return 0
		fi
		sleep 0.1
	done
	cat "$TMP/server.log" >&2
	fail "the serving process did not answer check $mark"
}
client() { python3 "$HERE/stream_client.py" "$URI" "$@" 2>&1 | tail -1; }

echo "flight streaming e2e (spec 070)"

# --- the first batch arrives long before the last could ------------------------------------------
got="$(client first "SELECT * FROM big")"
echo "$got" | grep -q "'rows': [1-9]" || fail "no first batch: $got"
first_ms="$(echo "$got" | sed -n "s/.*'first_ms': \([0-9]*\).*/\1/p")"
[ "$first_ms" -lt 3000 ] || fail "the first batch took ${first_ms}ms - that is a materialized result, not a stream"
# ...and the cancel was heard: the query was interrupted, the stream recorded with what went out. The
# event lands when gRPC tears the call down, a moment after the client's cancel - so it is awaited
last_stream() { server_says "SELECT detail, rows FROM acl_audit_events() WHERE kind = 'door' AND detail LIKE 'stream_%' ORDER BY seq DESC LIMIT 1"; }
await_stream() { # <regex> <what> - the newest stream event must match within 5s
	local i ended
	for i in $(seq 1 50); do
		ended="$(last_stream)"
		if echo "$ended" | grep -q "$1"; then echo "$ended"; return 0; fi
		sleep 0.1
	done
	fail "$2: $ended"
}
ended="$(await_stream "^stream_cancelled,[1-9]" "the cancel was not heard as stream_cancelled with rows")"
echo "  pass first batch in ${first_ms}ms, then the cancel is heard ($ended)"

# --- a full read ends as consumed, with its count ------------------------------------------------
got="$(client consume "SELECT * FROM orders")"
echo "$got" | grep -q "'rows': 5" || fail "the tenant's five rows: $got"
ended="$(await_stream "^stream_consumed,5$" "a full read is stream_consumed with its rows")"
echo "  pass a full read is consumed ($ended)"
# spec 074: the profile of that statement arrived when the stream ended - under the door, linked to
# the decision that admitted it, with the rows the client received
profile="$(server_says "SELECT door, statement, verdict, rows_out, decision_seq > 0 FROM acl_audit_events() WHERE kind = 'profile' ORDER BY seq DESC LIMIT 1")"
[ "$profile" = "flight,select,ok,5,true" ] || fail "the consumed stream's profile: $profile"
echo "  pass the stream's profile is linked and counts its rows ($profile)"

# --- a read of no rows, over before the door opened its stream (spec 256) ---------------------------
got="$(client empty "SELECT i, i + 1 AS j FROM mid WHERE 1 = 0")"
[ "$got" = "{'answers': [(('i', 'j'), 0)], 'left': 0}" ] || fail "3000 reads of no rows: $got"
got="$(client consume "SELECT * FROM mid LIMIT 5")"
[ "$got" = "{'rows': 5}" ] || fail "a read after the reads of no rows: $got"
echo "  pass 3000 reads of no rows from 8 sessions, and the server reads on"

# --- a column's Arrow extension: geoarrow with its coordinate system, and duckdb's own (spec 256) ----
extended() { # <the columns the stream names>
	local got
	got="$(client extensions extended)"
	echo "$got" | grep -qF "{'same': True, 'rows': 5000, 'wkb': 21, 'columns': $1}" || fail "the Arrow extensions: $got"
}
extended "{'g': 'geoarrow.wkb', 'g_crs': 'geoarrow.wkb+crs', 'g_list': '', 'u': '', 'j': '', 'b': '', 'h': ''}"
echo "SET GLOBAL arrow_lossless_conversion = true;" >&3
server_says "SELECT 1" >/dev/null # the setting is in force: the process reads its commands in order
extended "{'g': 'geoarrow.wkb', 'g_crs': 'geoarrow.wkb+crs', 'g_list': '', 'u': 'arrow.uuid', 'j': 'arrow.json', 'b': 'arrow.bool8', 'h': 'arrow.opaque'}"
echo "RESET GLOBAL arrow_lossless_conversion;" >&3
server_says "SELECT 1" >/dev/null
echo "  pass geoarrow with its coordinate system, uuid, json, bool8 and opaque, listed, promised and read alike"

# --- the workers make the rows into Arrow, batches of acl_flight_batch_bytes (spec 256) ----------
batches_of() { echo "$1" | sed -n "s/.*'batches': \([0-9]*\).*/\1/p"; }
got="$(client batches "SELECT i, i + 1 AS j FROM mid")"
echo "$got" | grep -q "'rows': 2000000, .*'ordered': True" || fail "the rows of a read in batches: $got"
[ "$(batches_of "$got")" -lt 100 ] || fail "2000000 rows of 16 bytes are some twenty batches of 2 MiB: $got"
wide="$(client batches "SELECT i, repeat('x', 10000) AS w FROM mid WHERE i < 5000")"
echo "$wide" | grep -q "'rows': 5000, .*'ordered': True" || fail "wide rows: $wide"
largest="$(echo "$wide" | sed -n "s/.*'largest': \([0-9]*\).*/\1/p")"
[ "$largest" -lt 4194304 ] || fail "a message of rows of 10 KB is past gRPC's 4 MiB: $wide"
# one value for all the rows is small in duckdb and written out in Arrow: a batch ends by the latter
same="$(client batches "SELECT i, repeat('x', 100) AS s FROM mid")"
largest="$(echo "$same" | sed -n "s/.*'largest': \([0-9]*\).*/\1/p")"
[ "$largest" -lt 2500000 ] || fail "a batch of one value written out is past acl_flight_batch_bytes: $same"
echo "SET GLOBAL acl_flight_batch_bytes = 1;" >&3
server_says "SELECT 1" >/dev/null
small="$(client batches "SELECT i, i + 1 AS j FROM mid")"
[ "$(batches_of "$small")" -gt 900 ] || fail "with batches of one byte every chunk is a batch: $small"
echo "RESET GLOBAL acl_flight_batch_bytes;" >&3
echo "  pass batches of 2 MiB in order, wide rows under 4 MiB a message ($got; $wide)"

# --- a forgotten cursor is superseded by the session's next statement ---------------------------
# spec 074 slice 3 rides on this: while the session's second statement waits for the idle stream
# (2s), the operator switches the session's profiling off - the superseded stream's own profile
# (armed before it ran) still lands, the statement that superseded it leaves none
ACL_STREAM_PAUSE=1 python3 "$HERE/stream_client.py" "$URI" supersede "SELECT * FROM big" >"$TMP/supersede.out" 2>&1 &
SUPERSEDE_PID=$!
for _ in $(seq 1 100); do
	grep -q "^held" "$TMP/supersede.out" 2>/dev/null && break
	sleep 0.1
done
grep -q "^held" "$TMP/supersede.out" || { cat "$TMP/supersede.out" >&2; fail "the supersede client never held its stream"; }
switched="$(server_says "SELECT count(*) FROM (SELECT acl_session_profile(id, 'off') AS k FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"id\":\s*\"([^\"]+)\"', 1)) AS id)) WHERE k")"
[ "$switched" -ge 1 ] || fail "no live session took the profile switch: $switched"
listed="$(server_says "SELECT count(*) FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"profile_source\":\"(override)\"', 1)) AS s)")"
[ "$listed" -ge 1 ] || fail "acl_sessions() does not show the override: $listed"
# from here on: the client's warm-up and its stream's open are behind (both profiled, the level
# was `all`); what follows is the statement it runs under the switched-off session
seq_before="$(server_says "SELECT coalesce(max(seq), 0) FROM acl_audit_events()")"
wait "$SUPERSEDE_PID" 2>/dev/null || true
got="$(tail -1 "$TMP/supersede.out")"
echo "$got" | grep -q "'ok': \[1\]" || fail "the next statement of a session with an open stream did not run: $got"
waited="$(echo "$got" | sed -n "s/.*'waited_ms': \([0-9]*\).*/\1/p")"
# the client held its stream 1s (ACL_STREAM_PAUSE) before its next statement, which then waited the
# rest of the 2s idle window: the two together are the idle timeout, never an immediate answer
[ "$((waited + 1000))" -ge 1500 ] && [ "$waited" -lt 10000 ] || fail "the wait was ${waited}ms after a 1s hold; acl_flight_stream_idle is 2s"
# the superseded stream's own event lands when gRPC tears its call down - a moment after the client is gone
for _ in $(seq 1 50); do
	ended="$(server_says "SELECT count(*) FROM acl_audit_events() WHERE kind = 'door' AND detail = 'stream_superseded'")"
	[ "$ended" = "1" ] && break
	sleep 0.1
done
[ "$ended" = "1" ] || fail "the idle stream was not recorded as superseded: $ended"
echo "  pass an idle stream is superseded after ${waited}ms, the next statement runs"
# the statement that ran under the switched-off session (SELECT 1: the one statement of this window
# that touches no object) left no profile; the superseded stream's own (armed before it ran, on the
# `big` view) did land - an earlier stream's profile may land late here too, so the check is by
# shape, not by count
unprofiled="$(server_says "SELECT count(*) FROM acl_audit_events() WHERE kind = 'profile' AND seq > $seq_before AND objects::VARCHAR = '[]'")"
[ "$unprofiled" = "0" ] || fail "the switched-off session's statement was profiled ($unprofiled event(s))"
# since duckdb 664aafa (spec 123) a result closed before anything ended it is ABORTED - rolled back - so its
# profile says `aborted`; since v2.0.1 (spec 185) it keeps the tree it ran too
streams="$(server_says "SELECT count(*) FROM acl_audit_events() WHERE kind = 'profile' AND seq > $seq_before AND objects::VARCHAR LIKE '%big%' AND detail = 'aborted'")"
[ "$streams" -ge 1 ] || fail "the superseded stream left no (aborted) profile"
echo "  pass the operator's switch on a live session holds at the door (the stream's profile, none for the switched-off statement)"

# --- a write is never a stream: a client that stops reading its RETURNING does not undo it ---------
# spec 123: since duckdb 664aafa a result abandoned before its end is rolled back, so the door runs a
# statement that writes to completion first (StreamsAtDoor) - the client reads one batch, cancels,
# and every row is there
got="$(python3 "$HERE/stream_client.py" "$URI" first "INSERT INTO stage.returned SELECT i FROM range(300000) t(i) RETURNING i" 2>&1)"
echo "$got" | grep -q "'rows': [1-9]" || fail "the RETURNING answered no batch: $got"
landed="$(server_says "SELECT count(*) FROM memory.staging.returned")"
[ "$landed" = "300000" ] || fail "a write whose RETURNING the client stopped reading kept $landed of 300000 rows"
echo "  pass a write whose RETURNING the client cancels after one batch kept all 300000 rows"
# ... and a SELECT whose CTE writes - the one write duckdb's own rule would stream to a reader that
# reads to the end
got="$(python3 "$HERE/stream_client.py" "$URI" first "WITH w AS (INSERT INTO stage.returned SELECT i FROM range(300000) t(i) RETURNING i) SELECT * FROM w" 2>&1)"
echo "$got" | grep -q "'rows': [1-9]" || fail "the CTE write answered no batch: $got"
landed="$(server_says "SELECT count(*) FROM memory.staging.returned")"
[ "$landed" = "600000" ] || fail "a CTE write whose rows the client stopped reading kept $((landed - 300000)) of 300000 rows"
echo "  pass a SELECT whose CTE writes, cancelled after one batch, kept all 300000 rows"

# --- a session the operator kills takes its stream with it at the next pull ----------------------
ACL_STREAM_PAUSE=3 python3 "$HERE/stream_client.py" "$URI" killed "SELECT * FROM big" >"$TMP/killed.out" 2>&1 &
KILLED_PID=$!
for _ in $(seq 1 100); do
	grep -q "^held" "$TMP/killed.out" 2>/dev/null && break
	sleep 0.1
done
grep -q "^held" "$TMP/killed.out" || { cat "$TMP/killed.out" >&2; fail "the client never held its first batch"; }
# every live session is a departed client's but this one; the ops surface ends them all (spec 050)
killed="$(server_says "SELECT count(*) FROM (SELECT acl_session_kill(id) AS k FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"id\":\s*\"([^\"]+)\"', 1)) AS id)) WHERE k")"
[ "$killed" -ge 1 ] || fail "no session was killed: $killed"
wait "$KILLED_PID" 2>/dev/null || true
got="$(tail -1 "$TMP/killed.out")"
echo "$got" | grep -q "the session ended" || fail "the killed session's stream did not end at the next pull: $got"
ended="$(await_stream "^stream_superseded,[1-9]" "the killed session's stream was not recorded")"
echo "  pass a killed session's stream ends at its next pull ($ended)"

# --- a query whose first batch takes minutes is ended like any other (spec 226) --------------------
# one aggregate over 2 * 10^14 pairs: nothing is pulled between its start and its answer, so only the door can see
# that the client left, or that the operator killed the session
COMPUTE="SELECT count(*) AS n FROM big x, (SELECT i FROM big LIMIT 1000000) y WHERE (x.i * y.i) % 7 = 3"
got="$(ACL_STREAM_DEADLINE=30 client compute "$COMPUTE")"
echo "$got" | grep -q "'ok': \[1\]" || fail "the session of a cancelled computation did not run its next statement: $got"
waited="$(echo "$got" | sed -n "s/.*'waited_ms': \([0-9]*\).*/\1/p")"
[ "$waited" -lt 5000 ] || fail "the session waited ${waited}ms for a query its client had cancelled"
ended="$(await_stream "^stream_consumed,1$" "the next statement's stream")"
ended="$(server_says "SELECT count(*) FROM acl_audit_events() WHERE kind = 'door' AND detail = 'stream_cancelled' AND rows = 0")"
[ "$ended" = "1" ] || fail "the cancelled computation was not recorded as stream_cancelled: $ended"
echo "  pass a cancelled computation is interrupted, its session's next statement ran after ${waited}ms"
ACL_STREAM_DEADLINE=30 ACL_STREAM_PAUSE=1 python3 "$HERE/stream_client.py" "$URI" compute "$COMPUTE" >"$TMP/compute.out" 2>&1 &
COMPUTE_PID=$!
for _ in $(seq 1 100); do
	grep -q "^held" "$TMP/compute.out" 2>/dev/null && break
	sleep 0.1
done
sleep 0.5
killed="$(server_says "SELECT count(*) FROM (SELECT acl_session_kill(id) AS k FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"id\":\s*\"([^\"]+)\"', 1)) AS id)) WHERE k")"
[ "$killed" -ge 1 ] || fail "no session was killed: $killed"
wait "$COMPUTE_PID" 2>/dev/null || true
got="$(tail -1 "$TMP/compute.out")"
echo "$got" | grep -q "the session ended" || fail "a killed session's computation ran on: $got"
echo "  pass a killed session's computation ends with it"

# --- GetTables with schemas over a big catalog (spec 241) -------------------------------------------
# 20,000 relations of 25 columns, as a bulk load writes them. The door asks the listed objects' tags by name: an OR
# of 20,000 pairs ran for minutes or past the thread's stack. And the call of a client that left is interrupted: its
# session's next statement waits for nothing
echo "CREATE TABLE memory.main.wide AS SELECT $(seq -s, -f '1 AS c%g' 1 25 | sed 's/,$//');" >&3
echo "INSERT INTO store.acl.relations (\"vcat\", \"vname\", \"form\", \"phys\") SELECT 'c', 'wide.n' || i, 'alias', 'memory.main.wide' FROM range(20000) r(i);" >&3
echo "UPDATE store.acl.meta SET \"value\" = CAST(CAST(\"value\" AS BIGINT) + 1 AS VARCHAR) WHERE \"key\" = 'policy_version';" >&3
seeded="$(server_says "SELECT count(*) FROM store.acl.relations WHERE vname LIKE 'wide.%'")"
[ "$seeded" = "20000" ] || fail "the big catalog was not written: $seeded"
got="$(ACL_STREAM_DEADLINE=90 client tables 0)"
rows="$(echo "$got" | sed -n "s/.*'rows': \([0-9]*\).*/\1/p")"
[ "${rows:-0}" -ge 20000 ] || fail "GetTables with schemas did not answer the big catalog: $got"
whole="$(echo "$got" | sed -n "s/.*'ended_ms': \([0-9]*\).*/\1/p")"
got="$(ACL_STREAM_DEADLINE=90 client tables 0.3)"
echo "$got" | grep -q "'ok': \[1\]" || fail "the session of a cancelled GetTables did not run its next statement: $got"
waited="$(echo "$got" | sed -n "s/.*'waited_ms': \([0-9]*\).*/\1/p")"
[ "$waited" -lt 1000 ] || fail "the session waited ${waited}ms for a GetTables its client had cancelled (whole: ${whole}ms)"
echo "  pass GetTables with schemas of $rows objects in ${whole}ms; cancelled, the next statement ran after ${waited}ms"

# --- the row cap ends the stream in a refusal, after exactly N rows -------------------------------
echo "SET GLOBAL acl_max_result_rows=1000;" >&3
cap="$(server_says "SELECT current_setting('acl_max_result_rows')")"
[ "$cap" = "1000" ] || fail "the cap was not set: $cap"
got="$(client consume "SELECT * FROM big")"
echo "$got" | grep -q "exceeds acl_max_result_rows (1000)" || fail "the cap was not applied: $got"
echo "$got" | grep -q "'rows': 1000," || fail "the client did not receive exactly the 1000 rows before the refusal: $got"
ended="$(await_stream "^stream_capped,1000$" "the cap was not recorded with exactly its rows")"
echo "SET GLOBAL acl_max_result_rows=0;" >&3
cap="$(server_says "SELECT current_setting('acl_max_result_rows')")"
[ "$cap" = "0" ] || fail "the cap was not lifted: $cap"
echo "  pass the row cap hands out exactly 1000 rows, then refuses"

# --- spec 085: a resource group's row cap, for the sessions its role opens after the grant ------------
{
	echo "SET GLOBAL acl_allow_anonymous_admin=true;"
	echo "ACL ADMIN CREATE RESOURCE GROUP capped WITH (max_result_rows 500);"
	echo "ACL ADMIN GRANT RESOURCE GROUP capped TO ROLE analyst;"
	echo "SET GLOBAL acl_allow_anonymous_admin=false;"
} >&3
bound="$(server_says "SELECT count(*) FROM acl_role_resource_groups() WHERE \"group\" = 'capped'")"
[ "$bound" = "1" ] || fail "the group was not bound: $bound"
got="$(client consume "SELECT * FROM big")"
echo "$got" | grep -q "exceeds acl_max_result_rows (500)" || fail "the group's cap was not applied: $got"
echo "$got" | grep -q "'rows': 500," || fail "the client did not receive exactly the group's 500 rows: $got"
ended="$(await_stream "^stream_capped,500$" "the group's cap was not recorded with exactly its rows")"
{
	echo "SET GLOBAL acl_allow_anonymous_admin=true;"
	echo "ACL ADMIN DROP RESOURCE GROUP capped;"
	echo "SET GLOBAL acl_allow_anonymous_admin=false;"
} >&3
gone="$(server_says "SELECT count(*) FROM acl_resource_groups()")"
[ "$gone" = "0" ] || fail "the group was not dropped: $gone"
echo "  pass a resource group's row cap hands out exactly its 500 rows, then refuses"

# --- a bulk load whose client dies mid-stream is rolled back and named ---------------------------
python3 "$HERE/stream_client.py" "$URI" ingest orders >"$TMP/ingest.out" 2>&1 &
INGEST_PID=$!
for _ in $(seq 1 50); do
	grep -q "^sent 30000" "$TMP/ingest.out" 2>/dev/null && break
	sleep 0.1
done
grep -q "^sent" "$TMP/ingest.out" || { cat "$TMP/ingest.out" >&2; fail "the ingest never started sending"; }
kill -9 "$INGEST_PID" 2>/dev/null || true
wait "$INGEST_PID" 2>/dev/null || true
for _ in $(seq 1 100); do
	ended="$(server_says "SELECT count(*) FROM acl_audit_events() WHERE kind = 'door' AND detail = 'ingest_cancelled'")"
	[ "$ended" = "1" ] && break
	sleep 0.1
done
[ "$ended" = "1" ] || fail "the killed load was not heard as ingest_cancelled: $ended"
stored="$(server_says "SELECT count(*) FROM memory.main.orders WHERE id >= 5000000")"
[ "$stored" = "0" ] || fail "a load whose client died left $stored rows - an ingest is all or nothing"
verdict="$(server_says "SELECT verdict, reason_code FROM acl_audit_events() WHERE kind = 'ingest' ORDER BY seq DESC LIMIT 1")"
[ "$verdict" = "denied,unavailable" ] || fail "the cancelled load's ingest event: $verdict"
echo "  pass a client that dies mid-load leaves nothing, and the door says which side stopped"

# --- spec 174: a load whose client stops sending lets its session go --------------------------------
# one batch, then silence with the call open: without a limit the load held the session's lock and its
# transaction until the client acted - the session's next statement waited behind it
echo "SET GLOBAL acl_flight_ingest_idle = 2;" >&3
got="$(client stall orders)"
echo "$got" | grep -q "'n': \[0\]" || fail "the stalled load's rows were visible, or the probe failed: $got"
waited="$(echo "$got" | sed -n "s/.*'waited_ms': \([0-9]*\).*/\1/p")"
[ -n "$waited" ] && [ "$waited" -lt 8000 ] || fail "the session waited for the stalled load (${waited} ms): $got"
for _ in $(seq 1 40); do
	idled="$(server_says "SELECT count(*) FROM acl_audit_events() WHERE kind = 'door' AND detail = 'ingest_idle'")"
	[ "${idled:-0}" -ge 1 ] && break
	sleep 0.25
done
[ "${idled:-0}" = "1" ] || fail "the stalled load was not named ingest_idle once: $idled"
stored="$(server_says "SELECT count(*) FROM memory.main.orders WHERE id >= 6000000")"
[ "$stored" = "0" ] || fail "the stalled load left $stored rows"
echo "  pass a load whose client goes silent rolls back at acl_flight_ingest_idle (${waited} ms), the session runs on"

# and with no limit, the operator's KILL SESSION ends it (spec 044's kill, heard by the wait)
echo "SET GLOBAL acl_flight_ingest_idle = 0;" >&3
ACL_STALL_PROBE=0 ACL_STALL_HOLD=30 python3 "$HERE/stream_client.py" "$URI" stall orders >"$TMP/stall.out" 2>&1 &
STALL_PID=$!
for _ in $(seq 1 80); do
	grep -q "^stalled" "$TMP/stall.out" 2>/dev/null && break
	sleep 0.1
done
grep -q "^stalled" "$TMP/stall.out" || { cat "$TMP/stall.out" >&2; fail "the stalled load never started"; }
# spec 188: the batch the scan holds while it waits for the next one is the pool's
held="$(server_says "SELECT value FROM acl_metrics() WHERE name = 'acl.ingest.held_bytes'")"
[ "${held:-0}" -gt 0 ] || fail "the stalled load's batch is not counted in the pool: $held"
pooled="$(server_says "SELECT memory_usage_bytes FROM duckdb_memory() WHERE tag = 'EXTENSION'")"
[ "${pooled:-0}" -ge "$held" ] || fail "duckdb_memory() does not show the ingest's $held bytes: $pooled"
killed="$(server_says "SELECT count(*) FROM (SELECT acl_session_kill(id) AS k FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"id\":\s*\"([^\"]+)\"', 1)) AS id)) WHERE k")"
[ "${killed:-0}" -ge 1 ] || fail "no session was killed: $killed"
for _ in $(seq 1 40); do
	ended="$(server_says "SELECT count(*) FROM acl_audit_events() WHERE kind = 'door' AND detail = 'ingest_session_ended'")"
	[ "${ended:-0}" -ge 1 ] && break
	sleep 0.25
done
kill "$STALL_PID" 2>/dev/null || true
wait "$STALL_PID" 2>/dev/null || true
[ "${ended:-0}" -ge 1 ] || fail "a killed session did not end its stalled load: $ended"
stored="$(server_says "SELECT count(*) FROM memory.main.orders WHERE id >= 6000000")"
[ "$stored" = "0" ] || fail "the killed load left $stored rows"
# a client that keeps sending (batches far closer than the wait's 200 ms step) is ended at its next batch too
ACL_INGEST_PAUSE=0.02 ACL_INGEST_BASE=7000000 python3 "$HERE/stream_client.py" "$URI" ingest orders >"$TMP/busy.out" 2>&1 &
BUSY_PID=$!
for _ in $(seq 1 50); do
	grep -q "^sent 50000" "$TMP/busy.out" 2>/dev/null && break
	sleep 0.1
done
grep -q "^sent" "$TMP/busy.out" || { cat "$TMP/busy.out" >&2; fail "the busy load never started sending"; }
killed="$(server_says "SELECT count(*) FROM (SELECT acl_session_kill(id) AS k FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"id\":\s*\"([^\"]+)\"', 1)) AS id)) WHERE k")"
[ "${killed:-0}" -ge 1 ] || fail "no session was killed while the load was sending: $killed"
for _ in $(seq 1 40); do
	ended="$(server_says "SELECT count(*) FROM acl_audit_events() WHERE kind = 'door' AND detail = 'ingest_session_ended'")"
	[ "${ended:-0}" -ge 2 ] && break
	sleep 0.25
done
kill "$BUSY_PID" 2>/dev/null || true
wait "$BUSY_PID" 2>/dev/null || true
[ "${ended:-0}" -ge 2 ] || fail "a killed session did not end the load that kept sending: $ended"
stored="$(server_says "SELECT count(*) FROM memory.main.orders WHERE id >= 7000000")"
[ "$stored" = "0" ] || fail "the load killed while sending left $stored rows"
echo "SET GLOBAL acl_flight_ingest_idle = 300;" >&3
echo "  pass a killed session ends the load it was waiting on, and one that keeps sending"

# --- spec 188: a received batch is bounded, and its bytes are the pool's while duckdb holds it --------
# 4 columns x 8 bytes a row (the strings' offsets and data as much): 100k rows ~3.2 MB, under the door's 4 MiB
got="$(ACL_BULK_ROWS=100000 client bulk orders)"
echo "$got" | grep -q "'loaded': 100000" || fail "a batch under acl_flight_max_message_bytes was not loaded: $got"
stored="$(server_says "SELECT count(*) FROM memory.main.orders WHERE id >= 8000000")"
[ "$stored" = "100000" ] || fail "the batch under the bound stored $stored rows"
# ...and one past it never reaches the door: gRPC refuses the message
got="$(ACL_BULK_ROWS=200000 ACL_INGEST_BASE=9000000 client bulk orders)"
echo "$got" | grep -qi "larger than max" || fail "a batch past acl_flight_max_message_bytes was not refused: $got"
stored="$(server_says "SELECT count(*) FROM memory.main.orders WHERE id >= 9000000")"
[ "$stored" = "0" ] || fail "the refused batch stored $stored rows"
# every load is over: no byte stays counted
for _ in $(seq 1 20); do
	held="$(server_says "SELECT value FROM acl_metrics() WHERE name = 'acl.ingest.held_bytes'")"
	[ "$held" = "0" ] && break
	sleep 0.25
done
[ "$held" = "0" ] || fail "the ingests left $held bytes counted in the pool"
# spec 190: the tag also counts what the registries and the audit keep - no ingest's byte is the rest
pooled="$(server_says "SELECT ((SELECT memory_usage_bytes FROM duckdb_memory() WHERE tag = 'EXTENSION') - (SELECT sum(value) FROM acl_metrics() WHERE name IN ('acl.audit.held_bytes', 'acl.registries.held_bytes')))::BIGINT")"
[ "$pooled" = "0" ] || fail "duckdb_memory() still counts $pooled EXTENSION bytes of the loads after every load"
echo "  pass a batch past acl_flight_max_message_bytes is refused; a load's batches are the pool's until freed"

# --- spec 247: reads wait for each other's memory, computations for no read ------------------------------
script_of() { # <the role's session script, '' for none>
	echo "SET GLOBAL acl_allow_anonymous_admin=true;" >&3
	if [ -n "$1" ]; then
		echo "ACL ADMIN ALTER ROLE analyst SET SESSION SCRIPT '$1';" >&3
	else
		echo "ACL ADMIN ALTER ROLE analyst DROP SESSION SCRIPT;" >&3
	fi
	echo "SET GLOBAL acl_allow_anonymous_admin=false;" >&3
	server_says "SELECT 1" >/dev/null
}
line_says() { server_says "SELECT $1 FROM (SELECT acl_node_load()::JSON->'streams' AS s)"; }
hold() { # <pause s> <file>: a client that reads one batch and stops
	ACL_STREAM_PAUSE="$1" python3 "$HERE/stream_client.py" "$URI" killed "SELECT * FROM big" >"$2" 2>&1 3>&- &
	HOLD_PID=$!
	for _ in $(seq 1 100); do
		grep -q "^held" "$2" 2>/dev/null && return 0
		sleep 0.1
	done
	cat "$2" >&2
	fail "the client never held its stream"
}
echo "SET memory_limit = '4GB';" >&3
echo "SET GLOBAL acl_flight_stream_idle = 0;" >&3
echo "SET GLOBAL acl_stream_queue_timeout = 1;" >&3
echo "SET threads = 4;" >&3
script_of "SET acl_read_max_percent = 10"
hold 30 "$TMP/room1.out"
sleep 1 # the demand is an average: it grows with the time the read is open
got="$(line_says "(s->>'reading')::INT, (s->>'promised_bytes')::BIGINT, (s->>'producing')::INT, (s->>'demand_percent')::BIGINT > 0")"
[ "$got" = "1,400000000,0,true" ] || fail "the open read's promise is not in the report: $got"
got="$(client consume "SELECT * FROM mid")"
echo "$got" | grep -q "node at capacity - no room for another stream" || fail "a second read ran past the reads' share: $got"
got="$(server_says "SELECT verdict, reason_code FROM acl_audit_events() WHERE kind = 'door' AND detail = 'stream_refused'")"
[ "$got" = "denied,at_capacity" ] || fail "the refusal is not in the audit once: $got"
# spec 253: nothing of a refused statement has run, so its client's transaction goes on
got="$(client transaction "SELECT * FROM mid")"
echo "$got" | grep -q "'read': .*no room for another stream.*'next': 1, 'commit': [0-9]" ||
	fail "a refusal for memory ended its client's transaction: $got"
got="$(client consume "SELECT 1 AS ok")"
echo "$got" | grep -q "'rows': 1}" || fail "a statement that reads no table waited: $got"
got="$(client consume "SELECT i % 7 AS k, count(*) AS n FROM (SELECT i FROM big LIMIT 1000000) GROUP BY ALL")"
echo "$got" | grep -q "'rows': 7}" || fail "a computation waited for a read: $got"
echo "  pass a read waits for the memory promised to another and is told why; a computation runs beside it"
# spec 254: the node's limit for the operators reaches a session of no script (4 GB over 4 threads)
script_of ""
echo "SET GLOBAL acl_allow_anonymous_admin=true;" >&3
echo "ACL ADMIN GRANT FUNCTION current_setting TO ROLE analyst;" >&3
echo "SET GLOBAL acl_allow_anonymous_admin=false;" >&3
limited="SELECT 1 AS ok WHERE current_setting('operator_memory_limit') = format_bytes(1000000000)"
got="$(client consume "$limited")"
echo "$got" | grep -q "'rows': 0}" || fail "a session has an operator_memory_limit nobody set: $got"
echo "SET GLOBAL acl_operator_memory_limit = 'auto';" >&3
got="$(client consume "$limited")"
echo "$got" | grep -q "'rows': 1}" || fail "acl_operator_memory_limit = 'auto' did not reach the session: $got"
echo "RESET GLOBAL acl_operator_memory_limit;" >&3
script_of "SET acl_read_max_percent = 10"
echo "  pass the node's limit for the operators is a new session's"

# ... a read nobody pulls gives way to one that waits, and its client is told
echo "SET GLOBAL acl_stream_queue_timeout = 25;" >&3
echo "SET GLOBAL acl_flight_stream_idle = 2;" >&3
got="$(client consume "SELECT * FROM mid")"
echo "$got" | grep -q "'rows': 2000000}" || fail "the read did not run once the forgotten one gave way: $got"
kill "$HOLD_PID" 2>/dev/null || true
wait "$HOLD_PID" 2>/dev/null || true
hold 5 "$TMP/room2.out"
got="$(client consume "SELECT * FROM mid")"
echo "$got" | grep -q "'rows': 2000000}" || fail "the read did not run once the forgotten one gave way: $got"
wait "$HOLD_PID" 2>/dev/null || true
grep -q "another statement needed its memory" "$TMP/room2.out" ||
	{ tail -1 "$TMP/room2.out" >&2; fail "the read that gave way does not say why"; }
echo "  pass a read nobody pulls gives way to one that waits, and says so"

# ... one that nobody waits for is left alone, and reads that ask nothing have no line
hold 5 "$TMP/room3.out"
sleep 3
got="$(line_says "(s->>'reading')::INT")"
[ "$got" = "1" ] || fail "an open read was ended with nobody waiting: $got"
kill "$HOLD_PID" 2>/dev/null || true
wait "$HOLD_PID" 2>/dev/null || true
script_of "SET acl_read_buffers_per_thread = ''0''"
hold 30 "$TMP/room4.out"
got="$(line_says "(s->>'reading')::INT, (s->>'promised_bytes')::BIGINT")"
[ "$got" = "0,0" ] || fail "a read that asks nothing took a place: $got"
got="$(client consume "SELECT * FROM mid")"
echo "$got" | grep -q "'rows': 2000000}" || fail "a read that asks nothing waited: $got"
kill "$HOLD_PID" 2>/dev/null || true
wait "$HOLD_PID" 2>/dev/null || true
echo "  pass nobody waiting ends nothing, and reads that ask nothing have no line"

# --- spec 084's addendum: the serving process exits with the door serving and a stream open ------------
# The CLI reads its statements from our fifo, so closing it ends the CLI's input: it exits without
# acl_flight_stop while one client holds a stream and another reads one as fast as it can. It used to abort
# (a serving thread destroyed while still joinable), then to crash now and then (a DoGet serializing a batch
# through an Arrow static the exit had already destroyed); it must exit at once, by no signal. The clients
# must not hold the fifo themselves (3>&-), or the CLI never sees the end of its input.
ACL_STREAM_PAUSE=30 python3 "$HERE/stream_client.py" "$URI" killed "SELECT * FROM big" >"$TMP/exit.out" 2>&1 3>&- &
EXIT_CLIENT_PID=$!
python3 "$HERE/stream_client.py" "$URI" reading "SELECT * FROM big" >"$TMP/exit_reading.out" 2>&1 3>&- &
READING_CLIENT_PID=$!
for _ in $(seq 1 40); do
	grep -q "^held" "$TMP/exit.out" 2>/dev/null && grep -q "^reading" "$TMP/exit_reading.out" 2>/dev/null && break
	sleep 0.25
done
grep -q "^held" "$TMP/exit.out" || { cat "$TMP/exit.out" >&2; fail "the client never held its first batch before the exit"; }
grep -q "^reading" "$TMP/exit_reading.out" ||
	{ cat "$TMP/exit_reading.out" >&2; fail "the reading client never read its first batch before the exit"; }
exec 3>&-
started=$(date +%s)
status=0
wait "$SERVER_PID" || status=$?
SERVER_PID=""
took=$(( $(date +%s) - started ))
kill "$EXIT_CLIENT_PID" "$READING_CLIENT_PID" 2>/dev/null || true
wait "$EXIT_CLIENT_PID" "$READING_CLIENT_PID" 2>/dev/null || true
if [ "$status" -ge 128 ] || grep -q "terminating\|terminate called" "$TMP/server.log"; then
	tail -5 "$TMP/server.log" >&2
	fail "the serving process ended by a signal (status $status) with the door serving"
fi
[ "$took" -le 10 ] || fail "the serving process took ${took}s to exit with a stream open"
echo "  pass the process exits at once, by no signal, with the door serving, one stream held and one read (spec 084)"

echo "PASS: the door streams, and hears a client that stops"
