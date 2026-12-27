#!/usr/bin/env bash
# The TDS door's statements in the line for memory (spec 250, step 4; specs 247, 248): a read waits for what others were
# promised and is told why; a read whose client takes nothing gives way; one beside another of its own session does not
# wait; the wait ends with the client's cancel; the load report and the gauges count the door.
#
# Skips as run.sh does.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"
HERE="$ROOT/test/e2e/tds"
BUILD="${BUILD_DIR:-$ROOT/build/release}"
DUCKDB="${DUCKDB_BIN:-$BUILD/duckdb}"
ACL_EXT="${ACL_EXT:-$BUILD/extension/acl/acl.duckdb_extension}"
PYTHON="${ACL_TDS_PYTHON:-python3}"

fail() { echo "FAIL: $*" >&2; exit 1; }

[ -x "$DUCKDB" ] || { echo "SKIP: no duckdb CLI at $DUCKDB"; exit 0; }
[ -f "$ACL_EXT" ] || { echo "SKIP: no acl extension at $ACL_EXT"; exit 0; }
have="$(echo "LOAD '$ACL_EXT'; SELECT count(*) FROM duckdb_functions() WHERE function_name='acl_tds_serve';" \
        | "$DUCKDB" -unsigned -noheader -list 2>/dev/null | tail -1 | tr -d ' ')"
[ "$have" != "0" ] || { echo "SKIP: this build has no TDS door"; exit 0; }
"$PYTHON" -c "import mssql_python, pymssql" 2>/dev/null || { echo "SKIP: the clients of $HERE/requirements.txt are not installed"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: openssl is not installed"; exit 0; }

TMP="$(mktemp -d)"
SERVER_PID=""
cleanup() {
	local rc=$?
	exec 3>&- 2>/dev/null || true
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null && wait "$SERVER_PID" 2>/dev/null || true
	rm -rf "$TMP"
	exit $rc
}
trap cleanup EXIT INT TERM

openssl req -x509 -newkey rsa:2048 -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -days 2 -nodes \
	-subj "/CN=localhost" >/dev/null 2>&1 || fail "openssl could not generate a cert"

mkfifo "$TMP/in"
"$DUCKDB" -unsigned -batch -noheader -list <"$TMP/in" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
exec 3>"$TMP/in"
cat >&3 <<SQL
SET secret_directory = '$TMP/secrets';
LOAD '$ACL_EXT';
CREATE TABLE big AS SELECT i, repeat('x', 100) AS t FROM range(3000000) r(i);
ATTACH ':memory:' AS store;
SELECT acl_use_db('store', 'acl', true);
SET GLOBAL acl_allow_anonymous_admin = true;
ACL ADMIN CREATE VIRTUAL CATALOG c;
ACL ADMIN CREATE VIRTUAL TABLE c.big AS memory.main.big;
ACL ADMIN CREATE ROLE reader;
ACL ADMIN GRANT CATALOG c TO ROLE reader WITH (select) MAIN;
ACL ADMIN ALTER ROLE reader SET DOORS (tds);
ACL ADMIN ALTER ROLE reader SET SESSION SCRIPT 'SET acl_read_max_percent = 10';
ACL ADMIN CREATE USER reader PASSWORD 'reader-pw' ROLES (reader);
SELECT 'early: ' || address FROM tsql_serve('tds://127.0.0.1:0', cert := '$TMP/cert.pem', key := '$TMP/key.pem');
SET GLOBAL acl_allow_anonymous_admin = false;
SET memory_limit = '4GB';
SET threads = 4;
SET GLOBAL acl_flight_stream_idle = 0;
SET GLOBAL acl_stream_queue_timeout = 1;
SELECT 'open: ' || acl_tds_serve('tds://127.0.0.1:0', '$TMP/cert.pem', '$TMP/key.pem');
SQL
port=""
for _ in $(seq 300); do
	port="$(sed -n 's|.*open: tds://127.0.0.1:\([0-9]*\).*|\1|p' "$TMP/server.log")"
	[ -z "$port" ] || break
	kill -0 "$SERVER_PID" 2>/dev/null || break
	sleep 0.1
done
[ -n "$port" ] || { cat "$TMP/server.log" >&2; fail "the door did not open"; }
grep -q "early: " "$TMP/server.log" && fail "tsql_serve opened a door while anonymous admin is on"
grep -q "the platform does not let the door start: the node may not serve" "$TMP/server.log" ||
	{ cat "$TMP/server.log" >&2; fail "tsql_serve's refusal does not say why"; }

# the client asks the server's operator through the fifo, and reads the answers in the log
"$PYTHON" "$HERE/memory_client.py" "$port" "$TMP/in" "$TMP/server.log" ||
	{ tail -20 "$TMP/server.log" >&2; fail "a check of the memory line did not hold"; }
echo "PASS: the TDS door's statements in the line for memory"
