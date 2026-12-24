#!/usr/bin/env bash
# Spec 238 end to end: how long a Flight prepared statement runs as it was decided - as long as its session lives, or
# for acl_flight_prepared_lifetime. Through the real ADBC driver and, for a client without a cookie, pyarrow.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT" # spec 095: the fixture issuers (test/idp/) are read relative to the repository root
HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build/release}"
DUCKDB="${DUCKDB_BIN:-$BUILD/duckdb}"
ACL_EXT="${ACL_EXT:-$BUILD/extension/acl/acl.duckdb_extension}"
PORT="${ACL_PREPARED_PORT:-32790}"
URI="grpc://localhost:$PORT"
PYBIN="${ACL_ADBC_PYTHON:-python3}"

fail() { echo "FAIL: $*" >&2; exit 1; }
[ -x "$DUCKDB" ] || { echo "SKIP: no duckdb CLI at $DUCKDB"; exit 0; }
[ -f "$ACL_EXT" ] || { echo "SKIP: no acl extension at $ACL_EXT"; exit 0; }
have="$(echo "LOAD '$ACL_EXT'; SELECT count(*) FROM duckdb_functions() WHERE function_name='acl_flight_serve';" \
        | "$DUCKDB" -unsigned -noheader -list 2>/dev/null | tail -1 | tr -d ' ')"
[ "$have" != "0" ] || { echo "SKIP: this build has no Flight door"; exit 0; }
"$PYBIN" -c "import adbc_driver_flightsql, pyarrow.flight" 2>/dev/null || { echo "SKIP: adbc_driver_flightsql or pyarrow is not installed (set ACL_ADBC_PYTHON)"; exit 0; }

TMP="$(mktemp -d)"; SERVER_PID=""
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
FIFO="$TMP/ctl"; mkfifo "$FIFO"
"$DUCKDB" -unsigned <"$FIFO" >"$TMP/server.log" 2>&1 & SERVER_PID=$!
exec 3>"$FIFO"
{ echo "LOAD '$ACL_EXT';"; sed "s|\${ACL_E2E_URI}|$URI|g" "$HERE/bootstrap.sql"; echo "COPY (SELECT 1) TO '$TMP/ready';"; } >&3
for _ in $(seq 1 100); do
	[ -f "$TMP/ready" ] && break
	kill -0 "$SERVER_PID" 2>/dev/null || { cat "$TMP/server.log" >&2; fail "the server exited early"; }
	sleep 0.1
done
[ -f "$TMP/ready" ] || { cat "$TMP/server.log" >&2; fail "the door never came up on $URI"; }
echo "flight prepared statements' life e2e (spec 238)"
"$PYBIN" "$HERE/prepared_client.py" "$URI" "$TMP" || { tail -20 "$TMP/server.log" >&2; fail "prepared statements' life"; }
echo "prepared.sh: PASS"
