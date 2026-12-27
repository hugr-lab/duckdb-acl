#!/usr/bin/env bash
# The TDS door takes a renewed certificate without a restart (specs 140, 250). The files are laid out as a kubelet lays
# them out, links into ..data that change in one rename. By the serial number a new connection is shown:
#   1. doors opened by acl_tds_serve and by tsql_serve serve A, to TDS 7.x and TDS 8;
#   2. after a swap to B both serve B, and a connection opened before goes on;
#   3. a pair that does not fit is not taken, and the load report and the audit say so;
#   4. a good pair again is taken, and the refusal is over;
#   5. a door opened while the refresh is 0 keeps its pair, one with a secret takes the replaced secret;
#   6. a stopped door is gone from the load report.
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

fail() {
	echo "FAIL: $*" >&2
	[ ! -f "${TMP:-}/server.log" ] || tail -20 "$TMP/server.log" >&2
	exit 1
}

[ -x "$DUCKDB" ] || { echo "SKIP: no duckdb CLI at $DUCKDB"; exit 0; }
[ -f "$ACL_EXT" ] || { echo "SKIP: no acl extension at $ACL_EXT"; exit 0; }
have="$(echo "LOAD '$ACL_EXT'; SELECT count(*) FROM duckdb_functions() WHERE function_name='acl_tds_serve';" \
        | "$DUCKDB" -unsigned -noheader -list 2>/dev/null | tail -1 | tr -d ' ')"
[ "$have" != "0" ] || { echo "SKIP: this build has no TDS door"; exit 0; }
"$PYTHON" -c "import pymssql" 2>/dev/null || { echo "SKIP: the clients of $HERE/requirements.txt are not installed"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: openssl is not installed"; exit 0; }

TMP="$(mktemp -d)"
SERVER_PID=""
HOLD_PID=""
cleanup() {
	local rc=$?
	exec 3>&- 2>/dev/null || true
	[ -n "$HOLD_PID" ] && kill "$HOLD_PID" 2>/dev/null || true
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null && wait "$SERVER_PID" 2>/dev/null || true
	rm -rf "$TMP"
	exit $rc
}
trap cleanup EXIT INT TERM

for name in a b; do
	mkdir -p "$TMP/$name"
	openssl req -x509 -newkey rsa:2048 -keyout "$TMP/$name/tls.key" -out "$TMP/$name/tls.crt" -days 2 -nodes \
		-subj "/CN=localhost" >/dev/null 2>&1 || fail "openssl could not make the certificate $name"
done
mkdir -p "$TMP/broken" "$TMP/live"
cp "$TMP/b/tls.crt" "$TMP/broken/tls.crt"
cp "$TMP/a/tls.key" "$TMP/broken/tls.key"
SERIAL_A="$(openssl x509 -noout -serial -in "$TMP/a/tls.crt" | cut -d= -f2)"
SERIAL_B="$(openssl x509 -noout -serial -in "$TMP/b/tls.crt" | cut -d= -f2)"
point() { python3 -c 'import os, sys; os.symlink(sys.argv[1], sys.argv[2]); os.replace(sys.argv[2], sys.argv[3])' \
	"$TMP/$1" "$TMP/live/..data_tmp" "$TMP/live/..data"; }
point a
ln -s ..data/tls.crt "$TMP/live/tls.crt"
ln -s ..data/tls.key "$TMP/live/tls.key"
secret() { echo "CREATE OR REPLACE SECRET door (TYPE tsql_certificate, CERT '$(cat "$TMP/$1/tls.crt")', KEY '$(cat "$TMP/$1/tls.key")');"; }

mkfifo "$TMP/in"
"$DUCKDB" -unsigned -batch -noheader -list <"$TMP/in" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
exec 3>"$TMP/in"
cat >&3 <<SQL
SET secret_directory = '$TMP/secrets';
LOAD '$ACL_EXT';
CREATE TABLE orders AS SELECT i AS id FROM range(6) r(i);
ATTACH ':memory:' AS store;
SELECT acl_use_db('store', 'acl', true);
SET GLOBAL acl_allow_anonymous_admin = true;
ACL ADMIN CREATE VIRTUAL CATALOG c;
ACL ADMIN CREATE VIRTUAL TABLE c.orders AS memory.main.orders;
ACL ADMIN CREATE ROLE reader;
ACL ADMIN GRANT CATALOG c TO ROLE reader WITH (select) MAIN;
ACL ADMIN ALTER ROLE reader SET DOORS (tds);
ACL ADMIN CREATE USER reader PASSWORD 'reader-pw' ROLES (reader);
SET GLOBAL acl_allow_anonymous_admin = false;
SET GLOBAL acl_door_certificate_refresh = 1;
SET GLOBAL tsql_certificate_refresh = 1;
SELECT 'ours: ' || acl_tds_serve('tds://127.0.0.1:0', '$TMP/live/tls.crt', '$TMP/live/tls.key');
SELECT 'direct: ' || address FROM tsql_serve('tds://127.0.0.1:0', cert := 'file://$TMP/live/tls.crt', key := '$TMP/live/tls.key');
$(secret a)
SELECT 'secret: ' || address FROM tsql_serve('tds://127.0.0.1:0', secret := 'door');
SET GLOBAL acl_door_certificate_refresh = 0;
SELECT 'once: ' || acl_tds_serve('tds://127.0.0.1:0', '$TMP/live/tls.crt', '$TMP/live/tls.key');
SELECT 'all doors asked';
SQL
eventually() { # <what> <command...>
	local what="$1"
	shift
	for _ in $(seq 60); do
		"$@" && return 0
		sleep 0.25
	done
	fail "not in time: $what"
}
eventually "the doors opened" grep -q "all doors asked" "$TMP/server.log"
port_of() { sed -n "s|^$1: tds://127.0.0.1:\([0-9]*\)$|\1|p" "$TMP/server.log"; }
OURS="$(port_of ours)" DIRECT="$(port_of direct)" SECRET="$(port_of secret)" ONCE="$(port_of once)"
[ -n "$OURS" ] && [ -n "$DIRECT" ] && [ -n "$SECRET" ] && [ -n "$ONCE" ] || fail "a door did not open"

shows() { # <port> <serial>, to both versions
	[ "$(python3 "$HERE/shown_serial.py" "$1" 7)" = "$2" ] && [ "$(python3 "$HERE/shown_serial.py" "$1" 8)" = "$2" ]
}
MARKS=0
answer() { # <statement>: what the server prints for it
	MARKS=$((MARKS + 1))
	echo "SELECT 'mark-$MARKS'; $1 SELECT 'end-$MARKS';" >&3
	eventually "the server answered" grep -q "end-$MARKS$" "$TMP/server.log"
	# the CLI colours a warning of the log, and the end of the colour begins the next line
	sed $'s/\x1b\\[[0-9;]*m//g' "$TMP/server.log" | sed "1,/^mark-$MARKS\$/d;/^end-$MARKS\$/,\$d" >"$TMP/answer"
}
# the certificates of the load report as "watched:error", sorted
report_is() {
	answer "SELECT acl_node_load();"
	[ "$(python3 -c 'import json, sys
print(" ".join(sorted("%s:%s" % (c["watched"], c["error"]) for c in json.load(open(sys.argv[1]))["certificates"]
                      if c["door"] == "tds" and c["not_after"].endswith("Z"))))' "$TMP/answer")" = "$1" ]
}

# --- 1. A
for port in "$OURS" "$DIRECT" "$SECRET" "$ONCE"; do
	shows "$port" "$SERIAL_A" || fail "the door on $port does not show A"
done
report_is "False:None True:None True:None True:None" || fail "the load report: $(cat "$TMP/answer")"
"$PYTHON" "$HERE/held_client.py" "$OURS" "$TMP/ready" "$TMP/go" 2>"$TMP/held.log" &
HOLD_PID=$!
eventually "a client signed in" test -f "$TMP/ready"

# --- 2. B
point b
eventually "acl_tds_serve's door shows B" shows "$OURS" "$SERIAL_B"
eventually "tsql_serve's door shows B" shows "$DIRECT" "$SERIAL_B"
touch "$TMP/go"
wait "$HOLD_PID" || fail "the connection opened before the renewal: $(cat "$TMP/held.log")"
HOLD_PID=""

# --- 3. a pair that does not fit
point broken
eventually "the load report says key_mismatch" report_is "False:None True:None True:key_mismatch True:key_mismatch"
shows "$OURS" "$SERIAL_B" && shows "$DIRECT" "$SERIAL_B" || fail "a pair that does not fit was taken"
answer "SELECT 'refusals ' || count(*) FROM acl_audit_events() WHERE door = 'tds' AND detail = 'certificate_refresh_failed';"
grep -q "^refusals 2$" "$TMP/answer" || fail "the audit has not one refusal a door: $(cat "$TMP/answer")"

# --- 4. a good one again
point a
eventually "the door shows A again" shows "$OURS" "$SERIAL_A"
eventually "the other door shows A again" shows "$DIRECT" "$SERIAL_A"
eventually "the refusal is over" report_is "False:None True:None True:None True:None"

# --- 5. a secret, and a door that reads once
point b
secret b >&3
eventually "the door shows the replaced secret" shows "$SECRET" "$SERIAL_B"
eventually "the door shows B" shows "$OURS" "$SERIAL_B"
shows "$ONCE" "$SERIAL_A" || fail "a door that reads its files once took a renewal"

# --- 6. stopped
answer "SELECT acl_tds_stop('tds://127.0.0.1:$OURS'); FROM tsql_stop('tds://127.0.0.1:$DIRECT');"
report_is "False:None True:None" || fail "a stopped door is still reported: $(cat "$TMP/answer")"
grep -q "PRIVATE KEY" "$TMP/server.log" && fail "a key reached the server's output"
echo "PASS: the TDS door takes a renewed certificate"
