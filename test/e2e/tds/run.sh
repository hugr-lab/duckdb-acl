#!/usr/bin/env bash
# The TDS door (spec 250): duckdb-tsql compiled into acl, asked by Microsoft's ODBC driver and by FreeTDS.
#
# A native user and a bearer of a token sign in, see their slice and are refused the rest; MARS, transactions, a
# temporary table; a killed session's client is disconnected; a driver without a token is told where to get one; the
# door's stop ends the sessions.
#
# Skips (exit 0, saying why) without a build that has the door, openssl, or the clients (requirements.txt - or
# ACL_TDS_PYTHON, a python that has them).
# ACL_TDS_BESIDE=<path of mssql.duckdb_extension>: with mssql loaded beside, which has the same codecs.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT" # the fixture issuer (test/idp/) is read relative to the repository root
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

# every function T-SQL is translated to is in the category every role has, but the five that are nobody's
missing="$(echo "LOAD '$ACL_EXT'; SELECT DISTINCT function_name FROM duckdb_functions() WHERE function_name LIKE 'tsql_%';" |
	"$DUCKDB" -unsigned -noheader -list 2>/dev/null | grep '^tsql_' | sort |
	grep -vxF -f "$ROOT/schema/function_categories/tsql.txt" | grep -vxE 'tsql_(serve|stop|doors|connections|transpile)' || true)"
[ -z "$missing" ] || fail "in no category: $missing"

TMP="$(mktemp -d)"
SERVER_PID=""
CLIENT_PID=""
cleanup() {
	local rc=$?
	[ -n "$CLIENT_PID" ] && kill "$CLIENT_PID" 2>/dev/null || true
	exec 3>&- 2>/dev/null || true
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null && wait "$SERVER_PID" 2>/dev/null || true
	rm -rf "$TMP"
	exit $rc
}
trap cleanup EXIT INT TERM

openssl req -x509 -newkey rsa:2048 -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -days 2 -nodes \
	-subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1 \
	|| fail "openssl could not generate a cert"

mkfifo "$TMP/in"
"$DUCKDB" -unsigned -batch -noheader -list <"$TMP/in" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
exec 3>"$TMP/in"
cat >&3 <<SQL
SET secret_directory = '$TMP/secrets';
${ACL_TDS_BESIDE:+SET allow_extensions_metadata_mismatch = true; LOAD '$ACL_TDS_BESIDE';}
LOAD '$ACL_EXT';
SELECT 'beside: ' || extension_name FROM duckdb_extensions() WHERE loaded AND extension_name = 'mssql';
CREATE TABLE orders AS SELECT i AS id, CASE WHEN i % 2 = 0 THEN 'acme' ELSE 'globex' END AS tenant FROM range(6) t(i);
CREATE TABLE people AS SELECT i AS id, 'ssn-' || i AS ssn, i * 1000 AS salary FROM range(3) t(i);
CREATE TABLE secret AS SELECT 42 AS answer;
CREATE TABLE numbers AS SELECT i::INTEGER AS i FROM range(300000) t(i);
CREATE TABLE notes (id INTEGER, tenant VARCHAR);
ATTACH ':memory:' AS store;
SELECT acl_use_db('store', 'acl', true);
SET GLOBAL acl_allow_anonymous_admin = true;
SELECT 'unsafe: ' || acl_tds_serve('tds://127.0.0.1:0', '$TMP/cert.pem', '$TMP/key.pem');
SET GLOBAL acl_jwks_locations = 'test/idp/';
SELECT acl_define_issuer('test/idp/s', '{"url": "test/idp/s", "client": {"audiences": ["api://acl-test"], "roles_from": ["roles"], "attributes": {"tid": "tenant"}}}');
ACL ADMIN CREATE VIRTUAL CATALOG c;
ACL ADMIN CREATE VIRTUAL TABLE c.orders AS memory.main.orders;
ACL ADMIN CREATE VIRTUAL TABLE c.people AS memory.main.people;
ACL ADMIN CREATE VIRTUAL TABLE c.numbers AS memory.main.numbers;
ACL ADMIN CREATE VIRTUAL CATALOG hidden;
ACL ADMIN CREATE VIRTUAL TABLE hidden.secret AS memory.main.secret;
ACL ADMIN CREATE VIRTUAL CATALOG work;
ACL ADMIN CREATE VIRTUAL TABLE work.notes AS memory.main.notes;
ACL ADMIN CREATE ROLE analyst;
ACL ADMIN CREATE ROLE writer;
ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN;
ACL ADMIN GRANT CATALOG c TO ROLE writer WITH (select, insert, temp) MAIN;
ACL ADMIN GRANT CATALOG work TO ROLE writer WITH (select, insert, delete);
ACL ADMIN GRANT TABLE work.notes TO ROLE writer RLS 'tenant = acl_claim(''tenant'')';
ACL ADMIN GRANT TABLE c.orders TO ROLE analyst RLS 'tenant = acl_claim(''tenant'')';
ACL ADMIN GRANT TABLE c.orders TO ROLE writer RLS 'tenant = acl_claim(''tenant'')';
ACL ADMIN GRANT TABLE c.people TO ROLE analyst COLUMNS (id, ssn) MASK (ssn AS '***');
ACL ADMIN CREATE USER nat PASSWORD 'native-pw' ROLES (analyst) CLAIMS (tenant = 'acme');
ACL ADMIN CREATE ROLE elsewhere;
ACL ADMIN GRANT CATALOG c TO ROLE elsewhere WITH (select) MAIN;
ACL ADMIN CREATE USER unstated PASSWORD 'native-pw' ROLES (elsewhere);
ACL ADMIN ALTER ROLE analyst SET DOORS (tds);
ACL ADMIN ALTER ROLE writer SET DOORS (flight, tds);
ACL ADMIN CREATE ROLE boss;
ACL ADMIN GRANT ADMIN policy TO ROLE boss;
ACL ADMIN GRANT CATALOG c TO ROLE boss WITH (select) MAIN;
ACL ADMIN ALTER ROLE boss SET DOORS (tds);
ACL ADMIN CREATE USER boss PASSWORD 'boss-pw' ROLES (boss);
ACL ADMIN CREATE USER writer PASSWORD 'writer-pw' ROLES (writer) CLAIMS (tenant = 'acme');
SET GLOBAL acl_allow_anonymous_admin = false;
SELECT 'pem: ' || acl_tds_serve('tds://127.0.0.1:0', '-----BEGIN', '-----BEGIN');
SET GLOBAL tsql_max_logins = 8;
SET GLOBAL tsql_max_token_waits = 2;
SELECT 'open: ' || acl_tds_serve('tds://127.0.0.1:0', '$TMP/cert.pem', '$TMP/key.pem');
SQL
port=""
for _ in $(seq 150); do
	port="$(sed -n 's|.*open: tds://127.0.0.1:\([0-9]*\).*|\1|p' "$TMP/server.log")"
	[ -z "$port" ] || break
	kill -0 "$SERVER_PID" 2>/dev/null || break
	sleep 0.2
done
[ -n "$port" ] || { cat "$TMP/server.log" >&2; fail "the door did not open"; }
[ -z "${ACL_TDS_BESIDE:-}" ] || grep -q "beside: mssql" "$TMP/server.log" || { cat "$TMP/server.log" >&2; fail "mssql is not loaded"; }
grep -q "unsafe: tds" "$TMP/server.log" && fail "a door opened while anonymous admin is on"
grep -q "acl_allow_anonymous_admin" "$TMP/server.log" || fail "the refusal does not name the setting"
grep -q "are paths of files" "$TMP/server.log" || fail "PEM text was not refused by its name"

# the fixture token of test/cpp/test_acl_quack_embed.cpp: subject u, role analyst, tenant acme
python3 - "$ROOT/test/cpp/test_acl_quack_embed.cpp" >"$TMP/token" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
block = re.search(r'const char \*const TOKEN =(.*?);', text, re.S).group(1)
print("".join(re.findall(r'"([^"]*)"', block)))
PY

"$PYTHON" "$HERE/tds_client.py" "$port" "$TMP/token" "$TMP/kill" >"$TMP/client.log" 2>&1 &
CLIENT_PID=$!
for _ in $(seq 600); do
	if [ -f "$TMP/kill" ] || ! kill -0 "$CLIENT_PID" 2>/dev/null; then break; fi
	sleep 0.1
done
if [ -f "$TMP/kill" ]; then
	echo "SELECT 'killed: ' || count(*) FROM (SELECT acl_session_kill(id) AS k FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"id\":\"([^\"]+)\",\"subject\":\"u\"', 1)) AS id)) WHERE k;" >&3
fi
status=0
wait "$CLIENT_PID" || status=1
CLIENT_PID=""
cat "$TMP/client.log"
[ "$status" = 0 ] || { tail -20 "$TMP/server.log" >&2; fail "a check of the clients did not hold"; }

# a driver that brings no token is told where to get one: the policy's client with FLOWS (tds)
sends_to() { # <"flows" of the client at an issuer like Entra's> <those of the fixture's>: what the driver prints
	cat >&3 <<SQL
SET GLOBAL acl_allow_anonymous_admin = true;
SELECT acl_define_issuer('https://login.example/tenant/v2.0', '{"url": "https://login.example/tenant/v2.0", "client": {"audiences": ["door-app"], "client_id": "door-app", "flows": [$1], "roles_from": ["roles"]}}');
SELECT acl_define_issuer('test/idp/s', '{"url": "test/idp/s", "client": {"audiences": ["api://acl-test"], "client_id": "s-app", "flows": [$2], "roles_from": ["roles"], "attributes": {"tid": "tenant"}}}');
SET GLOBAL acl_allow_anonymous_admin = false;
SELECT 'flows [$1] [$2]';
SQL
	for _ in $(seq 100); do
		grep -qF "flows [$1] [$2]" "$TMP/server.log" && break
		sleep 0.1
	done
	python3 "$HERE/token_source.py" "$port" "$TMP/token" 2>&1 | tr '\n' ' ' || true # a failure is told by the text
}
got="$(sends_to '"tds"' '')"
[ "$got" = "https://login.example/tenant api://door-app who=u " ] || { tail -20 "$TMP/server.log" >&2; fail "a driver without a token: $got"; }
got="$(sends_to '' '"tds"')"
[ "$got" = "test/idp/s api://acl-test who=u " ] || fail "a driver without a token, another issuer: $got"
python3 "$HERE/crowd_client.py" "$port" 8 2 || { tail -20 "$TMP/server.log" >&2; fail "clients that do not sign in"; }
for flows in ' ' '"tds" "tds"'; do
	got="$(sends_to "${flows% *}" "${flows#* }")"
	case "$got" in "refused: "*) ;; *) fail "no client or two of them is no answer: $got" ;; esac
done

# what a front reads of a refusal: the numbers and the states. Which refusal is which: test_acl_tds_sign_in.cpp
signs_in() { python3 "$HERE/token_source.py" "$port" --as "$1" "$2" 2>&1 || true; }
got="$(signs_in nat native-pw)"
[ "$got" = "signed in" ] || fail "a native user did not sign in: $got"
got="$(signs_in nat wrong)"
case "$got" in "refused: 18456/1 "*"|"*) fail "a wrong password is one error: $got" ;; "refused: 18456/1 "*) ;; *) fail "a wrong password: $got" ;; esac
echo "SELECT 'held: ' || (acl_session_open('$(cat "$TMP/token")') IS NOT NULL); SET GLOBAL acl_max_sessions = 1; SELECT 'capped';" >&3
for _ in $(seq 100); do grep -q "^capped" "$TMP/server.log" && break; sleep 0.1; done
grep -q "held: true" "$TMP/server.log" || { tail -5 "$TMP/server.log" >&2; fail "the operator opened no session"; }
got="$(signs_in nat native-pw)"
case "$got" in "refused: 40501/2 "*) ;; *) fail "a full node is 40501 with state 2: $got" ;; esac
echo "SELECT 'freed: ' || acl_session_kill(id) FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"id\":\\s*\"([^\"]+)\"', 1)) AS id); SET GLOBAL acl_max_sessions = 0;" >&3

# a real SQL Server, by hand: ACL_TDS_MSSQL="<host> <port> <user> <the host this door is on, as that server sees it>"
if [ -n "${ACL_TDS_MSSQL:-}" ]; then
	read -r ms_host ms_port ms_user ms_door <<<"$ACL_TDS_MSSQL"
	"$PYTHON" "$HERE/linked_server.py" "$ms_host" "$ms_port" "$ms_user" "$ms_door,$port" \
		|| { tail -20 "$TMP/server.log" >&2; fail "a check of the linked server did not hold"; }
fi

echo "SELECT 'stopped: ' || acl_tds_stop('tds://127.0.0.1:$port'); SELECT 'live: ' || acl_session_count();" >&3
for _ in $(seq 100); do
	grep -q "live: " "$TMP/server.log" && break
	sleep 0.1
done
grep -q "stopped: tds://127.0.0.1:$port" "$TMP/server.log" || { tail -5 "$TMP/server.log" >&2; fail "the door did not stop"; }
grep -q "live: 0" "$TMP/server.log" || { tail -5 "$TMP/server.log" >&2; fail "sessions outlive the door"; }
echo "PASS: the TDS door"
