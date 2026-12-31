#!/usr/bin/env bash
# The Flight door's auth discovery and password handshake (spec 064).
#
# A fake IdP (stdlib python, sharing no code with the door) serves OIDC discovery and a password
# grant. The door: answers `discover-auth` over the Handshake unauthenticated; exchanges a BasicAuth
# handshake for the IdP's token, verifies it offline and hands it back as the bearer; surfaces the
# IdP's own refusal when the grant is denied there; and refuses the password over a cleartext door
# before anything reads it. The plain bearer path stays as it was.
#
# Skips (exit 0, saying why) without an ACL_FLIGHT build, pyarrow, or openssl.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT" # spec 095: the fixture issuers (test/idp/) are read relative to the repository root
HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build/release}"
DUCKDB="${DUCKDB_BIN:-$BUILD/duckdb}"
ACL_EXT="${ACL_EXT:-$BUILD/extension/acl/acl.duckdb_extension}"
PORT="${ACL_FLIGHT_AUTH_PORT:-32796}"
PLAIN_PORT="${ACL_FLIGHT_AUTH_PLAIN_PORT:-32797}"
IDP_PORT="${ACL_FAKE_IDP_PORT:-32795}"
URI="grpc+tls://localhost:$PORT"
PLAIN_URI="grpc://localhost:$PLAIN_PORT"
IDP="http://localhost:$IDP_PORT"

fail() { echo "FAIL: $*" >&2; exit 1; }

[ -x "$DUCKDB" ] || { echo "SKIP: no duckdb CLI at $DUCKDB"; exit 0; }
[ -f "$ACL_EXT" ] || { echo "SKIP: no acl extension at $ACL_EXT"; exit 0; }
have="$(echo "LOAD '$ACL_EXT'; SELECT count(*) FROM duckdb_functions() WHERE function_name='acl_flight_serve';" \
        | "$DUCKDB" -unsigned -noheader -list 2>/dev/null | tail -1 | tr -d ' ')"
[ "$have" != "0" ] || { echo "SKIP: this build has no Flight door"; exit 0; }
python3 -c "import pyarrow.flight" 2>/dev/null || { echo "SKIP: pyarrow is not installed"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: openssl is not installed"; exit 0; }

TMP="$(mktemp -d)"
SERVER_PID=""
IDP_PID=""
cleanup() {
	local rc=$?
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null && wait "$SERVER_PID" 2>/dev/null || true
	[ -n "$IDP_PID" ] && kill "$IDP_PID" 2>/dev/null && wait "$IDP_PID" 2>/dev/null || true
	rm -rf "$TMP"
	exit $rc
}
trap cleanup EXIT INT TERM

# the IdP first: the door discovers against it live
python3 "$HERE/fake_idp.py" "$IDP" "$IDP_PORT" &
IDP_PID=$!
for _ in $(seq 1 40); do
	curl -s "$IDP/.well-known/openid-configuration" >/dev/null 2>&1 && break
	sleep 0.25
done
curl -s "$IDP/.well-known/openid-configuration" | grep -q token_endpoint || fail "the fake IdP never came up"

# spec 101 on a locked instance (hugr_node's): the read's own setting is no SET, which lock_configuration refuses - an
# IdP whose HEAD answers another page (Entra's, this stub's) is read all the same
jwt="$(curl -s -d 'grant_type=password&username=alice&password=wonder&client_id=acl-door' "$IDP/token" \
	| python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
locked="$("$DUCKDB" -unsigned -noheader -list 2>&1 <<SQL
LOAD '$ACL_EXT';
LOAD httpfs;
ATTACH ':memory:' AS store;
SELECT acl_use_db('store','acl',true);
SET GLOBAL acl_jwks_locations = 'https://, $IDP/';
SET GLOBAL acl_allow_anonymous_admin=true;
ACL ADMIN CREATE ISSUER '$IDP' AUDIENCES 'api://acl-test' ROLE CLAIM 'roles';
ACL ADMIN CREATE ROLE analyst;
SET GLOBAL allowed_configs = ['TimeZone'];
SET GLOBAL lock_configuration = true;
SELECT 'locked session: ' || (acl_session_open('$jwt') IS NOT NULL);
SQL
)" || true
case "$locked" in *"locked session: true"*) ;; *) fail "a locked instance did not read the IdP's documents: $(echo "$locked" | tail -3)";; esac

openssl req -x509 -newkey rsa:2048 -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -days 2 -nodes \
	-subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1 \
	|| fail "openssl could not generate a cert"

FIFO="$TMP/ctl"
mkfifo "$FIFO"
"$DUCKDB" -unsigned <"$FIFO" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
exec 3>"$FIFO"
cat >&3 <<SQL
SET secret_directory = '$TMP/secrets';
LOAD '$ACL_EXT';
CREATE TABLE orders AS SELECT i AS id, CASE WHEN i%2=0 THEN 'acme' ELSE 'globex' END AS tenant FROM range(6) t(i);
ATTACH ':memory:' AS store;
SELECT acl_use_db('store','acl',true);
SET GLOBAL acl_allow_anonymous_admin=true;
SET GLOBAL acl_jwks_locations = 'https://, $IDP/';  -- the stub IdP is http on loopback: listed by name (spec 071)
ACL ADMIN CREATE ISSUER '$IDP' AUDIENCES 'api://acl-test' ROLE CLAIM 'roles' CLAIM MAP (tid => tenant) CLIENT ID 'acl-door' FLOWS (password, authcode, device);
ACL ADMIN CREATE VIRTUAL CATALOG c;
ACL ADMIN CREATE VIRTUAL TABLE c.orders AS memory.main.orders;
ACL ADMIN CREATE ROLE analyst;
ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN;
ACL ADMIN GRANT TABLE c.orders TO ROLE analyst RLS 'tenant = acl_claim(''tenant'')';
SET GLOBAL acl_allow_anonymous_admin=false;
SELECT acl_flight_serve('$URI', '$TMP/cert.pem', '$TMP/key.pem');
SELECT acl_flight_serve('$PLAIN_URI');
SELECT 1;
SQL

ask() { python3 "$HERE/auth_client.py" "$@" 2>&1 || true; }

ready=""
for _ in $(seq 1 60); do
	if ! kill -0 "$SERVER_PID" 2>/dev/null; then
		cat "$TMP/server.log" >&2
		fail "the server exited before it was serving"
	fi
	got="$(ask "$URI" discover --tls-roots "$TMP/cert.pem")"
	case "$got" in *issuers*) ready=1; break;; esac
	sleep 0.5
done
[ -n "$ready" ] || { cat "$TMP/server.log" >&2; fail "the door never came up on $URI"; }

# --- B2: discovery answers unauthenticated, from the live policy -----------------------------------
got="$(ask "$URI" discover --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q "\"issuer\":\"$IDP\"" || fail "discovery does not name the issuer: $got"
echo "$got" | grep -q '"client_id":"acl-door"' || fail "discovery does not carry the client_id: $got"
echo "$got" | grep -q "\"token_endpoint\":\"$IDP/token\"" || fail "discovery does not carry the IdP's token endpoint: $got"
echo "$got" | grep -q "\"device_authorization_endpoint\":\"$IDP/device\"" || fail "the device endpoint the IdP advertises is missing: $got"
case "$got" in *client_secret*) fail "discovery leaked a client secret field: $got";; esac

# --- spec 079: the load report over the Handshake, behind the /metrics switch ---------------------------
got="$(ask "$URI" node-load --tls-roots "$TMP/cert.pem")"
case "$got" in *"load report is off"*) ;; *) fail "the load report answered while acl_metrics_endpoint is off: $got";; esac
echo "SET GLOBAL acl_metrics_endpoint = true;" >&3
# spec 097: on, it answers only a bearer whose roles hold `observe` - first nobody's
for _ in $(seq 1 40); do
	got="$(ask "$URI" node-load --tls-roots "$TMP/cert.pem")"
	case "$got" in *"load report is off"*) sleep 0.25;; *) break;; esac
done
case "$got" in *FlightUnauthenticatedError*"needs a valid bearer token"*) ;; *) fail "the load report answered a Handshake without a bearer: $got";; esac
# ...then the analyst's: verified, but no observe scope
ANALYST_JWT="$(curl -s -d 'grant_type=password&username=alice&password=wonder&client_id=acl-door' "$IDP/token" \
	| python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
got="$(ask "$URI" node-load "$ANALYST_JWT" --tls-roots "$TMP/cert.pem")"
case "$got" in *FlightUnauthorizedError*"needs the observe scope"*) ;; *) fail "the load report answered a bearer without observe: $got";; esac
# ...then a watcher's: the scope, reached through the client's own mapping (a privileged role, spec 095)
{
	echo "SET GLOBAL acl_allow_anonymous_admin=true;"
	echo "ACL ADMIN CREATE ROLE watcher;"
	echo "ACL ADMIN GRANT ADMIN observe TO ROLE watcher;"
	echo "ACL ADMIN MAP CLAIM 'analyst' FROM CLIENT '$IDP' TO ROLE analyst;"
	echo "ACL ADMIN MAP CLAIM 'analyst' FROM CLIENT '$IDP' TO ROLE watcher;"
	echo "SET GLOBAL acl_allow_anonymous_admin=false;"
} >&3
for _ in $(seq 1 40); do
	got="$(ask "$URI" node-load "$ANALYST_JWT" --tls-roots "$TMP/cert.pem")"
	case "$got" in *'"admit"'*) break;; esac
	sleep 0.25
done
echo "$got" | grep -q '"new_session":true' || fail "the load report does not admit a new session: $got"
echo "$got" | grep -q '"by_door":{"flight":' || fail "the load report does not count sessions per door: $got"
echo "$got" | grep -q '"observe":"token"' || fail "the load report does not say the token mode is in force: $got"
case "$got" in *alice*|*analyst*|*watcher*) fail "the load report names a principal: $got";; esac
# spec 175: the Handshake opens no session, so a reader that polls it never moves the node's idle_since - a statement's
# per-call session does (its end is a session's end): hugr-platform's console reads the report this way (its spec 012)
idle_since() { printf '%s' "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sessions"]["idle_since"])'; }
first="$(idle_since "$got")"
case "$first" in ''|None|*[!0-9]*) fail "a node with no session reports no idle_since: $got";; esac
sleep 1.2
again="$(idle_since "$(ask "$URI" node-load "$ANALYST_JWT" --tls-roots "$TMP/cert.pem")")"
[ "$again" = "$first" ] || fail "a Handshake read of the load report moved idle_since ($first -> $again)"
read_by_sql="$(ask "$URI" bearer "$ANALYST_JWT" "SELECT sessions_live AS n FROM platform.node_load" --tls-roots "$TMP/cert.pem")"
case "$read_by_sql" in *Error*|*error*) fail "the watcher could not read platform.node_load: $read_by_sql";; esac
after="$(idle_since "$(ask "$URI" node-load "$ANALYST_JWT" --tls-roots "$TMP/cert.pem")")"
case "$after" in ''|None|*[!0-9]*) fail "idle again after the statement's session: $after";; esac
[ "$after" -gt "$first" ] || fail "a statement's per-call session did not move idle_since ($first -> $after)"
echo "SET GLOBAL acl_metrics_endpoint = false;" >&3
# the sections below keep their principals as they were: the watcher mapping goes again
{
	echo "SET GLOBAL acl_allow_anonymous_admin=true;"
	echo "ACL ADMIN DROP MAP CLAIM 'analyst' FROM CLIENT '$IDP' TO ROLE watcher;"
	echo "ACL ADMIN DROP MAP CLAIM 'analyst' FROM CLIENT '$IDP' TO ROLE analyst;"
	echo "SET GLOBAL acl_allow_anonymous_admin=false;"
} >&3

# --- B3: the password handshake earns the slice ----------------------------------------------------
got="$(ask "$URI" password alice wonder "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q "'n': \[3\]" || fail "the password handshake did not read the tenant's slice: $got"

# spec 089: arrow-go (ADBC's Go and Python drivers) sends the Basic value without '=' padding;
# 'bob:builder' is 11 bytes, so its padded form ends in '=' and the unpadded one is what the door gets
got="$(ask "$URI" password-raw bob builder "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q "'n': \[3\]" || fail "an unpadded BasicAuth (arrow-go's encoding) earned no bearer: $got"

# a password the IdP refuses, whatever the reason: the one sentence a native user's wrong password gets (spec 273),
# and what the IdP said is the audit's
flat_refusal() { # <what it is about> <the answer>
	case "$2" in *"acl: authentication failed"*) ;; *) fail "$1 was not refused: $2";; esac
	case "$2" in *"$IDP"* | *grant* | *IdP*) fail "$1: the refusal says whose the login is: $2";; esac
}
got="$(ask "$URI" password alice nope "SELECT 1" --tls-roots "$TMP/cert.pem")"
flat_refusal "a wrong password" "$got"
got="$(ask "$URI" password noropc x "SELECT 1" --tls-roots "$TMP/cert.pem")"
flat_refusal "an IdP with the password flow off" "$got"
cat >&3 <<SQL
SELECT acl_audit_flush();
SELECT 'told=' || count(*) FILTER (WHERE reason LIKE '%refused the password grant: invalid_grant%') || '/' ||
       count(*) FILTER (WHERE reason LIKE '%refused the password grant: unsupported_grant_type%') || ';'
FROM acl_audit_events() WHERE kind = 'door';
SQL
for _ in $(seq 1 40); do grep -q "told=" "$TMP/server.log" && break; sleep 0.25; done
grep -q "told=1/1;" "$TMP/server.log" || { grep "told=" "$TMP/server.log" >&2; fail "the audit does not say what the IdP answered"; }
# failures are counted here too: the IdP sees the node, not who guesses
for _ in 1 2 3 4 5; do got="$(ask "$URI" password carol guess "SELECT 1" --tls-roots "$TMP/cert.pem")"; done
flat_refusal "the fifth guess" "$got"
got="$(ask "$URI" password CAROL guess "SELECT 1" --tls-roots "$TMP/cert.pem")"
case "$got" in *"too many failed sign-ins"*) ;; *) fail "a sixth guess went on to the IdP: $got";; esac
got="$(ask "$URI" password alice wonder "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q "'n': \[3\]" || fail "another login was kept out with it: $got"

# --- spec 192: a native user signs in on the same handshake, decided by the node ------------------------
cat >&3 <<SQL
SET GLOBAL acl_allow_anonymous_admin=true;
ACL ADMIN CREATE USER nat PASSWORD 'native-pw' ROLES (analyst) CLAIMS (tenant = 'acme');
SET GLOBAL acl_allow_anonymous_admin=false;
SELECT 1;
SQL
for _ in $(seq 1 40); do
	got="$(ask "$URI" password nat native-pw "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
	case "$got" in *"'n': [3]"*) break;; esac
	sleep 0.25
done
echo "$got" | grep -q "'n': \[3\]" || fail "a native user's password did not earn the tenant's slice: $got"
# a wrong password is the node's refusal - it never goes on to the IdP
got="$(ask "$URI" password nat wrong "SELECT 1" --tls-roots "$TMP/cert.pem")"
case "$got" in *"refused the password grant"*) fail "a native user's wrong password went to the IdP: $got";; esac
case "$got" in *"authentication failed"*) ;; *) fail "a native user's wrong password was not refused: $got";; esac
# a login the node does not know still goes to the IdP's password client
got="$(ask "$URI" password alice wonder "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q "'n': \[3\]" || fail "an IdP user's handshake broke beside native users: $got"

# --- spec 206: the sign-in names its account ---------------------------------------------------------
# a node's own user, named: signs in; an IdP's user named as one is refused here, its password never sent on
got="$(ask "$URI" password-as native - - nat native-pw "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q "'n': \[3\]" || fail "a native user named as one did not sign in: $got"
got="$(ask "$URI" password-as native - - alice wonder "SELECT 1" --tls-roots "$TMP/cert.pem")"
case "$got" in *"refused the password grant"*) fail "a sign-in that named a native user went to the IdP: $got";; esac
case "$got" in *"authentication failed"*) ;; *) fail "an unknown native login was not refused: $got";; esac
# an IdP account, named: the IdP judges it, even for a login the node has a user of
got="$(ask "$URI" password-as idp - - alice wonder "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q "'n': \[3\]" || fail "an IdP account named as one did not sign in: $got"
got="$(ask "$URI" password-as idp - - nat native-pw "SELECT 1" --tls-roots "$TMP/cert.pem")"
flat_refusal "an IdP sign-in with a native user's password" "$got"
# ... its issuer named by URL (a trailing slash or not), or a name the door does not have
got="$(ask "$URI" password-as - "$IDP/" - alice wonder "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q "'n': \[3\]" || fail "a sign-in naming its issuer by URL did not sign in: $got"
got="$(ask "$URI" password-as idp nosuch - alice wonder "SELECT 1" --tls-roots "$TMP/cert.pem")"
case "$got" in *"no client here named by x-acl-issuer"*) ;; *) fail "an unknown issuer named was not refused: $got";; esac
# a native user named together with an issuer, or an account this door does not know, says so
got="$(ask "$URI" password-as native "$IDP" - nat native-pw "SELECT 1" --tls-roots "$TMP/cert.pem")"
case "$got" in *"not a user of the node's own"*) ;; *) fail "native + an issuer was not refused: $got";; esac
got="$(ask "$URI" password-as someone - - alice wonder "SELECT 1" --tls-roots "$TMP/cert.pem")"
case "$got" in *"x-acl-sign-in is native or idp"*) ;; *) fail "an unknown account kind was not refused: $got";; esac
# discovery lists the password client's flow, for a tool to name it
got="$(ask "$URI" discover --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q '"flows":\["password"' || fail "discovery does not list the password flow: $got"

# --- the cleartext door refuses the password before anything reads it ------------------------------
got="$(ask "$PLAIN_URI" password alice wonder "SELECT 1")"
case "$got" in *"needs a TLS door"*) ;; *) fail "a cleartext door accepted a password handshake: $got";; esac

# --- and the plain bearer path is exactly as it was ------------------------------------------------
TOKEN="$(python3 "$ROOT/test/scripts/idp_fixtures.py" mint \
	"{\"iss\": \"$IDP\", \"aud\": \"api://acl-test\", \"exp\": $(( $(date +%s) + 3600 )), \"sub\": \"direct\", \"roles\": [\"analyst\"], \"tid\": \"acme\"}")"
got="$(ask "$URI" bearer "$TOKEN" "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
echo "$got" | grep -q "'n': \[3\]" || fail "the plain bearer path regressed: $got"

# --- spec 251: a role whose doors are others has no session here, and gets this one back ---------------------------
# the token is good, so the refusal is PERMISSION_DENIED and not UNAUTHENTICATED: a driver does not look for another
doors() { printf "SET GLOBAL acl_allow_anonymous_admin=true;\nACL ADMIN ALTER ROLE analyst %s;\nSET GLOBAL acl_allow_anonymous_admin=false;\n" "$1" >&3; }
doors "SET DOORS (tds, quack)"
for _ in $(seq 1 40); do
	got="$(ask "$URI" bearer "$TOKEN" "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
	case "$got" in *"'n': [3]"*) sleep 0.25;; *) break;; esac
done
case "$got" in *FlightUnauthorizedError*"may not use the Flight door"*) ;; *) fail "a role without the Flight door: $got";; esac
case "$got" in *analyst*|*quack*) fail "the refusal says more than the door: $got";; esac
doors "DROP DOORS"
for _ in $(seq 1 40); do
	got="$(ask "$URI" bearer "$TOKEN" "SELECT count(*) AS n FROM orders" --tls-roots "$TMP/cert.pem")"
	case "$got" in *"'n': [3]"*) break;; esac
	sleep 0.25
done
echo "$got" | grep -q "'n': \[3\]" || fail "a role that states no doors lost Flight: $got"

# --- a policy source that stops answering refuses, and says nothing about itself -------------------
# spec 040 addendum: the handshake and the bearer path both read the source before anyone is
# authenticated, and a source fails with a message that can name a DSN or a catalog. Break it under
# the live door - the version check at zero, the meta table renamed away - and read what crosses the
# wire. The reason belongs to the operator's audit; the client hears that the node cannot decide now (spec 227).
cat >&3 <<SQL
SET GLOBAL acl_version_check_interval=0;
SET GLOBAL acl_policy_max_staleness=0;
SET GLOBAL acl_allow_anonymous_admin=true;
ALTER TABLE store.acl.meta RENAME TO meta_gone;
SET GLOBAL acl_allow_anonymous_admin=false;
SELECT 1;
SQL

broken=""
for _ in $(seq 1 40); do
	got="$(ask "$URI" bearer "$TOKEN" "SELECT 1" --tls-roots "$TMP/cert.pem")"
	case "$got" in *FlightUnavailableError*"acl: the node cannot decide now - try again"*) broken=1; break;; esac
	sleep 0.5
done
[ -n "$broken" ] || fail "the bearer path did not refuse once the source was broken: $got"
case "$got" in
*meta_gone* | *"Catalog Error"* | *"acl catalog"*) fail "the source's own error crossed the wire: $got";;
esac

got="$(ask "$URI" password alice wonder "SELECT 1" --tls-roots "$TMP/cert.pem")"
case "$got" in *FlightUnavailableError*"acl: the node cannot decide now - try again"*) ;; *) fail "the handshake did not refuse on a broken source: $got";; esac
case "$got" in
*meta_gone* | *"Catalog Error"* | *"acl catalog"*) fail "the handshake leaked the source's own error: $got";;
esac

# discovery is the third pre-auth path and reads the same source: it answers the document it can
# still honestly build - a node that cannot read its issuers names none - and never the error
got="$(ask "$URI" discover --tls-roots "$TMP/cert.pem")"
case "$got" in *'"issuers":[]'*) ;; *) fail "discovery on a broken source did not answer an empty list: $got";; esac
case "$got" in
*meta_gone* | *"Catalog Error"* | *"acl catalog"*) fail "discovery leaked the source's own error: $got";;
esac

# and the operator's side of it: the discovery refusal is counted apart from a handshake, because a
# client asks for the document far more often than it logs in (spec 069)
cat >&3 <<SQL
SELECT 'COUNTER ' || name || ' ' || attributes || ' ' || value AS line FROM acl_metrics()
WHERE name IN ('acl.door.discoveries', 'acl.door.handshakes') ORDER BY name;
SQL
counted=""
for _ in $(seq 1 20); do
	grep -q "COUNTER acl.door.discoveries" "$TMP/server.log" && { counted=1; break; }
	sleep 0.5
done
[ -n "$counted" ] || { tail -20 "$TMP/server.log" >&2; fail "the discovery refusal was not counted"; }
grep -q 'COUNTER acl.door.discoveries.*"result":"denied".*1' "$TMP/server.log" \
	|| { grep COUNTER "$TMP/server.log" >&2; fail "acl.door.discoveries does not carry the denied probe"; }

echo "SELECT acl_flight_stop('$URI'); SELECT acl_flight_stop('$PLAIN_URI');" >&3

echo "PASS: discovery answered unauthenticated from the live policy, the password handshake earned the tenant's slice (an IdP user's and a native user's), the IdP's refusals said nothing of the login and were counted, a sign-in named its account (spec 206), the cleartext door refused, the bearer path held, and a broken policy source refused both paths without a word about itself"
