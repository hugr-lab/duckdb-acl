#!/usr/bin/env bash
# The administrator through the Flight SQL door (spec 117): no ACL NATIVE, no anonymous hatch - a
# token whose role holds the policy bundle reads the platform catalog (GetCatalogs, GetDbSchemas,
# GetTables, a view) and changes the policy with a platform call and with the bare grammar, ad hoc and
# prepared; a change is a command, run at GetFlightInfo (spec 111) even when the client never fetches.
# A principal without a grant on platform sees no platform at all.
#
# Skips (exit 0, saying why) without a Flight build or without pyarrow. Fails loudly otherwise.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT" # the fixture issuers (test/idp/) are read relative to the repository root
HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build/release}"
DUCKDB="${DUCKDB_BIN:-$BUILD/duckdb}"
ACL_EXT="${ACL_EXT:-$BUILD/extension/acl/acl.duckdb_extension}"
PORT="${ACL_FLIGHT_ADMIN_PORT:-32716}"
URI="grpc://localhost:$PORT"

# RS256 tokens of the seeded issuer (test/idp/s): role analyst (data only), role boss (the policy bundle),
# role ops (spec 118's operate bundle)
ANALYST='eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBpOi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUtYWNtZSIsInJvbGVzIjpbImFuYWx5c3QiXSwidGlkIjoiYWNtZSJ9.UV5-WWUpQLp-Em8K2yLLkz-NEJgOyTAn9i9B1zpBWF3hNQVgorAVPVK48bxnrMiMm7NabgM3g945lDY31DFwxNeUKnVEe0QdRy1d1KbFh8td3Ak_mepOZ35CjPektGaOjVEpjUFxZUOj_uxYnse_y660xC0stlY8zxDrpSjNCOZRGv-vaxITv7ggOIDYAN07rmPntKe9oOYsb5g0ZkFcIEsKuHuXsL8z1crko6vIZzT9ido-xrph_WEejO5lKaPIxVe1QrB1-C5DUp8D8fnLWMJ3g426VNKWJwUyeSgh_nq1XzLyR8WcLchBQwaFAzkGivmLFmDdrDS7VUy49I8uLw'
BOSS='eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBpOi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUtYm9zcyIsInJvbGVzIjpbImJvc3MiXSwidGlkIjoiYWNtZSJ9.WWyV4WmSaXLuLcpW0kszQA0-kcT_Ox_0x73RRyzm3_OUQ5YQ6siegTRjWXHrwS7oSgURdvTpw1J4HZGuZfy7NZAS5ueIw6PVzjIujiHpLHMrGF6qbzuV8TOjcZavxM50LB_g6NVMx6CWkraMH43pQ7KQtimGvUIqrIqodSmRKeTsNjeJVuCZqXJBwOJqXybOnrhm9yz6Pm6Lg92pWUgyW7tNongP8rCZ8Ht6TG_5A3gPAD1Kksh850_TXabo9TzlEHhS-ZNKBnCdPYwRFOt9soSkrfOj_BiIcD1Txis8SXMVN6lfqz_uWm7Gsy6ir8LvgSADSFGygMzdcquskiRz0w'

OPS='eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYXVkIjoiYXBpOi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUtb3BzIiwicm9sZXMiOlsib3BzIl0sInRpZCI6ImFjbWUifQ.Dk7wYl2-hxF5uWroG2LVnifnphObyhP1afFluVVO52D8IrsI6Xa5r970KsJIGMntcoSO7OeLLchpEn_BoqpV9ZB48Ib1FmoAHTf1JkcxhF2qlUIJDzoiv7TAYsJ-ZtxqnS6In9zTgBexVuU_qPB2APwVW5EAE4ZK3CD76KPCLRcpdGjTwl15oYI8fR0cOIgbxzRfWGrew6RW6nwdi8iag9GlZBCMbg51Dj-vjYq1ObAEhyCSc6MOqhbAVgLSFaJEltAPgVFouRqjM8zShgt7P3wCLG6sxTvAcnkzE3_5FIBtTa4j19z1yzeOOScTzTjYCecXGxxW2AZh653_KJI_Aw'
fail() { echo "FAIL: $*" >&2; exit 1; }

[ -x "$DUCKDB" ] || { echo "SKIP: no duckdb CLI at $DUCKDB"; exit 0; }
[ -f "$ACL_EXT" ] || { echo "SKIP: no acl extension at $ACL_EXT"; exit 0; }
have="$(echo "LOAD '$ACL_EXT'; SELECT count(*) FROM duckdb_functions() WHERE function_name='acl_flight_serve';" \
        | "$DUCKDB" -unsigned -noheader -list 2>/dev/null | tail -1 | tr -d ' ')"
if [ "$have" = "0" ]; then
	echo "SKIP: this build has no Flight door - it was built with ACL_NO_FLIGHT=1, or on WASM"
	exit 0
fi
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

FIFO="$TMP/ctl"
mkfifo "$FIFO"
"$DUCKDB" -unsigned <"$FIFO" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
exec 3>"$FIFO"
cat >&3 <<SQL
LOAD '$ACL_EXT';
CREATE TABLE orders AS SELECT i AS id, CASE WHEN i % 2 = 0 THEN 'acme' ELSE 'globex' END AS tenant FROM range(10) t(i);
ATTACH ':memory:' AS store;
SELECT acl_use_db('store', 'acl', true);
SET GLOBAL acl_allow_anonymous_admin=true;
SET GLOBAL acl_jwks_locations = 'test/idp/';
SELECT acl_define_issuer('test/idp/s', '{"url": "test/idp/s", "client": {"audiences": ["api://acl-test"], "roles_from": ["roles"], "attributes": {"tid": "tenant"}}}');
ACL ADMIN CREATE VIRTUAL CATALOG c COMMENT 'the data';
ACL ADMIN CREATE VIRTUAL TABLE c.orders AS memory.main.orders RLS (tenant = acl_claim('tenant'));
ACL ADMIN CREATE ROLE analyst;
ACL ADMIN GRANT CATALOG c TO ROLE analyst MAIN;
ACL ADMIN CREATE ROLE boss;
ACL ADMIN GRANT ADMIN policy TO ROLE boss;
-- a privileged role is reached only through the client's own mapping (spec 095)
ACL ADMIN MAP CLAIM 'boss' FROM CLIENT 'test/idp/s' TO ROLE boss;
ACL ADMIN CREATE ROLE ops;
ACL ADMIN GRANT ADMIN operate TO ROLE ops;
ACL ADMIN MAP CLAIM 'ops' FROM CLIENT 'test/idp/s' TO ROLE ops;
SET GLOBAL acl_allow_anonymous_admin=false;
SELECT acl_flight_serve('$URI');
SELECT 1;
SQL

ready=""
for _ in $(seq 1 60); do
	if ! kill -0 "$SERVER_PID" 2>/dev/null; then
		cat "$TMP/server.log" >&2
		fail "the server exited before it was serving"
	fi
	if python3 "$HERE/client.py" "$URI" "SELECT 1 AS ok" "$ANALYST" >/dev/null 2>&1; then
		ready=1; break
	fi
	sleep 0.5
done
[ -n "$ready" ] || { cat "$TMP/server.log" >&2; fail "the door never came up on $URI"; }

ask() { python3 "$HERE/client.py" "$URI" "$1" "${2:-$BOSS}" 2>&1 || true; }

# --- a principal without a grant on platform sees no platform ------------------------------------------
got="$(ask "@catalogs" "$ANALYST")"
[ "$got" = "{'catalog_name': ['c']}" ] || fail "GetCatalogs of a non-admin: $got"
got="$(ask "SELECT * FROM platform.roles" "$ANALYST")"
echo "$got" | grep -q 'no access to object \\"platform.roles\\"\|no access to object "platform.roles"' || fail "a non-admin read a platform view: $got"
got="$(ask "CREATE ROLE intruder" "$ANALYST")"
echo "$got" | grep -q "no ACL administration scope" || fail "a non-admin administered: $got"

# --- the admin's tree: platform is a catalog like any other ---------------------------------------------
got="$(ask "@catalogs")"
[ "$got" = "{'catalog_name': ['platform']}" ] || fail "GetCatalogs of the admin: $got"
got="$(ask "@schemas")"
# platform's own schema and (spec 118.3) the physical tree the policy bundle sees: the node's database
echo "$got" | grep -q "'db_schema_name': \['attached', 'attached.memory', 'attached.memory.main', 'main'\]" ||
	fail "GetDbSchemas: $got"
# spec 119: the RPC's filter is written as a literal the listing narrows by - and answers the same rows
got="$(ask "@schemas:attached.memory%")"
echo "$got" | grep -q "'db_schema_name': \['attached.memory', 'attached.memory.main'\]" || fail "GetDbSchemas filtered: $got"
got="$(ask "@schemas:it's")"
echo "$got" | grep -q "'db_schema_name': \[\]" || fail "a filter with a quote: $got"
got="$(ask "@tables:grants")"
echo "$got" | grep -q "'catalog_name': \['platform'\]" || fail "GetTables does not list platform.grants: $got"
echo "$got" | grep -q "'table_type': \['VIEW'\]" || fail "platform.grants is not a view: $got"
got="$(ask "@tables_schema:grants")"
echo "$got" | grep -q "caps:struct<select: bool" || fail "the promised schema of platform.grants is not typed: $got"
got="$(ask "SELECT catalog, comment FROM platform.catalogs")"
echo "$got" | grep -q "'catalog': \['c'\], 'comment': \['the data'\]" || fail "a platform view: $got"
got="$(ask "SELECT bundles FROM platform.console_info()")"
echo "$got" | grep -q "'bundles': \[\['policy'\]\]" || fail "console_info: $got"

# --- and it changes the policy without ACL NATIVE: a call and the bare grammar, ad hoc and prepared ----
got="$(ask "SELECT platform.create_role('made_adhoc')")"
echo "$got" | grep -q "'ok': \[True\], 'message': \[None\]" || fail "an ad-hoc platform call: $got"
got="$(ask "@prepared:SELECT platform.create_role('made_prepared')")"
echo "$got" | grep -q "'ok': \[True\], 'message': \[None\]" || fail "a prepared platform call: $got"
got="$(ask "CREATE ROLE made_bare")"
echo "$got" | grep -qi "error" && fail "the bare grammar: $got"
got="$(ask "@prepared:GRANT CATALOG c TO ROLE made_bare WITH (select)")"
echo "$got" | grep -qi "error" && fail "the prepared bare grammar: $got"
# spec 111: a change is a command - it runs at GetFlightInfo, so a client that never fetches keeps it
got="$(ask "@nofetch:SELECT platform.create_role('made_nofetch')")"
echo "$got" | grep -q "'endpoints': 1" || fail "the unfetched call: $got"
got="$(ask "@prepared_nofetch:CREATE ROLE made_prepared_nofetch")"
echo "$got" | grep -q "'endpoints': 1" || fail "the unfetched prepared statement: $got"
got="$(ask "SELECT list(role ORDER BY role) AS r FROM platform.roles WHERE role LIKE 'made_%'")"
echo "$got" | grep -q "'r': \[\['made_adhoc', 'made_bare', 'made_nofetch', 'made_prepared', 'made_prepared_nofetch'\]\]" ||
	fail "the changes did not all land: $got"
got="$(ask "SELECT role, catalog FROM platform.grants WHERE role = 'made_bare'")"
echo "$got" | grep -q "'catalog': \['c'\]" || fail "the prepared GRANT did not land: $got"

# --- what the policy bundle is not --------------------------------------------------------------------
got="$(ask "ACL NATIVE SELECT 1")"
echo "$got" | grep -q "requires a passthrough scope" || fail "the policy bundle ran native SQL: $got"
got="$(ask "GRANT ADMIN passthrough TO ROLE boss")"
echo "$got" | grep -q "requires a passthrough scope" || fail "the policy bundle escalated: $got"
got="$(ask "SELECT * FROM platform.sessions")"
echo "$got" | grep -q 'no access to object' || fail "the policy bundle read a node view: $got"
got="$(ask "SELECT platform.create_role(r) FROM (VALUES ('per_row')) t(r)")"
echo "$got" | grep -q "call it at the top level" || fail "a per-row call was not refused: $got"

# --- spec 120.3: view-as on the door's own session - the catalog RPCs and listings as analyst, no rows ---
export ACL_COOKIE_JAR="$TMP/view_as.jar"
ask "SELECT 1" >/dev/null # the first call sets the session's cookie; the jar returns it from then on
got="$(ask "SET SESSION VIEW AS ROLE 'analyst'")"
echo "$got" | grep -qi "error" && fail "SET SESSION VIEW AS ROLE over Flight: $got"
got="$(ask "@catalogs")"
[ "$got" = "{'catalog_name': ['c']}" ] || fail "GetCatalogs in view-as is not analyst's: $got"
got="$(ask "@tables:orders")"
echo "$got" | grep -q "'catalog_name': \['c'\]" || fail "GetTables in view-as: $got"
got="$(ask "SELECT id FROM c.orders")"
echo "$got" | grep -q "a view-as session reads metadata only" || fail "a read in view-as: $got"
got="$(ask "RESET SESSION VIEW AS")"
echo "$got" | grep -qi "error" && fail "RESET SESSION VIEW AS over Flight: $got"
got="$(ask "@catalogs")"
[ "$got" = "{'catalog_name': ['platform']}" ] || fail "GetCatalogs after RESET SESSION VIEW AS: $got"
# addendum: a connection whose session ended IN the mode is never re-seated by a fresh session (it would run on as
# the viewer under the client's view-as label) - the client's next call is refused, a new connection works
export ACL_COOKIE_JAR="$TMP/view_as_killed.jar"
ask "SELECT 1" >/dev/null
got="$(ask "SET SESSION VIEW AS ROLE 'analyst'")"
echo "$got" | grep -qi "error" && fail "SET SESSION VIEW AS ROLE (second connection): $got"
echo "SELECT count(*) FROM (SELECT acl_session_kill(id) AS k FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"id\":\\s*\"([^\"]+)\"', 1)) AS id)) WHERE k;" >&3
for _ in $(seq 1 30); do
	got="$(ask "@catalogs")"
	echo "$got" | grep -q "is gone" && break
	sleep 0.2
done
echo "$got" | grep -q "viewed the catalog as a role and is gone" || fail "a killed view-as session was re-seated: $got"
got="$(ask "SELECT count(*) FROM platform.roles")"
echo "$got" | grep -q "is gone" || fail "a re-seated view-as connection ran a statement: $got"
# ...nor is a swap: another principal on a connection in the mode gets no session there
export ACL_COOKIE_JAR="$TMP/view_as_swap.jar"
ask "SELECT 1" >/dev/null
got="$(ask "SET SESSION VIEW AS ROLE 'analyst'")"
echo "$got" | grep -qi "error" && fail "SET SESSION VIEW AS ROLE (third connection): $got"
got="$(ask "@catalogs" "$OPS")"
echo "$got" | grep -q "needs a connection of its own" || fail "a swap carried a view-as connection on: $got"
got="$(ask "@catalogs")"
[ "$got" = "{'catalog_name': ['c']}" ] || fail "the refused swap ended the viewer's own session: $got"
# a SET on a per-call session (no cookie) would end with the call - refused, never lost silently
unset ACL_COOKIE_JAR
got="$(ask "SET SESSION VIEW AS ROLE 'analyst'")"
echo "$got" | grep -q "this call's session ends with it" || fail "a view-as SET on a per-call session: $got"
# a connection that DECLARES the mode on every call (x-acl-view-as - what the JDBC driver's acl.viewAs sends) is in
# it from its first call, and a session seated afresh for it (killed here) is put in it again - never the viewer's
export ACL_COOKIE_JAR="$TMP/view_as_declared.jar"
export ACL_EXTRA_HEADERS="x-acl-view-as=analyst"
got="$(ask "@catalogs")"
[ "$got" = "{'catalog_name': ['c']}" ] || fail "a declared view-as is not analyst's: $got"
got="$(ask "SELECT id FROM c.orders")"
echo "$got" | grep -q "a view-as session reads metadata only" || fail "a read under a declared view-as: $got"
echo "SELECT 'killed_declared' AS m, count(*) AS n FROM (SELECT acl_session_kill(id) AS k FROM (SELECT unnest(regexp_extract_all(acl_sessions(), '\"id\":\\s*\"([^\"]+)\"', 1)) AS id)) WHERE k;" >&3
for _ in $(seq 1 50); do
	grep -Eq "killed_declared *[|│] *[1-9]" "$TMP/server.log" && break
	sleep 0.1
done
grep -Eq "killed_declared *[|│] *[1-9]" "$TMP/server.log" || fail "the kill of the declared session did not run"
got="$(ask "@catalogs")" # a fresh session for the cookie - in the mode again
[ "$got" = "{'catalog_name': ['c']}" ] || fail "a re-seated declared view-as left the mode: $got"
got="$(ask "RESET SESSION VIEW AS")"
echo "$got" | grep -q "declares its view-as mode on every call" || fail "a RESET on a declared connection: $got"
export ACL_EXTRA_HEADERS="x-acl-view-as=no%20such"
got="$(ask "@catalogs")"
echo "$got" | grep -q 'role "no such" does not exist' || fail "a declared view-as of no role (percent-decoded): $got"
# a DENY on platform.view_as wins over the policy bundle - for the header as for the SET
echo "SELECT acl_grant_platform('boss', 'function', 'view_as', 'false');" >&3
export ACL_COOKIE_JAR="$TMP/view_as_denied.jar"
export ACL_EXTRA_HEADERS="x-acl-view-as=analyst"
for _ in $(seq 1 30); do
	got="$(ask "@catalogs")"
	echo "$got" | grep -q "denied" && break
	sleep 0.1
done
echo "$got" | grep -q "platform.view_as is denied" || fail "a declared view-as under a DENY: $got"
echo "SELECT acl_revoke_platform('boss', 'function', 'view_as');" >&3
unset ACL_EXTRA_HEADERS

# spec 201: a native connection (x-acl-statement-mode on every call - what the JDBC driver's acl.mode=native sends)
# sees the node's physical catalog as it is - the passthrough scope's alone: the policy bundle's call is refused, a
# catalog RPC as much as a statement
export ACL_EXTRA_HEADERS="x-acl-statement-mode=native"
got="$(ask "SELECT 1 AS one")"
echo "$got" | grep -q "native needs the passthrough scope" || fail "a native call of the policy bundle: $got"
got="$(ask "@catalogs")"
echo "$got" | grep -q "native needs the passthrough scope" || fail "a native catalog RPC of the policy bundle: $got"
export ACL_EXTRA_HEADERS="x-acl-statement-mode=data"
got="$(ask "SELECT 1 AS one")"
[ "$got" = "{'one': [1]}" ] || fail "a data call: $got"
export ACL_EXTRA_HEADERS="x-acl-statement-mode=nativ"
got="$(ask "SELECT 1 AS one")"
echo "$got" | grep -q "x-acl-statement-mode is data or native" || fail "a statement mode the door does not know: $got"
unset ACL_EXTRA_HEADERS
# a statement prepared IN the mode (a SET-only client) is not run once the right is lost
unset ACL_COOKIE_JAR
rm -f "$TMP/lost.ready" "$TMP/lost.go"
python3 "$HERE/view_as_lost_client.py" "$URI" "$BOSS" "SELECT table_name FROM information_schema.tables" \
	"$TMP/lost.ready" "$TMP/lost.go" > "$TMP/lost.out" 2>&1 &
lost_pid=$!
for _ in $(seq 1 100); do [ -f "$TMP/lost.ready" ] && break; sleep 0.1; done
echo "SELECT acl_grant_platform('boss', 'function', 'view_as', 'false');" >&3
sleep 1
touch "$TMP/lost.go"
wait $lost_pid || true
echo "SELECT acl_revoke_platform('boss', 'function', 'view_as');" >&3
grep -q "^first ok" "$TMP/lost.out" || fail "a statement prepared in the mode: $(cat "$TMP/lost.out")"
tail -1 "$TMP/lost.out" | grep -q "^refused" || fail "a prepared statement ran after the right was lost: $(cat "$TMP/lost.out")"
sleep 1
export ACL_COOKIE_JAR="$TMP/view_as_declared_analyst.jar"
export ACL_EXTRA_HEADERS="x-acl-view-as=analyst"
got="$(ask "@catalogs" "$ANALYST")"
echo "$got" | grep -q "the policy bundle's" || fail "a declared view-as without the policy bundle: $got"
unset ACL_EXTRA_HEADERS
export ACL_COOKIE_JAR="$TMP/view_as_new.jar"
got="$(ask "@catalogs")"
[ "$got" = "{'catalog_name': ['platform']}" ] || fail "a new connection after the refusal: $got"
unset ACL_COOKIE_JAR
# a statement prepared before the mode is the session's own rights - it does not run inside it
got="$(python3 "$HERE/view_as_client.py" "$URI" "$BOSS" "SELECT count(*) AS n FROM platform.roles" 2>&1 || true)"
[ "$got" = "refused" ] || fail "a statement prepared before view-as ran inside it: $got"

# --- spec 117 addendum (found by acl-clients 007.3): a platform read function, prepared, announces its rows -------
# the prepared path (Arrow's JDBC driver runs even executeQuery that way) read an empty schema as an update
got="$(python3 - "$URI" "$BOSS" "$HERE" <<'PY' 2>&1
import os, sys
HERE = sys.argv[3]
__file__ = os.path.join(HERE, "view_as_client.py")
exec(open(__file__).read().split("uri, token, query = sys.argv")[0])
uri, token = sys.argv[1], sys.argv[2]
client = flight.FlightClient(uri, middleware=[MemoryJarFactory()])
options = flight.FlightCallOptions(headers=[(b"authorization", f"Bearer {token}".encode())])
# (spec 179 addendum: the grammar form CHECK is a management statement that answers rows, announced the same way)
for query in ("SELECT * FROM platform.effective_rights('analyst', 'c')", "SELECT * FROM platform.check_catalog('c')",
              "CHECK VIRTUAL CATALOG c"):
    request = command("ActionCreatePreparedStatementRequest", text(1, query))
    result = list(client.do_action(flight.Action("CreatePreparedStatement", request), options))
    fields = fields_of(fields_of(result[0].body.to_pybytes())[2])
    import pyarrow as pa
    schema = pa.ipc.read_schema(pa.py_buffer(fields.get(2, b""))) if fields.get(2) else None
    print(schema is not None and len(schema) > 0)
PY
)"
[ "$(echo "$got" | tr -d '\n')" = "TrueTrueTrue" ] || fail "a prepared platform read function announced no columns: $got"

# --- spec 179 addendum (found by acl-clients 010): a management statement, prepared, announces its (ok, message) --
# JDBC read the empty schema of a command as an update and lost the answer; it still runs once, at GetFlightInfo
got="$(python3 - "$URI" "$BOSS" "$HERE" <<'PY' 2>&1
import os, sys
HERE = sys.argv[3]
__file__ = os.path.join(HERE, "view_as_client.py")
exec(open(__file__).read().split("uri, token, query = sys.argv")[0])
import pyarrow as pa
uri, token = sys.argv[1], sys.argv[2]
client = flight.FlightClient(uri, middleware=[MemoryJarFactory()])
options = flight.FlightCallOptions(headers=[(b"authorization", f"Bearer {token}".encode())])
for query in ("CREATE ROLE prepared_answer", "SELECT platform.drop_role('prepared_answer')"):
    request = command("ActionCreatePreparedStatementRequest", text(1, query))
    result = list(client.do_action(flight.Action("CreatePreparedStatement", request), options))
    fields = fields_of(fields_of(result[0].body.to_pybytes())[2])
    schema = pa.ipc.read_schema(pa.py_buffer(fields.get(2, b""))) if fields.get(2) else None
    print(schema.names if schema is not None else None)
    descriptor = flight.FlightDescriptor.for_command(command("CommandPreparedStatementQuery", field(1, fields.get(1, b""))))
    info = client.get_flight_info(descriptor, options)
    print(client.do_get(info.endpoints[0].ticket, options).read_all().to_pydict())
PY
)"
want="['ok', 'message']
{'ok': [True], 'message': [None]}
['ok', 'message']
{'ok': [True], 'message': [None]}"
[ "$got" = "$want" ] || fail "a prepared management statement and its answer: $got"

# --- spec 118: the operate bundle drains and resumes the node, and administers no policy ---------------
got="$(ask "DRAIN NODE" "$OPS")"
echo "$got" | grep -q "'ok': \[True\], 'message': \['[0-9]* sessions\{0,1\} still open'\]" || fail "DRAIN NODE under operate: $got"
# draining seats no new session but the drain's own right's one call (spec 066's addendum): the analyst is refused,
# the operator's call without a cookie is seated - it resumes the node - and a second RESUME finds it serving
got="$(ask "SELECT 1" "$ANALYST")"
echo "$got" | grep -q "node is draining" || fail "a new session was seated while draining: $got"
got="$(ask "RESUME NODE" "$OPS")"
echo "$got" | grep -q "'ok': \[True\]" || fail "RESUME NODE under operate on the draining node: $got"
got="$(ask "RESUME NODE" "$OPS")"
echo "$got" | grep -q "'ok': \[False\], 'message': \['the node was not draining'\]" ||
	fail "RESUME NODE under operate on a serving node: $got"
got="$(ask "CREATE ROLE by_ops" "$OPS")"
echo "$got" | grep -q "unrestricted manage\|requires" || fail "the operate bundle administered the policy: $got"
got="$(ask "DRAIN NODE")"
echo "$got" | grep -q "requires the operate bundle" || fail "the policy bundle drained the node: $got"

# --- spec 201: a native connection - the passthrough scope's - sees the node's physical catalog as it is -------
echo "SELECT acl_grant_admin('ops', 'passthrough') AS passthrough_granted;" >&3
for _ in $(seq 1 50); do
	grep -q "passthrough_granted" "$TMP/server.log" && break
	sleep 0.1
done
export ACL_EXTRA_HEADERS="x-acl-statement-mode=native"
for _ in $(seq 1 30); do
	got="$(ask "SELECT count(*) AS n FROM memory.main.orders" "$OPS")"
	echo "$got" | grep -q "'n': \[" && break
	sleep 0.1
done
echo "$got" | grep -q "'n': \[[1-9]" || fail "a native connection's statement read a physical table: $got"
got="$(ask "@catalogs" "$OPS")"
echo "$got" | grep -q "'store'" || fail "a native connection's catalog RPC lists the node's databases: $got"
# ... its keys are the node's own constraints (duckdb_constraints()), as its tables are
echo "CREATE TABLE memory.main.np(a INTEGER PRIMARY KEY); CREATE TABLE memory.main.nc(id INTEGER, a INTEGER REFERENCES np(a)); SELECT 'keys_made';" >&3
for _ in $(seq 1 50); do
	grep -q "keys_made" "$TMP/server.log" && break
	sleep 0.1
done
got="$(ask "@pk:np" "$OPS")"
echo "$got" | grep -q "'column_name': \['a'\]" || fail "a native connection's GetPrimaryKeys: $got"
got="$(ask "@imported:nc" "$OPS")"
echo "$got" | grep -q "'pk_table_name': \['np'\]" || fail "a native connection's imported keys: $got"
echo "$got" | grep -q "'fk_column_name': \['a'\]" || fail "a native connection's imported keys, the column: $got"
got="$(ask "@exported:np" "$OPS")"
echo "$got" | grep -q "'fk_table_name': \['nc'\]" || fail "a native connection's exported keys: $got"
# ... and it is the node's own, as its CLI is: a principal named in its text is decided under it
got="$(ask "ACL ROLE \"analyst\" SELECT count(*) AS n FROM memory.main.np" "$OPS")"
echo "$got" | grep -q "no access to object" || fail "a role named on a native connection read a physical table: $got"
unset ACL_EXTRA_HEADERS
got="$(ask "@catalogs" "$OPS")"
echo "$got" | grep -q "'store'" && fail "the same principal without the header saw the node's databases: $got"

echo "SELECT acl_flight_stop('$URI');" >&3
echo "PASS: an administrator read the platform catalog through the Flight door and changed the policy with a call and with the bare grammar, ad hoc and prepared, fetched or not; a non-admin saw no platform; view-as showed analyst's tree and no rows; an operate token drained and resumed the node; a native connection saw the physical catalog, the passthrough scope's alone"
