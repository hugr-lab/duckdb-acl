#!/usr/bin/env bash
# A node short of memory refuses work and keeps answering (spec 259).
#
# One Linux node in a container of 2 GiB with a memory_limit of two thirds of it, more sorts and slowly read results than
# fit, and memory beside the pool, as an extension's lists would take: 900 MiB, which a smaller pool makes up for, then
# (ACL_MEMORY_BESIDE=1250) more than the smallest pool leaves room for. An open session's SELECT 1 is answered all along and
# the kernel ends nothing; in the second case new sessions are refused. Afterwards memory_limit is what was set.
#
# ACL_MEMORY_CONTROL=1 turns the guard off (acl_node_admit_memory = 0) and only prints what happens then.
# An answer that took more than a second is told about, passed or not (client.py, tell): a gap of the client too is the
# machine's, one of the container alone the container's; with neither the node kept it waiting, and what its operator was
# answered meanwhile says whether all of the node stood or the door's session only.
#
# Skips (exit 0, saying why) without docker, the client, or a Linux build. On another system: ACL_MEMORY_BUILD=<volume
# or path docker mounts> and ACL_MEMORY_BUILD_DIR=<the build's directory in it>.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
HERE="$ROOT/test/e2e/memory"
PYTHON="${ACL_MEMORY_PYTHON:-python3}"
IMAGE="${ACL_MEMORY_IMAGE:-ubuntu:24.04}"
MOUNT="${ACL_MEMORY_BUILD:-$ROOT/build/release}"
BUILD="/build${ACL_MEMORY_BUILD_DIR:+/$ACL_MEMORY_BUILD_DIR}"
PORT="${ACL_MEMORY_PORT:-32759}"
NAME="acl-e2e-memory-$$"

fail() { echo "FAIL: $*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "SKIP: no docker"; exit 0; }
[ "$(uname -s)" = "Linux" ] || [ -n "${ACL_MEMORY_BUILD:-}" ] || { echo "SKIP: needs a Linux build (ACL_MEMORY_BUILD)"; exit 0; }
"$PYTHON" -c "import adbc_driver_flightsql" 2>/dev/null || { echo "SKIP: adbc_driver_flightsql is not installed"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: openssl is not installed"; exit 0; }

TMP="$(mktemp -d)"
cleanup() {
	local rc=$?
	[ $rc = 0 ] || docker logs "$NAME" 2>&1 | grep -v '^state ' | tail -30 || true
	docker rm -f "$NAME-quack" "$NAME" >/dev/null 2>&1 || true
	rm -rf "$TMP"
	exit $rc
}
trap cleanup EXIT INT TERM

openssl req -x509 -newkey rsa:2048 -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -days 2 -nodes \
	-subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1 || fail "openssl made no certificate"
chmod 644 "$TMP/key.pem"
# a client of the quack door beside them, when the build has quack: it lives in the node's network, not in its memory
QUACK=""
docker run --rm -v "$MOUNT:/build:ro" --entrypoint test "$IMAGE" -f "$BUILD/extension/quack/quack.duckdb_extension" && QUACK=1
TOKEN="$(sed -n "s/^TOKEN_ANALYST_ACME='\(.*\)'$/\1/p" "$ROOT/test/live/serve.sh")"
{
	echo "SET threads = 2; LOAD '$BUILD/extension/httpfs/httpfs.duckdb_extension'; LOAD '$BUILD/extension/quack/quack.duckdb_extension';"
	echo "ATTACH 'quack:localhost:32758' AS node (TYPE quack, TOKEN '$TOKEN');"
	for _ in $(seq 60); do
		echo "SELECT 'read ' || count(*) FROM quack_query_by_name('node', 'SELECT * FROM big ORDER BY h, t');"
		echo ".shell sleep 0.5"
	done
} >"$TMP/quack.sql"
cat >"$TMP/node.sql" <<SQL
LOAD '$BUILD/extension/acl/acl.duckdb_extension';
SET threads = 4; SET memory_limit = '1400MiB'; SET temp_directory = '/tmp/spill'; SET preserve_insertion_order = false;
ATTACH '/tmp/data.db' AS data;
CREATE TABLE data.main.big AS SELECT i AS id, hash(i) AS h, hash(i + 1)::VARCHAR || hash(i + 2)::VARCHAR AS t FROM range(12000000) r(i);
ATTACH ':memory:' AS store;
SELECT acl_use_db('store', 'acl', true);
SET GLOBAL acl_jwks_locations = 'test/idp/';
SET GLOBAL acl_operator_memory_limit = '700MB';
SET GLOBAL acl_allow_anonymous_admin = true; SET GLOBAL acl_default_doors = 'flight,quack';
SELECT acl_define_issuer('test/idp/s', '{"url": "test/idp/s", "client": {"audiences": ["api://acl-test"], "roles_from": ["roles"], "attributes": {"tid": "tenant"}}}');
ACL ADMIN CREATE VIRTUAL CATALOG c;
ACL ADMIN CREATE VIRTUAL TABLE c.big AS data.main.big;
ACL ADMIN CREATE ROLE analyst;
ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select) MAIN;
SET GLOBAL acl_allow_anonymous_admin = false;
${ACL_MEMORY_CONTROL:+SET GLOBAL acl_node_admit_memory = 0;}
SELECT acl_flight_serve('grpc+tls://0.0.0.0:32759', '/run/node/cert.pem', '/run/node/key.pem');
${QUACK:+LOAD '$BUILD/extension/httpfs/httpfs.duckdb_extension'; LOAD '$BUILD/extension/quack/quack.duckdb_extension'; SELECT acl_quack_serve('quack:localhost:32758', 'e2e-server-token');}
SELECT 'node is up';
SQL
docker run -d --name "$NAME" --cpus 4 --memory 2g --memory-swap 2g -p "127.0.0.1:$PORT:32759" \
	-v "$MOUNT:/build:ro" -v "$TMP:/run/node:ro" -v "$ROOT/test/idp:/node/test/idp:ro" -w /node --entrypoint bash "$IMAGE" \
	-c "(cat /run/node/node.sql; touch /tmp/ask; exec tail -f /tmp/ask) | exec $BUILD/duckdb -unsigned -noheader -list" >/dev/null
for _ in $(seq 120); do
	docker logs "$NAME" 2>&1 | grep -q 'node is up' && break
	[ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true ] || fail "the node did not start"
	sleep 0.5
done
docker logs "$NAME" 2>&1 | grep -q 'node is up' || fail "the node did not start"
ask() { # what the node's operator reads
	docker exec "$NAME" bash -c 'echo "$1" >>/tmp/ask' _ "SELECT 'answer $1 ' || ($2);"
	for _ in $(seq 40); do
		docker logs "$NAME" 2>&1 | sed -n "s/^answer $1 //p" | tail -1 | grep . && return
		sleep 0.25
	done
	return 1
}

if [ -n "$QUACK" ]; then
	docker run -d --name "$NAME-quack" --network "container:$NAME" -v "$MOUNT:/build:ro" -v "$TMP:/run/node:ro" \
		--entrypoint bash "$IMAGE" -c "timeout 50 $BUILD/duckdb -unsigned -noheader -list </run/node/quack.sql" >/dev/null
fi
"$PYTHON" "$HERE/client.py" "$PORT" "$NAME" ${ACL_MEMORY_CONTROL:+control} 2> >(grep -v '^{"time"' >&2) || fail "the client's checks"
if [ -n "$QUACK" ]; then
	echo "over quack: $(docker logs "$NAME-quack" 2>&1 | grep -oE "^read [0-9]+|the node is short of memory|no room for another stream|Out of Memory|rror: .*" | cut -c1-160 | sort | uniq -c | tr '\n' ';')"
fi
[ -z "${ACL_MEMORY_CONTROL:-}" ] || { docker inspect -f 'ended by the kernel: {{.State.OOMKilled}}, runs: {{.State.Running}}' "$NAME"; exit 0; }
[ "$(docker inspect -f '{{.State.OOMKilled}} {{.State.Running}}' "$NAME")" = "false true" ] || fail "the kernel ended the node"
gave_way="$(ask 1 "SELECT max(value)::BIGINT FROM acl_metrics() WHERE name = 'acl.memory.gave_way'")"
echo "the pool gave way: $gave_way times"
[ "${gave_way:-0}" -gt 0 ] || fail "the pool never gave way: the load proves nothing"
echo "statements ended: $(ask 2 "SELECT max(value) FROM acl_metrics() WHERE name = 'acl.memory.statements_ended'")"
# ten seconds of room bring the limit back - by the least room of those seconds, so a slow machine takes two or three goes
came_back=""
for n in $(seq 3 11); do
	sleep 5
	report="$(ask "$n" "acl_node_load()->>'\$.memory'")"
	echo "$report" | grep -q '"limit_set":null' && came_back=1 && break
done
[ -n "$came_back" ] || fail "memory_limit did not come back in 45 s: $report"
echo "PASS: a node short of memory kept answering"
