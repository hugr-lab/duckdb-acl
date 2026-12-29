#!/usr/bin/env bash
# memory_limit comes back on a node that does nothing (spec 259).
#
# One Linux node in a container of 2 GiB: a table fills half the pool, memory beside it lowers memory_limit, both go. The
# pages of the dropped table stay with duckdb's allocator, which returns none while nothing runs: the node has to ask, or
# it takes them for another's memory and keeps the lower limit for good.
#
# Skips (exit 0, saying why) without docker or a Linux build; ACL_MEMORY_BUILD and ACL_MEMORY_BUILD_DIR as in run.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
IMAGE="${ACL_MEMORY_IMAGE:-ubuntu:24.04}"
MOUNT="${ACL_MEMORY_BUILD:-$ROOT/build/release}"
BUILD="/build${ACL_MEMORY_BUILD_DIR:+/$ACL_MEMORY_BUILD_DIR}"
NAME="acl-e2e-memory-idle-$$"

fail() { echo "FAIL: $*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "SKIP: no docker"; exit 0; }
[ "$(uname -s)" = "Linux" ] || [ -n "${ACL_MEMORY_BUILD:-}" ] || { echo "SKIP: needs a Linux build (ACL_MEMORY_BUILD)"; exit 0; }

TMP="$(mktemp -d)"
cleanup() {
	local rc=$?
	[ $rc = 0 ] || docker logs --tail 30 "$NAME" 2>&1 || true
	docker rm -f "$NAME" >/dev/null 2>&1 || true
	rm -rf "$TMP"
	exit $rc
}
trap cleanup EXIT INT TERM

cat >"$TMP/node.sql" <<SQL
LOAD '$BUILD/extension/acl/acl.duckdb_extension';
SET threads = 4; SET memory_limit = '1400MiB'; SET temp_directory = '';
CREATE TABLE big AS SELECT i AS id, hash(i) AS h, hash(i + 1)::VARCHAR || hash(i + 2)::VARCHAR AS t FROM range(12000000) r(i);
SELECT 'node is up';
SQL
chmod 755 "$TMP"
docker run -d --name "$NAME" --cpus 4 --memory 2g --memory-swap 2g -v "$MOUNT:/build:ro" -v "$TMP:/run/node:ro" \
	--entrypoint bash "$IMAGE" \
	-c "(cat /run/node/node.sql; touch /tmp/ask; exec tail -f /tmp/ask) | exec $BUILD/duckdb -unsigned -noheader -list" >/dev/null
for _ in $(seq 120); do
	docker logs "$NAME" 2>&1 | grep -q 'node is up' && break
	sleep 0.5
done
docker logs "$NAME" 2>&1 | grep -q 'node is up' || fail "the node did not start"

n=0
report() { # the load report's memory, into $memory
	n=$((n + 1))
	docker exec "$NAME" bash -c 'echo "$1" >>/tmp/ask' _ "SELECT 'answer $n ' || (acl_node_load()->>'\$.memory');"
	for _ in $(seq 40); do
		memory="$(docker logs "$NAME" 2>&1 | sed -n "s/^answer $n //p")"
		[ -z "$memory" ] || return 0
		sleep 0.25
	done
	fail "the node did not answer"
}
lowered() { ! echo "$memory" | grep -q '"limit_set":null'; }

report
lowered && fail "the limit is lowered before anything happened: $memory"
docker exec -d "$NAME" bash -c '(head -c 700M /dev/zero; sleep 4) | tail -c 2G >/dev/null'
for _ in $(seq 20); do
	report
	lowered && break
	sleep 0.25
done
lowered || fail "memory beside the pool did not lower the limit: $memory"
sleep 4
docker exec "$NAME" bash -c 'echo "DROP TABLE big;" >>/tmp/ask'
# five seconds until the allocator is asked, ten of room, and the raise may take two goes
for _ in $(seq 10); do
	sleep 4
	report
	lowered || break
done
lowered && fail "memory_limit did not come back on an idle node: $memory"
echo "PASS: memory_limit came back on an idle node"
