"""client.py <port> <container> [control]: more than fits, and a session that asks for little all along (spec 259)."""
import collections
import json
import os
import re
import subprocess
import sys
import threading
import time

import adbc_driver_flightsql.dbapi as flight_sql
from adbc_driver_flightsql import DatabaseOptions

PORT, CONTAINER, CONTROL = sys.argv[1], sys.argv[2], len(sys.argv) > 3
# test/idp/s's key; the same analyst of acme as in test/live/serve.sh
TOKEN = re.search(r"TOKEN_ANALYST_ACME='([^']+)'", open(__file__.rsplit("/", 2)[0] + "/../live/serve.sh").read())[1]
SECONDS = 45
BESIDE = int(os.environ.get("ACL_MEMORY_BESIDE", "900"))
SORT = "SELECT * FROM big ORDER BY t, h DESC"
READ = "SELECT * FROM big"
SLOW = 1.0  # an answer of the open session past this is told about: what the node and its machine did meanwhile
# In the container, five times a second: the time, its memory and running totals, as SAMPLE names them. Twice a second
# the node's operator asks for the load report: its answer says whether the node itself went on, without a door
SAMPLE = ("anon_mib", "cpu_ms", "throttled_ms", "waits_cpu_ms", "waits_memory_ms", "waits_disk_ms", "steal_ticks")
SAMPLER = r"""
total() {
	local rest=; [ -r $1.pressure ] && read -r rest <$1.pressure
	rest=${rest##*total=}; echo -n " $((${rest:-0} / 1000))"
}
cd /sys/fs/cgroup; n=0; until=$((SECONDS + 55))
while [ $SECONDS -lt $until ]; do
	now=$EPOCHREALTIME; usage=0; throttled=0
	while read -r key value; do [ $key = anon ] && break; done <memory.stat
	while read -r key us; do
		case $key in usage_usec) usage=$us;; throttled_usec) throttled=$us;; esac
	done <cpu.stat
	read -r _ _ _ _ _ _ _ _ steal _ </proc/stat
	echo -n "$now $((value >> 20)) $((usage / 1000)) $((throttled / 1000))"
	total cpu; total memory; total io; echo " $steal" || exit
	[ $((n++ % 3)) != 0 ] || echo "SELECT 'state $now ' || epoch(now()) || ' ' || acl_node_load();" >>/tmp/ask
	sleep 0.2
done
"""

end = time.time() + SECONDS
lock = threading.Lock()
answers, refusals, probes, samples = collections.Counter(), collections.Counter(), [], []
beats = []  # this process, each 50 ms: a gap is the machine's, not the node's


def connect():
    return flight_sql.connect(
        f"grpc+tls://localhost:{PORT}",
        db_kwargs={
            DatabaseOptions.AUTHORIZATION_HEADER.value: "Bearer " + TOKEN,
            DatabaseOptions.TLS_SKIP_VERIFY.value: "true",
            DatabaseOptions.WITH_COOKIE_MIDDLEWARE.value: "true",
        },
        autocommit=True,
    )


def note(kind, error):
    text = str(error)
    what = (
        "short of memory" if "short of memory" in text
        else "Out of Memory" if "Out of Memory" in text or "could not allocate" in text
        else "no new session" if "seats no new session" in text
        else "no room in the line" if "no room for another stream" in text
        else text[:160]
    )
    with lock:
        refusals[kind + ": " + what] += 1


def ask(connection, sql, pause=0.0):
    """The time its first answer came"""
    with connection.cursor() as cursor:
        cursor.execute(sql)
        asked = time.time()
        for _ in cursor.fetch_record_batch():
            time.sleep(pause)
            if time.time() > end:
                break
    return asked


def load(sql, pause):
    try:
        connection = connect()
        ask(connection, "SELECT 1")
    except Exception as error:
        return note("session", error)
    while time.time() < end:
        try:
            ask(connection, sql, pause)
            with lock:
                answers[sql] += 1
        except Exception as error:
            note("statement", error)
            time.sleep(0.5)
    connection.close()


def newcomers():
    while time.time() < end:
        time.sleep(0.5)
        try:
            with connect() as connection:
                ask(connection, "SELECT 1")
            with lock:
                answers["a new session"] += 1
        except Exception as error:
            note("newcomer", error)


def beside():
    """Memory that is not the pool's, as an extension's would be: 50 MiB each half second up to BESIDE, held 12 s"""
    time.sleep(8)
    grow = f"(for i in $(seq {BESIDE // 50}); do head -c 50M /dev/zero; sleep 0.5; done; sleep 12) | tail -c 2G >/dev/null"
    subprocess.run(["docker", "exec", CONTAINER, "bash", "-c", grow], check=False)


def container():
    command = ["docker", "exec", CONTAINER, "bash", "-c", SAMPLER]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as of:
        for line in of.stdout:
            at, *values = line.split()
            samples.append((float(at), dict(zip(SAMPLE, map(int, values)))))
            if time.time() > end + 5:
                of.kill()


def beat():
    while time.time() < end + 5:
        beats.append(time.time())
        time.sleep(0.05)


def longest_gap(times, since, until):
    times = [t for t in times if since <= t <= until]
    return max((b - a for a, b in zip(times, times[1:])), default=until - since)


def tell(began, asked, answered):
    """One slow answer: whose pause it was"""
    since, until = began - 1, answered + 1
    print(f"slow: SELECT 1 took {answered - began:.2f} s at {time.strftime('%H:%M:%S', time.gmtime(began))} UTC, "
          f"{began - end + SECONDS:.1f} s into the load: {asked - began:.2f} s to its first answer, "
          f"{answered - asked:.2f} s to its rows")
    print(f"  longest gap of this client (beats each 0.05 s): {longest_gap(beats, since, until):.2f} s")
    inside = longest_gap([at for at, _ in samples], since, until)
    print(f"  longest gap in the container (samples each 0.2 s): {inside:.2f} s")
    before = None
    for at, sample in samples:
        if since <= at <= until and before:
            grown = {k: v - before[k] for k, v in sample.items() if k != "anon_mib"}
            grown = ", ".join(f"{k} +{v}" for k, v in grown.items() if v)
            print(f"  {at - began:+.2f} s: anon {sample['anon_mib']} MiB; {grown}")
        before = sample
    log = subprocess.run(["docker", "logs", CONTAINER], capture_output=True, text=True, check=False).stdout
    reports = [line for line in log.splitlines() if line.startswith("state ")]
    print(f"  the node's operator was answered {len(reports)} times in all (what it asks is read within a second)")
    for line in reports:
        try:
            _, at, ran, report = line.split(" ", 3)
            report = json.loads(report)
        except ValueError:  # the log's last line may be half written
            continue
        if since <= float(at) <= until or since <= float(ran) <= until:
            print(f"  the operator asked {float(at) - began:+.2f} s, the node ran it {float(ran) - began:+.2f} s:",
                  json.dumps({k: report.get(k) for k in ("memory", "streams", "cpu")}))


probe = connect()
ask(probe, "SELECT 1")
threads = [threading.Thread(target=load, args=a, daemon=True) for a in [(SORT, 0.0)] * 6 + [(READ, 0.02)] * 6]
threads += [threading.Thread(target=t, daemon=True) for t in (newcomers, container, beside, beat)]
for thread in threads:
    thread.start()
failed = []
while time.time() < end:
    began = asked = time.time()
    try:
        asked = ask(probe, "SELECT 1")
    except Exception as error:
        failed.append(str(error)[:200])
        if len(failed) > 3:
            break
    probes.append((time.time() - began, began, asked))
    time.sleep(0.25)
for thread in threads:
    thread.join(20)

slow = [p for p in probes if p[0] > SLOW]
probes = sorted(p[0] for p in probes)
anon = [s[1]["anon_mib"] for s in samples]
print(f"SELECT 1 of an open session: {len(probes)} asked, {len(failed)} failed, p50 {probes[len(probes) // 2]:.3f} s, "
      f"p95 {probes[int(len(probes) * 0.95)]:.3f} s, longest {probes[-1]:.2f} s")
print(f"the container held at most {max(anon, default=0)} of 2048 MiB")
print("answered:", dict(answers))
print("refused:", dict(refusals))
print(*failed, sep="\n")
for took, began, asked in slow[:3]:
    tell(began, asked, began + took)
if CONTROL:
    sys.exit(0)
wrong = [
    text for bad, text in [
        (failed, "the open session was not answered"),
        (probes[-1] > 2, "it waited more than 2 s"),
        (max(anon, default=0) >= 2040, "the container was at its limit"),
        (BESIDE > 1200 and not any("no new session" in r for r in refusals), "every new session was seated"),
        (any("emory" not in r and "no room" not in r and "no new session" not in r for r in refusals), "something failed for another reason"),
    ] if bad
]
ask(connect(), "SELECT count(*) FROM big") if not wrong else None
sys.exit("; ".join(wrong) or 0)
