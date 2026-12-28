"""client.py <port> <container> [control]: more than fits, and a session that asks for little all along (spec 259)."""
import collections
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

end = time.time() + SECONDS
lock = threading.Lock()
answers, refusals, probes, anon = collections.Counter(), collections.Counter(), [], []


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
    with connection.cursor() as cursor:
        cursor.execute(sql)
        for _ in cursor.fetch_record_batch():
            time.sleep(pause)
            if time.time() > end:
                return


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
    read = "while cat /sys/fs/cgroup/memory.stat | grep '^anon '; do sleep 0.2; done"
    with subprocess.Popen(["docker", "exec", CONTAINER, "bash", "-c", read], stdout=subprocess.PIPE, text=True) as of:
        for line in of.stdout:
            anon.append(int(line.split()[1]) >> 20)
            if time.time() > end + 5:
                of.kill()


probe = connect()
ask(probe, "SELECT 1")
threads = [threading.Thread(target=load, args=a, daemon=True) for a in [(SORT, 0.0)] * 6 + [(READ, 0.02)] * 6]
threads += [threading.Thread(target=t, daemon=True) for t in (newcomers, container, beside)]
for thread in threads:
    thread.start()
failed = []
while time.time() < end:
    began = time.time()
    try:
        ask(probe, "SELECT 1")
    except Exception as error:
        failed.append(str(error)[:200])
        if len(failed) > 3:
            break
    probes.append(time.time() - began)
    time.sleep(0.25)
for thread in threads:
    thread.join(20)

probes.sort()
print(f"SELECT 1 of an open session: {len(probes)} asked, {len(failed)} failed, p50 {probes[len(probes) // 2]:.3f} s, "
      f"p95 {probes[int(len(probes) * 0.95)]:.3f} s, longest {probes[-1]:.2f} s")
print(f"the container held at most {max(anon, default=0)} of 2048 MiB")
print("answered:", dict(answers))
print("refused:", dict(refusals))
print(*failed, sep="\n")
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
