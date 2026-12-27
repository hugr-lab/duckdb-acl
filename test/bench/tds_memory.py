#!/usr/bin/env python3
"""What the TDS door's results cost the server's memory, and what the process keeps after them (spec 250, step 5).

One server with the door over a generated view (an integer and a text of 200 characters: nothing is stored, so what
the server holds is the answers'). Clients of FreeTDS read it as a native user, each a process of its own:

  fast   every client takes its rows as they come
  slow   every client stops after its first rows, then leaves: what a client that does not read makes the server hold
  churn  many short reads, a new connection each: what connections leave behind
  big    two clients read a value of 60 MB each

Every 0.2 s: the process's anonymous memory (VmRSS less its files) and what duckdb's pool counts. "outside" is the first
less the second, less what it was before the first client - the memory no limit of duckdb's knows. `--rounds` tells a
height reached from a growth.
Linux only (/proc).

Usage:  test/bench/tds_memory.py [--clients 8] [--rows 2000000] [--limit 1GB] [--rounds 3]
"""

import argparse
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
MIB = 1024 * 1024
READER = """
import sys, time, pymssql
port, mode, rows, times = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
total = 0
for _ in range(times):
    connection = pymssql.connect(server="127.0.0.1", port=port, user="bench", password="bench-pw", autocommit=True)
    cursor = connection.cursor()
    cursor.execute("SELECT t FROM big" if mode == "big" else f"SELECT i, t FROM lines WHERE i < {rows}")
    if mode == "slow":
        total += len(cursor.fetchmany(10))
        time.sleep(8)
        continue
    while True:
        part = cursor.fetchmany(1 if mode == "big" else 10000)
        if not part:
            break
        total += len(part)
    connection.close()
print(total)
"""


class Server:
    def __init__(self, build, limit, tmp, settings):
        self.lines, self.tmp = [], tmp
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", f"{tmp}/key.pem", "-out", f"{tmp}/cert.pem",
             "-days", "2", "-nodes", "-subj", "/CN=localhost"], check=True, capture_output=True)
        self.process = subprocess.Popen(
            [f"{build}/duckdb", "-unsigned", "-batch", "-noheader", "-list"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        threading.Thread(target=self.read, daemon=True).start()
        sets = "".join(f"SET GLOBAL {setting};" for setting in settings)
        self.say(f"""
LOAD '{build}/extension/acl/acl.duckdb_extension';
SET memory_limit = '{limit}';
SET temp_directory = '{tmp}/spill';
{sets}
CREATE VIEW lines AS SELECT i, repeat(chr((65 + i % 26)::INTEGER), 200) AS t FROM range(1000000000) r(i);
CREATE VIEW big AS SELECT repeat('x', 60000000) AS t;
ATTACH ':memory:' AS store;
SELECT acl_use_db('store', 'acl', true);
SET GLOBAL acl_allow_anonymous_admin = true;
ACL ADMIN CREATE VIRTUAL CATALOG c;
ACL ADMIN CREATE VIRTUAL TABLE c.lines AS memory.main.lines;
ACL ADMIN CREATE VIRTUAL TABLE c.big AS memory.main.big;
ACL ADMIN CREATE ROLE bench;
ACL ADMIN GRANT CATALOG c TO ROLE bench WITH (select) MAIN;
ACL ADMIN ALTER ROLE bench SET DOORS (tds);
ACL ADMIN CREATE USER bench PASSWORD 'bench-pw' ROLES (bench);
SET GLOBAL acl_allow_anonymous_admin = false;
SELECT 'open: ' || acl_tds_serve('tds://127.0.0.1:0', '{tmp}/cert.pem', '{tmp}/key.pem');""")
        self.port = self.wait(r"open: tds://127\.0\.0\.1:(\d+)")

    def read(self):
        for line in self.process.stdout:
            self.lines.append(line)

    def say(self, sql):
        self.process.stdin.write(sql + "\n")
        self.process.stdin.flush()

    def wait(self, pattern, since=0, seconds=60):
        until = time.monotonic() + seconds
        while time.monotonic() < until and self.process.poll() is None:
            for line in self.lines[since:]:
                found = re.search(pattern, line)
                if found:
                    return found.group(1)
            time.sleep(0.01)
        raise SystemExit("the server did not answer:\n" + "".join(self.lines[-20:]))

    def anonymous(self):
        status = pathlib.Path(f"/proc/{self.process.pid}/status").read_text(encoding="ascii")
        return int(re.search(r"RssAnon:\s+(\d+)", status).group(1)) * 1024

    def pool(self):
        since = len(self.lines)
        self.say("SELECT 'pool: ' || sum(memory_usage_bytes)::BIGINT FROM duckdb_memory();")
        return int(self.wait(r"pool: (\d+)", since))


def sample(server, stop, seen):
    while not stop.is_set():
        pool = server.pool()
        seen.append((server.anonymous(), pool))
        time.sleep(0.2)


def phase(server, name, clients, mode, rows, times, base):
    seen, stop = [], threading.Event()
    sampler = threading.Thread(target=sample, args=(server, stop, seen))
    sampler.start()
    begun = time.monotonic()
    readers = [subprocess.Popen([sys.executable, "-c", READER, server.port, mode, str(rows), str(times)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(clients)]
    failed, total = [], 0
    for reader in readers:
        out, err = reader.communicate()
        if reader.returncode:
            failed.append(err.strip().splitlines()[-1][:200])
        else:
            total += int(out)
    took = time.monotonic() - begun
    stop.set()
    sampler.join()
    time.sleep(5)
    left, held = server.anonymous(), server.pool()
    print(f"{name:6} {took:6.1f} s {total:>10} rows | peak: anon {max(a for a, _ in seen) // MIB:5} pool "
          f"{max(p for _, p in seen) // MIB:5} outside {max(a - p for a, p in seen) // MIB - base:5} | 5 s after: anon "
          f"{left // MIB:5} pool {held // MIB:5} outside {(left - held) // MIB - base:5} MiB | failed {len(failed)}")
    for text in sorted(set(failed)):
        print("       ", text)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--rows", type=int, default=2000000, help="what each fast client reads")
    parser.add_argument("--limit", default="1GB", help="duckdb's memory_limit")
    parser.add_argument("--build", default=str(ROOT / "build" / "release"))
    parser.add_argument("--rounds", type=int, default=1, help="the phases, over and over on one server")
    parser.add_argument("--set", action="append", default=[], metavar="NAME=VALUE", help="SET GLOBAL on the server")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        server = Server(args.build, args.limit, tmp, args.set)
        try:
            time.sleep(1)
            anon, pool = server.anonymous(), server.pool()
            base = (anon - pool) // MIB
            print(f"before: anon {anon // MIB} pool {pool // MIB} MiB; limit {args.limit}, {args.clients} clients")
            for _ in range(args.rounds):
                phase(server, "fast", args.clients, "fast", args.rows, 1, base)
                phase(server, "slow", args.clients, "slow", 100000000, 1, base)
                phase(server, "churn", args.clients, "fast", 20000, 20, base)
                phase(server, "big", 2, "big", 0, 1, base)
        finally:
            server.process.kill()
            server.process.wait()


if __name__ == "__main__":
    main()
