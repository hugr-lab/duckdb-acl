#!/usr/bin/env python3
"""Spec 147: what a client pays to see a big virtual catalog through a door - the catalog a tool builds.

The catalog is test/bench/catalog_scale.py's (one virtual catalog of 10,000 tables, 10,000 views and 10,000 table
functions over 10,000 physical tables, 1,000 roles): build it first, then point --dir at it. One node serves it
through both doors; a principal holding --roles of the roles connects

  quack   a quack client (the door's listing limit, acl_metadata_max_rows, as a node has it): ATTACH the door, then
          what a tool reads of it (duckdb_tables / _views / _columns of the
          attached catalog) and a table read through it, first and again;
  flight  an ADBC Flight SQL client: GetObjects at each depth (catalogs, schemas, tables, columns), one schema's
          tables and columns (a tool expanding one node of its tree), one table's schema, and a table read.

For comparison, `plain`: duckdb's own quack_serve over the same 10,000 physical tables, no ACL - what a quack client
pays for that many tables with nothing deciding anything. Each step is timed in the client (the CLI's .timer, the
Python clock); a client's maximum RSS is /usr/bin/time's. Numbers belong in specs/147-catalog-scale/spec.md.

    python3 test/bench/door_catalog.py --dir <catalog_scale's --dir> [--roles 1,10,100] [--reps 3]
"""
import argparse, json, os, pathlib, platform, re, shutil, signal, socket, statistics, subprocess, sys, time

ROOT = pathlib.Path(__file__).resolve().parents[2]
os.chdir(ROOT)  # the fixture issuers (test/idp/) are read relative to the repository root
BUILD = ROOT / "build" / "release"
DUCK = str(BUILD / "duckdb")
TIME = ["/usr/bin/time", "-l"] if platform.system() == "Darwin" else ["/usr/bin/time", "-v"]
SERVER_TOKEN = "door-catalog-bench-server-token"


def env():
    e = dict(os.environ)
    e.pop("AI_AGENT", None)
    e.pop("CLAUDECODE", None)
    return e


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def quack_ext():
    found = sorted(BUILD.glob("repository/*/*/quack.duckdb_extension"), key=lambda p: p.stat().st_mtime)
    if not found:
        sys.exit("no quack.duckdb_extension - build with ACL_QUACK=1")
    return str(found[-1])


def max_rss(stderr):
    m = re.search(r"(\d+)\s+maximum resident set size", stderr)  # macOS: bytes
    if m:
        return int(m.group(1))
    m = re.search(r"Maximum resident set size \(kbytes\): (\d+)", stderr)  # GNU time: KiB
    return int(m.group(1)) * 1024 if m else 0


def mib(n):
    return f"{n / 1048576:.0f} MiB"


def token(k, sub=None, first=0):
    payload = {"iss": "test/idp/rs", "aud": "api://acl-test", "exp": 4102444800, "sub": sub or f"door{k}",
               "roles": [f"r{j:04d}" for j in range(first, first + k)]}
    return subprocess.check_output(["python3", "test/scripts/idp_fixtures.py", "mint", json.dumps(payload), "rs"],
                                   env=env()).decode().strip()


class Server:
    """One CLI process serving until it is told to stop; `ready` probes the quack port."""

    def __init__(self, script, quack_port, probe_token, database=None):
        args = [DUCK] + ([database, "-readonly"] if database else []) + ["-no-agent", "-unsigned"]
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, env=env(), start_new_session=True)
        self.proc.stdin.write(script)
        self.proc.stdin.flush()
        probe = (f"LOAD '{quack_ext()}';\nSELECT * FROM quack_query('quack:localhost:{quack_port}', 'SELECT 1', "
                 f"token := '{probe_token}');\n")
        deadline = time.time() + 120
        while time.time() < deadline:
            if self.proc.poll() is not None:
                sys.exit("the server exited: " + (self.proc.stdout.read() or "")[-2000:])
            done = subprocess.run([DUCK, "-no-agent", "-unsigned"], input=probe, capture_output=True, text=True,
                                  env=env())
            if done.returncode == 0 and "Error" not in done.stdout + done.stderr:
                return
            time.sleep(0.5)
        self.stop()
        sys.exit("the door never came up")

    def stop(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def quack_client(port, tok, catalog_db, table, reps):
    """ATTACH and what a tool reads of the attached catalog, in one client process (the CLI's .timer)."""
    steps = [("ATTACH", f"ATTACH 'quack:localhost:{port}' AS r (TYPE quack, TOKEN '{tok}');")]
    for name, sql in [("duckdb_tables", "SELECT count(*) FROM duckdb_tables() WHERE database_name = 'r';"),
                      ("duckdb_views", "SELECT count(*) FROM duckdb_views() WHERE database_name = 'r';"),
                      ("duckdb_columns", "SELECT count(*) FROM duckdb_columns() WHERE database_name = 'r';"),
                      ("a table read", f"SELECT count(*) FROM r.{table};")]:
        steps += [(name, sql)] * (reps + 1)
    script = f"LOAD '{quack_ext()}';\n.timer on\n" + "".join(sql + "\n" for _, sql in steps)
    done = subprocess.run(TIME + [DUCK, "-no-agent", "-unsigned", "-csv"], input=script, capture_output=True,
                          text=True, env=env())
    times = [float(t) * 1000 for t in re.findall(r"Run Time \(s\): real ([0-9.]+)", done.stdout)]
    errors = [l for l in (done.stdout + done.stderr).splitlines() if "Error" in l]
    if errors or len(times) != len(steps):
        return {"error": (errors or [f"{len(times)} timings for {len(steps)} steps"])[0][:200]}
    out, i = {}, 0
    for name in dict.fromkeys(n for n, _ in steps):
        n = sum(1 for s, _ in steps if s == name)
        mine = times[i:i + n]
        i += n
        out[name] = (mine[0], statistics.median(mine[1:]) if len(mine) > 1 else None)
    rows = re.findall(r"^(\d+)$", done.stdout, re.M)
    out["rows"] = rows[:3]
    out["rss"] = max_rss(done.stderr)
    return out


FLIGHT_CLIENT = r'''
import json, sys, time, statistics
from adbc_driver_flightsql import dbapi, DatabaseOptions
uri, tok, reps = sys.argv[1], sys.argv[2], int(sys.argv[3])
res = {}
def timed(name, fn):
    walls = []
    for _ in range(reps + 1):
        t = time.perf_counter(); rows = fn(); walls.append((time.perf_counter() - t) * 1000)
    res[name] = (walls[0], statistics.median(walls[1:]), rows)
with dbapi.connect(uri, db_kwargs={DatabaseOptions.AUTHORIZATION_HEADER.value: f"Bearer {tok}",
                                   DatabaseOptions.WITH_COOKIE_MIDDLEWARE.value: "true"}) as conn:
    conn.adbc_connection.set_autocommit(True)
    t = time.perf_counter(); cur = conn.cursor(); cur.execute("SELECT 1"); cur.fetchall()
    res["connect + SELECT 1"] = ((time.perf_counter() - t) * 1000, None, 1)
    def objects(depth, **kw):
        table = conn.adbc_get_objects(depth=depth, **kw).read_all()
        n = 0
        for cat in table.to_pylist():
            for sch in cat["catalog_db_schemas"] or []:
                n += 1 if depth == "db_schemas" else 0
                for tab in sch["db_schema_tables"] or []:
                    n += len(tab["table_columns"] or []) if depth == "all" else 1
        return n if depth != "catalogs" else table.num_rows
    timed("catalogs", lambda: objects("catalogs"))
    timed("schemas", lambda: objects("db_schemas"))
    timed("tables", lambda: objects("tables"))
    timed("columns (all)", lambda: objects("all"))
    timed("one schema's tables", lambda: objects("tables", db_schema_filter="s001"))
    timed("one schema's columns", lambda: objects("all", db_schema_filter="s001"))
    timed("one table's schema", lambda: len(conn.adbc_get_table_schema("t00001", db_schema_filter="s001").names))
    def read():
        cur = conn.cursor(); cur.execute("SELECT count(*) FROM s001.t00001"); return cur.fetchall()[0][0]
    timed("a table read", read)
print(json.dumps(res))
'''


def flight_client(port, tok, reps):
    done = subprocess.run(TIME + [sys.executable, "-c", FLIGHT_CLIENT, f"grpc://localhost:{port}", tok, str(reps)],
                          capture_output=True, text=True, env=env())
    if done.returncode != 0:
        said = [l for l in done.stderr.splitlines() if "Error" in l or "error" in l]
        return {"error": (said or done.stderr.strip().splitlines() or ["?"])[-1][:300]}
    out = json.loads(done.stdout.strip().splitlines()[-1])
    out["rss"] = max_rss(done.stderr)
    return out


def show(title, res):
    print(f"  {title}" + (f"  (client max RSS {mib(res['rss'])})" if res.get("rss") else ""))
    if "error" in res:
        print(f"    ERROR {res['error']}")
        return
    for name, v in res.items():
        if name in ("rss", "rows"):
            continue
        first, warm = v[0], v[1]
        rows = f", {v[2]} rows" if len(v) > 2 and v[2] is not None else ""
        print(f"    {name:24s} first {first:9.1f} ms" + (f", again {warm:9.1f} ms" if warm is not None else "") + rows)
    if res.get("rows"):
        print(f"    counts: {', '.join(res['rows'])}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dir", required=True)
    p.add_argument("--roles", default="1,10,100")
    p.add_argument("--reps", type=int, default=3)
    p.add_argument("--clients", type=int, default=0,
                   help="spec 205 step 4e: instead, N quack clients at once, each its own user holding --roles roles")
    p.add_argument("--role-sets", choices=["same", "different"], default="same",
                   help="with --clients: every user the same roles, or each user roles of its own")
    a = p.parse_args()
    phys = os.path.join(a.dir, "phys.duckdb")
    policy = os.path.join(a.dir, "policy.duckdb")
    if not (os.path.exists(phys) and os.path.exists(policy)):
        sys.exit("no catalog in --dir: run test/bench/catalog_scale.py first")
    # the doors read a copy: the bench never writes the catalog it was given
    served = os.path.join(a.dir, "policy_door.duckdb")
    for f in (served, served + ".wal"):
        if os.path.exists(f):
            os.remove(f)
    shutil.copy(policy, served)

    if a.clients:
        return concurrent(a, phys, served)

    print("plain quack (duckdb's quack_serve over the 10,000 physical tables, no ACL):")
    qport = free_port()
    # the physical database is the server's own: quack serves its default database
    plain = Server(f"LOAD '{quack_ext()}';\n"
                   f"SELECT * FROM quack_serve('quack:localhost:{qport}', token := '{SERVER_TOKEN}');\n",
                   qport, SERVER_TOKEN, database=phys)
    try:
        show("quack client", quack_client(qport, SERVER_TOKEN, "phys", "main.t00001", a.reps))
    finally:
        plain.stop()

    for k in [int(x) for x in a.roles.split(",")]:
        tok = token(k)
        qport, fport = free_port(), free_port()
        print(f"\nACL doors, a principal with {k} role(s):")
        node = Server(f"SET GLOBAL acl_jwks_locations = 'test/idp/';\n"
                      f"ATTACH '{phys}' AS phys (READ_ONLY);\nATTACH '{served}' AS store;\n"
                      "SELECT acl_use_db('store', 'acl');\n"
                      f"SELECT acl_flight_serve('grpc://localhost:{fport}');\n"
                      f"SET GLOBAL acl_default_doors = 'flight,quack'; SELECT acl_quack_serve('quack:localhost:{qport}', '{SERVER_TOKEN}');\n",
                      qport, tok)
        try:
            # a quack client shows the server's catalogs as schemas of the attached one: c.s001 is r.c.s001
            show("quack client", quack_client(qport, tok, "c", "c.s001.t00001", a.reps))
            show("Flight SQL client (ADBC)", flight_client(fport, tok, a.reps))
        finally:
            node.stop()


def concurrent(a, phys, served):
    """spec 205 step 4e: --clients quack clients at once against one node from a cold start - what each pays when the
    others ask for the same keys (single flight: one load each) or for their own (none waits for another's)."""
    import concurrent.futures
    k = int(a.roles.split(",")[0])
    toks = [token(k, sub=f"user{i}", first=(i * k if a.role_sets == "different" else 0)) for i in range(a.clients)]
    qport, fport = free_port(), free_port()
    node = Server(f"SET GLOBAL acl_jwks_locations = 'test/idp/';\n"
                  f"ATTACH '{phys}' AS phys (READ_ONLY);\nATTACH '{served}' AS store;\n"
                  "SELECT acl_use_db('store', 'acl');\n"
                  f"SELECT acl_flight_serve('grpc://localhost:{fport}');\n"
                  f"SET GLOBAL acl_default_doors = 'flight,quack'; SELECT acl_quack_serve('quack:localhost:{qport}', '{SERVER_TOKEN}');\n",
                  qport, token(1, sub="probe", first=999))
    try:
        print(f"{a.clients} quack clients at once, each a user holding {k} role(s), "
              f"{'the same roles' if a.role_sets == 'same' else 'roles of its own'}:")
        start = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(a.clients) as pool:
            done = list(pool.map(lambda tok: quack_client(qport, tok, "c", "c.s001.t00001", 0), toks))
        wall = (time.perf_counter() - start) * 1000
        for name in ("ATTACH", "duckdb_tables", "duckdb_views", "duckdb_columns", "a table read"):
            firsts = [r[name][0] for r in done if "error" not in r]
            if firsts:
                print(f"  {name:16s} median {statistics.median(firsts):8.1f} ms, slowest {max(firsts):8.1f} ms")
        errors = [r["error"] for r in done if "error" in r]
        print(f"  all clients done in {wall:.0f} ms" + (f"; {len(errors)} failed: {errors[0]}" if errors else ""))
    finally:
        node.stop()


main()
