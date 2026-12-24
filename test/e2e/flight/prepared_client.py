#!/usr/bin/env python3
"""Spec 238: how long a prepared statement runs as it was decided. Run by prepared.sh.

    python3 prepared_client.py <uri> <dir>

The serving process's stdin is <dir>/ctl: the policy is changed and sessions are killed there, by the test itself.
"""
import json, os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
# the protocol helpers of client.py (everything above its command line)
exec(open(os.path.join(HERE, "client.py")).read().split("uri, ask = sys.argv")[0])
from pyarrow import flight
import adbc_driver_flightsql.dbapi as dbapi
from adbc_driver_flightsql import DatabaseOptions

sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import idp_fixtures  # noqa: E402

uri, tmp = sys.argv[1:3]
TOKEN = idp_fixtures.sign({"alg": "RS256", "typ": "JWT", "kid": "test-key"},
                          {"iss": "test/idp/s", "aud": "api://acl-test", "exp": 4102444800, "sub": "u-acme",
                           "roles": ["analyst"], "tid": "acme"})
control = open(os.path.join(tmp, "ctl"), "w")
answers = 0


def server(*statements):
    """Run by the serving process; the last one's rows."""
    global answers
    answers += 1
    out = os.path.join(tmp, f"answer{answers}")
    *before, last = statements
    for sql in before:
        control.write(sql + ";\n")
    control.write(f"COPY ({last}) TO '{out}.part' (FORMAT json);\nCOPY (SELECT 1) TO '{out}';\n")
    control.flush()
    for _ in range(100):
        if os.path.exists(out):
            return [json.loads(line) for line in open(out + ".part")]
        time.sleep(0.05)
    sys.exit("the serving process did not answer: " + last)


def admin(sql):
    server("SET GLOBAL acl_allow_anonymous_admin=true", sql, "SET GLOBAL acl_allow_anonymous_admin=false", "SELECT 1")


def rows_above(least):
    # acme owns ids 0, 2, 4, 6, 8 (amounts 0 to 80)
    admin("ACL ADMIN GRANT TABLE c.orders TO ROLE analyst WITH (select, insert) "
          f"RLS (tenant = acl_claim('tenant') AND amount >= {least})")


def lifetime(seconds):
    server(f"SET GLOBAL acl_flight_prepared_lifetime = {seconds}", "SELECT 1")


def kill_all():
    killed = server("SELECT count(*) FILTER (acl_session_kill(id)) AS n FROM (SELECT unnest(from_json(acl_sessions(), "
                    "'[{\"id\":\"VARCHAR\"}]')).id AS id)")[0]["n"]
    if killed < 1:
        sys.exit("no session was killed")


def connect(cookie=True):
    return dbapi.connect(uri, autocommit=True, db_kwargs={
        DatabaseOptions.AUTHORIZATION_HEADER.value: "Bearer " + TOKEN,
        DatabaseOptions.WITH_COOKIE_MIDDLEWARE.value: "true" if cookie else "false"})


def said(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001 - the refusal is what is checked
        return "refused: " + str(ex).replace("\n", " ")


class Prepared:
    """One statement, prepared once on a cursor of its own; executing the same text runs that handle."""

    def __init__(self, conn, sql):
        self.cursor, self.sql = conn.cursor(), sql
        self.cursor.adbc_prepare(sql)

    def run(self, *args):
        def go():
            self.cursor.execute(self.sql, args or None)
            return self.cursor.fetchall()
        return said(go)


failures = 0


def check(name, got, want):
    global failures
    ok = want(got) if callable(want) else got == want
    print(("  pass " if ok else "  FAIL ") + name + ("" if ok else f": {str(got)[:300]}"))
    failures += not ok


COUNT = "SELECT count(*) FROM orders"
INSERT = "INSERT INTO customers VALUES (?, ?)"
refused = lambda text: lambda got: str(got).startswith("refused") and text in str(got)

# --- no lifetime (the default): the decision holds while the session lives ---------------------------
conn = connect()
count, above, insert = Prepared(conn, COUNT), Prepared(conn, COUNT + " WHERE amount >= ?"), Prepared(conn, INSERT)
check("prepared, before", (count.run(), above.run(20)), ([(5,)], [(4,)]))
rows_above(40)
check("a changed filter: the prepared one runs as decided", (count.run(), above.run(20)), ([(5,)], [(4,)]))
fresh = conn.cursor()
fresh.execute(COUNT + " ")
check("a changed filter: a new statement is decided now", fresh.fetchall(), [(3,)])
fresh.close()

# --- the session killed: what it prepared is decided again -------------------------------------------
kill_all()
check("a killed session's statement is decided again", count.run(), [(3,)])
check("... with the parameters bound to it", above.run(60), [(2,)])
check("... an insert too", insert.run(100, "x"), lambda got: not str(got).startswith("refused"))
admin("ACL ADMIN REVOKE CATALOG c FROM ROLE analyst")
check("a revoke alone leaves it", count.run(), [(3,)])
stored = server("SELECT count(*) AS n FROM memory.main.customers")[0]["n"]
kill_all()
check("revoked and killed: refused", count.run(), refused("no access"))
check("revoked and killed: the insert is refused", insert.run(101, "x"), refused("acl"))
check("... and wrote nothing", server("SELECT count(*) AS n FROM memory.main.customers")[0]["n"], stored)
admin("ACL ADMIN GRANT CATALOG c TO ROLE analyst WITH (select, insert, temp, ingest) MAIN")
rows_above(0)
check("granted again: the same handle runs", count.run(), [(5,)])
conn2 = connect()
raw = conn2.cursor()
raw.execute("CREATE TEMP TABLE mine AS SELECT 7 AS x")
temp = Prepared(conn2, "SELECT x FROM mine")
check("a temp table read by a prepared one", temp.run(), [(7,)])
kill_all()
check("the client is told once what the killed session held", temp.run(), refused("lost its temp tables"))
check("... and its temp table is gone for the prepared one", temp.run(), refused("mine"))
for used in (raw, temp.cursor):
    used.close()
conn2.close()

# --- a session's end is its connection's, whether its client comes back or not ------------------------
def soon(what, want, seconds=3):
    until = time.monotonic() + seconds
    while (got := said(what)) != want and time.monotonic() < until:
        time.sleep(0.1)
    return got


connections = lambda: server("SELECT count AS n FROM duckdb_connection_count()")[0]["n"]
admin("ACL ADMIN GRANT TABLE c.customers TO ROLE analyst WITH (select, insert, update)")
idle = connections()
for how in ("killed", "closed"):
    gone = connect()
    held = gone.cursor()
    held.execute("CREATE TEMP TABLE kept AS SELECT 7 AS x")
    prepared_there = Prepared(gone, "SELECT x FROM kept")
    prepared_there.run()
    gone.adbc_connection.set_autocommit(False)
    held.execute("UPDATE customers SET name = 'taken' WHERE id = 1")
    held.fetchall()
    server("UPDATE memory.main.customers SET name = 'the node' WHERE id = 1", "SELECT 1")
    check(f"{how}: its open transaction holds the row",
          server("SELECT count(*) AS n FROM memory.main.customers WHERE name = 'the node'")[0]["n"], 0)
    if how == "killed":
        kill_all()
    else:  # the driver closes its statements first, then the session
        for used in (held, prepared_there.cursor):
            used.close()
        gone.adbc_connection.close()
    # nobody calls the door from here on
    check(f"{how}: its connection is gone at once, a prepared statement on it or not", soon(connections, idle), idle)
    server("UPDATE memory.main.customers SET name = 'the node' WHERE id = 1", "SELECT 1")
    check(f"{how}: the row is free, the write rolled back",
          server("SELECT name FROM memory.main.customers WHERE id = 1")[0]["name"], "the node")
    server("UPDATE memory.main.customers SET name = 'name1' WHERE id = 1", "SELECT 1")
    if how == "killed":
        for used in (held, prepared_there.cursor):
            said(used.close)

import threading
busy = connect()
long = Prepared(busy, "INSERT INTO customers (id, name) SELECT 700 + (a.id + b.id) * 0, 'slow' FROM "
                      + ", ".join(f"customers {x}" for x in "abcdefghijklmnopqrstuvw"))
answer = []
running = threading.Thread(target=lambda: answer.append(long.run()))
running.start()
time.sleep(1)
kill_all()
running.join(10)
check("a killed session's running write is interrupted", answer and answer[0], refused(""))
check("... and wrote nothing", server("SELECT count(*) AS n FROM memory.main.customers WHERE id >= 700")[0]["n"], 0)
said(long.cursor.close)
busy.close()
admin("ACL ADMIN GRANT TABLE c.customers TO ROLE analyst WITH (select, insert)")

# --- the lifetime ------------------------------------------------------------------------------------
lifetime(2)
young, shaped = Prepared(conn, COUNT + " WHERE true"), Prepared(conn, "SELECT * FROM customers")
check("a star's columns", len(shaped.run()[0]), 3)
started = time.monotonic()
rows_above(40)
early = young.run()
if time.monotonic() - started < 1.5:
    check("within its lifetime: as decided", early, [(5,)])
admin("ACL ADMIN GRANT TABLE c.customers TO ROLE analyst WITH (select, insert) COLUMNS (id)")
time.sleep(1.2)
young.run()  # its use does not prolong it
time.sleep(1.2)
check("past its lifetime: decided again, used or not", young.run(), [(3,)])
check("a result of another shape is refused", shaped.run(), refused("prepare it again"))
admin("ACL ADMIN GRANT TABLE c.customers TO ROLE analyst WITH (select, insert) COLUMNS (id, name)")

# a transaction goes on over it: what is prepared again runs on the same connection
manual = connect()
manual.adbc_connection.set_autocommit(False)
writes = Prepared(manual, INSERT)
writes.run(200, "a")
time.sleep(2.2)
writes.run(201, "b")
look = manual.cursor()
look.execute("SELECT count(*) FROM customers WHERE id >= 200")
check("past it inside a transaction: both rows are there", look.fetchall(), [(2,)])
manual.rollback()
check("... and both are rolled back", server("SELECT count(*) AS n FROM memory.main.customers WHERE id >= 200")[0]["n"], 0)
# a filter that comes to an INSERT leaves its count untyped until the parameters are bound: no other shape
FILTERED = "INSERT INTO customers (id, name) VALUES (?, ?)"
plain = conn.cursor()
plain.adbc_prepare(FILTERED)
admin("ACL ADMIN GRANT TABLE c.customers TO ROLE analyst WITH (select, insert) RLS (id < 1000)")
time.sleep(2.2)
check("a filter that came to an insert lets its rows through",
      said(lambda: plain.executemany(FILTERED, [(400, "x")])), None)
check("... and refuses the others", said(lambda: plain.executemany(FILTERED, [(4000, "x")])), refused("acl"))
check("... which are not written", server("SELECT count(*) AS n FROM memory.main.customers WHERE id >= 400")[0]["n"], 1)
admin("ACL ADMIN GRANT TABLE c.customers TO ROLE analyst WITH (select, insert) COLUMNS (id, name)")
time.sleep(2.2)
many = conn.cursor()
many.adbc_prepare(INSERT)
time.sleep(2.2)
many.executemany(INSERT, [(300, "a"), (301, "b"), (302, "c")])
check("past it: executemany writes each row once",
      server("SELECT count(*) AS n FROM memory.main.customers WHERE id BETWEEN 300 AND 399")[0]["n"], 3)
bare = connect(cookie=False)
lone = Prepared(bare, COUNT)
check("a client without a cookie", lone.run(), [(3,)])
rows_above(60)
time.sleep(2.2)
check("... is decided again past it", lone.run(), [(2,)])
lifetime(0)
for used in (writes.cursor, look, manual):
    used.close()  # its session is not killed under it below

# --- prepared by a client's first call, before it holds the cookie; and a ticket ---------------------
door = flight.FlightClient(uri)


def options(with_cookie):
    headers = [(b"authorization", b"Bearer " + TOKEN.encode())]
    if with_cookie:
        headers.append((b"cookie", b"acl_flight_session_id=spec238firstcall0000000000000000"))
    return flight.FlightCallOptions(headers=headers)


def fields_of(payload):
    out, at = {}, 0
    while at < len(payload):
        key, at = read_varint(payload, at)
        if key & 7 == 2:
            length, at = read_varint(payload, at)
            out[key >> 3] = payload[at:at + length]
            at += length
        else:
            _, at = read_varint(payload, at)
    return out


def fetch(ticket, o):
    return door.do_get(ticket, o).read_all().to_pydict().popitem()[1]


def first_call_handle(sql=COUNT, with_cookie=False):
    made = list(door.do_action(flight.Action("CreatePreparedStatement", command(
        "ActionCreatePreparedStatementRequest", text(1, sql))), options(with_cookie)))
    return fields_of(fields_of(made[0].body.to_pybytes())[2]).get(1, b"")


def execute(handle, o):
    info = door.get_flight_info(flight.FlightDescriptor.for_command(
        command("CommandPreparedStatementQuery", field(1, handle))), o)
    return fetch(info.endpoints[0].ticket, o)


handle = first_call_handle()
rows_above(40)
check("no cookie, no lifetime: as decided", execute(handle, options(False)), [2])
check("taken over by the client's session: decided then", said(lambda: execute(handle, options(True))), [3])
rows_above(0)
check("... and held by it", execute(handle, options(True)), [3])
kill_all()
check("... until it is killed", execute(handle, options(True)), [5])
info = door.get_flight_info(flight.FlightDescriptor.for_command(statement_query(COUNT)), options(True))
rows_above(40)
kill_all()
check("a killed session's ticket is decided again", fetch(info.endpoints[0].ticket, options(True)), [3])

# a write runs at GetFlightInfo (spec 111): the kill between it and its DoGet neither loses the answer nor writes twice
fetch(door.get_flight_info(flight.FlightDescriptor.for_command(statement_query(COUNT)), options(True)).endpoints[0].ticket,
      options(True))
written = first_call_handle("INSERT INTO customers (id, name) VALUES (800, 'once')", True)
info = door.get_flight_info(flight.FlightDescriptor.for_command(
    command("CommandPreparedStatementQuery", field(1, written))), options(True))
kill_all()
time.sleep(1.5)  # its connection was let go meanwhile
check("a write answered after its session was killed", fetch(info.endpoints[0].ticket, options(True)), [1])
check("... is written once", server("SELECT count(*) AS n FROM memory.main.customers WHERE id = 800")[0]["n"], 1)

for used in (count, above, insert, young, shaped, lone):
    used.cursor.close()
for used in (many, plain, conn, bare):
    used.close()
sys.exit(1 if failures else 0)
