"""The checks of memory.sh: clients that hold, wait, cancel, and what the operator sees meanwhile"""

import re
import sys
import threading
import time

import mssql_python
import pymssql

PORT, FIFO, LOG = int(sys.argv[1]), sys.argv[2], sys.argv[3]
MARS = 1224  # SQL_COPT_SS_MARS_ENABLED
BIG = "SELECT i, i + 1 AS j FROM big"  # no text: this driver reads a long one as a LOB, whose errors are not its own
MID = "SELECT i, t FROM big WHERE i % 30 = 0"
failures = []
asked = 0


def check(name, got, want):
    held = want(got) if callable(want) else got == want
    print(f"{'ok  ' if held else 'FAIL'} {name}: {got!r}"[:400])
    if not held:
        failures.append(name)


def server(sql):
    """One value of the operator's"""
    global asked
    asked += 1
    with open(FIFO, "w", encoding="utf-8") as fifo:
        fifo.write(f"SELECT 'answer {asked}: ' || ({sql})::VARCHAR || ';';\n")
    for _ in range(200):
        with open(LOG, encoding="utf-8") as log:
            found = re.search(rf"answer {asked}: (.*?);", log.read())
        if found:
            return found.group(1)
        time.sleep(0.05)
    raise SystemExit("the server does not answer")


def tell(sql):
    with open(FIFO, "w", encoding="utf-8") as fifo:
        fifo.write(sql + ";\n")
    server("1")


def report(path):
    return server(f"acl_node_load()::JSON->'streams'->>'{path}'")


def free():
    return pymssql.connect(server="127.0.0.1", port=str(PORT), user="reader", password="reader-pw", autocommit=True)


def odbc(mars=False):
    return mssql_python.connect(
        # the driver pools by this text, not by the attributes: MARS needs one of its own
        f"SERVER=127.0.0.1,{PORT};UID=reader;PWD=reader-pw;TrustServerCertificate=yes;APP={'mars' if mars else 'one'};",
        attrs_before={MARS: 1} if mars else None,
        autocommit=True,
    )


def rows(connection, query):
    try:
        cursor = connection.cursor()
        cursor.execute(query)
        return len(cursor.fetchall())
    except (mssql_python.Error, pymssql.Error) as ex:
        return "error: " + str(ex)


def hold():
    connection = odbc()
    cursor = connection.cursor()
    cursor.execute(BIG)
    cursor.fetchmany(10)
    return connection, cursor


other = free()

# --- a read waits for what another was promised, and is told why; what reads no table waits for nothing -------------
holder = hold()
check("the open read counts", report("reading"), "1")
check("... for what it asked", report("promised_bytes"), "400000000")
check("a second read is refused as busy", rows(other, MID),
      lambda got: "no room for another stream" in str(got) and "40501" in str(got))
check("... and that is in the audit", server("SELECT count(*) FROM acl_audit_events() WHERE door = 'tds' AND "
                                             "detail = 'stream_refused' AND reason_code = 'at_capacity'"), "1")
check("a statement that reads no table", rows(other, "SELECT 1 AS one"), 1)
check("a computation", rows(other, "SELECT i % 7 AS k, count(*) AS n FROM big GROUP BY i % 7"), 7)
transaction = odbc()
transaction.autocommit = False
check("inside a transaction it waits too", rows(transaction, MID), lambda got: "no room for another" in str(got))
check("... and its transaction lives on", rows(transaction, "SELECT count(*) AS n FROM big"), 1)
transaction.commit()
transaction.close()
atomic = odbc()
cursor = atomic.cursor()
try:
    cursor.execute("ATOMIC SELECT 1 AS one; " + MID)
    cursor.nextset()  # the error of the second statement comes after the first one's answer
    got = len(cursor.fetchall())
except mssql_python.Error as ex:
    got = "error: " + str(ex)
check("inside an ATOMIC text too", got, lambda text: "no room for another" in str(text))
check("... whose connection goes on", rows(atomic, "SELECT 1 AS one"), 1)
atomic.close()

# --- the door in the load report ---------------------------------------------------------------------------------------
check("its connections", int(server("acl_node_load()::JSON->'tds'->'doors'->0->>'connections'")), lambda got: got >= 2)
check("its row in platform.node_doors", server("SELECT door || ' ' || (seated >= 2) || ' ' || coalesce(seats::VARCHAR, '-') "
                                               "FROM acl_platform_node_doors()"), "tds true -")
check("its sessions", int(server("acl_node_load()::JSON->'sessions'->'by_door'->>'tds'")), lambda got: got >= 2)
check("what it holds", int(server("SELECT value::BIGINT FROM acl_metrics() WHERE name = 'acl.tds.held_bytes'")),
      lambda got: got > 0)

# --- a wait ends with its client's cancel, long before the line's time -------------------------------------------------
tell("SET GLOBAL acl_stream_queue_timeout = 25")
waiter = odbc()
cursor = waiter.cursor()
answer = []


def wait():
    try:
        cursor.execute(MID)
        answer.append("rows")
    except mssql_python.Error as ex:
        answer.append("error: " + str(ex))


thread = threading.Thread(target=wait)
begun = time.monotonic()
thread.start()
for _ in range(100):
    if report("queued") == "1":
        break
    time.sleep(0.05)
check("a read waits", report("queued"), "1")
cursor.cancel()
thread.join()
check("its cancel ends the wait", (answer[0][:5], time.monotonic() - begun < 10), ("error", True))
check("... and its place in the line", report("queued"), "0")
check("the connection answers", rows(waiter, "SELECT 1 AS one"), 1)
waiter.close()

# --- a client that takes nothing gives way ------------------------------------------------------------------------------
tell("SET GLOBAL acl_flight_stream_idle = 2")
begun = time.monotonic()
check("a read runs once the forgotten one gave way", rows(other, MID), 100000)
check("... soon after its client was forgotten", time.monotonic() - begun < 8, True)
try:
    # this driver now and then ends with the rows it had and no error, of a lost connection to SQL Server too: the next
    # statement tells
    holder[1].fetchall()
    holder[1].execute("SELECT 1 AS one")
    got = "connected"
except mssql_python.Error as ex:
    got = "error: " + str(ex)
check("... whose client was disconnected", got, lambda text: str(text).startswith("error"))
try:
    holder[0].close()
except mssql_python.Error:
    pass  # it is

# --- nobody waits: a client that takes nothing keeps its answer --------------------------------------------------------
holder = hold()
time.sleep(4)
check("nobody waiting ends nothing", report("reading"), "1")
holder[0].close()
for _ in range(100):
    if report("reading") == "0":
        break
    time.sleep(0.05)
check("a client that left gives its place back", report("reading"), "0")

# --- MARS: beside another request of its session a read takes its place at once ----------------------------------------
tell("SET GLOBAL acl_flight_stream_idle = 0")
mars = odbc(mars=True)
first = mars.cursor()
first.execute(BIG)
first.fetchmany(10)
begun = time.monotonic()
second = mars.cursor()
second.execute(MID)
check("it has one thread, the other its four", (report("reading"), report("promised_bytes")), ("2", "500000000"))
got = len(second.fetchall())
check("beside its own session's read", (got, time.monotonic() - begun < 10), (100000, True))
check("... which goes on", len(first.fetchmany(10)), 10)
# spec 273: one statement of a user at a time goes beyond the node's room; the next one is told
second.execute(BIG)
second.fetchmany(10)
check("a second one beyond the room", rows(mars, MID), lambda got: "beyond the node's room" in str(got))
check("... and the two go on", (len(first.fetchmany(10)), len(second.fetchmany(10))), (10, 10))
second.close()
for _ in range(100):
    got = rows(mars, MID)
    if got == 100000:
        break
    time.sleep(0.05)
check("once it is closed the next one runs", got, 100000)
mars.close()

# spec 279: ... however many sessions the user has. Each has a read of one thread; one of them opens more beside its own
for _ in range(100):
    if report("reading") == "0":
        break
    time.sleep(0.05)


def share(percent):  # what a session's reads may take of the pool
    tell("SET GLOBAL acl_allow_anonymous_admin = true")
    tell(f"ACL ADMIN ALTER ROLE reader SET SESSION SCRIPT 'SET acl_read_max_percent = {percent}'")
    tell("SET GLOBAL acl_allow_anonymous_admin = false")  # the node seats nobody while it is on


share(30)  # room for both to begin
FEW = "SELECT i FROM range(10000000) t(i)"
sessions = [odbc(mars=True), odbc(mars=True)]
reads = [connection.cursor() for connection in sessions]
for cursor in reads:
    cursor.execute(FEW)
    cursor.fetchmany(10)
refused = ""
while not refused and len(reads) < 20:
    reads.append(sessions[0].cursor())
    try:
        reads[-1].execute(FEW)
        reads[-1].fetchmany(10)
    except mssql_python.Error as ex:
        refused = str(ex)
check("one session fills the room, and goes beyond it once", refused, lambda got: "beyond the node's room" in got)
check("the user's other session does not", rows(sessions[1], MID), lambda got: "beyond the node's room" in str(got))
for connection in sessions:
    connection.close()
share(10)

# --- the operators' limit that the node works out: 4 GB over 4 threads (spec 254) ---------------------------------------
for _ in range(100):
    if report("reading") == "0":
        break
    time.sleep(0.05)
sort = "SELECT i, i + 1 AS j FROM big ORDER BY j DESC"
for setting, promised in ("''", "0"), ("'auto'", "1000000000"):
    tell(f"SET GLOBAL acl_operator_memory_limit = {setting}")
    computing = odbc()
    cursor = computing.cursor()
    cursor.execute(sort)
    cursor.fetchmany(10)
    check(f"a sort of a new session, the node's limit {setting}", report("promised_bytes"), promised)
    computing.close()
other.close()

print(f"{len(failures)} failed" if failures else "all held")
sys.exit(1 if failures else 0)
