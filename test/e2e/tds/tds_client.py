"""SQL Server's clients at acl's TDS door (spec 250): tds_client.py <port> <file with a token> <file for a session id>.

Each check prints one line; the exit code tells whether all of them held. What the operator does meanwhile (a kill) is
run.sh's, which waits for the file."""

import os
import struct
import sys
import time

import mssql_python
import pymssql

PORT = int(sys.argv[1])
TOKEN = open(sys.argv[2], encoding="ascii").read().strip()
KILL_FILE = sys.argv[3]
ACCESS_TOKEN = 1256  # SQL_COPT_SS_ACCESS_TOKEN
MARS = 1224  # SQL_COPT_SS_MARS_ENABLED
failures = []


def check(name, got, want):
    held = want(got) if callable(want) else got == want
    print(f"{'ok  ' if held else 'FAIL'} {name}: {got!r}")
    if not held:
        failures.append(name)


def odbc(user="nat", password="native-pw", extra="", token=None, attributes=None):
    if token is not None:
        encoded = token.encode("utf-16-le")
        return mssql_python.connect(
            f"SERVER=127.0.0.1,{PORT};TrustServerCertificate=yes;{extra}",
            attrs_before={ACCESS_TOKEN: struct.pack("<I", len(encoded)) + encoded},
            autocommit=True,
        )
    return mssql_python.connect(
        f"SERVER=127.0.0.1,{PORT};UID={user};PWD={password};TrustServerCertificate=yes;{extra}",
        attrs_before=attributes,
        autocommit=True,
    )


def ask(connection, query, *values):
    """The rows, or the server's error as text"""
    try:
        cursor = connection.cursor()
        cursor.execute(query, *values)
        return [tuple(row) for row in cursor.fetchall()] if cursor.description else cursor.rowcount
    except (mssql_python.Error, pymssql.Error) as ex:
        return "error: " + str(ex)


def refused(*words):
    return lambda got: isinstance(got, str) and got.startswith("error") and all(word in got for word in words)


def signs_in(connect):
    try:
        connect().close()
        return True
    except (mssql_python.Error, pymssql.Error):
        return False


# --- who signs in ---------------------------------------------------------------------------------------------------
check("a native user", signs_in(lambda: odbc()), True)
check("a wrong password", signs_in(lambda: odbc(password="wrong")), False)
check("an unknown login", signs_in(lambda: odbc(user="nobody")), False)
check("a role this door is not stated for (spec 251)", signs_in(lambda: odbc(user="unstated")), False)
check("no password", signs_in(lambda: pymssql.connect(server="127.0.0.1", port=str(PORT), user="nat", password="")), False)
check("a token as a password", signs_in(lambda: odbc(password=TOKEN[:128])), False)
check("a token", signs_in(lambda: odbc(token=TOKEN)), True)
check("a token that is none", signs_in(lambda: odbc(token="another")), False)
check("a catalog the role holds", signs_in(lambda: odbc(extra="DATABASE=c;")), True)
check("a catalog it does not", signs_in(lambda: odbc(extra="DATABASE=hidden;")), False)
check("the node's own database", signs_in(lambda: odbc(extra="DATABASE=memory;")), False)

# --- what it sees ---------------------------------------------------------------------------------------------------
native, bearer = odbc(), odbc(token=TOKEN)
for name, connection, subject in (("native", native, "nat"), ("token", bearer, "u")):
    check(f"{name}: who", ask(connection, "SELECT SUSER_SNAME()"), [(subject,)])
    check(f"{name}: the tenant's rows", ask(connection, "SELECT count(*) FROM orders"), [(3,)])
    check(f"{name}: a mask", ask(connection, "SELECT TOP 1 ssn FROM people ORDER BY id"), [("***",)])
    check(f"{name}: a hidden column", ask(connection, "SELECT salary FROM people"), refused("column"))
    check(f"{name}: a table without a grant", ask(connection, "SELECT * FROM secret"), refused())
check("three-part names", ask(native, "SELECT count(*) FROM c.main.orders"), [(3,)])
check("bracketed names", ask(native, "SELECT count(*) FROM [c].[main].[orders]"), [(3,)])
check("the physical name", ask(native, "SELECT count(*) FROM memory.main.orders"), refused())
check("a schema that is not there", ask(native, "SELECT count(*) FROM c.dbo.orders"), refused())
check("a parameter", ask(native, "SELECT count(*) FROM orders WHERE id >= ?", 2), [(2,)])
check("T-SQL's functions", ask(native, "SELECT LEN(N'abc') + 1, ISNULL(NULL, N'x'), N'a' + N'b'"), [(4, "x", "ab")])
check("texts", ask(native, "SELECT CHARINDEX('b', 'abcb', 3), STUFF('abcd', 2, 2, 'x'), LEFT('abc', 2)"), [(4, "axd", "ab")])
check("an aggregate", ask(native, "SELECT SUM(id), AVG(id) FROM orders"), [(6, 2)])

# --- what it may not ------------------------------------------------------------------------------------------------
check("a write", ask(native, "INSERT INTO orders (id, tenant) VALUES (9, 'acme')"), refused())
check("a delete", ask(native, "DELETE FROM orders"), refused())
check("a file", ask(native, "SELECT * FROM read_text('/etc/hosts')"), refused())
check("the doors", ask(native, "SELECT * FROM tsql_doors()"), refused())
check("the connections", ask(native, "SELECT * FROM tsql_connections()"), refused())
check("acl's functions", ask(native, "SELECT acl_sessions()"), refused())
check("a prefix", ask(native, "ACL ROLE 'admin' SELECT 1"), refused())
# tsql's way out of T-SQL into DuckDB's own: the same principal's
check("DuckDB's SQL", ask(native, "QUACK SELECT count(*) FROM orders"), [(3,)])
check("DuckDB's SQL: refused", ask(native, "QUACK SELECT * FROM secret"), refused("no access"))
check("DuckDB's SQL: a file", ask(native, "QUACK FROM read_text('/etc/hosts')"), refused())
check("DuckDB's SQL: a prefix", ask(native, "QUACK ACL ROLE 'writer' SELECT 1"), refused())
check("DuckDB's SQL: the node", ask(native, "QUACK ACL NATIVE SELECT 1"), refused())
check("DuckDB's SQL: administration", ask(native, "QUACK ACL ADMIN CREATE ROLE x"), refused())
deep = "QUACK " + "WITH q AS (" * 1100 + "SELECT 1 AS a" + ") SELECT 1 AS a" * 1100
check("DuckDB's SQL: queries inside of one another", ask(native, deep), refused("depth"))
check("a call written as text", ask(native, "EXEC sp_executesql N'SELECT 1'"), refused("CALL is not permitted"))
check("a setting", ask(native, "SET memory_limit = '1GB'"), refused())
check("an option", ask(native, "SET XACT_ABORT ON"), lambda got: not isinstance(got, str))
check("options before a statement", ask(native, "SET NOCOUNT ON; SET ANSI_NULLS ON; SELECT count(*) FROM orders"), [(3,)])
check("options before a refused one", ask(native, "SET NOCOUNT ON; SELECT * FROM secret"), refused("no access"))
check("an option after a statement", ask(native, "SELECT 1; SET NOCOUNT ON"), refused("several statements"))
check("a variable", ask(native, "SET VARIABLE x = 1"), refused())
check("several statements", ask(native, "SELECT 1; SELECT * FROM secret"), refused("several statements"))
check("a table without the capability", ask(native, "CREATE TABLE #t (id int)"), refused())
check("it still answers", ask(native, "SELECT count(*) FROM orders"), [(3,)])

# --- the server's catalog views never show what the role does not hold ----------------------------------------------
names = ask(native, "SELECT table_name FROM information_schema.tables ORDER BY 1")
check("information_schema", names, lambda got: "secret" not in str(got) and "orders" in str(got))

# --- transactions of the driver ---------------------------------------------------------------------------------------
writer = odbc(user="writer", password="writer-pw")
writer.autocommit = False
check("a write in a transaction", ask(writer, "INSERT INTO orders (id, tenant) VALUES (100, 'acme')"), 1)
check("seen inside", ask(writer, "SELECT count(*) FROM orders"), [(4,)])
writer.rollback()
check("rolled back", ask(writer, "SELECT count(*) FROM orders"), [(3,)])
check("another tenant's row", ask(writer, "INSERT INTO orders (id, tenant) VALUES (101, 'globex')"), refused())
writer.rollback()
writer.autocommit = True
check("a temporary table", ask(writer, "CREATE TABLE #t (id int)"), lambda got: not isinstance(got, str))
check("written", ask(writer, "INSERT INTO #t VALUES (1), (2)"), 2)
check("read", ask(writer, "SELECT count(*) FROM #t"), [(2,)])
check("another client's", ask(native, "SELECT count(*) FROM #t"), refused())
# --- ATOMIC: several statements in one text, each decided before the first one runs (spec 276) ------------------------
def notes():
    return ask(writer, "SELECT id FROM work.main.notes ORDER BY id")


def whole(connection, query, *values):
    """As ask, to the end of every result: an error of a later statement comes after the first one's answer"""
    try:
        cursor = connection.cursor()
        cursor.execute(query, *values)
        while cursor.nextset():
            pass
        return "done"
    except mssql_python.Error as ex:
        return "error: " + str(ex)


add = "INSERT INTO work.main.notes (id, tenant) VALUES "
check("ATOMIC: all of it", whole(writer, f"ATOMIC {add}(1, 'acme'); {add}(2, 'acme')"), "done")
check("... is kept", notes(), [(1,), (2,)])
check("ATOMIC QUACK", whole(writer, f"ATOMIC QUACK {add}(3, 'acme'); DELETE FROM work.main.notes WHERE id < 3"),
      "done")
check("... is kept", notes(), [(3,)])
check("ATOMIC with a parameter", whole(writer, f"ATOMIC {add}(?, 'acme'); DELETE FROM work.main.notes WHERE id < ?", 4, 4),
      "done")
check("... is kept", notes(), [(4,)])
check("ATOMIC with an option", whole(writer, f"ATOMIC SET NOCOUNT ON; {add}(5, 'acme'); SET NOCOUNT OFF"),
      "done")
check("... is kept", notes(), [(4,), (5,)])
check("ATOMIC: many statements", whole(writer, "ATOMIC " + "; ".join(["SELECT 1"] * 1000)), "done")
check("a computed variable", ask(writer, "QUACK SET VARIABLE x = (SELECT 1)"), refused())
for name, text, words in (
    ("a refusal at its end", f"{add}(6, 'acme'); SELECT * FROM hidden.main.secret", "no access"),
    ("a refusal at its beginning", f"SELECT * FROM hidden.main.secret; {add}(6, 'acme')", "no access"),
    ("a refusal, QUACK", f"QUACK {add}(6, 'acme'); FROM memory.main.secret", "no access"),
    ("a capability", f"{add}(6, 'acme'); UPDATE work.main.notes SET id = 7", ""),
    ("another tenant's row", f"{add}(6, 'acme'); {add}(7, 'globex')", ""),
    ("an error as it runs", f"{add}(6, 'acme'); SELECT CAST(tenant AS int) FROM work.main.notes", ""),
    ("a function that is never called", f"{add}(6, 'acme'); SELECT * FROM tsql_doors()", ""),
    ("a prefix", f"QUACK {add}(6, 'acme'); ACL ROLE 'admin' SELECT 1", ""),
    ("administration", f"QUACK {add}(6, 'acme'); CREATE ROLE x", ""),
    ("a setting", f"QUACK {add}(6, 'acme'); SET memory_limit = '1GB'", ""),
    ("a variable that is computed", f"QUACK {add}(6, 'acme'); SET VARIABLE x = (SELECT 1)", ""),
    ("a transaction of its own", f"{add}(6, 'acme'); COMMIT; {add}(7, 'acme')", ""),
    ("management", "SELECT platform.create_role('x'); SELECT platform.create_role('y')", ""),
    ("more statements than it takes", "; ".join(["SELECT 1"] * 1001), "at most"),
    ("a table it makes", f"CREATE TABLE #n (id int); {add}(6, 'acme')", "ATOMIC"),
    ("another catalog", f"USE work; {add}(6, 'acme')", "ATOMIC"),
):
    check(f"ATOMIC: {name}", whole(writer, "ATOMIC " + text), refused(words))
    check("... nothing is kept", notes(), [(4,), (5,)])
check("not ATOMIC: a batch", ask(writer, f"{add}(6, 'acme'); {add}(7, 'acme')"), refused("several statements"))
check("not ATOMIC: its own BEGIN", ask(writer, f"BEGIN TRAN; {add}(6, 'acme'); COMMIT"), refused("several statements"))
check("... nothing is kept", notes(), [(4,), (5,)])
boss = odbc(user="boss", password="boss-pw")
check("management alone", ask(boss, "SELECT platform.create_role('made')"), lambda got: not isinstance(got, str))
check("ATOMIC: management", whole(boss, "ATOMIC SELECT platform.create_role('x'); SELECT platform.create_role('y')"),
      refused("management"))
check("ATOMIC: management beside a query", whole(boss, "ATOMIC SELECT 1; SELECT platform.create_role('x')"), refused())
check("... nothing is made", ask(boss, "SELECT count(*) FROM platform.roles WHERE role IN ('x', 'y')"), [(0,)])
boss.close()
writer.autocommit = False
check("ATOMIC in a transaction", whole(writer, f"ATOMIC {add}(8, 'acme'); {add}(9, 'acme')"), "done")
check("... is seen inside", notes(), [(4,), (5,), (8,), (9,)])
writer.rollback()
writer.autocommit = True
check("... is rolled back with it", notes(), [(4,), (5,)])

# a table a call makes ends with the call
def calls(connection, text):
    try:
        connection.cursor().callproc("sp_executesql", (text,))
        return "done"
    except pymssql.Error as ex:
        return "error: " + str(ex)


caller = pymssql.connect(server="127.0.0.1", port=str(PORT), user="writer", password="writer-pw", autocommit=True)
for attempt in ("first", "second"):
    check("a call's own temporary table, the " + attempt, calls(caller, "CREATE TABLE #s (id int)"), "done")
check("... is gone after it", ask(caller, "SELECT count(*) FROM #s"), refused())
caller.close()

# --- MARS: a result open beside another statement, one session of acl -------------------------------------------------
mars = odbc(user="writer", password="writer-pw", attributes={MARS: 1})
first = mars.cursor()
first.execute("SELECT i FROM numbers")
check("the first answer begins", len(first.fetchmany(10)), 10)
check("another statement beside it", ask(mars, "SELECT count(*) FROM orders"), [(3,)])
check("a refusal beside it", ask(mars, "SELECT * FROM secret"), refused())
# prepared once and executed again, on two of its sessions at once, while the first answer is open
by_id, by_tenant = mars.cursor(), mars.cursor()
for low, tenant, rows in ((0, "acme", (3, 3)), (2, "globex", (2, 0)), (4, "acme", (1, 3))):
    by_id.execute("SELECT id FROM orders WHERE id >= ?", low)
    by_tenant.execute("SELECT id FROM orders WHERE tenant = ?", tenant)
    check(f"prepared beside it: {low}, {tenant}", (len(by_id.fetchall()), len(by_tenant.fetchall())), rows)
check("prepared beside it: refused", ask(mars, "SELECT * FROM secret WHERE answer = ?", 42), refused())
by_id.execute("SELECT id FROM orders WHERE id >= ?", 0)
check("... the others stay prepared", len(by_id.fetchall()), 3)
check("the first one goes on", len(first.fetchall()), 299990)
mars.close()

# --- FreeTDS ----------------------------------------------------------------------------------------------------------
free = pymssql.connect(server="127.0.0.1", port=str(PORT), user="nat", password="native-pw", database="c")
check("FreeTDS", ask(free, "SELECT count(*) FROM orders"), [(3,)])
check("FreeTDS: refused", ask(free, "SELECT * FROM secret"), refused())
free.close()

# --- the operator ends a session ----------------------------------------------------------------------------------------
with open(KILL_FILE, "w", encoding="ascii") as file:
    file.write("u\n")
for _ in range(100):
    gone = ask(bearer, "SELECT 1")
    if isinstance(gone, str):
        break
    time.sleep(0.1)
check("a killed session", gone, refused())
check("the others stay", ask(native, "SELECT count(*) FROM orders"), [(3,)])

print(f"{len(failures)} failed" if failures else "all held")
sys.exit(1 if failures else 0)
