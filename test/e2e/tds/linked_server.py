"""A real SQL Server reads acl's door by four-part names (spec 250). By hand, with a door of run.sh's policy:

    linked_server.py <host> <port> <user> <the door's address for that server>

The passwords are in ACL_TDS_MSSQL_PASSWORD (SQL Server's) and the fixture's own. Makes the linked servers acl_nat and
acl_writer and acl_unstated, and drops them."""

import os
import sys

import pymssql

host, port, user, door = sys.argv[1:5]
connection = pymssql.connect(
    server=host, port=port, user=user, password=os.environ["ACL_TDS_MSSQL_PASSWORD"], autocommit=True, timeout=60
)
cursor = connection.cursor()
failures = 0


def run(sql, *parameters):
    cursor.execute(sql, parameters or None)
    return cursor.fetchall() if cursor.description else []


def ask(sql):
    try:
        return run(sql)
    except pymssql.Error as ex:
        return "error: " + str(ex)


def check(name, got, want):
    global failures
    held = want(got) if callable(want) else got == want
    print(f"{'ok  ' if held else 'FAIL'} {name}: {got!r}"[:400])
    failures += not held


def refused(got):
    # a login that failed would pass for every refusal
    return isinstance(got, str) and "Login failed" not in got


def refused_with(text):
    return lambda got: refused(got) and text in got


def drop():
    for name in ("acl_nat", "acl_writer", "acl_unstated"):
        run(f"IF EXISTS (SELECT 1 FROM sys.servers WHERE name = '{name}') EXEC sp_dropserver '{name}', 'droplogins'")


drop()
try:
    for name, login, password in (
        ("acl_nat", "nat", "native-pw"),
        ("acl_writer", "writer", "writer-pw"),
        ("acl_unstated", "unstated", "native-pw"),
    ):
        run(
            "EXEC sp_addlinkedserver @server = %s, @srvproduct = '', @provider = 'MSOLEDBSQL', @datasrc = %s, "
            "@provstr = 'Encrypt=yes;TrustServerCertificate=yes;User ID=none'",
            name,
            door,
        )
        run("EXEC sp_addlinkedsrvlogin %s, 'false', NULL, %s, %s", name, login, password)
        run("EXEC sp_serveroption %s, 'rpc out', 'true'", name)
    check("the tenant's rows", ask("SELECT id, tenant FROM acl_nat.c.main.orders ORDER BY id"),
          [(0, "acme"), (2, "acme"), (4, "acme")])
    check("a schema that is not there", ask("SELECT id FROM acl_nat.c.dbo.orders"), refused)
    check("a filter", ask("SELECT id FROM acl_nat.c.main.orders WHERE id > 2"), [(4,)])
    check("an aggregate", ask("SELECT COUNT(*), SUM(id) FROM acl_nat.c.main.orders"), [(3, 6)])
    check("a mask", ask("SELECT ssn FROM acl_nat.c.main.people WHERE id = 1"), [("***",)])
    check("a hidden column", ask("SELECT salary FROM acl_nat.c.main.people"), refused)
    check("a table without a grant", ask("SELECT * FROM acl_nat.hidden.main.secret"), refused)
    check("the physical table", ask("SELECT * FROM acl_nat.memory.main.orders"), refused)
    check("a join", ask("SELECT COUNT(*) FROM acl_nat.c.main.orders o JOIN acl_nat.c.main.people p ON o.id = p.id"),
          [(2,)])
    check("many rows", ask("SELECT COUNT_BIG(*), MAX(i) FROM (SELECT TOP 200000 i FROM acl_nat.c.main.numbers) n"),
          lambda got: not refused(got) and got[0][0] == 200000)
    check("OPENQUERY", ask("SELECT * FROM OPENQUERY(acl_nat, 'SELECT count(*) AS n FROM orders')"), [(3,)])
    check("EXEC AT", ask("EXEC ('SELECT count(*) AS n FROM orders WHERE id >= ?', 2) AT acl_nat"), [(2,)])
    check("EXEC AT, refused", ask("EXEC ('SELECT * FROM secret') AT acl_nat"), refused)
    # a four-part INSERT opens a server cursor, which tsql does not have: writes go by EXEC AT
    write = "EXEC ('INSERT INTO orders (id, tenant) VALUES (?, ?)', {}, '{}') AT {}"
    check("a write without the right", ask(write.format(50, "acme", "acl_nat")), refused)
    check("a write", ask(write.format(50, "acme", "acl_writer")), [])
    check("written", ask("SELECT COUNT(*) FROM acl_nat.c.main.orders WHERE id = 50"), [(1,)])
    check("another tenant's", ask(write.format(51, "globex", "acl_writer")), refused)
    # several statements in one text, all of them or none (spec 276)
    atomic = "EXEC ('ATOMIC {}', {}) AT acl_writer"
    insert = "INSERT INTO work.main.notes (id, tenant) VALUES (?, ''acme'')"
    notes = "SELECT COUNT(*) FROM acl_writer.work.main.notes WHERE id >= 60"
    check("ATOMIC", ask(atomic.format(f"{insert}; {insert}", "60, 61")), [])
    check("... is kept", ask(notes), [(2,)])
    check("ATOMIC QUACK", ask(atomic.format(f"QUACK {insert}; DELETE FROM work.main.notes WHERE id = ?", "62, 60")), [])
    check("... is kept", ask(notes), [(2,)])
    check("ATOMIC, a refusal", ask(atomic.format(f"{insert}; SELECT * FROM hidden.main.secret", "63")), refused)
    check("ATOMIC, another tenant's", ask(atomic.format(
        f"{insert}; INSERT INTO work.main.notes (id, tenant) VALUES (?, ''globex'')", "63, 64")), refused)
    check("... nothing is kept", ask(notes), [(2,)])
    names = ask("EXEC sp_tables_ex acl_nat, @table_catalog = 'c'")
    check("the tables", sorted(row[2] for row in names) if not refused(names) else names,
          ["numbers", "orders", "people"])
    check("their schema", sorted({row[1] for row in names}) if not refused(names) else names, ["main"])
    columns = ask("EXEC sp_columns_ex acl_nat, 'people', 'main', 'c'")
    check("the columns", [row[3] for row in columns] if not refused(columns) else columns, ["id", "ssn"])
    catalogs = ask("EXEC sp_catalogs acl_nat")
    check("the catalogs", [row[0] for row in catalogs] if not refused(catalogs) else catalogs,
          lambda got: "c" in got and "hidden" not in got and "memory" not in got and "store" not in got)
    check("another tenant's rows, asked for", ask("SELECT id FROM acl_nat.c.main.orders WHERE tenant = 'globex'"), [])
    # the texts that go to the door as they are, DuckDB's own SQL among them
    for name, text, reason in (
        ("a table without a grant", "SELECT * FROM hidden.main.secret", "no access to object"),
        ("a physical table", "SELECT * FROM memory.main.secret", "no access to object"),
        ("a physical table, QUACK", "QUACK SELECT * FROM memory.main.secret", "no access to object"),
        ("the policy store, QUACK", "QUACK SELECT * FROM store.acl.roles", "no access to object"),
        ("a file, QUACK", "QUACK SELECT * FROM read_csv(''test/none.csv'')", "is not allowed"),
        ("a prefix of its own, QUACK", "QUACK ACL ADMIN SHOW ROLES", "syntax error"),
        ("another catalog", "USE hidden", "is no catalog of the principal"),
        ("a delete", "DELETE FROM orders", "delete on"),
        ("a table made", "CREATE TABLE made (i int)", "no schema of the catalog allows creating"),
    ):
        check(f"EXEC AT, {name}", ask(f"EXEC ('{text}') AT acl_nat"), refused_with(reason))
    check("a listing, QUACK", ask("EXEC ('QUACK SELECT DISTINCT table_catalog FROM information_schema.tables') AT acl_nat"),
          [("c",)])
    check("a role without the door", ask("SELECT * FROM acl_unstated.c.main.orders"),
          lambda got: isinstance(got, str) and "Login failed" in got)
finally:
    drop()
print(f"linked server: {failures} failed" if failures else "linked server: all held")
sys.exit(1 if failures else 0)
