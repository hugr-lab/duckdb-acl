"""A real SQL Server reads acl's door by four-part names (spec 250). By hand, with a door of run.sh's policy:

    linked_server.py <host> <port> <user> <the door's address for that server>

The passwords are in ACL_TDS_MSSQL_PASSWORD (SQL Server's) and the fixture's own. Makes the linked servers acl_nat and
acl_writer and drops them."""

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
    return isinstance(got, str)


def drop():
    for name in ("acl_nat", "acl_writer"):
        run(f"IF EXISTS (SELECT 1 FROM sys.servers WHERE name = '{name}') EXEC sp_dropserver '{name}', 'droplogins'")


drop()
try:
    for name, login, password in (("acl_nat", "nat", "native-pw"), ("acl_writer", "writer", "writer-pw")):
        run(
            "EXEC sp_addlinkedserver @server = %s, @srvproduct = '', @provider = 'MSOLEDBSQL', @datasrc = %s, "
            "@provstr = 'Encrypt=Mandatory;TrustServerCertificate=yes'",
            name,
            door,
        )
        run("EXEC sp_addlinkedsrvlogin %s, 'false', NULL, %s, %s", name, login, password)
        run("EXEC sp_serveroption %s, 'rpc out', 'true'", name)
    check("the tenant's rows", ask("SELECT id, tenant FROM acl_nat.c.dbo.orders ORDER BY id"),
          [(0, "acme"), (2, "acme"), (4, "acme")])
    check("a filter", ask("SELECT id FROM acl_nat.c.dbo.orders WHERE id > 2"), [(4,)])
    check("an aggregate", ask("SELECT COUNT(*), SUM(id) FROM acl_nat.c.dbo.orders"), [(3, 6)])
    check("a mask", ask("SELECT ssn FROM acl_nat.c.dbo.people WHERE id = 1"), [("***",)])
    check("a hidden column", ask("SELECT salary FROM acl_nat.c.dbo.people"), refused)
    check("a table without a grant", ask("SELECT * FROM acl_nat.hidden.dbo.secret"), refused)
    check("the physical table", ask("SELECT * FROM acl_nat.memory.dbo.orders"), refused)
    check("a join", ask("SELECT COUNT(*) FROM acl_nat.c.dbo.orders o JOIN acl_nat.c.dbo.people p ON o.id = p.id"),
          [(2,)])
    check("many rows", ask("SELECT COUNT_BIG(*), MAX(i) FROM (SELECT TOP 200000 i FROM acl_nat.c.dbo.numbers) n"),
          lambda got: not refused(got) and got[0][0] == 200000)
    check("OPENQUERY", ask("SELECT * FROM OPENQUERY(acl_nat, 'SELECT count(*) AS n FROM orders')"), [(3,)])
    check("EXEC AT", ask("EXEC ('SELECT count(*) AS n FROM orders WHERE id >= ?', 2) AT acl_nat"), [(2,)])
    check("EXEC AT, refused", ask("EXEC ('SELECT * FROM secret') AT acl_nat"), refused)
    # a four-part INSERT opens a server cursor, which tsql does not have: writes go by EXEC AT
    write = "EXEC ('INSERT INTO orders (id, tenant) VALUES (?, ?)', {}, '{}') AT {}"
    check("a write without the right", ask(write.format(50, "acme", "acl_nat")), refused)
    check("a write", ask(write.format(50, "acme", "acl_writer")), [])
    check("written", ask("SELECT COUNT(*) FROM acl_nat.c.dbo.orders WHERE id = 50"), [(1,)])
    check("another tenant's", ask(write.format(51, "globex", "acl_writer")), refused)
    names = ask("EXEC sp_tables_ex acl_nat, @table_catalog = 'c'")
    check("the tables", sorted(row[2] for row in names) if not refused(names) else names,
          ["numbers", "orders", "people"])
    columns = ask("EXEC sp_columns_ex acl_nat, 'people', 'dbo', 'c'")
    check("the columns", [row[3] for row in columns] if not refused(columns) else columns, ["id", "ssn"])
    catalogs = ask("EXEC sp_catalogs acl_nat")
    check("the catalogs", [row[0] for row in catalogs] if not refused(catalogs) else catalogs,
          lambda got: "c" in got and "hidden" not in got and "memory" not in got and "store" not in got)
finally:
    drop()
print(f"linked server: {failures} failed" if failures else "linked server: all held")
sys.exit(1 if failures else 0)
