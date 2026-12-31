#!/usr/bin/env python3
"""Spec 223: a service's pool runs a statement as its user - `x-acl-act-as: <the user's token>` on each call.

    python3 act_as_client.py <uri> <pool> <a> <b> <cut> <none> <admin> <expired>

Each argument after the uri is a token: the pool's (role mcp), user a (analyst, tenant acme), user b (analyst, tenant
globex), a user with a role the pool may not act for beside analyst, one with only such a role, one whose role
administers, one expired. On ONE Flight session of the pool (its cookie kept in memory) prints one line per check:
`<name>: <rows>` or `<name>: refused: <the first words of the refusal>`.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
# the protocol helpers of client.py (everything above its command line)
exec(open(os.path.join(HERE, "client.py")).read().split("uri, ask = sys.argv")[0])
import pyarrow
from pyarrow import flight


class MemoryJar(flight.ClientMiddleware):
    cookie = ""

    def sending_headers(self):
        return {"cookie": MemoryJar.cookie} if MemoryJar.cookie else {}

    def received_headers(self, headers):
        for key, values in headers.items():
            if key.lower() == "set-cookie":
                for item in values if isinstance(values, list) else [values]:
                    if "acl_flight_session_id" in item:
                        MemoryJar.cookie = item.split(";")[0].strip()

    def call_completed(self, exception):
        pass


class MemoryJarFactory(flight.ClientMiddlewareFactory):
    def start_call(self, info):
        return MemoryJar()


def fields_of(payload):
    out, at = {}, 0
    while at < len(payload):
        key, at = read_varint(payload, at)
        number, wire = key >> 3, key & 7
        if wire == 2:
            length, at = read_varint(payload, at)
            out[number] = payload[at:at + length]
            at += length
        else:
            _, at = read_varint(payload, at)
    return out


uri, pool, a, b, cut, none, admin, expired = sys.argv[1:9]
# `lifecycle <short> <fresh>`: a pool session of its own for the records' lives - two users under a cap of one, then a
# user whose first token expires and whose next token opens the next record; `<renewing> <renewed>` more: the first token
# over but within the clock skew, a result started with the second is read past that skew
lifecycle = sys.argv[9:14] if len(sys.argv) > 9 and sys.argv[9] == "lifecycle" else None
client = flight.FlightClient(uri, middleware=[MemoryJarFactory()])


def opts(act=None, extra=()):
    headers = [(b"authorization", f"Bearer {pool}".encode())]
    if act is not None:
        headers.append((b"x-acl-act-as", act.encode()))
    headers.extend(extra)
    return flight.FlightCallOptions(headers=headers)


def rows(table):
    data = table.to_pydict()
    return data[next(iter(data))] if data else []


def run(sql, act=None, extra=(), on=None):
    on = on or client
    o = opts(act, extra)
    info = on.get_flight_info(flight.FlightDescriptor.for_command(statement_query(sql)), o)
    return rows(on.do_get(info.endpoints[0].ticket, o).read_all())


def check(name, fn):
    try:
        print(f"{name}: {fn()}")
    except Exception as ex:  # a refusal: its first words, for the script to match
        message = str(ex).replace("\n", " ")
        at = message.find("acl")
        print(f"{name}: refused: {message[at:at + 140] if at >= 0 else message[:140]}")


def prepare(sql, act):
    request = command("ActionCreatePreparedStatementRequest", text(1, sql))
    result = list(client.do_action(flight.Action("CreatePreparedStatement", request), opts(act)))
    return fields_of(fields_of(result[0].body.to_pybytes())[2]).get(1, b"")


def execute(handle, act):
    descriptor = flight.FlightDescriptor.for_command(command("CommandPreparedStatementQuery", field(1, handle)))
    o = opts(act)
    info = client.get_flight_info(descriptor, o)
    return rows(client.do_get(info.endpoints[0].ticket, o).read_all())


run("SELECT 1 AS warm")  # the pool session's cookie, from the second call on
check("warm", lambda: run("SELECT 1 AS warm"))
if lifecycle:
    import time
    short, fresh = lifecycle[1], lifecycle[2]
    if len(lifecycle) > 3:
        renewing, renewed = lifecycle[3], lifecycle[4]

        def read_past_the_skew():
            joined = ", ".join(f"c.orders t{i}" for i in range(24))  # millions of rows
            info = client.get_flight_info(flight.FlightDescriptor.for_command(statement_query(
                f"SELECT t0.id, t1.tenant FROM {joined}")), opts(renewed))
            reader, got = client.do_get(info.endpoints[0].ticket, opts(renewed)), 0
            for n in range(1000):
                got += reader.read_chunk().data.num_rows
                if n == 0:
                    time.sleep(6)
            return "read on" if got > 1000000 else f"only {got} rows"
        check("renewing", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", renewing))
        time.sleep(3)
        check("renewed", read_past_the_skew)
        sys.exit(0)
    check("cap_a", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", a))
    check("cap_b", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", b))
    check("cap_a_again", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", a))
    check("short", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", short))
    time.sleep(4)
    check("short_lapsed", lambda: run("SELECT 1 AS one", short))
    check("fresh", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", fresh))
    print("lifecycle_done: yes")
    sys.exit(0)
# the pool's own principal holds no data grant: a call that forgot the header reads nothing
check("pool_own", lambda: run("SELECT count(*) AS n FROM c.orders"))
# one connection, users alternating - each call is its user's
check("a_tenant", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", a))
check("b_tenant", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", b))
check("a_again", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", a))
check("a_listing", lambda: run("SELECT table_name FROM information_schema.tables WHERE table_name IN "
                               "('orders', 'customers') ORDER BY 1", a))
# the pool's connection is the pool's: its variables, temps, USE and settings never reach the user
check("a_getvariable", lambda: run("SELECT getvariable('e2e_region') AS r", a))
check("a_variables", lambda: run("SELECT name FROM duckdb_variables()", a))
check("a_prepared", lambda: run("SELECT statement FROM duckdb_prepared_statements()", a))
check("pool_temp", lambda: run("CREATE TEMP TABLE pool_tmp AS SELECT 7 AS x"))
check("pool_temp_own", lambda: run("SELECT x FROM pool_tmp"))
check("a_pool_temp", lambda: run("SELECT x FROM pool_tmp", a))
check("a_pool_temp_qualified", lambda: run("SELECT x FROM temp.main.pool_tmp", a))
check("a_create_temp", lambda: run("CREATE TEMP TABLE a_tmp AS SELECT 1 AS y", a))
check("a_temp_ingest", lambda: do_ingest(client, opts(a), "a_stage:temp:id:1;2"))
check("a_use", lambda: run("USE c", a))
check("a_set", lambda: run("SET TimeZone = 'UTC'", a))
check("a_trace", lambda: run("SET SESSION TRACE FOR 1 MINUTE", a))
# writes are the user's grants'
check("a_insert", lambda: run("INSERT INTO c.orders (id, tenant, amount, customer_id) VALUES (900, 'acme', 1, 0)", a))
check("a_sees_900", lambda: run("SELECT count(*) AS n FROM c.orders WHERE id = 900", a))
check("b_sees_900", lambda: run("SELECT count(*) AS n FROM c.orders WHERE id = 900", b))
check("a_delete", lambda: run("DELETE FROM c.orders WHERE id = 900", a))
# a prepared statement and a ticket are the user's on this pool
prepared = prepare("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", a)
check("prep_a", lambda: execute(prepared, a))
check("prep_b", lambda: execute(prepared, b))
check("prep_pool", lambda: execute(prepared, None))
# spec 226: a parameter with no type until it is bound - the row the client bound says what the result is, for a user
# as for the pool itself
for who, token in (("a", a), ("pool", None)):  # the user first: a text decided for the pool is known by itself
    def untyped(sql, value):
        handle = prepare(sql, token)
        descriptor = flight.FlightDescriptor.for_command(command("CommandPreparedStatementQuery", field(1, handle)))
        row = pyarrow.table({"1": [value]})
        writer, _ = client.do_put(descriptor, row.schema, opts(token))
        writer.write_table(row)
        writer.close()
        info = client.get_flight_info(descriptor, opts(token))
        got = client.do_get(info.endpoints[0].ticket, opts(token)).read_all()
        return f"{info.schema.names == got.schema.names and info.schema.types == got.schema.types} {rows(got)}"
    check(f"untyped_{who}", lambda: untyped("SELECT ? AS x", 5))
    check(f"untyped_where_{who}", lambda: untyped("SELECT 3 AS n WHERE ? IS NOT NULL", "v"))
o_a = opts(a)
info = client.get_flight_info(flight.FlightDescriptor.for_command(
    statement_query("SELECT DISTINCT tenant FROM c.orders ORDER BY 1")), o_a)
check("ticket_b", lambda: rows(client.do_get(info.endpoints[0].ticket, opts(b)).read_all()))
check("ticket_pool", lambda: rows(client.do_get(info.endpoints[0].ticket, opts()).read_all()))
check("ticket_a", lambda: rows(client.do_get(info.endpoints[0].ticket, o_a).read_all()))
# one transaction, one principal: the pool's transaction is the pool's
check("pool_begin", lambda: run("BEGIN"))
check("a_in_pool_txn", lambda: run("SELECT DISTINCT tenant FROM c.orders", a))
check("pool_rollback", lambda: run("ROLLBACK"))
check("begin_rpc", lambda: list(client.do_action(
    flight.Action("BeginTransaction", command("ActionBeginTransactionRequest", b"")), opts(a))))
# the user's roles cut to the pool's ACT FOR set; nothing left, or an administering role - refused
check("cut_reads", lambda: run("SELECT DISTINCT tenant FROM c.orders ORDER BY 1", cut))
check("none", lambda: run("SELECT 1 AS one", none))
check("admin_kept", lambda: run("SELECT 1 AS one", admin))
check("expired", lambda: run("SELECT 1 AS one", expired))
check("forged", lambda: run("SELECT 1 AS one", a[:-8] + ("AAAAAAAA" if a[-8:] != "AAAAAAAA" else "BBBBBBBB")))
# one mode per call, one user per call
check("with_view_as", lambda: run("SELECT 1 AS one", a, [(b"x-acl-view-as", b"analyst")]))
check("with_native", lambda: run("SELECT 1 AS one", a, [(b"x-acl-statement-mode", b"native")]))
check("two_users", lambda: run("SELECT 1 AS one", a, [(b"x-acl-act-as", b.encode())]))
# a call without the pool's cookie is a session of one call: no pool to act from
fresh = flight.FlightClient(uri)
check("per_call", lambda: run("SELECT 1 AS one", a, on=fresh))
if os.environ.get("ACL_NAMELESS"):  # spec 270: a token with no subject
    check("nameless", lambda: run("SELECT 1 AS one", os.environ["ACL_NAMELESS"]))
# after all of it the pool's own session is still the pool's
check("pool_after", lambda: run("SELECT x FROM pool_tmp"))

if not lifecycle:
    # a pool that gives a connection up ends its session: what it wrote in a transaction left open is gone with it
    own = flight.FlightCallOptions(headers=[(b"authorization", f"Bearer {a}".encode())])

    def mine(sql):
        found = client.get_flight_info(flight.FlightDescriptor.for_command(statement_query(sql)), own)
        return rows(client.do_get(found.endpoints[0].ticket, own).read_all())

    count = "SELECT count(*) FROM c.ledger WHERE id = 9901"
    MemoryJar.cookie = ""
    check("txn_warm", lambda: mine("SELECT 1 AS one"))  # the first call brings the session's cookie
    check("txn_open", lambda: mine("BEGIN"))
    check("txn_write", lambda: mine("INSERT INTO c.ledger (id, amount) VALUES (9901, 1)"))
    check("txn_own", lambda: mine(count))
    kept, MemoryJar.cookie = MemoryJar.cookie, ""
    check("txn_other", lambda: mine(count))
    MemoryJar.cookie = kept
    check("txn_close", lambda: len(list(client.do_action(flight.Action("CloseSession", b""), own))))
    MemoryJar.cookie = ""
    check("txn_after", lambda: mine(count))
