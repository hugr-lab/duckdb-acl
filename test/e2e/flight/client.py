import sys
from pyarrow import flight

TOKEN = ("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYX"
         "VkIjoiYXBpOi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUtYWNtZSIsInJvbGVzIjpbImFuYWx5"
         "c3QiXSwidGlkIjoiYWNtZSJ9.UV5-WWUpQLp-Em8K2yLLkz-NEJgOyTAn9i9B1zpBWF3hNQVgorAVPVK48bxnrMiMm"
         "7NabgM3g945lDY31DFwxNeUKnVEe0QdRy1d1KbFh8td3Ak_mepOZ35CjPektGaOjVEpjUFxZUOj_uxYnse_y660xC0"
         "stlY8zxDrpSjNCOZRGv-vaxITv7ggOIDYAN07rmPntKe9oOYsb5g0ZkFcIEsKuHuXsL8z1crko6vIZzT9ido-xrph_"
         "WEejO5lKaPIxVe1QrB1-C5DUp8D8fnLWMJ3g426VNKWJwUyeSgh_nq1XzLyR8WcLchBQwaFAzkGivmLFmDdrDS7VUy"
         "49I8uLw")

def varint(n):
    out = b""
    while True:
        b_ = n & 0x7F
        n >>= 7
        out += bytes([b_ | (0x80 if n else 0)])
        if not n:
            return out

def field(number: int, payload: bytes) -> bytes:
    """One length-delimited protobuf field."""
    return varint((number << 3) | 2) + varint(len(payload)) + payload  # a varint tag: options is field 1000


def text(number: int, value: str) -> bytes:
    return field(number, value.encode())


def flag(number: int, value: bool) -> bytes:
    return bytes([(number << 3) | 0]) + varint(1 if value else 0)


def command(name: str, inner: bytes) -> bytes:
    """An Any-wrapped Flight SQL command, encoded by hand - pyarrow ships Flight but not Flight SQL.

    That is a feature of this test rather than a shortcut: nothing about the exchange is taken on
    trust from a library that shares our assumptions, and a field number we got wrong shows up as a
    filter that did not filter rather than as a silent agreement between two halves of ourselves.

    The numbers below are checked twice over: the assertions in run.sh fail if a filter does not
    filter, and they match `format/FlightSql.proto`, which arrow's vcpkg build leaves in
    `vcpkg/buildtrees/arrow/src/*/` if you want to read it.
    """
    url = f"type.googleapis.com/arrow.flight.protocol.sql.{name}".encode()
    return field(1, url) + field(2, inner)


def statement_query(sql: str, transaction_id: str = "") -> bytes:
    # field 1 = query, field 2 = transaction_id (spec 055) - a bogus id proves ValidateTxnLocked
    inner = text(1, sql) + (text(2, transaction_id) if transaction_id else b"")
    return command("CommandStatementQuery", inner)


def enum_field(number: int, value: int) -> bytes:
    return bytes([(number << 3) | 0]) + varint(value)


def do_ingest(client, options, spec: str) -> int:
    """Bulk ingestion via DoPut(CommandStatementIngest) - spec 049. `spec` is
    `<table>:<mode>:<cols>:<rows>` with rows `v,v,..;v,v,..`; ints stay ints, the rest are strings.
    Field numbers from FlightSql.proto: table_definition_options=1 (if_not_exist=1, if_exists=2),
    table=2, temporary=5. Modes: append (not_exist=FAIL, exists=APPEND), create (CREATE, FAIL),
    replace (FAIL, REPLACE), temp (create + temporary - the session staging table, spec 050)."""
    import pyarrow as pa
    table_name, mode, cols, rows = spec.split(":", 3)
    schema_name = ""
    if "." in table_name:  # `schema.table` travels as the proto's own schema field (3)
        schema_name, table_name = table_name.split(".", 1)
    # spec 173: merge / remove are append plus the backend option acl.mode (options = 1000, map<string, string>);
    # mergecreate asks a merge under mode create, badoption an option of ours the door does not know
    tdo = {"append": (2, 2), "create": (1, 1), "replace": (2, 3), "temp": (1, 1), "merge": (2, 2), "remove": (2, 2),
           "mergecreate": (1, 1), "badoption": (2, 2), "twomodes": (2, 2)}[mode]
    payload = field(1, enum_field(1, tdo[0]) + enum_field(2, tdo[1])) + text(2, table_name)
    if schema_name:
        payload += text(3, schema_name)
    if mode == "temp":
        payload += flag(5, True)
    backend = {"merge": [("acl.mode", "merge")], "remove": [("acl.mode", "remove")],
               "mergecreate": [("acl.mode", "merge")], "badoption": [("acl.colour", "blue")],
               "twomodes": [("acl.mode", "merge"), ("ACL.MODE", "remove")]}.get(mode, [])
    if mode == "twomodes":
        tdo = (2, 2)
    for key, value in backend:
        payload += field(1000, text(1, key) + text(2, value))
    names = cols.split(",")
    parsed = [[int(v) if v.lstrip("-").isdigit() else None if v == "NULL" else v for v in row.split(",")]
              for row in rows.split(";")]
    data = pa.table({name: [row[i] for row in parsed] for i, name in enumerate(names)})
    descriptor = flight.FlightDescriptor.for_command(command("CommandStatementIngest", payload))
    writer, reader = client.do_put(descriptor, data.schema, options)
    writer.write_table(data)
    writer.done_writing()
    buf = reader.read()
    writer.close()
    if buf is None:
        return -1
    payload = buf.to_pybytes()
    at = 0
    while at < len(payload):
        tag = payload[at]
        at += 1
        if tag >> 3 == 1 and tag & 7 == 0:
            value, at = read_varint(payload, at)
            return value
        value, at = read_varint(payload, at)  # skip an unexpected field
    return -1


def read_varint(payload: bytes, at: int):
    shift, out = 0, 0
    while True:
        byte = payload[at]
        out |= (byte & 0x7F) << shift
        at += 1
        if not byte & 0x80:
            return out, at
        shift += 7


def do_update(client, options, sql: str) -> int:
    """Text DML via DoPut(CommandStatementUpdate) - the wire JDBC's executeUpdate speaks (spec 048).
    The count comes back as a DoPutUpdateResult{record_count=1} in the writer's metadata."""
    import pyarrow as pa
    descriptor = flight.FlightDescriptor.for_command(command("CommandStatementUpdate", text(1, sql)))
    writer, reader = client.do_put(descriptor, pa.schema([]), options)
    writer.done_writing()
    buf = reader.read()
    writer.close()
    if buf is None:
        return -1
    payload = buf.to_pybytes()
    at = 0
    while at < len(payload):
        tag = payload[at]
        at += 1
        if tag >> 3 == 1 and tag & 7 == 0:
            value, at = read_varint(payload, at)
            return value
        value, at = read_varint(payload, at)  # skip an unexpected field
    return -1


def prepared_dataset_fields(client, options, sql: str) -> int:
    """spec 111: CreatePreparedStatement's answer, read by hand - how many fields the dataset schema
    it announces has (an update announces none, which JDBC takes as "execute through DoPut")."""
    import pyarrow as pa
    request = command("ActionCreatePreparedStatementRequest", text(1, sql))
    results = list(client.do_action(flight.Action("CreatePreparedStatement", request), options))
    any_bytes = results[0].body.to_pybytes()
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
    inner = fields_of(fields_of(any_bytes)[2])  # Any.value -> ActionCreatePreparedStatementResult
    handle = inner.get(1, b"")  # prepared_statement_handle = 1, dataset_schema = 2
    if handle:  # close it again: the probe leaves nothing behind
        close = command("ActionClosePreparedStatementRequest", field(1, handle))
        list(client.do_action(flight.Action("ClosePreparedStatement", close), options))
    schema = inner.get(2, b"")
    if os.environ.get("ACL_SHOW_DESCRIBED"):  # spec 143: what the announced dataset schema says of its columns
        return described(pa.ipc.read_schema(pa.py_buffer(schema))) if schema else []
    if os.environ.get("ACL_SHOW_PARAM_TYPE_NAMES"):  # spec 115: parameter_schema = 3
        params = inner.get(3, b"")
        return type_names(pa.ipc.read_schema(pa.py_buffer(params))) if params else []
    return len(pa.ipc.read_schema(pa.py_buffer(schema))) if schema else 0


def prepared_execute(client, options, sql: str, fetch: bool = True):
    """spec 117: a statement prepared (CreatePreparedStatement), executed (GetFlightInfo on
    CommandPreparedStatementQuery) and - unless `fetch` is false - fetched (DoGet), then closed: what
    JDBC's prepareStatement / execute does. `fetch=False` is a client that never reads the result."""
    request = command("ActionCreatePreparedStatementRequest", text(1, sql))
    results = list(client.do_action(flight.Action("CreatePreparedStatement", request), options))
    any_bytes = results[0].body.to_pybytes()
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
    handle = fields_of(fields_of(any_bytes)[2]).get(1, b"")
    try:
        descriptor = flight.FlightDescriptor.for_command(command("CommandPreparedStatementQuery", field(1, handle)))
        info = client.get_flight_info(descriptor, options)
        if not fetch:
            return {"endpoints": len(info.endpoints)}
        return client.do_get(info.endpoints[0].ticket, options).read_all().to_pydict()
    finally:
        close = command("ActionClosePreparedStatementRequest", field(1, handle))
        list(client.do_action(flight.Action("ClosePreparedStatement", close), options))


def type_names(schema):
    """spec 115: `name:TYPE_NAME[/precision/scale]` from each field's Flight SQL column metadata"""
    out = []
    for f in schema:
        md = f.metadata or {}
        text_ = f"{f.name}:{md.get(b'ARROW:FLIGHT:SQL:TYPE_NAME', b'-').decode()}"
        if b"ARROW:FLIGHT:SQL:PRECISION" in md:
            text_ += f"/{md[b'ARROW:FLIGHT:SQL:PRECISION'].decode()}/{md.get(b'ARROW:FLIGHT:SQL:SCALE', b'-').decode()}"
        out.append(text_)
    return out


def described(schema):
    """spec 143: what a schema says of where its columns come from - `name|catalog.schema.table|comment|tags` per
    field (`comment:` = duckdb:comment, `remarks:` = Flight SQL's REMARKS), then `<object>|comment|tags` - the
    schema's own metadata"""
    def tags(md):
        return ",".join(f"{k.decode()[len('duckdb:tag:'):]}={v.decode()}"
                        for k, v in sorted(md.items()) if k.startswith(b"duckdb:tag:"))

    def comment(md):
        if b"duckdb:comment" in md:
            return "comment:" + md[b"duckdb:comment"].decode()
        if b"ARROW:FLIGHT:SQL:REMARKS" in md:
            return "remarks:" + md[b"ARROW:FLIGHT:SQL:REMARKS"].decode()
        return ""
    out = []
    for f in schema:
        md = f.metadata or {}
        where = ".".join(md.get(k, b"").decode() for k in (b"ARROW:FLIGHT:SQL:CATALOG_NAME",
                                                           b"ARROW:FLIGHT:SQL:SCHEMA_NAME",
                                                           b"ARROW:FLIGHT:SQL:TABLE_NAME"))
        out.append(f"{f.name}|{where if where != '..' else ''}|{comment(md)}|{tags(md)}")
    md = schema.metadata or {}
    out.append(f"<object>|{comment(md)}|{tags(md)}")
    return out


def catalog_command(spec: str) -> bytes:
    """`@name` or `@name:arg` - the catalog RPCs, in the terms the protocol uses."""
    name, _, argument = spec[1:].partition(":")
    if name == "catalogs":
        return command("CommandGetCatalogs", b"")
    if name == "types":
        return command("CommandGetTableTypes", b"")
    if name == "schemas":
        # optional string catalog = 1; optional string db_schema_filter_pattern = 2
        return command("CommandGetDbSchemas", text(2, argument) if argument else b"")
    if name == "tables":
        # optional catalog = 1, db_schema pattern = 2, table pattern = 3, types = 4, include_schema = 5
        return command("CommandGetTables", (text(3, argument) if argument else b"") + flag(5, False))
    if name == "tables_schema":
        return command("CommandGetTables", (text(3, argument) if argument else b"") + flag(5, True))
    if name == "table_types_filter":
        return command("CommandGetTables", text(4, argument) + flag(5, False))
    # the key RPCs name a table: optional catalog = 1, optional db_schema = 2, string table = 3
    if name == "sqlinfo":
        return command("CommandGetSqlInfo", b"")
    if name in ("pk", "imported", "exported"):
        message = {"pk": "CommandGetPrimaryKeys", "imported": "CommandGetImportedKeys",
                   "exported": "CommandGetExportedKeys"}[name]
        # `schema/table` names the schema too (spec 116: a quoted one, `Raw Data/Order Items`)
        schema, _, table = argument.rpartition("/")
        return command(message, (text(2, schema) if schema else b"") + text(3, table))
    if name == "cross":
        pk_table, fk_table = argument.split(",")
        # pk_catalog = 1, pk_db_schema = 2, pk_table = 3, fk_catalog = 4, fk_db_schema = 5, fk_table = 6
        return command("CommandGetCrossReference", text(3, pk_table) + text(6, fk_table))
    if name == "sqlinfo":
        # repeated uint32 info = 1 (packed) - spec 115
        ids = b"".join(varint(int(i)) for i in argument.split(",")) if argument else b""
        return command("CommandGetSqlInfo", field(1, ids) if ids else b"")
    if name == "xdbc":
        # optional int32 data_type = 1 - spec 115
        return command("CommandGetXdbcTypeInfo", enum_field(1, int(argument)) if argument else b"")
    raise SystemExit(f"unknown catalog command: {spec}")


import os


class CookieJar(flight.ClientMiddleware):
    """Persist the door's cookies across processes (spec 050): each `ask` is a fresh process, and only a
    client that RETURNS the cookie keeps its connection-long session - which is what the reuse check
    exercises. A jar, as a driver's cookie middleware keeps one: every cookie by name, the newest value, a
    Max-Age=0 removing it (spec 135's session-state cookie rides beside the session cookie)."""
    def __init__(self, path):
        self.path = path
    def _read(self):
        try:
            pairs = [line.split("=", 1) for line in open(self.path).read().split("; ") if "=" in line]
            return {name.strip(): value.strip() for name, value in pairs}
        except OSError:
            return {}
    def sending_headers(self):
        jar = self._read()
        cookie = "; ".join(f"{name}={value}" for name, value in jar.items())
        return {"cookie": cookie} if cookie else {}
    def received_headers(self, headers):
        jar = self._read()
        for key, values in headers.items():
            if key.lower() == "set-cookie":
                for item in (values if isinstance(values, list) else [values]):
                    first, *attributes = [part.strip() for part in item.split(";")]
                    name, _, value = first.partition("=")
                    if any(a.lower() == "max-age=0" for a in attributes):
                        jar.pop(name, None)
                    else:
                        jar[name] = value
        open(self.path, "w").write("; ".join(f"{name}={value}" for name, value in jar.items()))
    def call_completed(self, exception):
        pass


class CookieJarFactory(flight.ClientMiddlewareFactory):
    def __init__(self, path):
        self.path = path
    def start_call(self, info):
        return CookieJar(self.path)


class SetCookieEcho(flight.ClientMiddleware):
    """spec 134: print every Set-Cookie the door answers with, so run.sh can read which cookies came."""
    def sending_headers(self):
        return {}
    def received_headers(self, headers):
        for key, values in headers.items():
            if key.lower() == "set-cookie":
                for item in (values if isinstance(values, list) else [values]):
                    print(f"set-cookie: {item}")
    def call_completed(self, exception):
        pass


class SetCookieEchoFactory(flight.ClientMiddlewareFactory):
    def start_call(self, info):
        return SetCookieEcho()


uri, ask = sys.argv[1], sys.argv[2]
token = sys.argv[3] if len(sys.argv) > 3 else TOKEN
_jar = os.environ.get("ACL_COOKIE_JAR")
# spec 053: a grpc+tls door is reached with the server's cert as the root (self-signed in the test);
# the client verifies the server, which is the point of TLS here
_kw = {}
_root = os.environ.get("ACL_TLS_ROOT")
if _root:
    with open(_root, "rb") as f:
        _kw["tls_root_certs"] = f.read()
if _jar:
    _kw["middleware"] = [CookieJarFactory(_jar)]
if os.environ.get("ACL_PRINT_SET_COOKIE"):
    _kw["middleware"] = _kw.get("middleware", []) + [SetCookieEchoFactory()]
client = flight.FlightClient(uri, **_kw)
# "-" means: send no credentials at all. The door must refuse that, and it is worth being able to ask.
headers = [] if token == "-" else [(b"authorization", f"Bearer {token}".encode())]
# spec 109: extra request headers, `name=value` pairs separated by `;` (the x-openlineage-* ones)
for _pair in filter(None, os.environ.get("ACL_EXTRA_HEADERS", "").split(";")):
    _name, _value = _pair.split("=", 1)
    headers.append((_name.encode(), _value.encode()))
options = flight.FlightCallOptions(headers=headers)
if ask.startswith("@update:"):
    print({"count": do_update(client, options, ask[len("@update:"):])})
    raise SystemExit(0)
if ask.startswith("@ingest:"):
    print({"count": do_ingest(client, options, ask[len("@ingest:"):])})
    raise SystemExit(0)
if ask.startswith("@prepared_fields:"):  # spec 111: the dataset schema CreatePreparedStatement announces
    print({"fields": prepared_dataset_fields(client, options, ask[len("@prepared_fields:"):])})
    raise SystemExit(0)
if ask.startswith("@handles:"):  # spec 134 addendum: the ids the door hands out - a ticket's and a prepared one's
    def proto_fields(payload):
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
    _sql = ask[len("@handles:"):]
    info = client.get_flight_info(flight.FlightDescriptor.for_command(statement_query(_sql)), options)
    ticket = info.endpoints[0].ticket
    # Ticket.ticket = Any{type_url = 1, value = 2}, value = TicketStatementQuery{statement_handle = 1}
    statement = proto_fields(proto_fields(ticket.ticket)[2]).get(1, b"").decode()
    client.do_get(ticket, options).read_all()
    request = command("ActionCreatePreparedStatementRequest", text(1, _sql))
    result = list(client.do_action(flight.Action("CreatePreparedStatement", request), options))[0].body.to_pybytes()
    prepared = proto_fields(proto_fields(result)[2]).get(1, b"")
    list(client.do_action(flight.Action("ClosePreparedStatement",
                                        command("ActionClosePreparedStatementRequest", field(1, prepared))), options))
    print({"statement": statement, "prepared": prepared.decode()})
    raise SystemExit(0)
def _pb_fields(payload):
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


def _statement_ticket(handle: bytes):
    return flight.Ticket(command("TicketStatementQuery", field(1, handle)))


def _refused(fetch):
    try:
        fetch()
        return "redeemed"
    except Exception as e:  # pyarrow raises a NOT_FOUND as ArrowKeyError, not a FlightError
        return "refused" if "unknown or already fetched ticket" in str(e) else str(e)


if ask.startswith("@tamper:"):  # spec 134 addendum: the label is a routing hint, the id is redeemed whole
    info = client.get_flight_info(flight.FlightDescriptor.for_command(statement_query(ask[len("@tamper:"):])), options)
    handle = _pb_fields(_pb_fields(info.endpoints[0].ticket.ticket)[2]).get(1, b"")
    label, _, random = handle.partition(b".")
    out = {"swapped": _refused(lambda: client.do_get(_statement_ticket(b"other-node." + random), options).read_all()),
           "stripped": _refused(lambda: client.do_get(_statement_ticket(random), options).read_all())}
    other = flight.FlightCallOptions(headers=[(b"authorization", f"Bearer {os.environ['ACL_OTHER_TOKEN']}".encode())])
    out["other"] = _refused(lambda: client.do_get(info.endpoints[0].ticket, other).read_all())
    out["own"] = client.do_get(info.endpoints[0].ticket, options).read_all().to_pydict()
    print(out)
    raise SystemExit(0)
if ask.startswith("@ticket_out:"):  # a statement's ticket handed out, not fetched (redeemed later, @redeem:)
    info = client.get_flight_info(flight.FlightDescriptor.for_command(statement_query(ask[len("@ticket_out:"):])), options)
    print({"ticket": info.endpoints[0].ticket.ticket.hex()})
    raise SystemExit(0)
if ask == "@close_session":  # the driver's end of its connection: the session the cookie names, if the token speaks for it
    print({"closed": len(list(client.do_action(flight.Action("CloseSession", b""), options)))})
    raise SystemExit(0)
if ask.startswith("@redeem:"):
    print(client.do_get(flight.Ticket(bytes.fromhex(ask[len("@redeem:"):])), options).read_all().to_pydict())
    raise SystemExit(0)
if ask.startswith("@prepare_out:"):  # a prepared statement's handle handed out (run later, @prepared_run:)
    _result = list(client.do_action(flight.Action("CreatePreparedStatement", command(
        "ActionCreatePreparedStatementRequest", text(1, ask[len("@prepare_out:"):]))), options))[0].body.to_pybytes()
    print({"prepared": _pb_fields(_pb_fields(_result)[2]).get(1, b"").hex()})
    raise SystemExit(0)
if ask.startswith("@prepared_run:"):  # execute a held prepared statement, fetch, close
    _handle = bytes.fromhex(ask[len("@prepared_run:"):])
    _desc = flight.FlightDescriptor.for_command(command("CommandPreparedStatementQuery", field(1, _handle)))
    _info = client.get_flight_info(_desc, options)
    _rows = client.do_get(_info.endpoints[0].ticket, options).read_all().to_pydict()
    list(client.do_action(flight.Action("ClosePreparedStatement",
                                        command("ActionClosePreparedStatementRequest", field(1, _handle))), options))
    print(_rows)
    raise SystemExit(0)
if ask.startswith("@prepared_doget:"):  # spec 153: prepare, DoGet the handle itself (no GetFlightInfo), close
    _result = list(client.do_action(flight.Action("CreatePreparedStatement", command(
        "ActionCreatePreparedStatementRequest", text(1, ask[len("@prepared_doget:"):]))), options))[0].body.to_pybytes()
    _handle = _pb_fields(_pb_fields(_result)[2]).get(1, b"")
    _ticket = flight.Ticket(command("CommandPreparedStatementQuery", field(1, _handle)))
    _rows = client.do_get(_ticket, options).read_all().to_pydict()
    list(client.do_action(flight.Action("ClosePreparedStatement",
                                        command("ActionClosePreparedStatementRequest", field(1, _handle))), options))
    print(_rows)
    raise SystemExit(0)
if ask.startswith("@prepared:"):  # spec 117: prepare, execute, fetch, close
    print(prepared_execute(client, options, ask[len("@prepared:"):]))
    raise SystemExit(0)
if ask.startswith("@prepared_nofetch:"):  # spec 117: prepared and executed, never fetched
    print(prepared_execute(client, options, ask[len("@prepared_nofetch:"):], fetch=False))
    raise SystemExit(0)
if ask.startswith("@nofetch:"):  # spec 111: a query whose result is never fetched - GetFlightInfo only
    info = client.get_flight_info(flight.FlightDescriptor.for_command(statement_query(ask[len("@nofetch:"):])), options)
    print({"endpoints": len(info.endpoints)})
    raise SystemExit(0)
if ask.startswith("@txnq:"):  # @txnq:<transaction_id>:<sql> - a statement carrying a transaction id
    _txn, _sql = ask[len("@txnq:"):].split(":", 1)
    descriptor = statement_query(_sql, _txn)
else:
    descriptor = catalog_command(ask) if ask.startswith("@") else statement_query(ask)
info = client.get_flight_info(flight.FlightDescriptor.for_command(descriptor), options)
reader = client.do_get(info.endpoints[0].ticket, options)
table = reader.read_all()
data = table.to_pydict()
# spec 099: what the stream itself carries, column by column - a dictionary or a plain string
if os.environ.get("ACL_SHOW_SCHEMA"):
    data["__schema"] = [f"{f.name}:{f.type}" for f in table.schema]
# spec 143: where each column comes from, as the stream's schema says it - and whether GetFlightInfo promised the same
if os.environ.get("ACL_SHOW_DESCRIBED") and "table_schema" not in data:
    data["__described"] = described(table.schema)
    data["__promised_same"] = described(info.schema) == data["__described"]
# spec 115: the type a tool shows - Flight SQL's ARROW:FLIGHT:SQL:TYPE_NAME on each field
if os.environ.get("ACL_SHOW_TYPE_NAMES"):
    data["__type_names"] = type_names(table.schema)
# `table_schema` is a serialized IPC schema, which is bytes nobody can read in a shell assertion.
# Unpack it into the column names and types it describes, which is the thing worth asserting on.
if "table_schema" in data:
    import pyarrow as pa
    unpacked = []
    for blob in data["table_schema"]:
        schema = pa.ipc.read_schema(pa.BufferReader(blob))
        if os.environ.get("ACL_SHOW_TYPE_NAMES"):
            unpacked.append(type_names(schema))
            continue
        if os.environ.get("ACL_SHOW_DESCRIBED"):
            unpacked.append(described(schema))
            continue
        unpacked.append([f"{f.name}:{f.type}" + ("" if f.nullable else " NOT NULL") for f in schema])
    data["table_schema"] = unpacked
# spec 115: GetSqlInfo as id -> value, so an assertion ties each value to its id
if ask.startswith("@sqlinfo"):
    data = {"info": {i: v for i, v in zip(data["info_name"], data["value"])}}
print(data)
