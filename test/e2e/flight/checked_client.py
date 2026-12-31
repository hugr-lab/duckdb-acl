#!/usr/bin/env python3
"""Spec 266: a client's Arrow batches are checked before duckdb reads them. Run by checked.sh.

    python3 checked_client.py <uri> <dir>

Each refusal is told by its message, nothing of the load is stored, and the door goes on serving. The serving process's
stdin is <dir>/ctl.
"""
import json, os, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
# the protocol helpers of client.py (everything above its command line)
exec(open(os.path.join(HERE, "client.py")).read().split("uri, ask = sys.argv")[0])
import pyarrow as pa

uri, tmp = sys.argv[1:3]
only = os.environ.get("ACL_CHECKED_ONLY", "")  # one refusal of values_checked, by its name
control = open(os.path.join(tmp, "ctl"), "w")
client = flight.FlightClient(uri)
options = flight.FlightCallOptions(headers=[(b"authorization", b"Bearer " + TOKEN.encode())], timeout=40)
answers = 0
failed = []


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
    for _ in range(400):
        if os.path.exists(out):
            return [json.loads(line) for line in open(out + ".part")]
        time.sleep(0.05)
    sys.exit("the serving process did not answer: " + last)


def check(what, good, got=""):
    print(("  ok:   " if good else "  FAIL: ") + what + (f": {got}" if got != "" else ""))
    if not good:
        failed.append(what)


def said(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001 - the refusal is what is checked
        return "refused: " + str(ex).replace("\n", " ")[:230]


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


def put(name, inner, batches, schema=None):
    writer, reader = client.do_put(flight.FlightDescriptor.for_command(command(name, inner)),
                                   batches[0].schema if schema is None else schema, options)
    try:
        for batch in batches:
            writer.write_batch(batch)
        writer.done_writing()
        answer = reader.read()
    finally:
        writer.close()
    if answer is None:
        return None
    payload = answer.to_pybytes()
    return read_varint(payload, 1)[0] if payload else 0


loads = 0


def load(array):
    """A bulk load of one column into a table it makes; the rows stored, or the refusal."""
    global loads
    loads += 1
    inner = field(1, enum_field(1, 1) + enum_field(2, 1)) + text(2, f"t{loads}") + text(3, "stage")
    return said(lambda: put("CommandStatementIngest", inner, [written(array, "v")]))


def merge(batches):
    inner = field(1, enum_field(1, 2) + enum_field(2, 2)) + text(2, "orders") + field(1000, text(1, "acl.mode") + text(2, "merge"))
    return said(lambda: put("CommandStatementIngest", inner, batches))


def execute(sql, batches, schema=None):
    """`sql` prepared, its parameters bound, its rows read - or the refusal."""
    request = command("ActionCreatePreparedStatementRequest", text(1, sql))
    made = list(client.do_action(flight.Action("CreatePreparedStatement", request), options))[0].body.to_pybytes()
    handle = fields_of(fields_of(made)[2])[1]

    def run():
        put("CommandPreparedStatementQuery", field(1, handle), batches, schema)
        descriptor = flight.FlightDescriptor.for_command(command("CommandPreparedStatementQuery", field(1, handle)))
        info = client.get_flight_info(descriptor, options)
        return client.do_get(info.endpoints[0].ticket, options).read_all().to_pylist()

    return said(run)


def bound(array):
    return execute("SELECT ? AS v", [written(array, "0")])


unwritten = []


def raw(type_, length, *buffers, children=None):
    # pyarrow looks at the buffers as it makes an array and a batch, so they are written after (`written`)
    held = [None if b is None else bytearray(len(b)) for b in buffers]
    array = pa.Array.from_buffers(type_, length, [None if b is None else pa.py_buffer(b) for b in held], children=children)
    unwritten.extend((place, b) for place, b in zip(held, buffers) if b is not None)
    return array


def written(array, name):
    batch = pa.RecordBatch.from_arrays([array], names=[name])
    for place, b in unwritten:
        place[:] = b
    unwritten.clear()
    return batch


def ints(*values, width=4):
    return b"".join(v.to_bytes(width, "little", signed=True) for v in values)


def opaque(name, *values):
    storage = pa.array(values, pa.binary())
    return pa.ExtensionArray.from_storage(pa.opaque(pa.binary(), name, "DuckDB"), storage)


def silent_calls():
    """Spec 269: a call that waits for its client's first message waits 10 s; an upload without a token is not read."""
    class Says(flight.ClientAuthHandler):
        def __init__(self, after):
            super().__init__()
            self.after = after

        def authenticate(self, outgoing, incoming):
            time.sleep(self.after)
            outgoing.write(b"discover-auth")
            self.answer = incoming.read()

        def get_token(self):
            return b""

    def timed(fn):
        began = time.time()
        return said(fn), time.time() - began

    def handshake(after):
        says = Says(after)
        flight.FlightClient(uri).authenticate(says)
        return says.answer

    def exchange(call_options):
        writer, reader = client.do_exchange(flight.FlightDescriptor.for_command(b"x"), call_options)
        try:
            return reader.read_chunk()
        finally:
            writer.close()

    results = {}
    calls = {
        "in time": lambda: handshake(1),
        "late": lambda: handshake(13),
        "no token": lambda: exchange(flight.FlightCallOptions(timeout=40)),
    }
    threads = [threading.Thread(target=lambda name=name, fn=fn: results.__setitem__(name, timed(fn)))
               for name, fn in calls.items()]
    [t.start() for t in threads]
    [t.join() for t in threads]
    check("a Handshake that speaks after 1 s is answered", b"issuers" in (results["in time"][0] or b"")
          if isinstance(results["in time"][0], bytes) else False, str(results["in time"][0])[:80])
    check("one that is silent for 13 s is ended", str(results["late"][0]).startswith("refused"), results["late"][0])
    answer, took = results["no token"]
    check("an upload without a token is refused at once", "authentication failed" in str(answer) and took < 5,
          f"{took:.1f} s, {answer}")


def values_checked():
    # what the door itself sends goes back in: every type duckdb writes to Arrow
    good = {
        "text": pa.array(["привет", "", None, "x" * 100]),
        "scripts of three and four bytes": pa.array(["値の番号", "№ — 𝄞", None, "é"]),
        "text over what a NULL covers": pa.Array.from_buffers(
            pa.string(), 3, [pa.py_buffer(b"\x05"), pa.py_buffer(ints(0, 2, 4, 6)), pa.py_buffer("é".encode() + b"\xff\xd0" + "é".encode())]),
        "text views": pa.array(["a string longer than its view holds", None, "short"], pa.string_view()),
        "a dictionary": pa.array(["a", "b", "a", None]).dictionary_encode(),
        "run ends": pa.RunEndEncodedArray.from_arrays([3, 5], ["x", "y"]),
        "lists": pa.array([[1, 2], [], None, [3]]),
        "structs": pa.array([{"a": 1, "b": ["x"]}, None]),
        "a map": pa.array([[("k", 1)], []], pa.map_(pa.string(), pa.int64())),
        "BIT": opaque("bit", b"\x00\xff", None, b"\x03\xf1"),
        "BIGNUM": opaque("bignum", b"\x80\x00\x01\x05", None),
        "nothing but NULLs": pa.nulls(5),
        "midnight at the day's end": pa.array([86_400_000_000, 0, None], pa.int64()).view(pa.time64("us")),
        "...in a list": pa.ListArray.from_arrays([0, 1], pa.array([86_400_000_000], pa.int64()).view(pa.time64("us"))),
        "a date64 with a time": pa.array([1_000_000_123], pa.int64()).view(pa.date64()),
        "a time with its zone": pa.ExtensionArray.from_storage(
            pa.opaque(pa.binary(8), "time_tz", "DuckDB"), pa.array([bytes(8)], pa.binary(8))),
        # what Arrow's builders write under a NULL struct: a value, and an empty one
        "a NULL struct over an empty BIT": pa.StructArray.from_arrays(
            [opaque("bit", b"\x00\xff", b"")], names=["b"], mask=pa.array([False, True])),
    }
    for what, array in good.items() if not only else ():
        rows = load(array)
        check(f"{what} is loaded", rows == len(array), rows)
        array = pa.concat_arrays([array, array]).slice(len(array)) if array.type.id != pa.nulls(1).type.id else array
        rows = bound(array[:1])
        check(f"...and bound", isinstance(rows, list) and len(rows) == 1, rows)

    listed = pa.list_(pa.int64())
    bad = {
        "text that is not UTF-8": lambda: raw(pa.string(), 1, None, ints(0, 2), b"\xc3("),
        "text past its bytes": lambda: raw(pa.string(), 2, None, ints(0, 2, 1 << 30), b"ab"),
        "text whose offsets go back": lambda: raw(pa.string(), 2, None, ints(0, 2, -5), b"ab"),
        "text that leaves its bytes on the way": lambda: raw(pa.string(), 2, None, ints(0, 1 << 24, 2), b"ab"),
        "a character cut between two strings": lambda: raw(pa.string(), 2, None, ints(0, 1, 2), "é".encode()),
        "a view past its buffers": lambda: raw(pa.string_view(), 1, None, ints(1000) + b"abcd" + ints(7, 0), b"abcd"),
        "a dictionary's index past its values":
            lambda: pa.DictionaryArray.from_arrays(raw(pa.int32(), 2, None, ints(0, 1 << 20)), pa.array(["a"]), safe=False),
        "a list past its values": lambda: raw(listed, 1, None, ints(0, 1 << 24), children=[pa.array([1, 2], pa.int64())]),
        "a list whose text is not UTF-8":
            lambda: raw(pa.list_(pa.string()), 1, None, ints(0, 1), children=[raw(pa.string(), 1, None, ints(0, 2), b"\xc3(")]),
        "a decimal wider than its type": lambda: raw(pa.decimal128(4, 1), 1, None, ints(10 ** 30, width=16)),
        "a BIT of no bytes": lambda: opaque("bit", b""),
        "a BIT padded past its byte": lambda: opaque("bit", b"\x09\xff"),
        "a BIGNUM shorter than its header": lambda: opaque("bignum", b"\x80"),
        "a BIGNUM of another length than it says": lambda: opaque("bignum", b"\x80\xff\xff\x01"),
        "a time before midnight": lambda: pa.array([-1], pa.int64()).view(pa.time64("us")),
        "a time past the day": lambda: pa.array([86_401], pa.int32()).view(pa.time32("s")),
        "a time with a zone out of range": lambda: pa.ExtensionArray.from_storage(
            pa.opaque(pa.binary(8), "time_tz", "DuckDB"), pa.array([b"\xff\xff\xff" + bytes(5)], pa.binary(8))),
        "a list of such BITs": lambda: pa.ListArray.from_arrays([0, 1], opaque("bit", b"")),
    }
    for what, made in bad.items():
        if only and only != what:
            continue
        for how, run in (("loaded", load), ("bound", bound)):
            got = run(made())
            check(f"{what} is not {how}", isinstance(got, str) and "acl: the client's data" in got, got)
    if only:
        return
    # the first batch is good: the load is one
    schema = pa.schema([("v", pa.string())])
    batches = [pa.record_batch([pa.array(["good"])], schema=schema),
               written(raw(pa.string(), 1, None, ints(0, 2), b"\xc3("), "v")]
    inner = field(1, enum_field(1, 1) + enum_field(2, 1)) + text(2, "half") + text(3, "stage")
    got = said(lambda: put("CommandStatementIngest", inner, batches))
    left = server("SELECT count(*) AS n FROM duckdb_tables() WHERE table_name = 'half'")[0]["n"]
    check("a load with a bad second batch leaves nothing", left == 0 and "acl: the client's data" in str(got), got)


def rows_numbered():
    # a load by key keeps each key's last row, whatever the size of the batch it came in
    count = 700_000
    def batch(first):
        return pa.record_batch({"id": pa.array([(first + i) % 5 * 2 for i in range(count)], pa.int64()),
                                "tenant": pa.array(["acme"] * count),
                                "amount": pa.array(range(first, first + count), pa.int64())})
    got = merge([batch(0), batch(count)])
    rows = server("SELECT id, amount FROM orders WHERE tenant = 'acme' ORDER BY id")
    want = [{"id": id_, "amount": max(2 * count - 5 + k for k in range(5) if (2 * count - 5 + k) % 5 * 2 == id_)}
            for id_ in range(0, 10, 2)]
    check("a merge keeps each key's last row across batches of 700000", rows == want, f"{got} {rows}")


def memory_held():
    before = server("SET GLOBAL memory_limit = '400MB'",
                    "SELECT sum(memory_usage_bytes)::BIGINT AS n FROM duckdb_memory()")[0]["n"]
    wide = pa.record_batch([pa.nulls(60_000)] * 1_000, names=[str(i) for i in range(1_000)])
    got = execute("SELECT 1", [wide])
    check("60 million bound values do not fit 400 MB", isinstance(got, str) and "acl: the bound parameters" in got, got)
    big = pa.DictionaryArray.from_arrays(pa.array([0] * 60_000, pa.int32()), pa.array(["x" * 1_000_000]))
    got = bound(big)
    check("nor a megabyte bound 60000 times over", isinstance(got, str) and "acl: the bound parameters" in got, got)
    text_ = pa.array(["x" * 10_000_000])
    got = bound(text_)
    check("ten megabytes do", isinstance(got, list) and len(got[0]["v"]) == 10_000_000, str(got)[:60])
    # 200 million rows of nothing but NULLs are a message of some bytes: numbering them is the door's own memory
    count = 20_000_000
    nulls = pa.record_batch([pa.nulls(count)] * 2 + [pa.nulls(count)], names=["id", "tenant", "amount"])
    got = merge([nulls])
    print(f"        a merge of {count} NULL rows: {got}")
    after = server("SELECT sum(memory_usage_bytes)::BIGINT AS n FROM duckdb_memory()")[0]["n"]
    check("nothing stays counted", after - before < 60_000_000, f"{before} -> {after}")


def strangers():
    """Spec 280: with acl_max_unidentified_per_address = 2, a third call of the address before a sign-in is refused."""
    leave = threading.Event()

    class Waits(flight.ClientAuthHandler):
        def authenticate(self, outgoing, incoming):
            leave.wait(8)
            outgoing.write(b"discover-auth")
            incoming.read()

        def get_token(self):
            return b""

    def read():
        return said(lambda: list(client.list_flights(options=options)) and None)

    def until(what, good):
        end = time.time() + 7
        while True:
            answer = read()
            if good(str(answer)):
                return check(what, True)
            if time.time() > end:
                return check(what, False, answer)
            time.sleep(0.05)

    before = str(read())
    server("SET GLOBAL acl_max_unidentified_per_address = 2", "SELECT 1 AS a")
    held = [threading.Thread(target=lambda: said(lambda: flight.FlightClient(uri).authenticate(Waits())))
            for _ in range(2)]
    [t.start() for t in held]
    until("a third call beside two unknown ones is refused", lambda answer: "too many calls from this address" in answer)
    leave.set()
    [t.join() for t in held]
    until("and served once they are gone", lambda answer: answer == before)
    server("RESET GLOBAL acl_max_unidentified_per_address", "SELECT 1 AS a")


for part in (values_checked, rows_numbered, memory_held, silent_calls, strangers):
    if not only or part is values_checked:
        print(part.__name__)
        part()
got = execute("SELECT 42 AS v", [], pa.schema([]))
check("the door still serves", got == [{"v": 42}], got)
sys.exit(1 if failed else 0)
