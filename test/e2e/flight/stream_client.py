"""The streaming client of spec 070's e2e (test/e2e/flight/stream.sh): a third-party pyarrow Flight
client that pulls a result the way a driver does, and stops the way a client stops.

  stream_client.py <uri> first <sql>       time to the first batch, then cancel the read
  stream_client.py <uri> consume <sql>     read it all, chunk by chunk; prints the row count (and the
                                           error that ended it, with the rows received before)
  stream_client.py <uri> supersede <sql>   read one batch, keep the stream open, run `SELECT 1` on the
                                           same session (a cookie), print how long that waited
  stream_client.py <uri> empty <sql>       spec 256: a read of no rows, 3000 times from 8 sessions: its columns, no rows and
                                           no error each time
  stream_client.py <uri> extensions <table> spec 256: the Arrow extension of each column, as GetTables promises it, as
                                           the statement does and as the stream carries it
  stream_client.py <uri> transaction <sql> spec 253: <sql> inside a transaction, then its next statement and COMMIT
  stream_client.py <uri> killed <sql>      read one batch, pause (stream.sh kills the session), then
                                           drain to the error that ends the stream
  stream_client.py <uri> tables <seconds>  spec 241: GetTables with schemas, cancelled after that long (0: whole)
  stream_client.py <uri> compute <sql>     spec 226: a statement whose first batch takes minutes: cancel it after
                                           half a second (ACL_STREAM_PAUSE: leave it running, for stream.sh to
                                           kill its session), then the session's next statement
  stream_client.py <uri> ingest <table>    stream batches into <table> forever - stream.sh kills it
  stream_client.py <uri> stall <table>     spec 174: one batch into <table>, then silence; the session's next
                                           statement runs beside it (ACL_STALL_PROBE=0: only say "stalled")
  stream_client.py <uri> bulk <table>      spec 188: ONE batch of $ACL_BULK_ROWS rows into <table>, the load
                                           finished; prints the rows the door reports

Every mode prints one dict on the last line; a refusal prints {"error": "..."}.
"""
import os
import signal
import sys
import threading
import time

import pyarrow as pa
import pyarrow.flight as flight

# a client that hangs (a stream the server never ends, a cap not in force and 200M rows to read) must
# fail the run, not hold it: one deadline for the whole process, whatever the mode
signal.alarm(int(os.environ.get("ACL_STREAM_DEADLINE", "120")))

TOKEN = ("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJ0ZXN0L2lkcC9zIiwiYX"
         "VkIjoiYXBpOi8vYWNsLXRlc3QiLCJleHAiOjQxMDI0NDQ4MDAsInN1YiI6InUiLCJyb2xlcyI6WyJhbmFseXN0Il0s"
         "InRpZCI6ImFjbWUifQ.C2rTehH2D3jptrk0TWAepMNA5XjhgHBCEYVr1NzJm7xa7ygxGtgCV9NpejZV3FFT2ex7QaC"
         "5xaoFHy59n5VbOw8I9t5_5qUvGkbDuSvyEYCLBlzdSczLOn7Su7k9rSIsMVvmbamtp_IhgyF1_ct0e1hm03Q2Vrm50"
         "9omfcDvs9W8AyV9aPHUWui8bC-7hzw__gyiiZsRH8PEqZr3JqSPL5FdHp54d7YdGkgMZAR-TkB68NhjvcEmIaNG4Dr"
         "2ncL78Brj21nwtTIo3HbeNmhKzUbEp0uwH_-XkV2kxkKQXc2Tysjble9-G50jiFYfciBfmh6rGkct3o-XcVwdC3YV1"
         "A")


def varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def field(number, payload):
    return varint((number << 3) | 2) + varint(len(payload)) + payload


def text(number, value):
    return field(number, value.encode())


def command(name, inner):
    any_msg = text(1, "type.googleapis.com/arrow.flight.protocol.sql." + name) + field(2, inner)
    return any_msg


def statement_query(sql):
    return command("CommandStatementQuery", text(1, sql))


class CookieJar(flight.ClientMiddleware):
    """One session across the calls of this process (spec 050): the door's cookie, returned."""
    def __init__(self, jar):
        self.jar = jar
    def sending_headers(self):
        return {"cookie": self.jar["cookie"]} if self.jar.get("cookie") else {}
    def received_headers(self, headers):
        for key, values in headers.items():
            if key.lower() == "set-cookie":
                for item in (values if isinstance(values, list) else [values]):
                    if "acl_flight_session_id" in item:
                        self.jar["cookie"] = item.split(";")[0].strip()
    def call_completed(self, exception):
        pass


class CookieJarFactory(flight.ClientMiddlewareFactory):
    def __init__(self, jar):
        self.jar = jar
    def start_call(self, info):
        return CookieJar(self.jar)


def main():
    uri, mode, arg = sys.argv[1], sys.argv[2], sys.argv[3]
    token = os.environ.get("ACL_STREAM_TOKEN", TOKEN)
    jar = {}
    client = flight.FlightClient(uri, middleware=[CookieJarFactory(jar)])
    options = flight.FlightCallOptions(headers=[(b"authorization", f"Bearer {token}".encode())])

    def open_stream(sql):
        info = client.get_flight_info(flight.FlightDescriptor.for_command(statement_query(sql)), options)
        return client.do_get(info.endpoints[0].ticket, options)

    try:
        if mode == "first":
            started = time.monotonic()
            reader = open_stream(arg)
            chunk = reader.read_chunk()
            first_ms = int((time.monotonic() - started) * 1000)
            rows = chunk.data.num_rows
            # the client stops here: a driver's LIMIT, a closed cursor, a user who saw enough
            reader.cancel()
            print({"first_ms": first_ms, "rows": rows})
        elif mode == "consume":
            # chunk by chunk, so what arrived before a mid-stream refusal (the cap) is counted too
            reader = open_stream(arg)
            rows = 0
            try:
                while True:
                    rows += reader.read_chunk().data.num_rows
            except StopIteration:
                print({"rows": rows})
            except Exception as ex:  # noqa: BLE001 - the assertion is about the text
                print({"rows": rows, "error": str(ex)})
        elif mode == "batches":
            # spec 256: how the rows were cut - the first column numbers them
            sizes, bytes_, rows = [], [], 0
            ordered = True
            for chunk in open_stream(arg):
                numbers = chunk.data.column(0)
                ordered = ordered and numbers[0].as_py() == rows and numbers[-1].as_py() == rows + len(numbers) - 1
                rows += len(numbers)
                sizes.append(len(numbers))
                bytes_.append(chunk.data.nbytes)
            print({"rows": rows, "batches": len(sizes), "ordered": ordered, "largest": max(bytes_)})
        elif mode == "empty":
            # it ends before the door opens its stream, or after: which one is a race, so many of them
            answers, reads = set(), iter(range(3000))

            def read_empties():
                try:
                    own = flight.FlightClient(uri, middleware=[CookieJarFactory({})])
                    for _ in reads:
                        info = own.get_flight_info(flight.FlightDescriptor.for_command(statement_query(arg)), options)
                        table = own.do_get(info.endpoints[0].ticket, options).read_all()
                        answers.add((tuple(table.schema.names), table.num_rows))
                except Exception as ex:  # noqa: BLE001 - the assertion is about the text
                    answers.add(str(ex)[:300])

            threads = [threading.Thread(target=read_empties) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            print({"answers": sorted(answers, key=str), "left": len(list(reads))})
        elif mode == "extensions":
            def named(schema):
                answer = {}
                for column in schema:
                    meta = column.metadata or {}
                    name = meta.get(b"ARROW:extension:name", b"").decode() or getattr(column.type, "extension_name", "")
                    answer[column.name] = name + ("+crs" if b'"crs"' in meta.get(b"ARROW:extension:metadata", b"") else "")
                return answer
            # optional table pattern = 3, include_schema = 5
            tables = client.get_flight_info(flight.FlightDescriptor.for_command(
                command("CommandGetTables", text(3, arg) + b"\x28\x01")), options)
            listed = client.do_get(tables.endpoints[0].ticket, options).read_all().column("table_schema")[0].as_py()
            info = client.get_flight_info(flight.FlightDescriptor.for_command(statement_query(f"SELECT * FROM {arg}")),
                                          options)
            table = client.do_get(info.endpoints[0].ticket, options).read_all()
            table.validate(full=True)
            stream = named(table.schema)
            print({"same": named(info.schema) == stream and named(pa.ipc.read_schema(pa.py_buffer(listed))) == stream,
                   "rows": table.num_rows, "wkb": len(table.column("g")[0].as_py()), "columns": stream})
        elif mode == "transaction":
            open_stream("SELECT 1 AS warm").read_all()
            answer = {}
            for step, sql in (("begin", "BEGIN"), ("read", arg), ("next", "SELECT 1 AS ok"), ("commit", "COMMIT")):
                try:
                    answer[step] = open_stream(sql).read_all().num_rows
                except Exception as ex:  # noqa: BLE001 - the assertion is about the text
                    answer[step] = str(ex)[:200]
            print(answer)
        elif mode == "killed":
            # read one batch, then pause while stream.sh kills the session from the server side; the
            # next pull must say the session ended, not hand over another batch
            open_stream("SELECT 1 AS warm").read_all()
            reader = open_stream(arg)
            held = reader.read_chunk().data.num_rows
            sys.stdout.write("held\n")
            sys.stdout.flush()
            time.sleep(float(os.environ.get("ACL_STREAM_PAUSE", "3")))
            # gRPC had already sent batches ahead of the one read - as many as its flow-control window
            # held while we paused, which on a fast runner is a lot - so drain until the end arrives
            # or a deadline passes, never for a fixed number of batches: a budget in batches makes the
            # assertion depend on how much the transport happened to buffer, and that is a coin toss.
            more = 0
            deadline = time.monotonic() + float(os.environ.get("ACL_STREAM_DRAIN", "30"))
            try:
                while time.monotonic() < deadline:
                    more += reader.read_chunk().data.num_rows
                print({"held": held, "more": more, "error": "the stream did not end"})
            except Exception as ex:  # noqa: BLE001
                print({"held": held, "more": more, "error": str(ex)})
        elif mode == "reading":
            # read without a pause until the stream ends or fails: the server serializes a batch after
            # another while its process exits (stream.sh's exit scenario)
            reader = open_stream(arg)
            rows = reader.read_chunk().data.num_rows
            sys.stdout.write("reading\n")
            sys.stdout.flush()
            try:
                while True:
                    rows += reader.read_chunk().data.num_rows
            except StopIteration:
                print({"rows": rows})
            except Exception as ex:  # noqa: BLE001
                print({"rows": rows, "error": str(ex)})
        elif mode == "supersede":
            # a session is a connection from the SECOND call on (spec 050: the cookie arrives with the
            # first answer): warm up, so the stream and the probe below share one connection
            open_stream("SELECT 1 AS warm").read_all()
            reader = open_stream(arg)
            chunk = reader.read_chunk()
            held = chunk.data.num_rows
            # with ACL_STREAM_PAUSE set, say so and hold before the next statement: stream.sh acts on
            # the live session in between (spec 074: the operator's profile switch)
            if os.environ.get("ACL_STREAM_PAUSE"):
                sys.stdout.write("held\n")
                sys.stdout.flush()
                time.sleep(float(os.environ["ACL_STREAM_PAUSE"]))
            # the stream stays open and unpulled; the session's next statement must still run
            started = time.monotonic()
            probe = open_stream("SELECT 1 AS ok").read_all().to_pydict()
            waited_ms = int((time.monotonic() - started) * 1000)
            print({"held": held, "ok": probe.get("ok"), "waited_ms": waited_ms})
        elif mode == "compute":
            open_stream("SELECT 1 AS warm").read_all()
            reader = open_stream(arg)
            if not os.environ.get("ACL_STREAM_PAUSE"):
                threading.Timer(0.5, reader.cancel).start()
            sys.stdout.write("held\n")
            sys.stdout.flush()
            started = time.monotonic()
            try:
                rows, error = reader.read_chunk().data.num_rows, ""
            except StopIteration:
                rows, error = 0, "end of stream"
            except Exception as ex:  # noqa: BLE001
                rows, error = 0, str(ex)
            answer = {"rows": rows, "ended_ms": int((time.monotonic() - started) * 1000), "error": error}
            if not os.environ.get("ACL_STREAM_PAUSE"):
                started = time.monotonic()
                answer["ok"] = open_stream("SELECT 1 AS ok").read_all().to_pydict().get("ok")
                answer["waited_ms"] = int((time.monotonic() - started) * 1000)
            print(answer)
        elif mode == "tables":
            # spec 241: GetTables with schemas, given up <arg> seconds after it began (0: read whole); then the
            # session's next statement
            open_stream("SELECT 1 AS warm").read_all()
            descriptor = flight.FlightDescriptor.for_command(command("CommandGetTables", b"\x28\x01"))
            ticket = client.get_flight_info(descriptor, options).endpoints[0].ticket
            # the door answers DoGet with the listing ready: a deadline ends the call while it is computed
            limited = flight.FlightCallOptions(
                headers=[(b"authorization", f"Bearer {token}".encode())], timeout=float(arg)) if float(arg) else options
            started = time.monotonic()
            try:
                rows, error = client.do_get(ticket, limited).read_all().num_rows, ""
            except Exception as ex:  # noqa: BLE001
                rows, error = 0, str(ex)
            answer = {"rows": rows, "ended_ms": int((time.monotonic() - started) * 1000), "error": error[:200]}
            started = time.monotonic()
            answer["ok"] = open_stream("SELECT 1 AS ok").read_all().to_pydict().get("ok")
            answer["waited_ms"] = int((time.monotonic() - started) * 1000)
            print(answer)
        elif mode == "ingest":
            # CommandStatementIngest (spec 049): table_definition_options=1 {if_not_exist=1: FAIL(2),
            # if_exists=2: APPEND(2)}, table=2 - the shape client.py's do_ingest composes
            payload = field(1, varint((1 << 3) | 0) + varint(2) + varint((2 << 3) | 0) + varint(2)) + text(2, arg)
            descriptor = flight.FlightDescriptor.for_command(command("CommandStatementIngest", payload))
            schema = pa.schema([("id", pa.int64()), ("tenant", pa.string()), ("amount", pa.int64()),
                                ("customer_id", pa.int64())])
            writer, reader = client.do_put(descriptor, schema, options)
            base = 5000000
            sent = 0
            if os.environ.get("ACL_INGEST_BASE"):
                base = int(os.environ["ACL_INGEST_BASE"])
            while True:  # until stream.sh kills this process (or the door ends the load: the write raises)
                batch = pa.table({"id": list(range(base + sent, base + sent + 10000)),
                                  "tenant": ["acme"] * 10000, "amount": [1] * 10000,
                                  "customer_id": [0] * 10000}, schema=schema)
                writer.write_table(batch)
                sent += 10000
                sys.stdout.write(f"sent {sent}\n")
                sys.stdout.flush()
                time.sleep(float(os.environ.get("ACL_INGEST_PAUSE", "0.2")))
        elif mode == "stall":
            # spec 174: a load whose client stops sending - one batch, then nothing, the call left open. The
            # session (warmed: the cookie comes with the first answer) must still run its next statement
            open_stream("SELECT 1 AS warm").read_all()
            payload = field(1, varint((1 << 3) | 0) + varint(2) + varint((2 << 3) | 0) + varint(2)) + text(2, arg)
            descriptor = flight.FlightDescriptor.for_command(command("CommandStatementIngest", payload))
            schema = pa.schema([("id", pa.int64()), ("tenant", pa.string()), ("amount", pa.int64()),
                                ("customer_id", pa.int64())])
            silent = threading.Event()

            def load():
                writer, _ = client.do_put(descriptor, schema, options)
                writer.write_table(pa.table({"id": [6000000, 6000001], "tenant": ["acme"] * 2, "amount": [1] * 2,
                                             "customer_id": [0] * 2}, schema=schema))
                silent.set()
                time.sleep(3600)  # never another batch, never done_writing: the process exits under it

            threading.Thread(target=load, daemon=True).start()
            silent.wait(10)
            time.sleep(0.5)  # the batch is the door's before the probe asks
            if os.environ.get("ACL_STALL_PROBE") == "0":
                sys.stdout.write("stalled\n")
                sys.stdout.flush()
                time.sleep(float(os.environ.get("ACL_STALL_HOLD", "30")))
                return
            started = time.monotonic()
            probe = open_stream(f"SELECT count(*) AS n FROM {arg} WHERE id >= 6000000").read_all().to_pydict()
            print({"n": probe.get("n"), "waited_ms": int((time.monotonic() - started) * 1000)})
        elif mode == "bulk":
            # spec 188: one message as big as the rows make it - a batch past acl_flight_max_message_bytes is
            # refused by gRPC before the door reads it
            rows = int(os.environ.get("ACL_BULK_ROWS", "1000"))
            base = int(os.environ.get("ACL_INGEST_BASE", "8000000"))
            payload = field(1, varint((1 << 3) | 0) + varint(2) + varint((2 << 3) | 0) + varint(2)) + text(2, arg)
            descriptor = flight.FlightDescriptor.for_command(command("CommandStatementIngest", payload))
            schema = pa.schema([("id", pa.int64()), ("tenant", pa.string()), ("amount", pa.int64()),
                                ("customer_id", pa.int64())])
            writer, reader = client.do_put(descriptor, schema, options)
            writer.write_table(pa.table({"id": list(range(base, base + rows)), "tenant": ["acme"] * rows,
                                         "amount": [1] * rows, "customer_id": [0] * rows}, schema=schema),
                               max_chunksize=rows)
            writer.done_writing()
            answer = reader.read()
            writer.close()
            print({"loaded": rows, "answered": answer is not None})
        else:
            raise SystemExit(f"unknown mode {mode}")
    except Exception as ex:  # noqa: BLE001 - the assertion is about the text
        print({"error": str(ex)})


if __name__ == "__main__":
    main()
