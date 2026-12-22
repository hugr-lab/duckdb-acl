#!/usr/bin/env python3
"""A client that renews its token on a live Flight session (spec 229), run by test/cpp/test_acl_session_renewed.cpp.

Usage: renewed_client.py <uri> <issuer>
`renewals()` answers how many renewals the test's observer has heard. One line per step: `<step> <answer>`.
"""
import base64
import json
import os
import subprocess
import sys
import threading
import time

import pyarrow.flight as fl

URI, ISSUER = sys.argv[1], sys.argv[2]
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
KEY = os.path.join(ROOT, "test", "scripts", "fixtures", "rs256_key.pem")


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def mint(exp, sub="u"):
    head = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "test-key"}).encode())
    body = b64url(json.dumps({"iss": ISSUER, "aud": "api://acl-test", "exp": exp, "sub": sub, "roles": ["analyst"],
                              "tid": "acme"}).encode())
    signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEY], input=head + b"." + body,
                               capture_output=True, check=True).stdout
    return (head + b"." + body + b"." + b64url(signature)).decode()


def varint(n):
    out = b""
    while True:
        low = n & 0x7F
        n >>= 7
        out += bytes([low | (0x80 if n else 0)])
        if not n:
            return out


def field(number, payload):
    return varint((number << 3) | 2) + varint(len(payload)) + payload


class Session:
    """One connection: its cookies are kept and sent back, so its calls are one session of the door."""

    def __init__(self):
        jar = self.jar = {}

        class Cookies(fl.ClientMiddleware):
            def sending_headers(self):
                return {"cookie": "; ".join(f"{k}={v}" for k, v in jar.items())} if jar else {}

            def received_headers(self, headers):
                for key, values in headers.items():
                    if key.lower() == "set-cookie":
                        for item in values:
                            name, value = item.split(";")[0].split("=", 1)
                            jar[name.strip()] = value

        class Factory(fl.ClientMiddlewareFactory):
            def start_call(self, info):
                return Cookies()

        self.client = fl.FlightClient(URI, middleware=[Factory()])

    def ask(self, token, sql="SELECT renewals() AS n"):
        command = field(1, b"type.googleapis.com/arrow.flight.protocol.sql.CommandStatementQuery") + field(
            2, field(1, sql.encode()))
        options = fl.FlightCallOptions(headers=[(b"authorization", b"Bearer " + token.encode())])
        try:
            info = self.client.get_flight_info(fl.FlightDescriptor.for_command(command), options)
            return self.client.do_get(info.endpoints[0].ticket, options).read_all().column(0)[0].as_py()
        except fl.FlightError as refused:
            return f"refused: {str(refused).splitlines()[0]}"


now = int(time.time())
first, lapsing = mint(now + 3), mint(now + 5)

lapsed = Session()
lapsed.ask(first, "SELECT 1")
lapsed.ask(first, "SELECT 1")

live = Session()
live.ask(mint(now + 100), "SELECT 1")  # the cookies, returned from the next call on
live.ask(mint(now + 100), "SELECT 1")
print("same", live.ask(mint(now + 100)))
print("newer", live.ask(mint(now + 200)))
print("again", live.ask(mint(now + 200)))
print("older", live.ask(mint(now + 150)))

latest, answers = mint(now + 300), []
calls = [threading.Thread(target=lambda: answers.append(live.ask(latest))) for _ in range(6)]
for call in calls:
    call.start()
for call in calls:
    call.join()
print("together", " ".join(sorted(str(a) for a in answers)))

time.sleep(max(0, now + 7 - time.time()))
print("lapsed", lapsed.ask(lapsing))
print("another", live.ask(mint(now + 400, "somebody")))
