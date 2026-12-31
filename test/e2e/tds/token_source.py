"""A sign-in written out, for what the drivers do not show: <port> [<file with a token>] | <port> --as <user> <password>
| <port> --wait.

--as signs in with a password and prints the numbers and the states of a refusal, which a front goes by. --wait
asks where to get a token, says "waits" and brings none until its input ends.

Otherwise it is a driver that signs in through Entra and brings no token.

It asks the door where to get one (FEDAUTHINFO), as Microsoft's drivers do, prints the authority and the resource, and
signs in with the token of the file. Then it prints who it is. A refusal is printed as "refused: ...". The drivers
themselves go to Entra at this point, so this one is written out: TDS 8, for which Python's own TLS will do.
"""
import socket
import ssl
import struct
import sys

PRELOGIN, LOGIN7, FEDAUTH_TOKEN, BATCH = 0x12, 0x10, 0x08, 0x01
FEDAUTHINFO, ERROR = 0xEE, 0xAA
MSAL = 2


def send(sock, kind, payload):
    sock.sendall(struct.pack(">BBHHBB", kind, 1, len(payload) + 8, 0, 1, 0) + payload)


def exactly(sock, size):
    data = b""
    while len(data) < size:
        piece = sock.recv(size - len(data))
        if not piece:
            raise ConnectionError("the door closed the connection")
        data += piece
    return data


def receive(sock):
    body, last = b"", 0
    while not last & 1:
        _, last, size = struct.unpack(">BBH", exactly(sock, 8)[:4])
        body += exactly(sock, size - 8)
    return body


def login(user="", password=None):
    """LOGIN7 with a password, or by a token that is still to be fetched"""
    start = 94
    name = user.encode("utf-16-le")
    hidden = bytes(((byte << 4 | byte >> 4) & 0xFF) ^ 0xA5 for byte in (password or "").encode("utf-16-le"))
    federated = struct.pack("<BIBB", 0x02, 2, MSAL << 1 | 1, 1) if password is None else b""
    texts = name + hidden
    empty = struct.pack("<HH", start, 0)
    names = empty + struct.pack("<HHHH", start, len(name) // 2, start + len(name), len(hidden) // 2) + empty * 2
    # the sixth field points at the features; the client's id; three more and a long length
    names += struct.pack("<HH", start + len(texts), 4) + empty * 3 + bytes(6) + empty * 3 + bytes(4)
    tail = texts + struct.pack("<I", start + len(texts) + 4) + federated + b"\xff"
    fixed = struct.pack("<IIIIIBBBBiI", 0x74000004, 4096, 7, 1, 0, 0xE0, 0x03, 0, 0x10, 0, 0x409)
    message = fixed + names + tail
    return struct.pack("<I", len(message) + 4) + message


def refusal(body):
    """Every ERROR of the answer: its number, its state and its text"""
    errors = []
    while body and body[0] == ERROR:
        length, number, state, _, size = struct.unpack_from("<HiBBH", body, 1)
        errors.append(f"{number}/{state} {body[11:11 + 2 * size].decode('utf-16-le')}")
        body = body[3 + length:]
    return "refused: " + " | ".join(errors)


context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
context.set_alpn_protocols(["tds/8.0"])
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10) as plain:
    with context.wrap_socket(plain, server_hostname="localhost") as sock:
        # VERSION, ENCRYPTION = strict, FEDAUTHREQUIRED
        send(sock, PRELOGIN, struct.pack(">BHHBHHBHHB", 0, 16, 6, 1, 22, 1, 6, 23, 1, 0xFF) + bytes(6) + b"\x08\x01")
        receive(sock)
        if sys.argv[2:3] == ["--as"]:
            send(sock, LOGIN7, login(*sys.argv[3:5]))
            body = receive(sock)
            print(refusal(body) if body[0] == ERROR else "signed in")
            sys.exit(0)
        send(sock, LOGIN7, login())
        body = receive(sock)
        if body[0] == ERROR:
            print(refusal(body))
            sys.exit(0)
        assert body[0] == FEDAUTHINFO, f"token {body[0]:#x}"
        if sys.argv[2:3] == ["--wait"]:
            print("waits", flush=True)
            sys.stdin.read()
            sys.exit(0)
        info = body[5:]
        for at in (4, 13):
            _, size, offset = struct.unpack_from("<BII", info, at)
            print(info[offset:offset + size].decode("utf-16-le"))
        if len(sys.argv) < 3:
            sys.exit(0)
        with open(sys.argv[2], encoding="ascii") as file:
            # Microsoft's driver sends the zero that ends its text, and counts it
            token = (file.read().strip() + "\0").encode("utf-16-le")
        send(sock, FEDAUTH_TOKEN, struct.pack("<II", len(token) + 4, len(token)) + token)
        body = receive(sock)
        if body[0] == ERROR:
            print(refusal(body))
            sys.exit(0)
        # ALL_HEADERS with the transaction's descriptor, then the text
        headers = struct.pack("<IIHQI", 22, 18, 2, 0, 1)
        send(sock, BATCH, headers + "SELECT N'who=' + SUSER_SNAME() AS a".encode("utf-16-le"))
        answer = receive(sock)
        at = answer.find("who=".encode("utf-16-le"))
        size = struct.unpack_from("<I", answer, at - 4)[0]  # an nvarchar(max): a piece and its length
        print(answer[at:at + size].decode("utf-16-le"))
