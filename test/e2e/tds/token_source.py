"""A driver that signs in through Entra and brings no token: <port> [<file with a token>].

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


def login():
    features = struct.pack("<BIBB", 0x02, 2, MSAL << 1 | 1, 1) + b"\xff"
    empty, names, start = struct.pack("<HH", 94, 0), b"", 94
    # nine fields, the third of which points at the features; the client's id; three more and a long length
    extension = struct.pack("<HH", start, 4)
    names = empty * 5 + extension + empty * 3 + bytes(6) + empty * 3 + bytes(4)
    tail = struct.pack("<I", start + 4) + features
    fixed = struct.pack("<IIIIIBBBBiI", 0x74000004, 4096, 7, 1, 0, 0xE0, 0x03, 0, 0x10, 0, 0x409)
    message = fixed + names + tail
    return struct.pack("<I", len(message) + 4) + message


def refusal(body):
    """The text of the first ERROR"""
    size = struct.unpack_from("<H", body, 9)[0]
    return "refused: " + body[11:11 + 2 * size].decode("utf-16-le")


context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
context.set_alpn_protocols(["tds/8.0"])
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10) as plain:
    with context.wrap_socket(plain, server_hostname="localhost") as sock:
        # VERSION, ENCRYPTION = strict, FEDAUTHREQUIRED
        send(sock, PRELOGIN, struct.pack(">BHHBHHBHHB", 0, 16, 6, 1, 22, 1, 6, 23, 1, 0xFF) + bytes(6) + b"\x08\x01")
        receive(sock)
        send(sock, LOGIN7, login())
        body = receive(sock)
        if body[0] == ERROR:
            print(refusal(body))
            sys.exit(0)
        assert body[0] == FEDAUTHINFO, f"token {body[0]:#x}"
        info = body[5:]
        for at in (4, 13):
            _, size, offset = struct.unpack_from("<BII", info, at)
            print(info[offset:offset + size].decode("utf-16-le"))
        if len(sys.argv) < 3:
            sys.exit(0)
        with open(sys.argv[2], encoding="ascii") as file:
            token = file.read().strip().encode("utf-16-le")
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
