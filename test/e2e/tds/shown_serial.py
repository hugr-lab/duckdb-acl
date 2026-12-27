"""The serial number of the certificate a TDS door shows a new connection: <port> <7|8>.

TDS 8 begins with TLS. TDS 7.x begins with PRELOGIN and carries the handshake inside its packets.
"""
import socket
import ssl
import struct
import subprocess
import sys

PRELOGIN = 0x12
port, version = int(sys.argv[1]), sys.argv[2]
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE


def send(sock, payload):
    sock.sendall(struct.pack(">BBHHBB", PRELOGIN, 1, len(payload) + 8, 0, 1, 0) + payload)


def exactly(sock, size):
    data = b""
    while len(data) < size:
        piece = sock.recv(size - len(data))
        if not piece:
            raise ConnectionError("the door closed the connection")
        data += piece
    return data


def receive(sock):
    header = exactly(sock, 8)
    return exactly(sock, struct.unpack(">H", header[2:4])[0] - 8)


with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
    if version == "8":
        context.set_alpn_protocols(["tds/8.0"])
        with context.wrap_socket(sock, server_hostname="localhost") as tls:
            certificate = tls.getpeercert(binary_form=True)
    else:
        # two options, VERSION and ENCRYPTION = on
        send(sock, struct.pack(">BHHBHHB", 0, 11, 6, 1, 17, 1, 0xFF) + bytes(6) + b"\x01")
        receive(sock)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = context.wrap_bio(incoming, outgoing, server_hostname="localhost")
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                send(sock, outgoing.read())
                incoming.write(receive(sock))
        certificate = tls.getpeercert(binary_form=True)
print(subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-serial"], input=certificate, check=True,
                     capture_output=True).stdout.decode().strip().split("=")[1])
