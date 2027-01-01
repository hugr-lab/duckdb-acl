"""Clients that do not sign in, beside one that does: <port> <logins> <token waits>, what the door was started with.

The door has <logins> places for clients before their login and <token waits> for those that fetch a token."""
import os
import socket
import subprocess
import sys
import time

PORT, LOGINS, WAITS = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
CLIENT = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "token_source.py"), PORT]
failures = 0


def check(name, held, got):
    global failures
    failures += not held
    print(f"{'ok  ' if held else 'FAIL'} {name}: {got}")


def signs_in():
    began = time.monotonic()
    got = subprocess.run(CLIENT + ["--as", "nat", "native-pw"], capture_output=True, text=True).stdout.strip()
    return got, time.monotonic() - began


# they say nothing, and make room: nobody waits for tsql_login_timeout (15 s) to end them
silent = [socket.create_connection(("127.0.0.1", int(PORT))) for _ in range(2 * LOGINS)]
time.sleep(0.5)
got, took = signs_in()
check("a sign-in beside silent connections", got == "signed in" and took < 8, f"{got}, {took:.1f} s")
for one in silent:
    one.close()

# they began to sign in and stopped: after tsql_login_grace (2 s) each makes room as well
slow = [socket.create_connection(("127.0.0.1", int(PORT))) for _ in range(LOGINS)]
for one in slow:
    one.sendall(b"\x12")
time.sleep(0.5)
got, took = signs_in()
check("a sign-in beside slow clients", got == "signed in" and took < 8, f"{got}, {took:.1f} s")
for one in slow:
    one.close()

# they were told where to get a token, and take their time
waiting = [subprocess.Popen(CLIENT + ["--wait"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
           for _ in range(WAITS)]
for one in waiting:
    said = one.stdout.readline().strip()
    check("a client that fetches a token", said == "waits", said)
got = subprocess.run(CLIENT + ["--wait"], stdin=subprocess.DEVNULL, capture_output=True, text=True).stdout.strip()
check("one more is refused", got.startswith("refused: 40501"), got)
got, took = signs_in()
check("a password beside them", got == "signed in" and took < 8, f"{got}, {took:.1f} s")
for one in waiting:
    one.stdin.close()
    one.wait()
sys.exit(1 if failures else 0)
