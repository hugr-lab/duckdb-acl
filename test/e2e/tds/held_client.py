"""A connection that lives across a renewal: <port> <file to make once it has asked> <file to wait for>."""
import os
import sys
import time

import pymssql

port, ready, go = sys.argv[1:4]
connection = pymssql.connect(server="127.0.0.1", port=port, user="reader", password="reader-pw", autocommit=True)


def ask():
    cursor = connection.cursor()
    cursor.execute("SELECT count(*) FROM orders")
    return cursor.fetchall()


first = ask()
open(ready, "w").close()
for _ in range(600):
    if os.path.exists(go):
        break
    time.sleep(0.1)
assert first == ask() == [(6,)], "the held connection reads something else"
