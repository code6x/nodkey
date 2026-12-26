#!/usr/bin/env python3
"""Says how long nothing listens on a port (test/move/ci.sh).

    python3 -I probe.py PORT FILE

It tries to connect to 127.0.0.1:PORT every 0.1 seconds, and writes the
longest time without a connection, in seconds, to FILE.
"""

import socket
import sys
import time

last, longest = time.monotonic(), 0.0
while True:
    try:
        socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close()
        longest, last = max(longest, time.monotonic() - last), time.monotonic()
        with open(sys.argv[2], "w", encoding="ascii") as f:
            f.write("%.1f\n" % longest)
    except OSError:
        pass
    time.sleep(0.1)
