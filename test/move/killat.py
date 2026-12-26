#!/usr/bin/env python3
"""Runs a command, and kills it at a point of the move (test/move/ci.sh).

    python3 -I killat.py POINT DELAY COMMAND...

POINT is one of these:

    mark:PHASE:STEP   the mark file /var/lib/sealtap-move/state.json names
                      PHASE and STEP
    gone:PATH         nothing has the name PATH: a folder was renamed, and
                      its link is not there yet, or not any more
    half:FILE:FILE    of the names nodkey and sealtap, the first file has
                      only the one, and the second file only the other: such
                      as after usermod wrote /etc/passwd, and before it
                      wrote /etc/shadow

It kills COMMAND and what COMMAND started with SIGKILL, DELAY seconds after
the point. Some points are over in less than a millisecond. So with DELAY 0,
strace holds a program for 0.3 seconds after each rename and each removal of
these paths and of the mark file.

The exit code is 0 only when POINT is still true after the kill: then the
command really stopped there. It is 3 when the command ended before that, or
was at another point already.
"""

import json
import os
import signal
import subprocess
import sys
import time

MARK = "/var/lib/sealtap-move/state.json"


def names(path):
    """The names nodkey and sealtap that have a line in path."""
    with open(path, encoding="utf-8") as f:
        return {line.split(":")[0] for line in f} & {"nodkey", "sealtap"}


def is_at(point):
    """Whether the machine is at point now."""
    kind, *args = point.split(":")
    if kind == "gone":
        return not os.path.lexists(args[0])
    try:
        if kind == "half":
            first, second = names(args[0]), names(args[1])
            return len(first) == 1 and len(second) == 1 and first != second
        with open(MARK, encoding="utf-8") as f:
            st = json.load(f)
        return [st["phase"], st["step"]] == args
    except (OSError, ValueError, KeyError):
        return False  # it is replaced now, or not there yet


point, delay, command = sys.argv[1], float(sys.argv[2]), sys.argv[3:]
if delay == 0:
    paths = [MARK] if point.startswith("mark:") else point.split(":")[1:]
    calls = "?rename,renameat,renameat2,?unlink,unlinkat"
    command = [
        "strace", "-f", "-qq", "-o", "/dev/null",
        *[a for path in paths for a in ("-P", path)],
        "-e", "trace=" + calls, "-e", "inject=" + calls + ":delay_exit=300000",
        *command,
    ]
if is_at(point):
    print("killat.py: the machine is at " + point + " before the command runs")
    sys.exit(3)
with open("/tmp/killat", "wb") as out:
    p = subprocess.Popen(command, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
while p.poll() is None:
    if is_at(point):
        time.sleep(delay)
        break
if p.poll() is not None:
    print("killat.py: the command ended with", p.returncode, "before", point)
    sys.exit(3)
os.killpg(p.pid, signal.SIGKILL)
p.wait()
while True:  # what it started ends too
    try:
        os.killpg(p.pid, 0)
    except ProcessLookupError:
        break
    time.sleep(0.01)
if not is_at(point):
    print("killat.py: the kill came after", point)
    sys.exit(3)
