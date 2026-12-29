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
                      wrote /etc/shadow. usermod is killed too, as in a
                      power cut
    held:FILE:FILE    the same point, but only the move is killed. It starts
                      usermod in a process group of its own, so usermod must
                      go on, and write the second file too

It kills COMMAND with SIGKILL, DELAY seconds after the point, and for half
also what COMMAND started. At the other points, a program that the move
started in a process group of its own, such as systemctl, goes on. Some
points are over in less than a millisecond. So with DELAY 0,
strace holds a program for 0.3 seconds after each rename and each removal of
these paths and of the mark file.

The exit code is 0 only when POINT is still true after the kill: then the
command really stopped there. For held, usermod must also go on after that.
It is 3 when the command ended before that, or was at another point already.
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
        if kind in ("half", "held"):
            first, second = names(args[0]), names(args[1])
            return len(first) == 1 and len(second) == 1 and first != second
        with open(MARK, encoding="utf-8") as f:
            st = json.load(f)
        return [st["phase"], st["step"]] == args
    except (OSError, ValueError, KeyError):
        return False  # it is replaced now, or not there yet


def started_by(pid):
    """The processes that pid started, and what these started, parents first."""
    children = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                with open("/proc/" + name + "/stat", encoding="utf-8", errors="replace") as f:
                    parent = int(f.read().rpartition(")")[2].split()[1])
            except (OSError, IndexError):
                continue  # it ended
            children.setdefault(parent, []).append(int(name))
    found = [pid]
    for each in found:
        found += children.get(each, [])
    return found[1:]


def ended(pid):
    """Whether no process pid runs any more."""
    try:
        with open("/proc/" + str(pid) + "/stat", encoding="utf-8", errors="replace") as f:
            return f.read().rpartition(")")[2].split()[0] in "ZX"
    except OSError:
        return True


point, delay, command = sys.argv[1], float(sys.argv[2]), sys.argv[3:]
if delay == 0:
    paths = [MARK] if point.startswith("mark:") else point.split(":")[1:]
    if point.startswith(("half:", "held:")):
        # usermod renames /etc/passwd+ to /etc/passwd, and for rename, -P
        # looks only at the first name.
        paths = [path + "+" for path in paths]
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
# For half and held, strace is killed last, so that it holds usermod until the
# others ended. The first process that strace started is the move.
first = []
if point.startswith(("half:", "held:")):
    first = started_by(p.pid)
    if point.startswith("held:"):
        first = first[:1]
for pid in first:
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
while not all(ended(pid) for pid in first):
    time.sleep(0.001)
there = is_at(point)
os.killpg(p.pid, signal.SIGKILL)
p.wait()
while True:  # what it started ends too
    try:
        os.killpg(p.pid, 0)
    except ProcessLookupError:
        break
    time.sleep(0.01)
if point.startswith("held:"):
    until = time.monotonic() + 10
    while there and is_at(point):
        if time.monotonic() > until:
            print("killat.py: what the command started did not go on at", point)
            sys.exit(3)
        time.sleep(0.01)
else:
    there = is_at(point)
if not there:
    print("killat.py: the kill came after", point)
    sys.exit(3)
