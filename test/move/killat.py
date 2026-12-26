#!/usr/bin/env python3
"""Runs a command, and kills it at a step of the move (test/move/ci.sh).

    python3 -I killat.py PHASE STEP DELAY COMMAND...

It kills COMMAND with SIGKILL, DELAY seconds after the mark file
/var/lib/sealtap-move/state.json names PHASE and STEP. The exit code is 0
when it was killed, and 3 when it ended before that.
"""

import json
import subprocess
import sys
import time

phase, step, delay = sys.argv[1], sys.argv[2], float(sys.argv[3])
p = subprocess.Popen(sys.argv[4:], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
while p.poll() is None:
    try:
        with open("/var/lib/sealtap-move/state.json", encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        continue
    if st.get("phase") == phase and st.get("step") == step:
        time.sleep(delay)
        p.kill()
        break
sys.exit(0 if p.wait() == -9 else 3)
