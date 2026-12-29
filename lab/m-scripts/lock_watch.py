"""Runs IN the VM (admin): logs every lock/unlock of a session as Windows reports it (WTSSessionInfoEx, polled every
10 ms with the agent's own read-only session_locked()). CSV: utc_epoch, locked. Usage: lock_watch.py <session> <out.csv> <seconds>
Stops early when <out.csv>.stop exists."""
import os
import sys
import time

sys.path.insert(0, r"C:\Program Files\OpenGuardKids")
from agent.windows_service import session_locked  # noqa: E402

session, out, seconds = int(sys.argv[1]), sys.argv[2], float(sys.argv[3])
last = None
end = time.time() + seconds
with open(out, "w", encoding="ascii", buffering=1) as stream:
    stream.write("utc_epoch,locked\n")
    while time.time() < end and not os.path.exists(out + ".stop"):
        state = session_locked(session)
        if state is not None and state != last:
            stream.write(f"{time.time():.4f},{int(state)}\n")
            last = state
        time.sleep(0.01)
