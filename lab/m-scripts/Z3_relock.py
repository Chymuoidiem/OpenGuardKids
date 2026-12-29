"""F1 schedule: while the current slot is switched off, every new sign-in must be locked again within 5 s. The lock screen is opened with a mouse click."""
from zlab import *
log = Log(EV / "Z3-schedule" / "Z3-relock.log"); api = api_client(); child = st()["child"]; ps = PS(); off = ps.offset()[1]; now = datetime.datetime.now(); slot = now.hour * 2 + now.minute // 30; day = now.weekday()
def signin(): ps("Send-Click 500 330"); time.sleep(1.8); ps("Send-Text $env:OGK_CHILD_PASSWORD; Send-Key 0x0D")
w = Watch(ps, "z3-relock", 240)
v, ack = policy(api, child, lambda d: d["schedule"]["days"][day].__setitem__(slot, False)); log(f"day {day} slot {slot} is off, version {v}, acknowledged after {ack} s; Windows locked: {w.rows()[-1][1] == 1}"); out = []
for i in range(5):
    time.sleep(1.5); n = len(w.rows()); signin(); r = w.wait(lambda q: len(q) >= n + 2 and q[-1][1] == 1, 14) or w.rows(); new = r[n:]
    un = next((a for a, b in new if b == 0), None); lo = next((a for a, b in new if b == 1), None); out.append(None if None in (un, lo) else round(lo - un, 3)); log(f"sign-in {i + 1}: locked again after {out[-1]} s")
ok = [x for x in out if x is not None]; log(f"relock n={len(ok)}/{len(out)}, max {max(ok) if ok else None} s (limit 5 s)")
v, ack = policy(api, child, lambda d: d["schedule"]["days"][day].__setitem__(slot, True)); log(f"slot on again, version {v}, acknowledged after {ack} s"); time.sleep(1.5)
n = len(w.rows()); signin(); w.wait(lambda q: len(q) > n and q[-1][1] == 0, 15); time.sleep(6); log(f"signed in inside the schedule, still unlocked 6 s later: {w.rows()[-1][1] == 0}"); w.stop()
