"""F1 schedule: the slot that starts at the given half hour is switched off; Windows must be locked within 5 s, also after each new sign-in.
Usage: Z3_schedule.py <HH:MM> [relock samples]. Lock times come from the guest's WTS watcher; host and guest clocks are compared first."""
from zlab import *
hh, mm = map(int, sys.argv[1].split(":")); n_relock = int((sys.argv[2:] or ["5"])[0]); label = f"Z3-{hh:02d}{mm:02d}"
log = Log(EV / "Z3-schedule" / f"{label}.log"); api = api_client(); child = st()["child"]; ps = PS(); off = ps.offset()[1]
log(f"guest-host clock offset {off * 1000:.1f} ms"); now = datetime.datetime.now(); edge = now.replace(hour=hh, minute=mm, second=0, microsecond=0); assert edge > now, "boundary already passed"
w = Watch(ps, label.lower(), (edge - now).total_seconds() + 400); base = len(w.rows()); assert w.rows()[-1][1] == 0, ("session must be unlocked", w.rows())
slot = hh * 2 + mm // 30; day = edge.weekday()
def close(d): d["schedule"]["days"][day][slot] = False; d["quota"] = {"weekday_sec": 14400, "weekend_sec": 14400}
v, ack = policy(api, child, close); log(f"day {day} slot {slot} ({sys.argv[1]}) switched off, quota 14400 s so that only the schedule can lock; version {v}, acknowledged after {ack} s")
last = 0
while time.time() < edge.timestamp() - 3:
    if time.time() - last > 40: ps("Send-Key 0x11"); last = time.time()
    if time.time() > edge.timestamp() - 20 and last > 0 and not (EV / "Z3-schedule" / f"{label}-before.png").exists(): ps.shot(EV / "Z3-schedule" / f"{label}-before.png")
    time.sleep(.5)
r = w.wait(lambda q: any(b == 1 for a, b in q[base:]), 40); hit = next((a for a, b in w.rows()[base:] if b == 1), None)
log(f"boundary {edge.isoformat()}; Windows locked {hit and datetime.datetime.fromtimestamp(hit - off).isoformat(timespec='milliseconds')}; delay {None if hit is None else round(hit - off - edge.timestamp(), 3)} s (limit 5 s)")
assert hit, w.rows()
out = []
for i in range(n_relock):
    time.sleep(4); n = len(w.rows()); ps.signin(); r = w.wait(lambda q: len(q) >= n + 2 and q[-1][1] == 1, 25) or w.rows(); new = r[n:]
    un = next((a for a, b in new if b == 0), None); lo = next((a for a, b in new if b == 1), None); out.append(None if None in (un, lo) else round(lo - un, 3)); log(f"sign-in {i + 1}: unlocked -> locked again after {out[-1]} s")
ok = [x for x in out if x is not None]; log(f"relock n={len(ok)}/{len(out)}, max {max(ok) if ok else None} s"); time.sleep(3)
log("server events: " + "; ".join(f"{datetime.datetime.fromtimestamp(a).strftime('%H:%M:%S')} {b} {c} {d}" for a, b, c, d, _ in events(child, int(edge.timestamp()) - 5, ("locked", "blocked_app"))))
v, ack = policy(api, child, lambda d: d["schedule"]["days"][day].__setitem__(slot, True)); log(f"slot switched on again; version {v}, acknowledged after {ack} s"); time.sleep(3)
n = len(w.rows()); ps.signin(); r = w.wait(lambda q: len(q) > n and q[-1][1] == 0, 20); time.sleep(6); log(f"signed in again, still unlocked 6 s later: {w.rows()[-1][1] == 0}"); w.stop()
