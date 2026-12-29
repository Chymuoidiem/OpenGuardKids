"""F1: daily quota -> Windows locks. Usage: Z1_quota.py <label> <total quota s> <expected s> [first|click]
first: the child is not signed in yet (T0 = Enter key sent). click: signed in, nothing in the foreground yet, T0 = first mouse click on the desktop.
Otherwise the session is locked: the quota is raised, then the child signs in (T0 = unlock seen by Windows).
A Ctrl key every 40 s keeps the session active; one screenshot every ~2 s goes to the scratch folder."""
from zlab import *
label, total, expected, mode = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), (sys.argv[4:] or [""])[0]
first = mode in ("first", "click")
folder = os.environ.get("OGK_Z_DIR", "Z1-quota"); log = Log(EV / folder / f"{label}.log"); shots = LAB / "shots" / label; shots.mkdir(parents=True, exist_ok=True)
api = api_client(); s = st(); child = s["child"]; ps = PS(); rtt, off = ps.offset(); log(f"{label}: guest-host clock offset {off*1000:.1f} ms")
if first:
    log(f"server quota view before sign-in: {json.dumps(quota(api, child))}")
    if mode == "first": ps.signin(); t0 = time.time(); log("child signs in (Enter sent)")
    end = time.time() + 60
    while "ogk.child" not in ps.guest("(query user 2>$null) -join ' '") and time.time() < end: time.sleep(0.5)
    w = Watch(ps, f"z1-{label}", total + 300); n = 0; log(f"session {w.session}, watcher rows {w.rows()}")
    if mode == "click": ps("Send-Click 28000 12000"); t0 = time.time(); log("first mouse click on the desktop: the child starts using the PC")
else:
    w = Watch(ps, f"z1-{label}", total + 300); log(f"session {w.session}, locked rows {w.rows()}")
    v, ack = policy(api, child, lambda d: d.update(quota={"weekday_sec": total, "weekend_sec": total})); log(f"quota set to {total} s, version {v}, acknowledged after {ack} s; server view {json.dumps(quota(api, child))}")
    time.sleep(3); n = len(w.rows()); ps.signin(); r = w.wait(lambda q: len(q) > n and q[-1][1] == 0, 20); assert r, w.rows()
    t0 = r[n][0] - off; n = len(r); log(f"Windows reports unlocked at host time {datetime.datetime.fromtimestamp(t0).isoformat(timespec='milliseconds')}")
last_key = time.time(); locked = None; i = 0; k = w.rows()[0][1] if first else None
while time.time() - t0 < expected + 150:
    now = time.time()
    if now - last_key > 40: ps("Send-Key 0x11"); last_key = now
    name = shots / f"{i:04d}-{now - t0:07.1f}.png"; ps.shot(name); i += 1
    r = w.rows(); hits = [a for a, b in r[(1 if first and r and r[0][1] == 0 else n):] if b == 1]
    if hits: locked = hits[0] - off; break
    time.sleep(1.2)
ps.shot(shots / "9999-locked.png")
log(f"Windows locked: {locked and datetime.datetime.fromtimestamp(locked).isoformat(timespec='milliseconds')}; elapsed since T0 {None if locked is None else round(locked - t0, 2)} s (expected {expected:.0f} s of counted use)")
time.sleep(4); log(f"server quota view after: {json.dumps(quota(api, child))}")
rows = events(child, int(t0) - 5, ("quota_warning", "locked", "app_start", "app_stop"))
log("server events: " + "; ".join(f"{datetime.datetime.fromtimestamp(a).strftime('%H:%M:%S')} {b} {c} {d}" for a, b, c, d, _ in rows))
log("leases: " + "; ".join(str(x) for x in db("select id, state from quota_leases where child_id=? limit 0", (child,))) if False else "watch rows: " + str(w.rows())); w.stop()
