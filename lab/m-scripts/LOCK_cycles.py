"""lock_now vs. the moment Windows locks (WTS), plus re-lock after the child signs in while the lock is still running.
Per cycle: unlocked -> lock_now ttl 900 -> locked | child signs in -> unlocked -> locked again | cancel_lock -> child signs in -> stays unlocked.
Usage: LOCK_cycles.py <out dir> <device id> <cycles>"""
import csv, math, sys, time
from pathlib import Path
from vmlab import *
out, device, cycles = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
log = Log(out / "LOCK-cycles.log"); ps = PS(); api = parent()
w = Watch(ps, "lock-watch", 3000); rtt, off = ps.offset(); log(f"session {w.session}; guest-host offset {off*1000:.1f} ms (min rtt {rtt*1000:.1f} ms)")
rows = []
def ensure_unlocked():
    for _ in range(3):
        r = w.rows()
        if r[-1][1] == 0: return True
        ps.signin()
        if w.wait(lambda q: q[-1][1] == 0, 12): return True
    return False
applied(api, command(api, device, "cancel_lock")["id"])
for i in range(cycles):
    rec = {"cycle": i}
    try:
        if not ensure_unlocked(): rec["note"] = "could not sign in"; rows.append(rec); log(rec); continue
        time.sleep(1.5)
        n = len(w.rows()); t0 = time.time(); cmd = command(api, device, "lock_now", 900); t1 = time.time()
        r = w.wait(lambda q: len(q) > n and q[-1][1] == 1, 20)
        rec["post_ms"] = round((t1 - t0) * 1000, 1)
        if not r: rec["note"] = "no lock in 20 s"
        else:
            rec["lock_ms"] = round((r[n][0] - off - t0) * 1000, 1)
            time.sleep(1.5); m = len(r); ps.signin()
            q = w.wait(lambda q: len(q) >= m + 2, 15)
            if q: rec["signin_visible_ms"] = round((q[m + 1][0] - q[m][0]) * 1000, 1)
            else: rec["note"] = f"after sign-in: {w.rows()[m:]}"
        rec["ack"] = applied(api, cmd["id"])
        rec["cancel"] = applied(api, command(api, device, "cancel_lock")["id"])
        time.sleep(1); k = len(w.rows()); rec["signin_after_cancel"] = ensure_unlocked(); time.sleep(3)
        rec["stays_unlocked"] = w.rows()[-1][1] == 0
    except Exception as exc: rec["note"] = f"{type(exc).__name__}: {exc}"
    rows.append(rec); log(rec)
    with open(out / "LOCK-cycles.csv", "w", newline="", encoding="utf-8") as f:
        d = csv.DictWriter(f, ("cycle", "post_ms", "lock_ms", "signin_visible_ms", "ack", "cancel", "signin_after_cancel", "stays_unlocked", "note")); d.writeheader(); d.writerows(rows)
rtt, off2 = ps.offset(); log(f"offset at end {off2*1000:.1f} ms (min rtt {rtt*1000:.1f} ms)")
raw = w.rows(); (out / "LOCK-wts-events.csv").write_text("guest_utc_epoch,locked\n" + "".join(f"{a:.4f},{b}\n" for a, b in raw))
for key in ("lock_ms", "signin_visible_ms"):
    v = sorted(r[key] for r in rows if key in r); p = lambda f: v[max(0, math.ceil(f * len(v)) - 1)]
    log(f"{key}: n={len(v)} p50={p(.5)} p95={p(.95)} max={v[-1]}" if v else f"{key}: no samples")
log(f"stays unlocked after cancel: {sum(bool(r.get('stays_unlocked')) for r in rows)}/{len(rows)}")
w.stop()
