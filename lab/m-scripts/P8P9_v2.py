"""P8/P9 client-side re-measure without hitting the server's 120 GET/min parent limit: status polled every 0.3 s, samples
spaced so that every rolling minute stays below 110 GETs. Also logs any Windows lock during the 30 policy saves (D103).
Usage: P8P9_v2.py <out dir> <device id> <policy|unlock|add_15_minutes>..."""
import collections, sys, time
from pathlib import Path
from vmlab import *
import benchmark_m4 as b
out, device, modes = Path(sys.argv[1]), sys.argv[2], sys.argv[3:]
log = Log(out / "P8P9-v2.log"); raw = parent(); gets = collections.deque()
def api(method, path, body=None, headers=None):
    if method == "GET": gets.append(time.monotonic())
    r = raw(method, path, body, headers)
    if r[0] == 429: log(f"429 on {method} {path}")
    return r
def spaced(samples_fn):
    rows = []
    for i in range(30):
        while gets and time.monotonic() - gets[0] > 60: gets.popleft()
        while len(gets) > 85:
            time.sleep(0.5)
            while gets and time.monotonic() - gets[0] > 60: gets.popleft()
        rows.append((i,) + samples_fn()[0][1:])
    return rows
sleep = lambda s: time.sleep(0.3)
if "policy" in modes:
    ps = PS(); w = Watch(ps, "p8-watch", 600); n = len(w.rows()); t = time.time(); log("30 policy saves start; locked=" + str(w.rows()[-1][1]))
    rows = spaced(lambda: b.policy_samples(api, CHILD, device, 1, sleep=sleep))
    log(f"policy: {b.write(out / 'P8-policy-v2.csv', ('sample', 'version', 'latency_ms', 'applied'), rows, [r[2] for r in rows if r[2] != ''], 'ms')} in {time.time()-t:.0f} s")
    time.sleep(15); log(f"Windows lock events during the saves and 15 s after: {w.rows()[n:]}"); w.stop()
for kind in ("unlock", "add_15_minutes"):
    if kind in modes:
        rows = spaced(lambda: b.command_samples(api, device, kind, 1, sleep=sleep))
        log(f"{kind}: {b.write(out / f'P9-{kind}-v2.csv', ('sample', 'command_id', 'latency_ms', 'status'), rows, [r[2] for r in rows if r[2] != ''], 'ms')}; statuses {collections.Counter(r[3] for r in rows)}")
