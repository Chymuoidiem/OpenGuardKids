"""Guest (admin): kill the child's tray and see how long a blocked name is answered (monitoring paused). 20 ms polling, 3 runs."""
import csv, subprocess, sys, time, datetime
import dns.message, dns.query, dns.rcode, psutil
NAME, OUT = sys.argv[1], sys.argv[2]
def tray(): return [p for p in psutil.process_iter(["name", "cmdline"]) if p.info["name"] == "pythonw.exe" and "tray" in (p.info["cmdline"] or [])]
def ask():
    try: return dns.rcode.to_text(dns.query.udp(dns.message.make_query(NAME, "A"), "127.0.0.1", timeout=2.5).rcode())
    except Exception as e: return type(e).__name__
rows = []
for run in (1, 2, 3):
    assert ask() == "NXDOMAIN", "filter not active"
    procs = tray(); old = {p.pid for p in procs}; t0 = time.perf_counter(); stamp = datetime.datetime.now().isoformat()
    for p in procs: p.kill()
    seen = []
    while time.perf_counter() - t0 < 15:
        a = time.perf_counter() - t0; r = ask(); seen.append((a, time.perf_counter() - t0, r)); rows.append((run, f"{a*1000:.1f}", f"{(time.perf_counter()-t0)*1000:.1f}", r)); time.sleep(0.02)
    opened = [s for s in seen if s[2] != "NXDOMAIN"]
    print(f"run {run} {stamp} killed {sorted(old)} new {sorted(p.pid for p in tray())}: polls {len(seen)}, not-blocked {len(opened)}",
          f"first {opened[0][0]*1000:.0f} ms last {opened[-1][1]*1000:.0f} ms, answers {sorted({s[2] for s in opened})}" if opened else "never open", flush=True)
    time.sleep(10)
with open(OUT, "w", newline="") as f: csv.writer(f).writerows([("run", "ask_ms", "answer_ms", "rcode"), *rows])
