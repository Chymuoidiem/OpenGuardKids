"""Guest (admin): hold a write lock on the agent database for 10 s, 3 runs, while asking the agent for DNS answers."""
import datetime, sqlite3, time
import dns.message, dns.query, dns.rcode, psutil
DB = r"C:\ProgramData\OpenGuardKids\agent.sqlite3"
svc = lambda: psutil.win_service_get("OpenGuardKids").as_dict()
def ask(n):
    a = time.perf_counter()
    try: r = dns.rcode.to_text(dns.query.udp(dns.message.make_query(n, "A"), "127.0.0.1", timeout=8).rcode())
    except Exception as e: r = type(e).__name__
    return f"{n} {r} {(time.perf_counter()-a)*1000:.0f} ms"
for run in (1, 2, 3):
    before = svc(); db = sqlite3.connect(DB, isolation_level=None, timeout=5); db.execute("BEGIN IMMEDIATE"); t0 = time.perf_counter()
    print(f"run {run} {datetime.datetime.now().isoformat()} locked; service pid {before['pid']}")
    while time.perf_counter() - t0 < 10: print(f"  +{time.perf_counter()-t0:.1f} s", ask("example.org"), "|", ask("wikipedia.org")); time.sleep(0.5)
    db.execute("ROLLBACK"); db.close(); held = time.perf_counter() - t0; time.sleep(5); after = svc()
    print(f"run {run} held {held:.1f} s; +5 s after release: {after['status']} pid {after['pid']} {'SAME' if after['pid']==before['pid'] else 'RESTARTED'};", ask("example.org"), "|", ask("wikipedia.org"), flush=True)
