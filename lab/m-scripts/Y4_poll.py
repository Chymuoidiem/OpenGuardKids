"""Guest: poll example.org at the agent and the adapter DNS every 0.2 s for 45 s; print changes."""
import datetime, time, winreg
import dns.message, dns.query, dns.rcode
last = None; end = time.time() + 45
while time.time() < end:
    try: r = dns.rcode.to_text(dns.query.udp(dns.message.make_query("example.org", "A"), "127.0.0.1", timeout=1).rcode())
    except Exception as e: r = type(e).__name__
    if r != last: print(f"{time.time():.3f} {r}", flush=True); last = r
    time.sleep(0.2)
