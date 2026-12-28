"""Guest: ask a name the filter blocks through the agent and directly at outside resolvers (ports 53 and 853)."""
import datetime, getpass, sys
import dns.message, dns.query, dns.rcode
name, out = sys.argv[1:3]
lines = [f"{datetime.datetime.now().isoformat()} user={getpass.getuser()} name={name}"]
m = lambda: dns.message.make_query(name, "A")
CA = r"C:\lab\cacert.pem"
def q(label, f):
    try: r = f(); lines.append(f"{label}: {dns.rcode.to_text(r.rcode())} {[i.to_text() for a in r.answer for i in a]}")
    except Exception as e: lines.append(f"{label}: {type(e).__name__} {e}")
q("agent 127.0.0.1:53 UDP", lambda: dns.query.udp(m(), "127.0.0.1", timeout=4))
for ip in ("8.8.8.8", "1.1.1.1", "192.168.2.1"):
    q(f"{ip}:53 UDP", lambda: dns.query.udp(m(), ip, timeout=4))
    q(f"{ip}:53 TCP", lambda: dns.query.tcp(m(), ip, timeout=4))
q("1.1.1.1:853 DoT", lambda: dns.query.tls(m(), "1.1.1.1", timeout=6, server_hostname="cloudflare-dns.com", verify=CA))
q("8.8.8.8:853 DoT", lambda: dns.query.tls(m(), "8.8.8.8", timeout=6, server_hostname="dns.google", verify=CA))
open(out, "w", encoding="utf-8").write("\n".join(lines) + "\n"); print("\n".join(lines))
