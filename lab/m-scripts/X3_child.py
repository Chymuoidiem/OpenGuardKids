"""Guest, as ogk.child: real DNS-over-TLS queries, and a request through an HTTP proxy (lab proxy on the host)."""
import datetime, getpass, subprocess, sys
import dns.message, dns.query, dns.rcode
mode, out, name = sys.argv[1:4]; lines = [f"{datetime.datetime.now().isoformat()} user={getpass.getuser()} mode={mode}"]
def q(label, f):
    try: r = f(); lines.append(f"{label}: {dns.rcode.to_text(r.rcode())} {[i.to_text() for a in r.answer for i in a]}")
    except Exception as e: lines.append(f"{label}: {type(e).__name__} {e}")
m = lambda: dns.message.make_query(name, "A")
q(f"{name} via agent 127.0.0.1", lambda: dns.query.udp(m(), "127.0.0.1", timeout=4))
if mode == "dot":
    q(f"{name} DoT 1.1.1.1:853", lambda: dns.query.tls(m(), "1.1.1.1", timeout=6, server_hostname="cloudflare-dns.com", verify=r"C:\lab\cacert.pem"))
    q(f"{name} DoT 8.8.8.8:853", lambda: dns.query.tls(m(), "8.8.8.8", timeout=6, server_hostname="dns.google", verify=r"C:\lab\cacert.pem"))
else:
    for label, extra in (("no proxy", []), ("lab proxy", ["-x", "http://192.168.2.216:8443"])):
        r = subprocess.run(["curl.exe", "-sS", "-m", "10", "-o", "NUL", "-w", "HTTP %{http_code} bytes %{size_download}", *extra, f"https://{name}/"], capture_output=True, text=True)
        lines.append(f"curl https://{name}/ {label}: exit {r.returncode} {r.stdout} {r.stderr.strip()}")
open(out, "w", encoding="utf-8").write("\n".join(lines) + "\n")
