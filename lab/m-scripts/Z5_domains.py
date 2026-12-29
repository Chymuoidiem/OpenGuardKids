"""F2: the 60 names of tests/f2_domains.csv through the installed agent, asked in the child's account. Also SafeSearch with nslookup.
Verdict = what the agent answered at 127.0.0.1 (rcode) and what the Windows resolver gives a program. The upstream answer (asked by the
administrator, who is not filtered by the firewall rule) separates a block from a name that does not exist. Usage: Z5_domains.py"""
import csv
from zlab import *
log = Log(EV / "Z5-domains" / "Z5-domains.log"); ps = PS(); child_session(ps); api = api_client(); s = st(); t0 = int(time.time())
GUEST = r'''import csv,sys,time,socket,dns.message,dns.query,dns.rcode
rows=list(csv.DictReader(open(r"C:\lab\f2_domains.csv",encoding="utf-8"))); server=sys.argv[1]; out=csv.writer(open(sys.argv[2],"w",newline="",encoding="utf-8"))
out.writerow(["suite","domain","category","expected","rcode","answers","ms","windows_resolver"])
for r in rows:
    q=dns.message.make_query(r["domain"],"A"); t=time.perf_counter(); code="timeout"; n=0
    for _ in range(3):
        try: a=dns.query.udp(q,server,timeout=4); code=dns.rcode.to_text(a.rcode()); n=sum(len(x) for x in a.answer); break
        except Exception as e: code=type(e).__name__
    ms=round((time.perf_counter()-t)*1000,1)
    try: w=socket.gethostbyname(r["domain"])
    except OSError as e: w="error %s"%e.errno
    out.writerow([r["suite"],r["domain"],r["category"],r["expected"],code,n,ms,w])
'''
(LAB / "dom.py").write_text(GUEST, encoding="utf-8")
for name, src in (("dom.py", LAB / "dom.py"), ("f2_domains.csv", MAIN / "tests/f2_domains.csv")): ps(f"Copy-Item -ToSession $s '{src}' C:\\lab\\{name} -Force")
log("who asks: " + as_child(ps, "whoami; (Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses"))
log(as_child(ps, rf"& '{PY}' C:\lab\dom.py 127.0.0.1 $env:TEMP\agent.csv; Get-Content $env:TEMP\agent.csv -Raw").strip()[:200]); ps("Copy-Item -FromSession $c 'C:\\Users\\ogk.child\\AppData\\Local\\Temp\\agent.csv' '%s' -Force" % (LAB / "agent.csv"))
ps.guest(rf"& '{PY}' C:\lab\dom.py 192.168.2.1 C:\lab\out\upstream.csv"); ps(f"Copy-Item -FromSession $s 'C:\\lab\\out\\upstream.csv' '{LAB / 'upstream.csv'}' -Force")
agent = list(csv.DictReader(open(LAB / "agent.csv", encoding="utf-8"))); up = {r["domain"]: r for r in csv.DictReader(open(LAB / "upstream.csv", encoding="utf-8"))}
time.sleep(12); seen = {r[2] for r in events(s["child"], t0 - 2, ("blocked_domain",))}
rows = []
for r in agent:
    u = up[r["domain"]]["rcode"]
    blocked = r["rcode"] == "NXDOMAIN" and (u != "NXDOMAIN" or any(r["domain"] == x or r["domain"].endswith("." + x) or x.endswith(r["domain"]) for x in seen))
    actual = "block" if blocked else "allow" if r["rcode"] in ("NOERROR", "NXDOMAIN") else "error"
    rows.append({**r, "upstream_rcode": u, "actual": actual, "result": "PASS" if actual == r["expected"] else "FAIL"})
with open(EV / "Z5-domains" / "Z5-60-domains.csv", "w", newline="", encoding="utf-8") as f: d = csv.DictWriter(f, rows[0].keys()); d.writeheader(); d.writerows(rows)
main = [r for r in rows if r["suite"] == "main"]; must = [r for r in main if r["expected"] == "block"]; edu = [r for r in main if r["category"] == "education"]
log(f"main set: {sum(r['result'] == 'PASS' for r in main)}/{len(main)} as expected; must-block {sum(r['actual'] == 'block' for r in must)}/{len(must)}; education wrongly blocked {sum(r['actual'] == 'block' for r in edu)}/{len(edu)}; extra set {sum(r['result'] == 'PASS' for r in rows if r['suite'] == 'extra')}/{len(rows) - len(main)}")
for r in rows:
    if r["result"] != "PASS": log(f"NOT AS EXPECTED: {r}")
out = as_child(ps, "foreach($n in 'www.google.com','www.google.com.vn','www.bing.com','www.youtube.com'){ \"> nslookup $n\"; nslookup $n 2>&1 | Out-String }")
(EV / "Z4-safesearch").mkdir(exist_ok=True); (EV / "Z4-safesearch" / "Z4-nslookup-child.txt").write_text(out, encoding="utf-8"); log("nslookup as the child:\n" + out)
