"""Offline boot, 3 runs: time from NIC reconnect until the agent blocks example.org. Waits WAIT s offline first."""
from vmlab import *
EV = HERE.parents[1] / "docs/evidence/vm/2026-12-28/Y4"; log = Log(EV / sys.argv[1]); ps = PS()
PY = r"C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe"
(HERE / "Y4_poll.py").write_text('''"""Guest: poll example.org at the agent and the adapter DNS every 0.2 s for 45 s; print changes."""
import datetime, time, winreg
import dns.message, dns.query, dns.rcode
last = None; end = time.time() + 45
while time.time() < end:
    try: r = dns.rcode.to_text(dns.query.udp(dns.message.make_query("example.org", "A"), "127.0.0.1", timeout=1).rcode())
    except Exception as e: r = type(e).__name__
    if r != last: print(f"{time.time():.3f} {r}", flush=True); last = r
    time.sleep(0.2)
''', encoding="utf-8")
ps(f"Copy-Item -ToSession $s '{HERE / 'Y4_poll.py'}' C:\\lab\\Y4_poll.py -Force")
for run in (1, 2, 3):
    ps(f"Disconnect-VMNetworkAdapter -VMName {VM}"); ps.guest("Restart-Computer -Force"); time.sleep(15); ps.connect(); time.sleep(8); ps.signin()
    end = time.time() + 60
    while time.time() < end and "no network" not in ps.guest(r"Get-Content $env:ProgramData\OpenGuardKids\agent.log -Tail 3"): time.sleep(1)
    time.sleep(10); _, off = ps.offset()
    ps(f"$j=Invoke-Command -Session $s -AsJob {{ & '{PY}' C:\\lab\\Y4_poll.py }}"); time.sleep(1)
    ps(f"Connect-VMNetworkAdapter -VMName {VM} -SwitchName OGK-LAN"); t = time.time()
    r = ps("($j | Wait-Job -Timeout 60 | Receive-Job) -join \"`n\"")
    log(f"run {run}: NIC on; agent answers: " + "; ".join(f"{float(a) - off - t:+.1f} s {b}" for a, b in (l.split() for l in r.splitlines() if l[:2] == "17" or l[:1] == "1")))
