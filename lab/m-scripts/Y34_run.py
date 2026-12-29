import sys
from vmlab import *
EV = HERE.parents[1] / "docs/evidence/vm/2026-12-28"; PY = r"C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe"
step = sys.argv[1]; log = Log(EV / {"lock": "Y3", "boot": "Y4"}[step] / f"{step}.log"); ps = PS()
dns = lambda: ps.guest("(Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses -join ','").split()[0:1]
tail = lambda n: ps.guest(rf"Get-Content $env:ProgramData\OpenGuardKids\agent.log -Tail {n}")
if step == "lock":
    ps.guest("Stop-Service OpenGuardKids")
    for f in ("protocol", "quota"): ps(f"Copy-Item -ToSession $s '{MAIN / 'agent' / (f + '.py')}' 'C:\\Program Files\\OpenGuardKids\\agent\\{f}.py' -Force")
    ps.guest("Start-Service OpenGuardKids"); time.sleep(15); log(f"DNS {dns()}")
    ps(f"Copy-Item -ToSession $s '{HERE / 'Y3_lockdb.py'}' C:\\lab\\Y3_lockdb.py -Force"); log(ps.guest(f"& '{PY}' C:\\lab\\Y3_lockdb.py")); log(tail(12))
    log(ps.guest("Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';Id=7031,7034;StartTime=(Get-Date).AddMinutes(-3)} -ErrorAction SilentlyContinue | Format-List TimeCreated,Message") or "no service crash event in the last 3 minutes")
else:
    for run in (1, 2, 3):
        ps(f"Disconnect-VMNetworkAdapter -VMName {VM}"); log(f"run {run}: NIC OFF, reboot"); ps.guest("Restart-Computer -Force"); time.sleep(15); ps.connect(); time.sleep(8)
        ps.signin(); end = time.time() + 60
        while time.time() < end and "no network" not in tail(3): time.sleep(1)
        log(f"run {run}: signed in, DNS {dns()}\n{tail(3)}"); time.sleep(5)
        ps(f"Connect-VMNetworkAdapter -VMName {VM} -SwitchName OGK-LAN"); t = time.time(); log(f"run {run}: NIC ON")
        while time.time() - t < 90 and dns() != ["127.0.0.1"]: time.sleep(0.1)
        log(f"run {run}: adapter DNS {dns()} after {time.time() - t:.1f} s")
        time.sleep(3); log(ps.guest("foreach($n in 'example.org','wikipedia.org'){ try { $n + ' -> ' + ((Resolve-DnsName $n -Type A -DnsOnly -ErrorAction Stop).IPAddress -join ',') } catch { $n + ' -> ' + $_.Exception.Message } }") + "\n" + tail(4))
    log("firewall rules: " + ps.guest("(Get-NetFirewallRule -DisplayName 'OpenGuard Kids*').DisplayName"))
