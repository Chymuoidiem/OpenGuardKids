"""Usage: Y12_run.py before|deploy|after|edge  (passwords from env)"""
import sys, threading, time
from vmlab import *
EV = HERE.parents[1] / "docs/evidence/vm/2026-12-28"
PY = r"C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe"
step = sys.argv[1]; TAG = os.environ.get("OGK_TAG", ""); log = Log(EV / "Y2" / "Y12.log"); ps = PS()
ps("$cc=New-Object System.Management.Automation.PSCredential('ogk.child',(ConvertTo-SecureString $env:OGK_CHILD_PASSWORD -AsPlainText -Force))")
def state(): return ps.guest(r"(query user 2>$null); (Get-Service OpenGuardKids).Status; (Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses; Get-Content $env:ProgramData\OpenGuardKids\agent.log -Tail 4; netsh advfirewall firewall show rule name=all dir=out | Select-String 'OpenGuard'")
def signin():
    if "ogk.child" not in ps.guest("(query user 2>$null) -join ' '"): ps.signin()
    end = time.time() + 120
    while time.time() < end:
        if "127.0.0.1" in ps.guest("(Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses"): return True
        time.sleep(1)
    return False
def direct(tag):
    ps(f"Copy-Item -ToSession $s '{HERE / 'Y2_direct.py'}' C:\\lab\\Y2_direct.py -Force; $c=New-PSSession -VMName {VM} -Credential $cc")
    for who, sess in (("child", "$c"), ("admin", "$s")):
        r = ps(f"Invoke-Command -Session {sess} {{ & '{PY}' C:\\lab\\Y2_direct.py example.org $env:TEMP\\y2.txt }} | Out-String -Width 300")
        (EV / "Y2" / f"Y2-{tag}-{who}.txt").write_text(r + "\n", encoding="utf-8"); log(f"{tag} {who}:\n{r}")
    ps("Remove-PSSession $c")
if step == "before":
    log(f"filter on: {signin()}"); log(state()); direct("before")
elif step == "deploy":
    ps.guest("Stop-Service OpenGuardKids")
    for f in ("connection_cutter", "runtime", "storage", "windows_service"):
        ps(f"Copy-Item -ToSession $s '{MAIN / 'agent' / (f + '.py')}' 'C:\\Program Files\\OpenGuardKids\\agent\\{f}.py' -Force")
    ps.guest("Start-Service OpenGuardKids"); time.sleep(20); log(f"filter on: {signin()}"); log(state())
    log(ps.guest(r"Get-ChildItem 'C:\Program Files\OpenGuardKids\agent\*.py' | Get-FileHash | ForEach-Object { $_.Hash + ' ' + (Split-Path $_.Path -Leaf) }"))
elif step == "after":
    log(state()); direct("after" + TAG)
    log(ps.guest("Get-NetFirewallRule -DisplayName 'OpenGuard Kids*' | ForEach-Object { $u=($_ | Get-NetFirewallSecurityFilter).LocalUser; $p=$_ | Get-NetFirewallPortFilter; $_.DisplayName + ' | ' + $_.Action + ' ' + $_.Direction + ' ' + $p.Protocol + ' ' + ($p.RemotePort -join ',') + ' | ' + $u }"))
elif step == "edge":
    ps(f"Copy-Item -ToSession $s '{HERE / 'Y1_capture.ps1'}' C:\\lab\\Y1_capture.ps1 -Force")
    ps("$j=Invoke-Command -Session (New-PSSession -VMName OGK-Child-A -Credential $cred) -AsJob { powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\Y1_capture.ps1 }")
    time.sleep(6)
    ps("Send-Combo 0x5B 0x52; Start-Sleep -Milliseconds 900; Send-Text 'msedge about:blank'; Send-Key 0x0D"); time.sleep(6)
    for i, url in enumerate(("example.org", "wikipedia.org")):
        ps("Send-Combo 0x11 0x4C; Start-Sleep -Milliseconds 400"); log(f"typing {url} in the Edge address bar")
        ps(f"Send-Text '{url}'; Send-Key 0x0D"); time.sleep(8); ps.shot(EV / "Y1" / f"Y1-edge-{i+1}-{url}.png")
    log(ps("$j | Wait-Job -Timeout 90 | Receive-Job"))
    ps(f"Copy-Item -FromSession $s 'C:\\lab\\out\\Y1\\*' '{EV / 'Y1'}' -Force")
