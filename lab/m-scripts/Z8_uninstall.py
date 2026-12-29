"""F405, V-AG07: uninstall on the child's machine with the parent password, typed in the VM console.
Steps: copy the two scripts of the merged source to C:\\lab\\pkg, open an elevated PowerShell through the UAC prompt (administrator password),
run Install-WindowsAgent.ps1 -Action RemoveService -Apply, type the parent login and password, leave the TOTP empty.
Usage: Z8_uninstall.py before | open | run [wrong] | again | after"""
from zlab import *
step = sys.argv[1]; out = EV / "Z8-uninstall"; log = Log(out / "Z8-uninstall.log"); ps = PS()
STATE = r"""'service: ' + ((Get-Service OpenGuardKids -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Status)" }) + ''); 'folders: Program Files ' + (Test-Path 'C:\Program Files\OpenGuardKids') + ', ProgramData ' + (Test-Path 'C:\ProgramData\OpenGuardKids'); 'adapter DNS: ' + ((Get-DnsClientServerAddress -InterfaceAlias Ethernet -AddressFamily IPv4).ServerAddresses -join ','); 'firewall rules: ' + (@(Get-NetFirewallRule -DisplayName 'OpenGuard*' -ErrorAction SilentlyContinue).DisplayName -join '; '); 'tray processes: ' + @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*agent_bootstrap.py*tray*' }).Count; 'browser policies: Edge ' + (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -ErrorAction SilentlyContinue).DnsOverHttpsMode + ', Chrome ' + (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' -ErrorAction SilentlyContinue).DnsOverHttpsMode"""
OEM = {"-": 0xBD, "_": (0xBD,), "=": 0xBB, "+": (0xBB,), ".": 0xBE, ",": 0xBC, "/": 0xBF, "\\": 0xDC, ":": (0xBA,), " ": 0x20, "!": (0x31,), "@": (0x32,), "#": (0x33,), "$": (0x34,), "*": (0x38,)}
def keys(text):
    """The console ignores the text that Hyper-V injects (TypeText), so every character is a real key press on the US layout."""
    out = []
    for c in text:
        k = OEM.get(c, ord(c.upper()) if c.isalnum() and c.isascii() else None)
        if k is None: raise SystemExit("a character has no key in OEM")
        out.append(f"Send-Combo 0x10 {k[0]}" if isinstance(k, tuple) else f"Send-Combo 0x10 {k}" if c.isupper() else f"Send-Key {k}")
    ps("; ".join(out + ["Send-Key 0x0D"]))
def state(tag): log(f"{tag}: " + " | ".join(l.strip() for l in ps.guest(STATE).splitlines() if l.strip()))
if step == "before":
    ps.guest("New-Item -ItemType Directory -Force C:\\lab\\pkg\\scripts | Out-Null")
    for f in ("Install-WindowsAgent.ps1", "Set-F2LabNetwork.ps1"): ps(f"Copy-Item -ToSession $s '{MAIN / 'scripts' / f}' C:\\lab\\pkg\\scripts\\{f} -Force")
    state("before"); s = st(); log(f"server: device {db('select id, status from devices where id=?', (s['device'],))}, live credentials {db('select count(*) from device_credentials where device_id=?', (s['device'],))}")
elif step == "open":
    ps("Send-Combo 0x5B 0x52; Start-Sleep -Milliseconds 900"); ps("Send-Text 'powershell'"); ps("Send-Combo 0x11,0x10 0x0D"); time.sleep(3.5); ps.shot(out / "Z8-1-uac.png")
    ps("Send-Text $env:OGK_GUEST_PASSWORD; Send-Key 0x0D"); time.sleep(4); ps.shot(out / "Z8-2-elevated.png")
elif step == "run":
    wrong = sys.argv[2:] == ["wrong"]
    keys(r"powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\pkg\scripts\Install-WindowsAgent.ps1 -Action RemoveService -Apply"); time.sleep(5); ps.shot(LAB / "shots" / "z8-command.png")
    keys(LOGIN); time.sleep(.8); keys((LAB / "parent.txt").read_text().strip() + ("x" if wrong else "")); time.sleep(.8)
    t = time.time(); ps("Send-Key 0x0D"); log(f"login, {'WRONG ' if wrong else ''}password and an empty TOTP typed in the console")
    if wrong: time.sleep(4); ps.shot(out / "Z8-3-wrong-password.png"); state("after the wrong password")
    else:
        end = time.time() + 90
        while time.time() < end and "folders: Program Files False, ProgramData False" not in ps.guest(STATE): time.sleep(1)
        log(f"files removed {time.time() - t:.1f} s after the last key"); time.sleep(1); ps.shot(out / "Z8-4-removed.png"); state("after")
        s = st(); log(f"server: device {db('select id, status from devices where id=?', (s['device'],))}, credentials {db('select count(*) from device_credentials where device_id=? ', (s['device'],))}")
        log("audit: " + "; ".join(f"{datetime.datetime.fromtimestamp(a).strftime('%H:%M:%S')} {b}" for a, b in db("select timestamp, action from audit_logs where child_id=? order by timestamp desc limit 4", (s["child"],))))
elif step == "again":
    t = time.time(); keys(r"powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\pkg\scripts\Install-WindowsAgent.ps1 -Action RemoveService -Apply"); time.sleep(12); ps.shot(out / "Z8-5-second-run.png"); state("after a second run of the same command")
    log(f"server: credentials not revoked {db('select count(*) from device_credentials where device_id=? and revoked_at is null', (st()['device'],))}")
elif step == "after":
    child_session(ps); state("later"); log("as the child: " + as_child(ps, "foreach($n in 'wikipedia.org','example.org','www.google.com'){ $r=Resolve-DnsName $n -Type A -ErrorAction SilentlyContinue; $n + ' ' + (@($r | ForEach-Object { if($_.NameHost){$_.NameHost}else{$_.IPAddress} }) -join ',') }").replace("\n", " | "))
