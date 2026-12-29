"""29/12 set-up: test family on the throw-away server, merged agent code into the VM, pairing. Usage: Z0_setup.py"""
import hashlib, re
from zlab import *
log = Log(EV / "Z0" / "Z0-setup.log"); api = api_client(register=True)
s, child, _ = api("POST", "/children", {"nickname": "Bé thử nghiệm"}, {"Idempotency-Key": str(uuid.uuid4())}); assert s == 201, s
st(child=child["id"], device=None); log(f"test child created on the throw-away server: {child['id']}")
v, _ = policy(api, child["id"], lambda d: d.update(quota={"weekday_sec": 180, "weekend_sec": 180}), wait=0); log(f"policy version {v}: quota 180 s on weekdays and weekends, everything else default")
ps = PS(); rtt, off = ps.offset(); log(f"guest-host clock offset {off*1000:.1f} ms (min rtt {rtt*1000:.1f} ms)")
log("commit under test: merge of origin/main into fix/dns-offline-boot-db-locked; base " + subprocess.run(["git", "-C", str(MAIN), "rev-parse", "--short", "HEAD", "MERGE_HEAD"], capture_output=True, text=True).stdout.replace("\n", " "))
root = r"C:\Program Files\OpenGuardKids"
listing = ps.guest(rf"Get-ChildItem '{root}' -Recurse -File | Where-Object {{ $_.FullName -notmatch '\\\.venv\\|__pycache__' }} | Get-FileHash | ForEach-Object {{ $_.Hash + '|' + $_.Path.Substring({len(root) + 1}) }}")
changed, same, extra = [], 0, []
for line in listing.splitlines():
    if "|" not in line: continue
    digest, rel = line.strip().split("|", 1); local = MAIN / rel.replace("\\", "/")
    if not local.is_file(): extra.append(rel); continue
    if hashlib.sha256(local.read_bytes()).hexdigest().upper() == digest: same += 1
    else: changed.append(rel)
log(f"installed files equal to the merged source: {same}; different: {changed}; only in the VM: {extra}")
ps.guest("Stop-Service OpenGuardKids -WarningAction SilentlyContinue; (Get-Service OpenGuardKids).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60))")
for rel in changed:
    ps(f"Copy-Item -ToSession $s '{MAIN / rel.replace(chr(92), '/')}' '{root}\\{rel}' -Force")
ps(f"Copy-Item -ToSession $s '{HERE / 'repair_pair.py'}' C:\\lab\\repair_pair.py -Force")
s, code, _ = api("POST", "/enroll/create", {"child_id": child["id"], "consent_version": "privacy-v1"}); assert s == 201, s
out = ps.guest(r"""$a=New-ScheduledTaskAction -Execute 'C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe' -Argument 'C:\lab\repair_pair.py """ + code["code"] + r"""'; $p=New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest; Register-ScheduledTask -TaskName ogk-pair -Action $a -Principal $p -Force | Out-Null; Start-ScheduledTask ogk-pair; Start-Sleep 1; while((Get-ScheduledTask ogk-pair).State -eq 'Running'){Start-Sleep -Milliseconds 300}; Get-Content C:\lab\out\pair.txt; Unregister-ScheduledTask ogk-pair -Confirm:$false; Start-Service OpenGuardKids; (Get-Service OpenGuardKids).Status""")
log(out.replace(code["code"], "********")); m = re.search(r"new device: ([0-9a-f-]{36})", out); assert m, "not paired"
st(device=m[1]); log(f"paired: device {m[1]}")
log(ps.guest(r"(query user 2>$null) -join ' / '; Get-Content $env:ProgramData\OpenGuardKids\agent.log -Tail 6; $h=(Get-FileHash C:\Windows\System32\notepad.exe).Hash; 'notepad.exe SHA-256 ' + $h; (Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version"))
