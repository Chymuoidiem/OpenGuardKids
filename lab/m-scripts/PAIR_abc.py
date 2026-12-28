"""Pair OGK-Child-A with parent abc / its child profile (approved by the user 28/12). Usage: PAIR_abc.py <out dir>"""
import re, sys
from pathlib import Path
from vmlab import *
log = Log(Path(sys.argv[1]) / "PAIR.log"); ps = PS(); api = parent()
ps(f"Copy-Item -ToSession $s '{HERE / 'repair_pair.py'}' C:\\lab\\repair_pair.py -Force")
status, data, _ = api("POST", "/enroll/create", {"child_id": CHILD, "consent_version": "privacy-v1"}); assert status == 201, status
out = ps.guest(r"""Stop-Service OpenGuardKids -WarningAction SilentlyContinue; (Get-Service OpenGuardKids).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60));
$a=New-ScheduledTaskAction -Execute 'C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe' -Argument 'C:\lab\repair_pair.py """ + data["code"] + r"""';
$p=New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest; Register-ScheduledTask -TaskName ogk-pair -Action $a -Principal $p -Force | Out-Null; Start-ScheduledTask ogk-pair; Start-Sleep 1;
while((Get-ScheduledTask ogk-pair).State -eq 'Running'){Start-Sleep -Milliseconds 300}; Get-Content C:\lab\out\pair.txt; Unregister-ScheduledTask ogk-pair -Confirm:$false; Start-Service OpenGuardKids; (Get-Service OpenGuardKids).Status""".replace("\n", " "))
log(out.replace(data["code"], "********"))
m = re.search(r"new device: (\S+)", out); print("DEVICE", m and m[1])
