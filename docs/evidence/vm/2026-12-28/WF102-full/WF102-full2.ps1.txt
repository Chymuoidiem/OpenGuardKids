# W-F1-02 re-measure (D105 counter fix): same phases as WF102-full.ps1 (active 15, idle 10, locked 10, active 25 min).
# Differences: recorder filters the device; the host is kept awake by this process; host disk space is logged.
param([string]$Out, [string]$Device)
. (Join-Path $PSScriptRoot 'vm-input.ps1')
Add-Type -Namespace W -Name P -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint f);'
[W.P]::SetThreadExecutionState([uint32]2147483649) | Out-Null
$Q = Join-Path $PSScriptRoot '..\queue'
$log = Join-Path $Out 'WF102-full-phases.log'
function Note($t) { ("[{0}] {1} (C: free {2:N1} GB)" -f (Get-Date -Format 'o'), $t, ((Get-PSDrive C).Free/1GB)) | Tee-Object -FilePath $log -Append }
function Start-Jiggle { Remove-Item (Join-Path $Q 'STOP-JIGGLE') -ErrorAction SilentlyContinue
    Start-Process powershell -ArgumentList '-NoProfile', '-File', "`"$PSScriptRoot\jiggle.ps1`"" -PassThru -WindowStyle Hidden }
$py = 'C:\Users\Admin\Documents\Coding\Project MMT\OpenGuardKids-main\.venv\Scripts\python.exe'
$db = 'C:\Users\Admin\Documents\Coding\Project MMT\OpenGuardKids-main\data\lan.sqlite3'
$j = Start-Jiggle; Note "jiggler pid $($j.Id)"
Start-Sleep -Seconds 45
$rec = Start-Process $py -ArgumentList '-I', "`"$PSScriptRoot\WF102-rec2.py`"", "`"$db`"", "`"$Out\WF102-full-heartbeats.csv`"", '3780', $Device -PassThru -WindowStyle Hidden
Note "heartbeat recorder pid $($rec.Id) started (3780 s)"
$t0 = Get-Date
function WaitUntil($min) { $w = ($t0.AddMinutes($min) - (Get-Date)).TotalSeconds; if ($w -gt 0) { Start-Sleep -Seconds $w } }
Note 'PHASE 1 active start (jiggler running)'
WaitUntil 15
New-Item -ItemType File -Force (Join-Path $Q 'STOP-JIGGLE') | Out-Null
Note 'PHASE 2 idle start (jiggler stopped, no input)'
WaitUntil 25
Send-Combo @(0x5B) 0x4C
Note 'PHASE 3 locked start (Win+L)'
Start-Sleep -Seconds 5; Save-Shot (Join-Path $Out 'WF102-locked.png') | Out-Null
WaitUntil 35
Send-Key 0x20; Start-Sleep -Seconds 3; Send-Text '123'; Send-Key 0x0D
Note 'PHASE 4 unlock typed; active start'
$j = Start-Jiggle; Note "jiggler restarted pid $($j.Id)"
Start-Sleep -Seconds 10; Save-Shot (Join-Path $Out 'WF102-after-unlock.png') | Out-Null
WaitUntil 60
Note 'END of phases'
$rec.WaitForExit(600000) | Out-Null
New-Item -ItemType File -Force (Join-Path $Q 'STOP-JIGGLE') | Out-Null
Note 'recorder finished, jiggler stopped'
