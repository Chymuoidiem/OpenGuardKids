# W-F1-02 (host-timed phases): active 15 min, idle 10 min, locked 10 min, active 25 min. Reference = host clock.
# Records every heartbeat (agent quota_used, server ledger) via WF102-partial.py-like polling, plus phase boundaries.
param([string]$Out)
. (Join-Path $PSScriptRoot 'vm-input.ps1')
$Q = Join-Path $PSScriptRoot '..\queue'
$log = Join-Path $Out 'WF102-full-phases.log'
function Note($t) { ("[{0}] {1}" -f (Get-Date -Format 'o'), $t) | Tee-Object -FilePath $log -Append }
$py = 'C:\Users\Admin\Documents\Coding\Project MMT\OpenGuardKids-main\.venv\Scripts\python.exe'
$db = 'C:\Users\Admin\Documents\Coding\Project MMT\OpenGuardKids-main\data\lan.sqlite3'
$rec = Start-Process $py -ArgumentList '-I', "`"$PSScriptRoot\WF102-partial.py`"", "`"$db`"", "`"$Out\WF102-full-heartbeats.csv`"", '3780' -PassThru -WindowStyle Hidden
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
Remove-Item (Join-Path $Q 'STOP-JIGGLE') -ErrorAction SilentlyContinue
$j = Start-Process powershell -ArgumentList '-NoProfile', '-File', "`"$PSScriptRoot\jiggle.ps1`"" -PassThru -WindowStyle Hidden
Note "jiggler restarted pid $($j.Id)"
Start-Sleep -Seconds 10; Save-Shot (Join-Path $Out 'WF102-after-unlock.png') | Out-Null
WaitUntil 60
Note 'END of phases'
$rec.WaitForExit(600000) | Out-Null
Note 'recorder finished'
