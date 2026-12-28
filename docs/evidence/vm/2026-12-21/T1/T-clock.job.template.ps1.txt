# T1/T2 clock change in the guest (admin). __ID__ / __ACTION__ / __HOSTMS__ are filled in by the host before queuing.
# Undo: the restore job sets the clock to the host's time, then the host re-enables Hyper-V Time Synchronization.
$id = '__ID__'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$f = Join-Path $out "$id.txt"
$lines = @()
$before = Get-Date
$lines += "guest time before: $($before.ToString('o'))"
$lines += "w32time status: " + ((w32tm /query /source 2>&1) -join ' ')
switch ('__ACTION__') {
    'back3h'  { $r = Set-Date -Date $before.AddHours(-3) }
    'fwd1d'   { $r = Set-Date -Date $before.AddDays(1) }
    'restore' { $hostNow = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]'__HOSTMS__').LocalDateTime; $r = Set-Date -Date $hostNow }
}
$lines += "action: __ACTION__ -> Set-Date returned $($r.ToString('o'))"
$lines += "guest time after: $((Get-Date).ToString('o'))"
$lines | Out-File $f -Encoding utf8
Get-Content $f
