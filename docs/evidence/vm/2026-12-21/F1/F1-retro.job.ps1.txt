# F1 after-the-fact evidence (read-only): lock screens started, agent.log during the 3 outages.
$id = 'F1-retro'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$f = Join-Path $out 'F1-retro.txt'
$lines = @()
$lines += "collected at $(Get-Date -Format o)"
$lines += "== LogonUI processes (Id, SessionId, StartTime)"
$lines += (Get-Process LogonUI -ErrorAction SilentlyContinue | ForEach-Object { "{0} session={1} start={2:o}" -f $_.Id, $_.SessionId, $_.StartTime })
$lines += "== query user"
$lines += (query user 2>&1 | Out-String)
$lines += "== Security log 4800/4801 (workstation locked/unlocked) since 04:10"
try {
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4800, 4801; StartTime = [datetime]'2026-12-21 04:10:00' } -ErrorAction Stop
    $lines += ($ev | ForEach-Object { "{0:o} id={1}" -f $_.TimeCreated, $_.Id })
} catch {
    $lines += "no 4800/4801 events: $($_.Exception.Message)"
}
$lines += "== agent.log 2026-12-21 04:10:00 .. 04:22:00"
$lines += (Get-Content "$env:ProgramData\OpenGuardKids\agent.log" | Where-Object { $_ -ge '2026-12-21 04:10:00' -and $_ -le '2026-12-21 04:22:00' })
$lines | Out-File $f -Encoding utf8
Get-Content $f
