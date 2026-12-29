# Read-only: system time change events (Kernel-General 1, Security 4616) and W32Time state since 04:30.
$id = 'T-timechange'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$f = Join-Path $out 'T-timechange.txt'
$lines = @()
$lines += "collected at $(Get-Date -Format o)"
$lines += "== System: Microsoft-Windows-Kernel-General id 1 (time changed), newest 20"
try {
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 1 } -MaxEvents 20 -ErrorAction Stop
    $lines += ($ev | ForEach-Object { "logged {0:o} :: {1}" -f $_.TimeCreated, ($_.Message -replace '\s+', ' ') })
} catch { $lines += "none: $($_.Exception.Message)" }
$lines += "== Security 4616 (system time changed), newest 20"
try {
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4616 } -MaxEvents 20 -ErrorAction Stop
    $lines += ($ev | ForEach-Object { "logged {0:o} :: {1}" -f $_.TimeCreated, ($_.Message -replace '\s+', ' ') })
} catch { $lines += "none: $($_.Exception.Message)" }
$lines += "== Time-Service log, newest 15"
try {
    $ev = Get-WinEvent -LogName 'System' -MaxEvents 400 -ErrorAction Stop | Where-Object { $_.ProviderName -like '*Time-Service*' } | Select-Object -First 15
    $lines += ($ev | ForEach-Object { "logged {0:o} id={1} :: {2}" -f $_.TimeCreated, $_.Id, ($_.Message -replace '\s+', ' ') })
} catch { $lines += "error: $($_.Exception.Message)" }
$lines += "== w32tm /query /status"
$lines += (w32tm /query /status 2>&1)
$lines += "== W32Time service"
$lines += (Get-CimInstance Win32_Service -Filter "Name='W32Time'" | ForEach-Object { "state=$($_.State) start=$($_.StartMode)" })
$lines += "== agent.log 04:37:00 .. 04:44:00 (guest clock; 2026-12-22 lines included)"
$lines += (Get-Content "$env:ProgramData\OpenGuardKids\agent.log" | Where-Object { ($_ -ge '2026-12-21 04:37:00' -and $_ -le '2026-12-21 04:44:00') -or $_ -like '2026-12-22*' })
$lines | Out-File $f -Encoding utf8
Get-Content $f
