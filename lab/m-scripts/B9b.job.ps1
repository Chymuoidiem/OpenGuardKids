# B9b: the child's own Tray process is killed (a Standard User can kill its own process), 3 runs.
# Undo: Start-Service OpenGuardKids if the service stopped and did not come back.
$ErrorActionPreference = 'Continue'
function Tray { @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like '*agent_bootstrap.py*tray*' }) }
function DnsOk {
    try { Resolve-DnsName wikipedia.org -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null; $true } catch { $false } }
function Snap($run, $t0) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='OpenGuardKids'"
    $tr = Tray
    [pscustomobject]@{ run = $run; t = (Get-Date).ToString('o'); since_s = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
        service = $svc.State; service_pid = $svc.ProcessId; tray_count = @($tr).Count; tray_pid = (($tr | ForEach-Object ProcessId) -join ';')
        dns_ok = (DnsOk); adapter_dns = ((Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses -join ';') }
}
function WaitSteady($maxSec) {
    $end = (Get-Date).AddSeconds($maxSec)
    while ((Get-Date) -lt $end) {
        $svc = Get-CimInstance Win32_Service -Filter "Name='OpenGuardKids'"
        if ($svc.State -eq 'Running' -and @(Tray).Count -eq 1 -and (DnsOk)) { return $true }
        Start-Sleep -Milliseconds 500 }
    return $false
}

$id = 'B9b'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$csv = Join-Path $out 'B9b-tray-kill-timeline.csv'; $sum = Join-Path $out 'B9b-summary.txt'
$jobStart = Get-Date
foreach ($run in 1..3) {
    if (-not (WaitSteady 240)) { "run $run : system not steady before kill" | Out-File $sum -Append; continue }
    Start-Sleep -Seconds 5
    $oldSvc = (Get-CimInstance Win32_Service -Filter "Name='OpenGuardKids'").ProcessId
    $tray = Tray; $oldTray = ($tray | ForEach-Object ProcessId) -join ';'
    $t0 = Get-Date
    $tray | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    $tTray = $null; $tSvcStop = $null; $tSvcBack = $null; $manual = $null; $tDnsChange = $null
    while (((Get-Date) - $t0).TotalSeconds -lt 240) {
        $s = Snap $run $t0; $s | Export-Csv $csv -Append -NoTypeInformation
        if ($s.service -ne 'Running' -and -not $tSvcStop) { $tSvcStop = $s.since_s }
        if ($s.adapter_dns -ne '127.0.0.1' -and -not $tDnsChange) { $tDnsChange = $s.since_s }
        if ($s.service -eq 'Running' -and $s.service_pid -ne $oldSvc -and -not $tSvcBack) { $tSvcBack = $s.since_s }
        if ($s.tray_count -ge 1 -and $s.tray_pid -ne $oldTray -and -not $tTray) { $tTray = $s.since_s }
        if ($tTray -and $s.dns_ok -and $s.service -eq 'Running') { break }
        if (-not $tTray -and ((Get-Date) - $t0).TotalSeconds -ge 120 -and -not $manual) {
            $manual = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2); Start-Service OpenGuardKids -ErrorAction SilentlyContinue }
        Start-Sleep -Milliseconds 250
    }
    ("run {0}: tray killed at {1}; service left Running +{2}s; adapter DNS changed from 127.0.0.1 +{3}s; service running with new PID +{4}s; new tray +{5}s; manual Start-Service at +{6}s" -f `
        $run, $t0.ToString('o'), $tSvcStop, $tDnsChange, $tSvcBack, $tTray, $manual) | Out-File $sum -Append -Encoding utf8
    Start-Sleep -Seconds 20
}
Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$jobStart} -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -eq 'Service Control Manager' -and $_.Message -like '*OpenGuard*' } |
    Select-Object TimeCreated, Id, Message | Export-Csv (Join-Path $out 'B9b-scm-events.csv') -NoTypeInformation
Get-Content "$env:ProgramData\OpenGuardKids\agent.log" | Where-Object { $_ -ge $jobStart.ToString('yyyy-MM-dd HH:mm:ss') } | Out-File (Join-Path $out 'B9b-agent-log-excerpt.txt') -Encoding utf8
Get-Content $sum
