# F3: agent (service) killed with Stop-Process -Force, 3 runs. Undo: Start-Service if SCM does not restart it.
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

$id = 'F3'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$csv = Join-Path $out 'F3-agent-kill-timeline.csv'; $sum = Join-Path $out 'F3-summary.txt'
$jobStart = Get-Date
foreach ($run in 1..3) {
    if (-not (WaitSteady 240)) { "run $run : system not steady before kill" | Out-File $sum -Append; continue }
    Start-Sleep -Seconds 5
    $old = (Get-CimInstance Win32_Service -Filter "Name='OpenGuardKids'").ProcessId
    $oldTray = ((Tray) | ForEach-Object ProcessId) -join ';'
    $t0 = Get-Date
    Stop-Process -Id $old -Force
    $tSvc = $null; $tTray = $null; $tDns = $null; $tDnsDown = $null; $manual = $null
    while (((Get-Date) - $t0).TotalSeconds -lt 240) {
        $s = Snap $run $t0; $s | Export-Csv $csv -Append -NoTypeInformation
        if (-not $s.dns_ok -and -not $tDnsDown) { $tDnsDown = $s.since_s }
        if ($s.service -eq 'Running' -and $s.service_pid -and $s.service_pid -ne $old -and -not $tSvc) { $tSvc = $s.since_s }
        if ($s.tray_count -ge 1 -and $s.tray_pid -and $s.tray_pid -ne $oldTray -and -not $tTray) { $tTray = $s.since_s }
        if ($tSvc -and $s.dns_ok -and -not $tDns) { $tDns = $s.since_s }
        if ($tSvc -and $tTray -and $tDns) { break }
        if (-not $tSvc -and ((Get-Date) - $t0).TotalSeconds -ge 90 -and -not $manual) {
            $manual = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2); Start-Service OpenGuardKids -ErrorAction SilentlyContinue }
        Start-Sleep -Milliseconds 250
    }
    ("run {0}: kill at {1}; first DNS failure +{2}s; service running again +{3}s; new tray +{4}s; DNS resolves again +{5}s; manual Start-Service at +{6}s" -f `
        $run, $t0.ToString('o'), $tDnsDown, $tSvc, $tTray, $tDns, $manual) | Out-File $sum -Append -Encoding utf8
    Start-Sleep -Seconds 20
}
Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$jobStart} -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -eq 'Service Control Manager' -and $_.Message -like '*OpenGuard*' } |
    Select-Object TimeCreated, Id, Message | Export-Csv (Join-Path $out 'F3-scm-events.csv') -NoTypeInformation
Get-Content "$env:ProgramData\OpenGuardKids\agent.log" | Where-Object { $_ -ge $jobStart.ToString('yyyy-MM-dd HH:mm:ss') } | Out-File (Join-Path $out 'F3-agent-log-excerpt.txt') -Encoding utf8
Get-Content $sum
