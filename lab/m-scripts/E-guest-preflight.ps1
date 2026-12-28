#Requires -RunAsAdministrator
# OpenGuard Kids M1-M6 measurements, Phase 1 (guest side). READ-ONLY: changes nothing in the VM.
# Run inside OGK-Child-A as the guest Administrator. Output: C:\lab\out\E-guest-preflight.txt
$ErrorActionPreference = 'Continue'
$out = 'C:\lab\out'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$file = Join-Path $out 'E-guest-preflight.txt'
function Section($title) { "`r`n===== $title =====" | Out-File $file -Append -Encoding utf8 }
"Collected: $(Get-Date -Format o) on $env:COMPUTERNAME by $env:USERNAME" | Out-File $file -Encoding utf8

Section 'E3 guest Windows'
Get-ComputerInfo -Property OsName,OsVersion,OsBuildNumber,OsDisplayVersion,CsNumberOfLogicalProcessors,CsTotalPhysicalMemory |
    Format-List | Out-File $file -Append -Encoding utf8

Section 'Service OpenGuardKids'
$svc = Get-CimInstance Win32_Service -Filter "Name='OpenGuardKids'"
if ($svc) {
    $svc | Select-Object Name,State,StartMode,StartName,ProcessId | Format-List | Out-File $file -Append -Encoding utf8
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($svc.ProcessId)"
    "Service command line: $($proc.CommandLine)" | Out-File $file -Append -Encoding utf8
    "Service session id: $($proc.SessionId)" | Out-File $file -Append -Encoding utf8
    $exe = $proc.ExecutablePath
    if ($exe) {
        "Agent python: $exe" | Out-File $file -Append -Encoding utf8
        (& $exe -c "import sys, importlib.metadata as m; print(sys.version); [print(p, m.version(p)) for p in ('dnspython','psutil','pywin32')]" 2>&1) |
            Out-File $file -Append -Encoding utf8
    }
    & sc.exe qfailure OpenGuardKids | Out-File $file -Append -Encoding utf8
} else { 'Service OpenGuardKids NOT INSTALLED' | Out-File $file -Append -Encoding utf8 }

Section 'Tray processes (any session)'
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" |
    Select-Object ProcessId,SessionId,CommandLine | Format-List | Out-File $file -Append -Encoding utf8

Section 'Adapter DNS (E6)'
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } |
    Select-Object InterfaceAlias,ServerAddresses | Format-Table -AutoSize | Out-File $file -Append -Encoding utf8
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } |
    Select-Object InterfaceAlias,IPAddress,PrefixLength | Format-Table -AutoSize | Out-File $file -Append -Encoding utf8

Section 'Agent config (origin, dns_auto, upstream) - secrets not printed'
$data = Join-Path $env:ProgramData 'OpenGuardKids'
foreach ($name in 'config.json','f2-network-backup.json') {
    $path = Join-Path $data $name
    if (Test-Path $path) {
        try {
            $json = Get-Content $path -Raw | ConvertFrom-Json
            foreach ($key in 'origin','dns_auto','upstream','interface','adapters') {
                if ($json.PSObject.Properties.Name -contains $key) {
                    "$name :: $key = " + ($json.$key | ConvertTo-Json -Compress -Depth 5) | Out-File $file -Append -Encoding utf8
                }
            }
            "$name :: keys = " + (($json.PSObject.Properties.Name) -join ', ') | Out-File $file -Append -Encoding utf8
        } catch { "$name unreadable: $($_.Exception.Message)" | Out-File $file -Append -Encoding utf8 }
    } else { "$name not present" | Out-File $file -Append -Encoding utf8 }
}

Section 'Installed agent file hashes (to identify the git commit, E5)'
$root = Join-Path $env:ProgramFiles 'OpenGuardKids'
foreach ($rel in 'agent\runtime.py','agent\quota.py','agent\tray.py','agent\child_board.py','agent\filter_policy.py',
                 'agent\dns_proxy.py','agent\protocol.py','install_child_agent.py','scripts\benchmark_m4.py') {
    $path = Join-Path $root $rel
    if (Test-Path $path) {
        $bytes = [IO.File]::ReadAllBytes($path)
        $text = [Text.Encoding]::UTF8.GetString($bytes) -replace "`r`n", "`n"
        $sha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-','').ToLower()
        "$rel  sha256(LF)=$sha  modified=$((Get-Item $path).LastWriteTime.ToString('o'))" | Out-File $file -Append -Encoding utf8
    } else { "$rel  MISSING" | Out-File $file -Append -Encoding utf8 }
}

Section 'Test-WindowsAgentVm.ps1 -Stage CheckService'
$check = 'C:\lab\Test-WindowsAgentVm.ps1'
if (Test-Path $check) { (& powershell -NoProfile -ExecutionPolicy Bypass -File $check -Stage CheckService 2>&1) | Out-File $file -Append -Encoding utf8 }
else { 'Test-WindowsAgentVm.ps1 not copied' | Out-File $file -Append -Encoding utf8 }

Write-Host "Done. Results: $file" -ForegroundColor Green
