# Phase 7 read-only check of the VM after all tests.
$id = 'Z-final-check'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$f = Join-Path $out 'Z-final-check.txt'
$lines = @()
$lines += "guest time: $((Get-Date).ToString('o'))"
$lines += "w32tm source: " + ((w32tm /query /source 2>&1) -join ' ')
$svc = Get-CimInstance Win32_Service -Filter "Name='OpenGuardKids'"
$lines += "service: state=$($svc.State) pid=$($svc.ProcessId) start=$($svc.StartMode)"
$lines += "tray processes: " + @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like '*agent_bootstrap.py*tray*' }).Count
$lines += "adapter: " + ((Get-NetAdapter -Name Ethernet).Status) + "; DNS " + ((Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses -join ';')
$dns = 'OK'
try { Resolve-DnsName wikipedia.org -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null } catch { $dns = $_.Exception.Message }
$lines += "DNS via agent (wikipedia.org): $dns"
$blk = 'resolved (unexpected)'
try { Resolve-DnsName simulated-block-01.test -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null } catch { $blk = $_.Exception.Message }
$lines += "DNS via agent (simulated-block-01.test): $blk"
$lines += "LogonUI sessions: " + ((Get-Process LogonUI -ErrorAction SilentlyContinue | ForEach-Object { "$($_.SessionId)@$($_.StartTime.ToString('HH:mm:ss'))" }) -join ',')
$lines += "sessions: " + ((query user 2>&1) -join ' | ')
$lines += "agent.log tail:"
$lines += (Get-Content "$env:ProgramData\OpenGuardKids\agent.log" -Tail 8)
$lines | Out-File $f -Encoding utf8
Get-Content $f
