#Requires -RunAsAdministrator
# OpenGuard Kids M1 (packet flow) capture inside OGK-Child-A, as in section M1.3 of BaoCaoKyThuatMang.tex.
# Records DNS (port 53) only; changes no network setting. Output in C:\lab\out\:
#   M1-d-capture.etl / .pcapng / .txt   raw capture (pktmon, all components incl. the NIC)
#   M1-queries.txt                       Resolve-DnsName / nslookup output with timestamps (M1-c text)
$ErrorActionPreference = 'Continue'
$out = 'C:\lab\out'
New-Item -ItemType Directory -Force -Path $out | Out-Null
foreach ($name in 'M1-d-capture.etl','M1-d-capture.pcapng','M1-d-capture.txt','M1-queries.txt') {
    if (Test-Path (Join-Path $out $name)) { throw "$name already exists in $out; refusing to overwrite evidence." }
}
$log = Join-Path $out 'M1-queries.txt'
function Note($text) { ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss.fff'), $text) | Out-File $log -Append -Encoding utf8 }

Note "Adapter DNS: $((Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses -join ', ')"
pktmon filter remove | Out-Null
pktmon filter add OGK-DNS -p 53 | Out-File $log -Append -Encoding utf8
Note 'pktmon start'
pktmon start --capture --comp all --pkt-size 0 -f (Join-Path $out 'M1-d-capture.etl') | Out-File $log -Append -Encoding utf8
Start-Sleep -Seconds 2
ipconfig /flushdns | Out-File $log -Append -Encoding utf8

foreach ($name in 'simulated-block-01.test','wikipedia.org','www.google.com') {
    Note "Resolve-DnsName $name -Server 127.0.0.1 -DnsOnly"
    try { Resolve-DnsName $name -Server 127.0.0.1 -DnsOnly -ErrorAction Stop | Format-Table -AutoSize | Out-String | Out-File $log -Append -Encoding utf8 }
    catch { "ERROR: $($_.Exception.Message)" | Out-File $log -Append -Encoding utf8 }
    Start-Sleep -Seconds 1
}
Note 'nslookup www.google.com 127.0.0.1 (M1-c)'
(nslookup www.google.com 127.0.0.1 2>&1) | Out-File $log -Append -Encoding utf8
Start-Sleep -Seconds 2

Note 'pktmon stop'
pktmon stop | Out-File $log -Append -Encoding utf8
pktmon etl2pcap (Join-Path $out 'M1-d-capture.etl') -o (Join-Path $out 'M1-d-capture.pcapng') | Out-File $log -Append -Encoding utf8
pktmon etl2txt (Join-Path $out 'M1-d-capture.etl') -o (Join-Path $out 'M1-d-capture.txt') | Out-File $log -Append -Encoding utf8
pktmon filter remove | Out-Null
Note 'pktmon filter removed'

# Quick facts for the operator (the raw files are the evidence)
$text = Get-Content (Join-Path $out 'M1-d-capture.txt') -Raw
Note ("Packets mentioning 127.0.0.1: {0}; mentioning simulated-block-01: {1}; mentioning wikipedia: {2}" -f `
    ([regex]::Matches($text, '127\.0\.0\.1')).Count, ([regex]::Matches($text, 'simulated-block-01')).Count, ([regex]::Matches($text, 'wikipedia')).Count)
Write-Host "Done. Files in $out" -ForegroundColor Green
Get-ChildItem $out -Filter 'M1-*' | Select-Object Name, Length
