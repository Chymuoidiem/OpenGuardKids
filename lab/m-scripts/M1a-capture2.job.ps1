# M1-a: capture DNS on the Npcap loopback adapter and on Ethernet at the same time (tshark), while resolving
# the blocked test name, an allowed name and a SafeSearch name through the agent at 127.0.0.1.
$id = 'M1a-capture2'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$ts = 'C:\Program Files\Wireshark\tshark.exe'
$log = Join-Path $out 'M1a-run.txt'
$ifs = & $ts -D 2>&1
$ifs | Out-File $log -Encoding utf8
$lo = ($ifs | Where-Object { $_ -match 'NPF_Loopback' } | Select-Object -First 1) -replace '^\d+\.\s+(\S+).*$', '$1'
$eth = ($ifs | Where-Object { $_ -match '\(Ethernet\)' } | Select-Object -First 1) -replace '^\d+\.\s+(\S+).*$', '$1'
"loopback=$lo ethernet=$eth" | Out-File $log -Append -Encoding utf8
$p1 = Start-Process $ts -ArgumentList '-i', $lo, '-f', '"port 53"', '-a', 'duration:25', '-w', "$out\M1a-loopback.pcapng" -PassThru -NoNewWindow -RedirectStandardError "$out\tshark-$((Get-Random)).err.txt"
$p2 = Start-Process $ts -ArgumentList '-i', $eth, '-f', '"port 53"', '-a', 'duration:25', '-w', "$out\M1a-ethernet.pcapng" -PassThru -NoNewWindow -RedirectStandardError "$out\tshark-$((Get-Random)).err.txt"
Start-Sleep -Seconds 6
ipconfig /flushdns | Out-Null
"[$(Get-Date -Format o)] queries start" | Out-File $log -Append -Encoding utf8
foreach ($n in 'simulated-block-01.test', 'wikipedia.org', 'www.google.com') {
    try { (Resolve-DnsName $n -Server 127.0.0.1 -DnsOnly -Type A -ErrorAction Stop | Format-Table -AutoSize | Out-String) | Out-File $log -Append -Encoding utf8 }
    catch { "$n : $($_.Exception.Message)" | Out-File $log -Append -Encoding utf8 }
    Start-Sleep -Seconds 1
}
"[$(Get-Date -Format o)] queries end" | Out-File $log -Append -Encoding utf8
$p1.WaitForExit(60000) | Out-Null; $p2.WaitForExit(60000) | Out-Null
foreach ($f in 'loopback', 'ethernet') {
    & $ts -r "$out\M1a-$f.pcapng" -Y dns -T fields -e frame.number -e frame.time_relative -e ip.src -e udp.srcport -e tcp.srcport -e ip.dst -e udp.dstport -e tcp.dstport -e dns.flags.response -e dns.flags.rcode -e dns.qry.name -e dns.cname -e dns.a -E header=y -E separator=';' 2>&1 |
        Out-File "$out\M1a-$f-dns.txt" -Encoding utf8
}
Copy-Item "$out\M1a-loopback.pcapng" 'C:\Users\Public\M1a-loopback.pcapng' -Force
Copy-Item "$out\M1a-ethernet.pcapng" 'C:\Users\Public\M1a-ethernet.pcapng' -Force
Get-Content $log, "$out\M1a-loopback-dns.txt", "$out\M1a-ethernet-dns.txt"
