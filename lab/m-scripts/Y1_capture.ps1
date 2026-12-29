# Guest (admin): capture port 53 on loopback and Ethernet for 45 s while the child types addresses in Edge.
$out='C:\lab\out\Y1'; New-Item -ItemType Directory -Force $out | Out-Null
$ts='C:\Program Files\Wireshark\tshark.exe'; $ifs = & $ts -D 2>&1
$lo = ($ifs | Where-Object { $_ -match 'NPF_Loopback' } | Select-Object -First 1) -replace '^\d+\.\s+(\S+).*$','$1'
$eth = ($ifs | Where-Object { $_ -match '\(Ethernet\)' } | Select-Object -First 1) -replace '^\d+\.\s+(\S+).*$','$1'
ipconfig /flushdns | Out-Null
$p = foreach ($x in @(@($lo,'loopback'),@($eth,'ethernet'))) { Start-Process $ts -ArgumentList '-i',$x[0],'-f','"port 53"','-a','duration:45','-w',"$out\Y1-$($x[1]).pcapng" -PassThru -WindowStyle Hidden }
$p | ForEach-Object { $_.WaitForExit(70000) | Out-Null }
foreach ($f in 'loopback','ethernet') { & $ts -r "$out\Y1-$f.pcapng" -Y dns -T fields -e frame.number -e frame.time -e ip.src -e udp.srcport -e ip.dst -e udp.dstport -e dns.flags.response -e dns.flags.rcode -e dns.qry.type -e dns.qry.name -e dns.cname -e dns.a -E header=y -E separator=';' 2>&1 | Out-File "$out\Y1-$f-dns.txt" -Encoding utf8 }
