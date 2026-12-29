# Phase 3: P5 (DNS via agent, cold), P6 (warm), P7 (direct upstream), then P1/P3 (agent idle CPU/RAM).
$ErrorActionPreference = 'Continue'
$id = 'P3-dns-idle'
$out = "C:\lab\out\$id"
New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = Join-Path $out 'P3-run.log'
function Note($t) { ("[{0}] {1}" -f (Get-Date -Format o), $t) | Out-File $log -Append -Encoding utf8 }
$venv = 'C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe'
if (Test-Path $venv) { $py = $venv } else { $py = 'C:\Program Files\Python312\python.exe' }
Note "python: $py"
(& $py -c "import sys, dns.version, psutil, win32service; print(sys.version.split()[0], 'dnspython', dns.version.version, 'psutil', psutil.__version__)" 2>&1) | Out-File $log -Append -Encoding utf8
$bench = 'C:\lab\benchmark_m4.py'; $names = 'C:\lab\names-allowed-30.txt'
$upstream = ((Get-Content "$env:ProgramData\OpenGuardKids\config.json" -Raw | ConvertFrom-Json).dns_auto.upstream)
Note "upstream from config: $upstream; adapter DNS: $((Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses -join ',')"
function Bench($label, $argsList) {
    Note "START $label :: $($argsList -join ' ')"
    (& $py $bench @argsList 2>&1) | ForEach-Object { "$_" } | Tee-Object -FilePath $log -Append | Out-Null
    Note "END $label"
}
ipconfig /flushdns | Out-Null; Note 'ipconfig /flushdns'
Bench 'P5 cold' @('dns','--server','127.0.0.1','--names',$names,'--samples','30','--out',"$out\P5-dns-agent-cold.csv")
Bench 'P6 warm' @('dns','--server','127.0.0.1','--names',$names,'--samples','30','--out',"$out\P6-dns-agent-warm.csv")
ipconfig /flushdns | Out-Null; Note 'ipconfig /flushdns'
Bench 'P7 direct' @('dns','--server',$upstream,'--names',$names,'--samples','30','--out',"$out\P7-dns-direct.csv")
$users = (quser 2>&1) -join ' | '; Note "sessions: $users"
Bench 'P1/P3 idle' @('process','--service','OpenGuardKids','--samples','60','--interval','1','--out',"$out\P1-process-idle.csv")
Get-Content $log
