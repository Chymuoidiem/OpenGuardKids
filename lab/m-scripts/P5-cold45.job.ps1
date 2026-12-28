# P5 re-measure 28/12: DNS via agent, cold cache, 45 distinct allowed names (so that n >= 30 valid even with SERVFAIL).
# Agent service restarted first: its DNS cache is in memory only, so every name is a first query to the agent.
$out = 'C:\lab\out\P5-cold45'; New-Item -ItemType Directory -Force $out | Out-Null
$py = 'C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe'
"START $(Get-Date -Format o); service pid $((Get-CimInstance Win32_Service -Filter "Name='OpenGuardKids'").ProcessId)"
ipconfig /flushdns | Out-Null
& $py C:\lab\benchmark_m4.py dns --server 127.0.0.1 --names C:\lab\names-allowed-45.txt --samples 45 --out "$out\P5-dns-agent-cold45.csv" 2>&1 | ForEach-Object { "$_" }
"END $(Get-Date -Format o)"
