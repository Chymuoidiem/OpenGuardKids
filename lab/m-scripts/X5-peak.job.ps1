# P2/P4: agent CPU/RSS under load. While this samples the service for 60 s, the host opens 10 Edge tabs
# (allowed Wikipedia articles) in the child's console and scrolls; this job also resolves the 30 allowed names twice.
$ErrorActionPreference = 'Continue'
$id = 'X5-peak'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = Join-Path $out 'X5-run.log'
function Note($t) { ("[{0}] {1}" -f (Get-Date -Format o), $t) | Out-File $log -Append -Encoding utf8 }
$venv = 'C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe'
if (Test-Path $venv) { $py = $venv } else { $py = 'C:\Program Files\Python312\python.exe' }
$bench = 'C:\lab\benchmark_m4.py'; $names = 'C:\lab\names-allowed-30.txt'
Note "START sampler: process --service OpenGuardKids --samples 60 --interval 1"
$p = Start-Process -FilePath $py -ArgumentList @($bench, 'process', '--service', 'OpenGuardKids', '--samples', '60', '--interval', '1', '--out', "$out\X5-process-peak.csv") -NoNewWindow -PassThru -RedirectStandardOutput "$out\X5-sampler.out.txt" -RedirectStandardError "$out\X5-sampler.err.txt"
Start-Sleep -Seconds 10
foreach ($pass in 1, 2) {
    ipconfig /flushdns | Out-Null
    Note "DNS pass $pass (30 allowed names via 127.0.0.1)"
    (& $py $bench dns --server 127.0.0.1 --names $names --samples 30 --out "$out\X5-dns-load-pass$pass.csv" 2>&1) | ForEach-Object { "$_" } | Out-File $log -Append -Encoding utf8
}
$p.WaitForExit(120000) | Out-Null
Note "END sampler exit=$($p.ExitCode)"
Note "edge processes in session 3: $(@(Get-Process msedge -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq 3 }).Count)"
Get-Content "$out\X5-sampler.out.txt"
Get-Content $log

