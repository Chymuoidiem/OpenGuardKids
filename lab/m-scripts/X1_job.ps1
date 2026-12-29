# Guest (admin), 28/12 second round: DNS with/without agent on the same names, then CPU/RSS idle. Read-only for the system.
$out='C:\lab\out\X1'; New-Item -ItemType Directory -Force $out | Out-Null
$py='C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe'; $b='C:\lab\benchmark_m4.py'; $n='C:\lab\names-allowed-45.txt'
function Pass($id,$server){ ipconfig /flushdns | Out-Null; "$(Get-Date -Format o) $id server=$server"; & $py $b dns --server $server --names $n --samples 45 --out "$out\$id.csv" 2>&1 | % { "$_" } }
Pass 'X1-1-direct-first' '192.168.2.1'
Pass 'X1-2-direct' '192.168.2.1'
Pass 'X1-3-agent-cold' '127.0.0.1'
Pass 'X1-4-agent-warm' '127.0.0.1'
"$(Get-Date -Format o) idle 60 x 1 s"; & $py $b process --service OpenGuardKids --samples 60 --interval 1 --out "$out\X1-process-idle.csv" 2>&1 | % { "$_" }
"$(Get-Date -Format o) END"
