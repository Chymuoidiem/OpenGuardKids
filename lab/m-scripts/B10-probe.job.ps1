# B10 guest probe: one HttpClient (keep-alive) requests an allowed Wikipedia page every 0.5 s for 120 s.
$id = 'B10-probe'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$f = Join-Path $out 'B10-probe.csv'
"guest_time,ok,status,error" | Out-File $f -Encoding utf8
Add-Type -AssemblyName System.Net.Http
$h = New-Object System.Net.Http.HttpClient; $h.Timeout = [TimeSpan]::FromSeconds(3)
$end = (Get-Date).AddSeconds(120)
while ((Get-Date) -lt $end) {
    $t = (Get-Date).ToString('o')
    try { $r = $h.GetAsync('https://en.wikipedia.org/wiki/Special:BlankPage').GetAwaiter().GetResult(); "$t,1,$([int]$r.StatusCode)," | Out-File $f -Append -Encoding utf8; $r.Dispose() }
    catch { $m = ($_.Exception.GetBaseException().Message -replace ',', ';'); "$t,0,,$m" | Out-File $f -Append -Encoding utf8 }
    Start-Sleep -Milliseconds 500
}
Get-Content "$env:ProgramData\OpenGuardKids\agent.log" -Tail 15 | Out-File (Join-Path $out 'B10-agent-log-tail.txt') -Encoding utf8
"done"
