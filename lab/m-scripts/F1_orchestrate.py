"""F1 network loss, 3 runs: disconnect the VM NIC (host Hyper-V), probe the guest at +70 s, reconnect at +90 s,
time the first heartbeat after reconnect from the parent server database (read-only)."""
import datetime, sqlite3, subprocess, sys, time
from pathlib import Path

REPORT = Path(sys.argv[1]); DB = Path(sys.argv[2]); OUT = Path(sys.argv[3])
DEVICE = "5551861f-89df-416c-b040-1868e8d546e2"
QUEUE = REPORT / "lab" / "queue"
log = open(OUT / "F1-orchestrator.log", "a", encoding="utf-8")

def note(text):
    line = f"[{datetime.datetime.now().isoformat(timespec='milliseconds')}] {text}"
    print(line, flush=True); log.write(line + "\n"); log.flush()

def ps(cmd):
    return subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True).stdout.strip()

def last_hb():
    con = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro", uri=True)
    try:
        return con.execute("select last_heartbeat, agent_state from agent_presence where device_id=?", (DEVICE,)).fetchone()
    finally:
        con.close()

PROBE = r'''$ErrorActionPreference='Continue'
$id='__ID__'; $out="C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$f=Join-Path $out "$id.txt"
"probe at $(Get-Date -Format o)" | Out-File $f -Encoding utf8
"LogonUI (lock screen) sessions: " + ((Get-Process LogonUI -ErrorAction SilentlyContinue | ForEach-Object SessionId) -join ',') | Out-File $f -Append -Encoding utf8
"Tray processes: " + (@(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like '*agent_bootstrap.py*tray*' }).Count) | Out-File $f -Append -Encoding utf8
"Service: " + (Get-Service OpenGuardKids).Status | Out-File $f -Append -Encoding utf8
"NIC: " + ((Get-NetAdapter -Name Ethernet).Status) | Out-File $f -Append -Encoding utf8
try { Resolve-DnsName wikipedia.org -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null; "DNS via agent: OK" } catch { "DNS via agent: " + $_.Exception.Message } | Out-File $f -Append -Encoding utf8
"agent.log since __T0__:" | Out-File $f -Append -Encoding utf8
Get-Content "$env:ProgramData\OpenGuardKids\agent.log" | Where-Object { $_ -ge '__T0__' } | Out-File $f -Append -Encoding utf8
Get-Content $f
'''

for run in (1, 2, 3):
    note(f"run {run}: waiting for a fresh heartbeat before disconnecting")
    deadline = time.time() + 180
    while time.time() < deadline:
        hb, state = last_hb()
        if hb and time.time() - hb < 70:
            break
        time.sleep(1)
    note(f"run {run}: last heartbeat {hb} state {state}")
    t0 = time.time(); t0s = datetime.datetime.fromtimestamp(t0).strftime("%Y-%m-%d %H:%M:%S")
    note(f"run {run}: DISCONNECT {ps('Disconnect-VMNetworkAdapter -VMName OGK-Child-A; (Get-VMNetworkAdapter -VMName OGK-Child-A).SwitchName')}")
    time.sleep(70)
    job = f"F1-r{run}-probe"
    (QUEUE / f"{job}.job.ps1").write_text(PROBE.replace("__ID__", job).replace("__T0__", t0s), encoding="utf-8-sig")
    note(f"run {run}: queued guest probe {job}")
    time.sleep(max(0, t0 + 90 - time.time()))
    t1 = time.time()
    note(f"run {run}: RECONNECT {ps('Connect-VMNetworkAdapter -VMName OGK-Child-A -SwitchName OGK-LAN; (Get-VMNetworkAdapter -VMName OGK-Child-A).SwitchName')} (offline {t1 - t0:.1f} s)")
    recovered = None
    while time.time() - t1 < 240:
        hb, state = last_hb()
        if hb and hb >= int(t1):
            recovered = hb; break
        time.sleep(0.5)
    delay = "none within 240 s" if recovered is None else f"{recovered - t1:.1f} s"
    note(f"run {run}: first heartbeat after reconnect at {recovered} -> {delay} after reconnect (server time, 1 s resolution), state {state}")
    time.sleep(75)
note("F1 done")
