"""F2 parent server down, 3 runs (host). Kills only the LAN server process tree started for these measurements,
probes the guest at +45 s, restarts the same server command at +60 s, then times HTTPS-ready and the agent's
first heartbeat / quota lease after ready (read-only DB). Usage: F2_orchestrate.py REPORT MAIN OUT"""
import datetime, json, os, sqlite3, ssl, subprocess, sys, time, urllib.request
from pathlib import Path

REPORT, MAIN, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
DB = MAIN / "data" / "lan.sqlite3"; CA = MAIN / "data" / "lan-ca.pem"
URL = "https://192.168.2.216:8443/"
DEVICE = "5551861f-89df-416c-b040-1868e8d546e2"
QUEUE = REPORT / "lab" / "queue"; SHOT = REPORT / "lab" / "m-scripts" / "vm-shot.ps1"
SERVER = [str(MAIN / ".venv" / "Scripts" / "python.exe"), "run_lan_server.py", "--host", "192.168.2.216", "--port", "8443",
          "--no-export", "--no-browser", "--no-tailscale-https"]
OUT.mkdir(parents=True, exist_ok=True)
log = open(OUT / "F2-orchestrator.log", "a", encoding="utf-8")
ctx = ssl.create_default_context(cafile=str(CA))


def note(text):
    line = f"[{datetime.datetime.now().isoformat(timespec='milliseconds')}] {text}"
    print(line, flush=True); log.write(line + "\n"); log.flush()


def ps(cmd):
    return subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True).stdout.strip()


def db_one(sql, *args):
    con = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro", uri=True)
    try:
        return con.execute(sql, args).fetchone()
    finally:
        con.close()


def up():
    try:
        with urllib.request.urlopen(URL, context=ctx, timeout=1) as r:
            return r.status == 200
    except Exception:
        return False


def server_pids():
    out = ps("Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object { $_.CommandLine -like '*run_lan_server.py*--port 8443*' -or $_.CommandLine -like '*server.app.serve*--port 8443*' } | ForEach-Object { \"$($_.ProcessId) $($_.ParentProcessId)\" }")
    return [tuple(map(int, l.split())) for l in out.splitlines() if l.strip()]


PROBE = r'''$id = '__ID__'; $out = "C:\lab\out\$id"; New-Item -ItemType Directory -Force -Path $out | Out-Null
$f = Join-Path $out "$id.txt"
$lines = @()
$lines += "probe at $(Get-Date -Format o)"
$lines += "LogonUI sessions: " + ((Get-Process LogonUI -ErrorAction SilentlyContinue | ForEach-Object { "$($_.SessionId)@$($_.StartTime.ToString('HH:mm:ss'))" }) -join ',')
$lines += "Tray processes: " + @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -like '*agent_bootstrap.py*tray*' }).Count
$lines += "Service: " + (Get-Service OpenGuardKids).Status
$lines += "Adapter DNS: " + ((Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses -join ';')
$dns = 'OK'
try { Resolve-DnsName wikipedia.org -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null } catch { $dns = $_.Exception.Message }
$lines += "DNS via agent (wikipedia.org): $dns"
$lines += "agent.log since __T0__:"
$lines += (Get-Content "$env:ProgramData\OpenGuardKids\agent.log" | Where-Object { $_ -ge '__T0__' })
$lines | Out-File $f -Encoding utf8
Get-Content $f
'''

if "--check-probe" in sys.argv:
    print(PROBE.replace("__ID__", "x").replace("__T0__", "2026-12-21 00:00:00")); sys.exit(0)

for run in (1, 2, 3):
    note(f"run {run}: waiting for a fresh heartbeat and a running server")
    deadline = time.time() + 180
    while time.time() < deadline:
        hb, state = db_one("select last_heartbeat, agent_state from agent_presence where device_id=?", DEVICE)
        if up() and time.time() - hb < 70:
            break
        time.sleep(1)
    note(f"run {run}: server up={up()}, last heartbeat {hb} state {state}")
    pids = server_pids()
    roots = sorted({p for p, parent in pids if parent not in {q for q, _ in pids}})
    t0 = time.time(); t0s = datetime.datetime.fromtimestamp(t0).strftime("%Y-%m-%d %H:%M:%S")
    for root in roots:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(root)], capture_output=True, text=True)
    note(f"run {run}: KILLED server tree roots {roots} (all pids {pids})")
    while up():
        time.sleep(0.1)
    note(f"run {run}: HTTPS down confirmed (+{time.time() - t0:.2f} s); remaining server pids {server_pids()}")
    time.sleep(max(0, t0 + 45 - time.time()))
    job = f"F2-r{run}-probe"
    (QUEUE / f"{job}.job.ps1").write_text(PROBE.replace("__ID__", job).replace("__T0__", t0s), encoding="utf-8-sig")
    note(f"run {run}: queued guest probe {job}")
    if run == 1:
        note(f"run {run}: console {ps(f'& \"{SHOT}\" -Out \"{OUT / f"F2-r{run}-console-plus50s.png"}\"')}")
    time.sleep(max(0, t0 + 60 - time.time()))
    srv_log = open(OUT / f"F2-r{run}-server.log", "w", encoding="utf-8")
    t1 = time.time()
    proc = subprocess.Popen(SERVER, cwd=str(MAIN), stdout=srv_log, stderr=subprocess.STDOUT,
                            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    note(f"run {run}: START server pid {proc.pid} (down for {t1 - t0:.1f} s)")
    while not up():
        if time.time() - t1 > 120:
            note(f"run {run}: server not ready within 120 s"); break
        time.sleep(0.2)
    t2 = time.time()
    note(f"run {run}: HTTPS ready +{t2 - t1:.2f} s after start")
    hb_after = lease_after = None
    while time.time() - t2 < 240 and (hb_after is None or lease_after is None):
        if hb_after is None:
            hb, state = db_one("select last_heartbeat, agent_state from agent_presence where device_id=?", DEVICE)
            if hb >= int(t2):
                hb_after = hb
        if lease_after is None:
            con = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro", uri=True)
            vals = [json.loads(e)["payload"]["valid_from"] for (e,) in con.execute(
                "select envelope from quota_leases where device_id=?", (DEVICE,))]
            con.close()
            later = [v for v in vals if v >= int(t2)]
            if later:
                lease_after = min(later)
        time.sleep(0.5)
    fmt = lambda v: "none within 240 s" if v is None else f"{v - t2:+.1f} s after ready ({v - t1:+.1f} s after start)"
    note(f"run {run}: first heartbeat {hb_after} -> {fmt(hb_after)}, state {state}; first lease {lease_after} -> {fmt(lease_after)} (server time, 1 s resolution)")
    time.sleep(75)
note(f"F2 done; final server pid {proc.pid} keeps running while this process lives")
