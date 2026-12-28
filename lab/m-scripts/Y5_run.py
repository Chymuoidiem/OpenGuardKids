"""M5 on the new build. Usage: Y5_run.py net|server|kill DEVICE. Same method as F1/F2/F3 of 21/12."""
import json, sqlite3, ssl, urllib.request
from vmlab import *
EV = HERE.parents[1] / ("docs/evidence/vm/2026-12-28/" + os.environ.get("OGK_Y5_DIR", "Y5")); step, DEVICE = sys.argv[1:3]
log = Log(EV / f"Y5-{step}.log"); ps = PS(); DB = MAIN / "data/lan.sqlite3"
def rows(sql):
    con = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro", uri=True)
    try: return con.execute(sql, (DEVICE,)).fetchall()
    finally: con.close()
hb = lambda: rows("select last_heartbeat, agent_state from agent_presence where device_id=?")[0]
lease = lambda since: min((v for v in (json.loads(e)["payload"]["valid_from"] for (e,) in rows("select envelope from quota_leases where device_id=?")) if v >= since), default=None)
wake = lambda: ps("Send-Key 0x10")
PROBE = r'''"LogonUI sessions: " + ((Get-Process LogonUI -ErrorAction SilentlyContinue | % SessionId) -join ','); "Tray: " + @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | ? { $_.CommandLine -like '*agent_bootstrap.py*tray*' }).Count; "Service: " + (Get-Service OpenGuardKids).Status + " pid " + (Get-CimInstance Win32_Service -Filter "Name='OpenGuardKids'").ProcessId; "Adapter DNS: " + ((Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias Ethernet).ServerAddresses -join ';'); foreach($n in 'example.org','wikipedia.org'){ try { $n + ' via agent: ' + ((Resolve-DnsName $n -Type A -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop).IPAddress -join ',') } catch { $n + ' via agent: ' + $_.Exception.Message } }; Get-Content $env:ProgramData\OpenGuardKids\agent.log -Tail 3'''
def recovered(t, label):
    h = l = None; end = time.time() + 120
    while time.time() < end and (h is None or l is None):
        a, state = hb()
        if h is None and a >= int(t): h = a
        l = l or lease(int(t)); time.sleep(0.3)
    log(f"{label}: first heartbeat {'none' if h is None else f'{h - t:+.1f} s'} state {state}; first lease {'none' if l is None else f'{l - t:+.1f} s'} (server time, 1 s resolution)")
def fresh():
    wake(); end = time.time() + 90
    while time.time() < end and time.time() - hb()[0] > 65: time.sleep(1)
    log(f"steady: heartbeat age {time.time() - hb()[0]:.0f} s, state {hb()[1]}")
if step == "net":
    for run in (1, 2, 3):
        fresh(); t0 = time.time(); ps(f"Disconnect-VMNetworkAdapter -VMName {VM}"); log(f"run {run}: NIC OFF")
        for _ in range(3): time.sleep(20); wake()
        log(f"run {run} probe at +{time.time()-t0:.0f} s:\n{ps.guest(PROBE)}"); ps.shot(EV / f"Y5-net-r{run}.png")
        time.sleep(max(0, t0 + 90 - time.time())); ps(f"Connect-VMNetworkAdapter -VMName {VM} -SwitchName OGK-LAN"); t = time.time(); log(f"run {run}: NIC ON after {t - t0:.1f} s"); wake()
        recovered(t, f"run {run} after reconnect"); time.sleep(10)
elif step == "server":
    ctx = ssl.create_default_context(cafile=str(MAIN / "data/lan-ca.pem"))
    def up():
        try: return urllib.request.urlopen("https://192.168.2.216:8443/", context=ctx, timeout=1).status == 200
        except Exception: return False
    find = r'''Get-CimInstance Win32_Process -Filter "Name='python.exe'" | ? { $_.CommandLine -like '*run_lan_server.py*--port 8443*' -or $_.CommandLine -like '*server.app.serve*--port 8443*' } | % { "$($_.ProcessId)" }'''
    for run in (1, 2, 3):
        fresh(); pids = ps(find).split(); t0 = time.time()
        for p in pids: subprocess.run(["taskkill", "/F", "/PID", p], capture_output=True)
        while up(): time.sleep(0.1)
        log(f"run {run}: server killed {pids}, HTTPS down +{time.time() - t0:.2f} s")
        time.sleep(20); wake(); time.sleep(20); wake(); log(f"run {run} probe at +{time.time()-t0:.0f} s:\n{ps.guest(PROBE)}"); ps.shot(EV / f"Y5-server-r{run}.png")
        time.sleep(max(0, t0 + 60 - time.time())); t1 = time.time()
        subprocess.Popen([str(MAIN / ".venv/Scripts/python.exe"), "run_lan_server.py", "--host", "192.168.2.216", "--port", "8443", "--no-export", "--no-browser", "--no-tailscale-https"], cwd=str(MAIN), stdin=subprocess.DEVNULL, stdout=open(EV / f"server-r{run}.tmp", "w"), stderr=subprocess.STDOUT, env={**{k: v for k, v in os.environ.items() if not k.startswith("OGK_")}, "PYTHONIOENCODING": "utf-8"}, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        while not up() and time.time() - t1 < 60: time.sleep(0.1)
        t2 = time.time(); log(f"run {run}: start command after {t1 - t0:.1f} s; HTTPS ready +{t2 - t1:.2f} s after it"); wake(); recovered(t1, f"run {run} after the start command"); time.sleep(8)
else:
    ps("Invoke-Command -Session $s { Remove-Item C:\\lab\\out\\F3 -Recurse -ErrorAction SilentlyContinue }") if False else None
    src = (HERE / "F3.job.ps1").read_text(encoding="utf-8-sig").replace("$id = 'F3'", "$id = 'Y5F3' + (Get-Date -Format HHmm)"); (EV / "Y5-kill.job.ps1.txt").write_text(src, encoding="utf-8-sig")
    wake(); ps(f"Copy-Item -ToSession $s '{EV / 'Y5-kill.job.ps1.txt'}' C:\\lab\\Y5-kill.ps1 -Force"); log(ps.guest("powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\Y5-kill.ps1"))
    ps(f"Copy-Item -FromSession $s 'C:\\lab\\out\\Y5F3*\\*' '{EV}' -Force"); log(ps.guest("(Get-NetFirewallRule -DisplayName 'OpenGuard Kids*').DisplayName; (query user) -join ' '"))
log("done")
