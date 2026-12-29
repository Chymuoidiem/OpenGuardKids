"""F3/F4 deletion with the installed agent. Usage: Z7_delete.py pair <nickname> | offline | online | after-restore <child id>
offline: the VM's network adapter is disconnected first, the parent deletes the profile, the adapter is connected again.
Local traces are read as administrator in the guest: agent_state rows, event queue and quota tables in ProgramData."""
import re
from zlab import *
step = sys.argv[1]; log = Log(EV / "Z7-delete" / f"Z7-{step}.log"); api = api_client(); out = EV / "Z7-delete"
LOCAL = r'''
import sqlite3, os, json
p = os.path.join(os.environ["ProgramData"], "OpenGuardKids", "agent.sqlite3")
c = sqlite3.connect("file:" + p.replace("\\", "/") + "?mode=ro", uri=True, timeout=5)
print(json.dumps({t: c.execute(f"select count(*) from {t}").fetchone()[0] for (t,) in c.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%'").fetchall()}))
'''
(LAB / "local_rows.py").write_text(LOCAL)
def local(ps):
    ps(f"Copy-Item -ToSession $s '{LAB / 'local_rows.py'}' C:\\lab\\local_rows.py -Force")
    return ps.guest("& '" + PY + "' C:\\lab\\local_rows.py 2>&1 | ForEach-Object { [string]$_ }").strip()
def nic(ps, on): ps("Connect-VMNetworkAdapter -VMName OGK-Child-A -SwitchName $global:sw" if on else "$global:sw=(Get-VMNetworkAdapter -VMName OGK-Child-A).SwitchName; Disconnect-VMNetworkAdapter -VMName OGK-Child-A")
def counts(child):
    """Rows that still mention the child in every server table with a child_id column, plus the profile itself."""
    con = sqlite3.connect(f"file:{(LAB / 'lab.sqlite3').as_posix()}?mode=ro", uri=True); r = {}
    for (t,) in con.execute("select name from sqlite_master where type='table'").fetchall():
        cols = [c[1] for c in con.execute(f"pragma table_info({t})")]
        key = "id" if t == "children" else "child_id" if "child_id" in cols else None
        if key: r[t] = con.execute(f"select count(*) from {t} where {key}=?", (child,)).fetchone()[0]
    con.close(); return r
def reauth(): 
    s, r, _ = api("POST", "/auth/reauth", {"password": PW, "purpose": "data-delete"}); assert s == 200, (s, r); return r["reauth_token"]
def show(t): return t and datetime.datetime.fromtimestamp(t).strftime("%H:%M:%S")
def pair(nickname):
    ps = PS(); s, child, _ = api("POST", "/children", {"nickname": nickname}, {"Idempotency-Key": str(uuid.uuid4())}); assert s == 201, s
    s, code, _ = api("POST", "/enroll/create", {"child_id": child["id"], "consent_version": "privacy-v1"}); assert s == 201, s
    ps.guest("Stop-Service OpenGuardKids -WarningAction SilentlyContinue; (Get-Service OpenGuardKids).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60))")
    text = ps.guest(r"""$a=New-ScheduledTaskAction -Execute 'C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe' -Argument 'C:\lab\repair_pair.py """ + code["code"] + r"""'; $p=New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest; Register-ScheduledTask -TaskName ogk-pair -Action $a -Principal $p -Force | Out-Null; Start-ScheduledTask ogk-pair; Start-Sleep 1; while((Get-ScheduledTask ogk-pair).State -eq 'Running'){Start-Sleep -Milliseconds 300}; Get-Content C:\lab\out\pair.txt; Unregister-ScheduledTask ogk-pair -Confirm:$false; Start-Service OpenGuardKids; (Get-Service OpenGuardKids).Status""")
    m = re.search(r"new device: ([0-9a-f-]{36})", text); assert m, text.replace(code["code"], "********")
    st(child=child["id"], device=m[1]); log(f"paired to a new test profile {child['id']}, device {m[1]}")
def delete(offline):
    ps = PS(); child = st()["child"]; log(f"profile {child}; server rows before: {counts(child)}"); log(f"local tables before: {local(ps)}")
    if offline: nic(ps, False); log("VM network adapter disconnected"); time.sleep(8)
    try:
        t = time.time(); s, job, _ = api("POST", "/privacy/deletion", {"child_id": child, "confirm": True, "reauth_token": reauth()}); assert s == 202, (s, job)
        log(f"deletion requested, HTTP {s} after {time.time() - t:.2f} s; job {job['id']}, devices {job['devices']}, completed_at {job['completed_at']}")
        log(f"server rows right after: {counts(child)}; journal lines {len((LAB / 'lab.deletions.jsonl').read_text().splitlines())}")
        if offline:
            time.sleep(20); view = api("GET", f"/privacy/deletion/{job['id']}")[1]; log(f"20 s later, device still offline: acked {view['devices']}, completed_at {view['completed_at']}; local tables {local(ps)}")
    finally:
        if offline: nic(ps, True); t = time.time(); log("VM network adapter connected again")
    end = time.time() + 180
    while time.time() < end:
        view = api("GET", f"/privacy/deletion/{job['id']}")[1]
        if view["completed_at"]: break
        time.sleep(.5)
    log(f"acknowledged by the device: {show(view['devices'][0]['acked_at'])}; seen after {time.time() - t:.1f} s ({'since the adapter was connected' if offline else 'since the request'}); job completed {show(view['completed_at'])}")
    time.sleep(3); log(f"local tables after: {local(ps)}"); log("journal: " + " | ".join(f"{json.loads(l)['type']}" for l in (LAB / 'lab.deletions.jsonl').read_text().splitlines()))
    ps.shot(out / f"Z7-{step}-child-screen.png"); log("agent log tail: " + ps.guest(r"Get-Content $env:ProgramData\OpenGuardKids\agent.log -Tail 5").replace("\n", " / "))
if step == "pair": pair(sys.argv[2])
elif step == "after-restore":
    child = sys.argv[2]; s, kids, _ = api("GET", "/children"); log(f"after the restore: GET /children -> {[k['nickname'] for k in (kids['items'] if isinstance(kids, dict) else kids)]}; server rows of {child}: {counts(child)}")
    s, jobs, _ = api("GET", "/privacy/deletion"); log(f"deletion jobs: {[(j['id'][:8], show(j['requested_at']), show(j['completed_at']), [show(d['acked_at']) for d in j['devices']]) for j in jobs['items']]}")
else: delete(step == "offline")
