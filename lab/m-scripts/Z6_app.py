"""F2 application rule: notepad.exe renamed to game.exe is recognised by its SHA-256 and closed; group budget with a second counter.
Usage: Z6_app.py rename|group. The child starts programs with Win+R in the VM console. A guest watcher logs the processes every 20 ms."""
from zlab import *
step = sys.argv[1]; log = Log(EV / "Z6-app" / f"Z6-{step}.log"); api = api_client(); s = st(); child = s["child"]; ps = PS(); off = ps.offset()[1]; out = EV / "Z6-app"
WATCH = r'''import sys,time,psutil
names=set(sys.argv[1].split(",")); end=time.time()+float(sys.argv[3]); live={}
with open(sys.argv[2],"w",buffering=1) as f:
    while time.time()<end:
        now={p.pid:p.info["name"].lower() for p in psutil.process_iter(["name"]) if (p.info["name"] or "").lower() in names}
        for k in now.keys()-live.keys(): f.write(f"{time.time():.3f},start,{now[k]},{k}\n")
        for k in live.keys()-now.keys(): f.write(f"{time.time():.3f},end,{live[k]},{k}\n")
        live=now; time.sleep(.02)
'''
(LAB / "pwatch.py").write_text(WATCH); ps(f"Copy-Item -ToSession $s '{LAB / 'pwatch.py'}' C:\\lab\\pwatch.py -Force")
def watch(names, seconds, tag): ps.guest(rf"Remove-Item C:\lab\out\{tag}.csv -ErrorAction SilentlyContinue; Start-Process -WindowStyle Hidden -FilePath '{PY}' -ArgumentList 'C:\lab\pwatch.py {names} C:\lab\out\{tag}.csv {seconds}'"); time.sleep(1.5)
def rows(tag): return [l.strip().split(",") for l in ps.guest(rf"Get-Content C:\lab\out\{tag}.csv -ErrorAction SilentlyContinue").splitlines() if l.count(",") == 3]
def start(command): ps("Send-Combo 0x5B 0x52; Start-Sleep -Milliseconds 900"); ps(f"Send-Text '{command}'; Send-Key 0x0D"); return time.time()
def show(tag): log(f"{tag} processes: " + " | ".join(f"{datetime.datetime.fromtimestamp(float(a) - off).strftime('%H:%M:%S.%f')[:-3]} {b} {c} pid {d}" for a, b, c, d in rows(tag)))
if step == "rename":
    child_session(ps)
    log(as_child(ps, r"New-Item -ItemType Directory -Force C:\Users\Public\test\en-US | Out-Null; Copy-Item C:\Windows\System32\notepad.exe C:\Users\Public\test\game.exe -Force; Copy-Item C:\Windows\System32\en-US\notepad.exe.mui C:\Users\Public\test\en-US\game.exe.mui -Force -ErrorAction SilentlyContinue; whoami; Get-FileHash C:\Windows\System32\notepad.exe,C:\Users\Public\test\game.exe | Format-List Path,Hash"))
    digest = ps.guest(r"(Get-FileHash C:\Windows\System32\notepad.exe).Hash").strip().split()[-1].lower()
    watch("game.exe,notepad.exe", 60, "rename"); t = start(r"C:\Users\Public\test\game.exe"); time.sleep(6); ps.shot(out / "Z6-1-before-rule.png"); show("rename")
    v, ack = policy(api, child, lambda d: d["application_rules"].append({"id": str(uuid.uuid4()), "name": "notepad.exe", "sha256": digest, "action": "block", "reason": "Kiểm thử: chặn Notepad theo mã băm"}))
    log(f"rule saved: name notepad.exe + SHA-256 {digest}; version {v}, acknowledged after {ack} s"); time.sleep(1.5); ps.shot(out / "Z6-2-rule-applied-notice.png"); time.sleep(3); show("rename")
    t = start(r"C:\Users\Public\test\game.exe"); log("the child starts game.exe again"); time.sleep(1.2); ps.shot(out / "Z6-3-second-start.png"); time.sleep(2); ps.shot(out / "Z6-4-second-start-later.png"); show("rename")
    time.sleep(6); log("server events: " + "; ".join(f"{datetime.datetime.fromtimestamp(a).strftime('%H:%M:%S')} {b} {c}" for a, b, c, _, _ in events(child, int(t) - 40, ("blocked_app",))))
else:
    v, ack = policy(api, child, lambda d: (d["application_rules"].append({"id": str(uuid.uuid4()), "name": "charmap.exe", "group_id": "games", "action": "allow", "reason": "Kiểm thử nhóm trò chơi"}), d.update(group_budgets=[{"group_id": "games", "daily_limit_sec": 60}])))
    log(f"charmap.exe put in the group games, budget 60 s; version {v}, acknowledged after {ack} s; server view {json.dumps(quota(api, child))}")
    watch("charmap.exe", 110, "group"); start("charmap.exe"); time.sleep(5); ps.shot(out / "Z6-5-group-running.png"); end = time.time() + 90
    while time.time() < end and not any(r[1] == "end" for r in rows("group")): time.sleep(1); 
    time.sleep(.8); ps.shot(out / "Z6-6-group-budget-over.png"); show("group"); r = rows("group"); a = [float(x[0]) for x in r if x[1] == "start"]; b = [float(x[0]) for x in r if x[1] == "end"]
    log(f"charmap.exe ran {round(b[0] - a[0], 1) if a and b else None} s (budget 60 s)"); time.sleep(8); log(f"server view after: {json.dumps(quota(api, child))}")
    log("session still unlocked: " + ps.guest("(query user 2>$null) -join ' / '"))
