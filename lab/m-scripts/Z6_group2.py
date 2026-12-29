"""F1/F2 group budget, second attempt: a copy of charmap.exe outside C:\\Windows (the agent never closes Windows' own files, by design).
The group already used 60 s in attempt 1, so the budget is raised to 120 s and the app may run 60 s more."""
from zlab import *
log = Log(EV / "Z6-app" / "Z6-group-run2.log"); api = api_client(); child = st()["child"]; ps = PS(); off = ps.offset()[1]; out = EV / "Z6-app"; child_session(ps)
as_child(ps, r"New-Item -ItemType Directory -Force C:\Users\Public\test\en-US | Out-Null; Copy-Item C:\Windows\System32\charmap.exe C:\Users\Public\test\ -Force; Copy-Item C:\Windows\System32\en-US\charmap.exe.mui C:\Users\Public\test\en-US\ -Force -ErrorAction SilentlyContinue")
ps.guest("Stop-Process -Name charmap -Force -ErrorAction SilentlyContinue")
v, ack = policy(api, child, lambda d: d.update(group_budgets=[{"group_id": "games", "daily_limit_sec": 120}])); q = quota(api, child)["pools"]; log(f"group games budget 120 s, version {v}, acknowledged after {ack} s; server view {json.dumps(q)}")
ps(f"Copy-Item -ToSession $s '{LAB / 'pwatch.py'}' C:\\lab\\pwatch.py -Force")
ps.guest(rf"Remove-Item C:\lab\out\group2.csv -ErrorAction SilentlyContinue; Start-Process -WindowStyle Hidden -FilePath '{PY}' -ArgumentList 'C:\lab\pwatch.py charmap.exe C:\lab\out\group2.csv 100'"); time.sleep(1.2)
def rows(): return [l.strip().split(",") for l in ps.guest(r"Get-Content C:\lab\out\group2.csv -ErrorAction SilentlyContinue").splitlines() if l.count(",") == 3]
ps("Send-Combo 0x5B 0x52; Start-Sleep -Milliseconds 900"); ps(r"Send-Text 'C:\Users\Public\test\charmap.exe'; Send-Key 0x0D"); time.sleep(4); ps.shot(out / "Z6-7-group-run2-running.png"); end = time.time() + 80
while time.time() < end and not any(r[1] == "end" for r in rows()): time.sleep(.5)
time.sleep(.7); ps.shot(out / "Z6-8-group-run2-over.png"); r = rows(); a = [float(x[0]) for x in r if x[1] == "start"]; b = [float(x[0]) for x in r if x[1] == "end"]
log("processes: " + " | ".join(f"{datetime.datetime.fromtimestamp(float(x[0]) - off).strftime('%H:%M:%S.%f')[:-3]} {x[1]} {x[2]} pid {x[3]}" for x in r)); log(f"ran {round(b[0] - a[0], 2) if a and b else None} s (60 s left in the group)")
t = time.time(); ps("Send-Combo 0x5B 0x52; Start-Sleep -Milliseconds 900"); ps(r"Send-Text 'C:\Users\Public\test\charmap.exe'; Send-Key 0x0D"); time.sleep(4); r = rows()[len(r):]; log("opened again after the budget was used up: " + " | ".join(f"{datetime.datetime.fromtimestamp(float(x[0]) - off).strftime('%H:%M:%S.%f')[:-3]} {x[1]}" for x in r)); time.sleep(5)
log(f"server view after: {json.dumps(quota(api, child)['pools'])}"); log("server events: " + "; ".join(f"{datetime.datetime.fromtimestamp(x[0]).strftime('%H:%M:%S')} {x[1]} {x[2]}" for x in events(child, int(t) - 80, ("blocked_app",)))); log("session: " + ps.guest("(query user 2>$null) -join ' / '").strip())
