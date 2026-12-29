"""F406: the parent pauses all control of the profile, then cancels it. The child asks for example.org (not in the catalogue, so normally refused) all the time."""
from zlab import *
log = Log(EV / "Z9-pause" / "Z9-pause.log"); api = api_client(); child = st()["child"]; ps = PS(); child_session(ps); off = ps.offset()[1]
def ask(): 
    out = as_child(ps, "$r=Resolve-DnsName example.org -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue; if($r){'ADDRESS'}else{'REFUSED'}"); return "ADDRESS" in out
def until(want, limit=30):
    t = time.time()
    while time.time() - t < limit:
        if ask() == want: return round(time.time() - t, 2)
        time.sleep(.2)
log("flush as administrator: " + ps.guest("ipconfig /flushdns | Out-Null; 'exit ' + $LASTEXITCODE").strip()); log("www.google.com after the flush: " + as_child(ps, "(Resolve-DnsName www.google.com -Type A | Where-Object NameHost).NameHost").strip())
log(f"before: example.org {'resolves' if ask() else 'refused'}"); a = quota(api, child)["pools"]["common"]["consumed"]
s, r, _ = api("POST", f"/children/{child}/pause", {"operation_id": str(uuid.uuid4())}); log(f"pause: HTTP {s} {json.dumps(r)[:200]}"); log(f"example.org resolves {until(True)} s after the pause")
time.sleep(4); b = quota(api, child)["pools"]["common"]["consumed"]; ps.shot(EV / "Z9-pause" / "Z9-paused.png"); time.sleep(20); c = quota(api, child)["pools"]["common"]["consumed"]; log(f"common quota used: before {a}, 4 s after {b}, 24 s after {c} s")
s, r, _ = api("DELETE", f"/children/{child}/pause"); log(f"cancel: HTTP {s}"); ps.guest("ipconfig /flushdns | Out-Null"); log(f"example.org refused again {until(False)} s after the cancel")
log("audit: " + "; ".join(f"{datetime.datetime.fromtimestamp(t).strftime('%H:%M:%S')} {x}" for t, x in db("select timestamp, action from audit_logs where child_id=? and action like '%pause%' order by timestamp", (child,))))
