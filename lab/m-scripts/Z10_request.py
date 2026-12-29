"""NT03, V-AG02: the child pressed a request button on the board; the parent answers through the API; the child sees the answer.
Usage: Z10_request.py more_time|blocked_by_mistake <feedback>"""
from zlab import *
kind, text = sys.argv[1:3]; log = Log(EV / "Z10-request" / "Z10-request.log"); api = api_client(); child = st()["child"]; ps = PS(); out = EV / "Z10-request"
s, r, _ = api("GET", f"/children/{child}/agent-requests"); row = next(x for x in r["items"] if x["kind"] == kind and x["status"] == "pending"); log(f"pending request seen by the parent: {row['kind']} {row.get('domain')} created {row.get('created_at')}")
q = quota(api, child)["pools"]["common"]; log(f"common pool before: {q}")
if kind != "more_time": child_session(ps); log(f"{row['domain']} before: " + as_child(ps, f"if(Resolve-DnsName {row['domain']} -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue){{'resolves'}}else{{'refused'}}").strip())
t = time.time(); s, r, _ = api("PATCH", f"/agent/requests/{row['id']}", {"status": "approved", "feedback": text}); log(f"approved: HTTP {s}")
if kind == "more_time": time.sleep(2.2)
else:
    while time.time() - t < 30 and "resolves" not in as_child(ps, f"if(Resolve-DnsName {row['domain']} -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue){{'resolves'}}else{{'refused'}}"): time.sleep(.2)
    log(f"{row['domain']} resolves for the child {time.time() - t:.2f} s after the approval")
ps.shot(out / f"Z10-{kind}-answer.png"); time.sleep(2.5); ps.shot(out / f"Z10-{kind}-answer-later.png")
log(f"common pool after: {quota(api, child)['pools']['common']}")
s, r2, _ = api("PATCH", f"/agent/requests/{row['id']}", {"status": "approved", "feedback": text}); log(f"same approval sent again: HTTP {s}, reward now {quota(api, child)['pools']['common']['reward']}")
