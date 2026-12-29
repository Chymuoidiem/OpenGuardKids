"""Raise the daily quota to 4 h and sign the child in again (used between two measurements)."""
from zlab import *
api = api_client(); child = st()["child"]; ps = PS(); w = Watch(ps, "z-open", 60)
v, ack = policy(api, child, lambda d: d.update(quota={"weekday_sec": 14400, "weekend_sec": 14400})); print("version", v, "ack", ack)
if w.rows()[-1][1] == 1:
    time.sleep(2); n = len(w.rows()); ps.signin(); w.wait(lambda q: len(q) > n and q[-1][1] == 0, 20)
time.sleep(4); print("unlocked:", w.rows()[-1][1] == 0); w.stop()
