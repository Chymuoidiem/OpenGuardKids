"""W-F1-02 (re-measure 28/12): read-only. Every heartbeat of ONE device for DURATION seconds: agent quota_used_sec and
the server ledger of its child. Same as WF102-partial.py plus a device filter (the DB now holds two devices).
Usage: WF102-rec2.py <lan.sqlite3> <out.csv> <duration_s> <device_id>"""
import csv, datetime, sqlite3, sys, time
db_path, out, duration, device = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
rows, last = [], None
end = time.time() + duration
while time.time() < end:
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        hb, state, used = con.execute("select last_heartbeat, agent_state, quota_used_sec from agent_presence where device_id=?", (device,)).fetchone()
        child = con.execute("select child_id from devices where id=?", (device,)).fetchone()[0]
        day = datetime.datetime.fromtimestamp(hb).date().isoformat()
        consumed = con.execute("select consumed_sec from quota_accounts where day=? and child_id=? and pool='common'", (day, child)).fetchone()
        con.close()
    except sqlite3.OperationalError as exc:
        print("retry", exc); time.sleep(1); continue
    if hb != last:
        rows.append((hb, datetime.datetime.fromtimestamp(hb).isoformat(), state, used, consumed[0] if consumed else None))
        with open(out, "w", newline="") as f:
            w = csv.writer(f); w.writerow(("heartbeat_epoch", "heartbeat_local", "agent_state", "agent_used_sec", "server_consumed_sec")); w.writerows(rows)
        last = hb
    time.sleep(1)
