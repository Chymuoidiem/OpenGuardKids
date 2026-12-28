"""W-F1-02 (partial): read-only. Records every heartbeat for DURATION seconds and compares the agent's counted
usage (agent_presence.quota_used_sec) and the server ledger (quota_accounts.consumed_sec) with the elapsed server
time between the first and last heartbeat. Activity = Hyper-V synthetic mouse every 20 s (jiggle.ps1); no idle,
lock or sleep phases. Usage: WF102-partial.py <lan.sqlite3> <out.csv> <duration_s>"""
import csv, datetime, sqlite3, sys, time
db_path, out, duration = sys.argv[1], sys.argv[2], int(sys.argv[3])
rows, last = [], None
end = time.time() + duration
while time.time() < end:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    hb, state, used = con.execute("select last_heartbeat, agent_state, quota_used_sec from agent_presence").fetchone()
    day = datetime.datetime.fromtimestamp(hb).date().isoformat()
    consumed = con.execute("select consumed_sec from quota_accounts where day=?", (day,)).fetchone()
    con.close()
    if hb != last:
        rows.append((hb, datetime.datetime.fromtimestamp(hb).isoformat(), state, used, consumed[0] if consumed else None))
        with open(out, "w", newline="") as f:
            w = csv.writer(f); w.writerow(("heartbeat_epoch", "heartbeat_local", "agent_state", "agent_used_sec", "server_consumed_sec")); w.writerows(rows)
        last = hb
    time.sleep(1)
first, final = rows[1], rows[-1]   # rows[0] may be a heartbeat that happened before the script started
dt = final[0] - first[0]
states = sorted({r[2] for r in rows[1:]})
summary = (f"heartbeats {len(rows) - 1} from {first[1]} to {final[1]}: elapsed {dt} s; agent used +{final[3] - first[3]} s "
           f"(error {final[3] - first[3] - dt:+d} s); server ledger +{final[4] - first[4]} s (error {final[4] - first[4] - dt:+d} s); states {states}")
open(out.replace(".csv", "-summary.txt"), "w").write(summary + "\n")
print(summary)
