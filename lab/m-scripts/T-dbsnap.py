"""Read-only DB snapshot for T1/T2: heartbeat, agent used, server ledger, clock-related audit rows.
Usage: T-dbsnap.py <lan.sqlite3> <label> <outfile (appended)>"""
import datetime, os, sqlite3, sys
DAY = os.environ.get("OGK_DAY", "2026-12-21")
db = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
f = lambda v: datetime.datetime.fromtimestamp(v).isoformat(timespec="seconds")
hb, prev, state, used, pv = db.execute("select last_heartbeat, previous_heartbeat, agent_state, quota_used_sec, policy_version from agent_presence").fetchone()
cons, base, reward = db.execute("select consumed_sec, base_sec, reward_sec from quota_accounts where day=?", (DAY,)).fetchone()
other = db.execute("select day, consumed_sec, base_sec, reward_sec from quota_accounts where day > ?", (DAY,)).fetchall()
audits = db.execute("select action, timestamp, new_redacted from audit_logs where action in ('agent.clock_tamper','agent.elapsed_gap') order by timestamp").fetchall()
lease = db.execute("select day, version, max(expires_at) from quota_leases group by day, version order by 3 desc limit 2").fetchall()
lines = [f"== {sys.argv[2]} at host {datetime.datetime.now().isoformat(timespec='milliseconds')}",
         f"heartbeat {f(hb)} (prev {f(prev)}) state={state} agent_quota_used_sec={used} policy_v={pv}",
         f"server ledger {DAY}: consumed={cons} base={base} reward={reward} -> remaining={base + reward - cons}",
         f"other quota days: {other}",
         f"latest leases (day, version, expires): {[(d, v, f(e)) for d, v, e in lease]}",
         f"clock audit rows ({len(audits)}): " + "; ".join(f"{a}@{f(t)} {n}" for a, t, n in audits)]
open(sys.argv[3], "a", encoding="utf-8").write("\n".join(lines) + "\n")
print("\n".join(lines))
