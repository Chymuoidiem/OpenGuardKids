"""Read-only: server-side apply times for the P8/P9 samples, from the parent server's SQLite DB.
P8: audit_logs policy.updated -> policy.applied timestamps (server clock, whole seconds) per version.
P9: agent_commands created_at -> applied_at (server clock, whole seconds; applied_at is set when the agent's ack arrives).
Usage: python P8P9-server-side.py <lan.sqlite3> <evidence dir>"""
import csv, json, math, sqlite3, sys

db = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
out = sys.argv[2].rstrip("/\\") + "/"


def nearest_rank(vals, p):
    return vals[max(0, math.ceil(p / 100 * len(vals)) - 1)]


def summary(label, vals):
    vals = sorted(vals)
    return (f"{label}: n={len(vals)} p50={nearest_rank(vals, 50)} s p95={nearest_rank(vals, 95)} s "
            f"max={vals[-1]} s distribution={dict(sorted((v, vals.count(v)) for v in set(vals)))}")


lines = []
p8 = list(csv.DictReader(open(out + "P8-policy.csv")))
versions = {int(r["version"]) for r in p8}
times = {}
for action, ts, new in db.execute(
        "select action, timestamp, new_redacted from audit_logs where action in ('policy.updated','policy.applied')"):
    v = json.loads(new).get("version")
    if v in versions:
        times.setdefault(v, {}).setdefault(action, ts)
rows8 = [(int(r["sample"]), int(r["version"]), times[int(r["version"])]["policy.updated"],
          times[int(r["version"])].get("policy.applied"), r["latency_ms"]) for r in p8]
with open(out + "P8-server-side.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(("sample", "version", "updated_ts", "applied_ts", "server_delta_s", "client_latency_ms"))
    for s, v, u, a, c in rows8:
        w.writerow((s, v, u, a, "" if a is None else a - u, c))
lines.append(summary("P8 policy (audit policy.updated -> policy.applied)", [a - u for _, _, u, a, _ in rows8 if a]))
lines.append(f"P8 versions without policy.applied: {[v for _, v, _, a, _ in rows8 if a is None]}")

for name, tag in (("P9-command-unlock.csv", "unlock"), ("P9-command-add15.csv", "add15")):
    rows = list(csv.DictReader(open(out + name)))
    res = []
    for r in rows:
        c, a, st = db.execute("select created_at, applied_at, status from agent_commands where id=?",
                              (r["command_id"],)).fetchone()
        res.append((r["sample"], r["command_id"], c, a, st, r["latency_ms"], r["status"]))
    with open(out + f"P9-{tag}-server-side.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(("sample", "command_id", "created_ts", "applied_ts", "final_status", "server_delta_s",
                    "client_latency_ms", "client_status"))
        for s, i, c, a, st, cl, cs in res:
            w.writerow((s, i, c, a, st, "" if a is None else a - c, cl, cs))
    lines.append(summary(f"P9 {tag} (agent_commands created_at -> applied_at)", [a - c for *_, c, a, st, _, _ in
                                                                                 [(x[0], x[1], x[2], x[3], x[4], x[5], x[6]) for x in res] if a]))
    lines.append(f"P9 {tag} final status counts: {dict((s, [x[4] for x in res].count(s)) for s in set(x[4] for x in res))}")
open(out + "P8P9-server-side-summary.txt", "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
