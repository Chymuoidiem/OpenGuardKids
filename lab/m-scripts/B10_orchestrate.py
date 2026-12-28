"""B10 (host): block wikipedia.org while a connection to it is open, then restore the allow rule.
Parent password from env OGK_PARENT_PASSWORD (process memory only). Usage: B10_orchestrate.py MAIN REPORT OUT"""
import copy, datetime, json, os, shutil, sqlite3, subprocess, sys, time, uuid
from pathlib import Path
MAIN, REPORT, OUT = map(Path, sys.argv[1:4])
sys.path.insert(0, str(MAIN / "scripts"))
from benchmark_m4 import ParentAPI  # noqa: E402
CHILD = "a838ab6d-4f76-4dce-895a-0a02a0a71673"
QUEUE = REPORT / "lab" / "queue"; SHOT = REPORT / "lab" / "m-scripts" / "vm-shot.ps1"
log = open(OUT / "B10-orchestrator.log", "a", encoding="utf-8")
def note(t):
    line = f"[{datetime.datetime.now().isoformat(timespec='milliseconds')}] {t}"; print(line, flush=True); log.write(line + "\n"); log.flush()
def shot(name):
    subprocess.run(["powershell", "-NoProfile", "-Command", f"& '{SHOT}' -Out '{OUT / name}'"], capture_output=True)
api = ParentAPI("https://192.168.2.216:8443", str(MAIN / "data" / "lan-ca.pem"))
api.login("abc", os.environ.pop("OGK_PARENT_PASSWORD"))
def save(action):
    status, current, headers = api("GET", "/policy/" + CHILD)
    assert status == 200, status
    p = current["payload"]
    draft = {k: copy.deepcopy(p[k]) for k in ("timezone", "quota", "schedule", "application_rules", "domain_rules",
             "group_budgets", "safesearch", "warnings", "default_unknown_domain_action", "f2") if k in p}
    for kind in ("application_rules", "domain_rules"):
        draft[kind] = [{k: v for k, v in r.items() if k != "actor"} for r in draft[kind]]
    rule = next(r for r in draft["domain_rules"] if r["domain"] == "wikipedia.org")
    before = rule["action"]; rule["action"] = action
    t = time.time()
    status, saved, _ = api("PUT", "/policy/" + CHILD, draft, {"If-Match": headers.get("ETag") or headers.get("etag"),
                                                            "Idempotency-Key": str(uuid.uuid4())})
    note(f"PUT wikipedia.org {before} -> {action}: HTTP {status}, version {saved and saved.get('version')}, at epoch {t:.3f}")
    return t, saved["version"]
if os.environ.get("B10_CHILD_PROBE"):
    note("child-session probe already started by C:\\Users\\Public\\b10-start.cmd (150 s)")
    time.sleep(20)
else:
    shutil.copy(REPORT / "lab" / "m-scripts" / "B10-probe.job.ps1", QUEUE / "B10-probe.job.ps1")
    note("queued guest probe B10-probe (120 s)")
    time.sleep(25)
shot("B10-edge-before-block.png")
t_block, v_block = save("block")
for s in (3, 10, 30):
    time.sleep(max(0, t_block + s - time.time())); shot(f"B10-edge-plus{s}s.png"); note(f"screenshot +{s} s")
time.sleep(max(0, t_block + 60 - time.time()))
t_allow, v_allow = save("allow")
db = sqlite3.connect(f"file:{(MAIN / 'data' / 'lan.sqlite3').as_posix()}?mode=ro", uri=True)
time.sleep(5)
for action, ts, new in db.execute("select action, timestamp, new_redacted from audit_logs where action='policy.applied' and timestamp >= ?", (int(t_block) - 1,)):
    note(f"audit {action} v{json.loads(new).get('version')} at server {ts} ({ts - t_block:+.1f} s after the block PUT)")
note("done")
