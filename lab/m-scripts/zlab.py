"""Host helpers for 29/12: same as vmlab.py, but against a throw-away lab server (own database, own test parent).
The guest passwords come from the environment; the test parent's random password from the scratch folder OGK_LAB."""
import json, sqlite3
from vmlab import *  # noqa: F401,F403
from vmlab import ParentAPI
EV = HERE.parents[1] / "docs/evidence/vm/2026-12-29"
LAB = Path(os.environ["OGK_LAB"]); LOGIN = "lab.parent"; PW = (LAB / "parent.txt").read_text().strip()
STATE = LAB / "state.json"; PY = r"C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe"
ORIGIN = "https://192.168.2.216:8443"

def st(**new):
    s = json.loads(STATE.read_text()) if STATE.exists() else {}
    if new: s.update(new); STATE.write_text(json.dumps(s, indent=1))
    return s

def api_client(register=False):
    api = ParentAPI(ORIGIN, str(MAIN / "data" / "lan-ca.pem"))
    if register:
        api.csrf = api("GET", "/auth/csrf")[1]["csrf_token"]
        r = api("POST", "/auth/register", {"login": LOGIN, "password": PW, "display_name": "Phụ huynh thử nghiệm"}); print("register", r[0])
    api.login(LOGIN, PW); return api

def db(sql, args=()):
    con = sqlite3.connect(f"file:{(LAB / 'lab.sqlite3').as_posix()}?mode=ro", uri=True)
    try: return con.execute(sql, args).fetchall()
    finally: con.close()

FIELDS = ("timezone", "quota", "schedule", "application_rules", "domain_rules", "group_budgets", "safesearch", "warnings", "f2",
          "default_unknown_domain_action", "access")
def policy(api, child, change, wait=30):
    """Read, change, save the policy like the dashboard; returns (version, seconds until the agent acknowledged it)."""
    s, cur, h = api("GET", f"/policy/{child}"); assert s == 200, s
    draft = {k: cur["payload"][k] for k in FIELDS if k in cur["payload"]}
    for k in ("application_rules", "domain_rules"): draft[k] = [{a: b for a, b in r.items() if a != "actor"} for r in draft.get(k, [])]
    change(draft); etag = next(v for k, v in h.items() if k.lower() == "etag")
    t = time.time(); s, r, _ = api("PUT", f"/policy/{child}", draft, {"If-Match": etag, "Idempotency-Key": str(uuid.uuid4())})
    assert s == 200, (s, draft)
    dev = st().get("device"); end = time.time() + wait
    while dev and time.time() < end:
        s, d, _ = api("GET", f"/devices/{dev}")
        if s == 200 and (d.get("current_policy_version") or 0) >= r["version"]: return r["version"], round(time.time() - t, 2)
        time.sleep(0.3)
    return r["version"], None

def quota(api, child): return api("GET", f"/quota/{child}")[1]
def child_session(ps):
    ps("$cc=New-Object System.Management.Automation.PSCredential('ogk.child',(ConvertTo-SecureString $env:OGK_CHILD_PASSWORD -AsPlainText -Force)); $c=New-PSSession -VMName OGK-Child-A -Credential $cc")
def as_child(ps, block): return ps(f"Invoke-Command -Session $c {{ {block} }} | Out-String -Width 300")
def events(child, since, kinds=None):
    rows = db("select ts,type,subject,duration_sec,policy_id from events where child_id=? and ts>=? order by ts", (child, since))
    return [r for r in rows if not kinds or r[1] in kinds]
