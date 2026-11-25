"""F1 invariants use real file-backed SQLite and independent connections."""
import base64
import copy
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from threading import Barrier
from types import SimpleNamespace
from uuid import uuid4
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import select, func, text
from sqlalchemy.orm import Session

from agent.quota import Counter
from agent.runtime import Agent, TrayBridge, FRESH_SECONDS
from agent.storage import Store, DPAPI
from agent.transport import HTTPError
from server.app.db import transaction
from server.app.http import ApiError
from server.app.models import Device, events
from server.app.policy import current_revision, default_draft, save_revision
from server.app.quota import (LeaseDraft, OfflineDraft, Usage, account, available, local_day,
                             reserve, settle, reward, grant_mac)
from server.app.quota_models import QuotaAccount, QuotaLedger, QuotaLease, LeaseAllocation
from conftest import API, bearer, child, enroll, expect, mutation, parent


@pytest.fixture
def family(client, app, clock):
    parent(client)
    kid = child(client)
    devices = [enroll(client, kid["id"]) for _ in range(2)]
    with transaction(app.state.engine) as db:
        rev = current_revision(db, kid["id"])
        draft = default_draft(SimpleNamespace(timezone=kid["timezone"]))
        draft.quota.weekday_sec = draft.quota.weekend_sec = 180
        from server.app.models import Child
        rev = save_revision(db, db.get(Child, kid["id"]), draft, kid["id"], clock(), rev)
        db.flush()
        policy = copy.deepcopy(rev.payload)
    return kid, devices, policy


def issue(app, tokens, policy, stamp, *, seconds=10, mode="online", group=None, day=None, operation=None):
    with transaction(app.state.engine) as db:
        device = db.get(Device, tokens["device_id"])
        params = dict(operation_id=operation or uuid4(), day=day or local_day(stamp, policy),
                      group_id=group, requested_sec=seconds)
        draft = LeaseDraft(**params, version=policy["version"]) if mode == "online" else OfflineDraft(**params, device_id=device.id)
        key = tokens["policy_key"]
        return reserve(db, device, draft, mode, stamp,
                       lambda: (key["key_id"], base64.urlsafe_b64decode(key["key"]+"=")))


def finish(app, tokens, grant, stamp, count, sequence=1, sealed=True):
    with transaction(app.state.engine) as db:
        return settle(db, db.get(Device, tokens["device_id"]), grant["payload"]["id"],
                      Usage(sequence=sequence, cumulative=count, sealed=sealed), stamp)


def balance(app, kid, day, pool="common"):
    with Session(app.state.engine) as db:
        row = db.get(QuotaAccount, (kid["id"], str(day), pool))
        return row.consumed_sec, row.reserved_sec, available(row)


def wallet(tmp_path, tokens, policy, grant):
    store = Store(tmp_path, DPAPI())
    counter = Counter(store)
    counter.accept(grant, tokens, {tokens["policy_key"]["key_id"]: tokens["policy_key"]["key"]})
    counter.ready = True
    return counter


def step(counter, tokens, policy, stamp, mono, **kwargs):
    return counter.step(mono=mono, stamp=stamp, policy=policy, credentials=tokens,
                        sample=kwargs.pop("sample", {"app": "study.exe", "idle_sec": 0}), **kwargs)


def test_concurrent_offline_reservations_never_double_spend(app, client, clock, family):
    kid, devices, policy = family
    barrier = Barrier(2)
    def allocate(token):
        barrier.wait()
        return issue(app, token, policy, clock(), seconds=120, mode="offline")
    with ThreadPoolExecutor(2) as workers:
        grants = list(workers.map(allocate, devices))
    assert sorted(g["payload"]["seconds"] for g in grants) == [60, 120]
    day = local_day(clock(), policy)
    assert balance(app, kid, day) == (0, 180, 0)
    for token, grant in zip(devices, grants):
        finish(app, token, grant, clock(), grant["payload"]["seconds"])
    assert balance(app, kid, day) == (180, 0, 0)
    with pytest.raises(ApiError):
        issue(app, devices[0], policy, clock())


def test_retry_timeout_close_monotone_and_late_old_day(app, client, clock, family):
    kid, devices, policy = family
    token = devices[0]
    operation = uuid4()
    g = issue(app, token, policy, clock(), operation=operation)
    assert issue(app, token, policy, clock(), operation=operation) == g
    with pytest.raises(ApiError):
        issue(app, token, policy, clock(), seconds=9, operation=operation)
    finish(app, token, g, clock(), 4, sealed=False)
    finish(app, token, g, clock(), 4, sealed=False)
    with pytest.raises(ApiError):
        finish(app, token, g, clock(), 5, sealed=False)
    with pytest.raises(ApiError):
        finish(app, token, g, clock(), 3, sequence=2, sealed=False)
    day = local_day(clock(), policy)
    assert balance(app, kid, day) == (4, 6, 170)
    clock.advance(86400)
    assert balance(app, kid, day) == (4, 6, 170)  # timeout is never a refund
    finish(app, token, g, clock(), 7, sequence=3)
    assert balance(app, kid, day) == (7, 0, 173)
    with pytest.raises(ApiError):
        finish(app, token, g, clock(), 8, sequence=4)
    with pytest.raises(ApiError):
        finish(app, devices[1], g, clock(), 7)
    with Session(app.state.engine) as db:
        assert db.scalar(select(func.sum(QuotaLedger.consumed))) == 7
        assert db.scalar(select(func.sum(QuotaLedger.reserved))) == 0


def test_concurrent_identical_consumption_and_grant(app, client, clock, family):
    kid, devices, policy = family
    operation = uuid4()
    def allocate(_):
        return issue(app, devices[0], policy, clock(), operation=operation)
    with ThreadPoolExecutor(8) as pool:
        grants = list(pool.map(allocate, range(8)))
        assert all(g == grants[0] for g in grants)
        list(pool.map(lambda _: finish(app, devices[0], grants[0], clock(), 8), range(8)))
    assert balance(app, kid, local_day(clock(), policy)) == (8, 0, 172)


def test_multi_pool_atomic_decrease_and_unlimited(app, client, clock, family):
    kid, devices, policy = family
    from server.app.models import Child
    from server.app.schemas import PolicyDraft
    with transaction(app.state.engine) as db:
        current = current_revision(db, kid["id"])
        draft = default_draft(SimpleNamespace(timezone=policy["timezone"]))
        draft.group_budgets = [__import__('server.app.schemas', fromlist=['GroupBudget']).GroupBudget(group_id="games", daily_limit_sec=5)]
        draft.quota.weekday_sec = draft.quota.weekend_sec = None
        current = save_revision(db, db.get(Child, kid["id"]), draft, kid["id"], clock(), current)
        db.flush()
        policy = current.payload
    g = issue(app, devices[0], policy, clock(), group="games")
    assert g["payload"]["seconds"] == 5
    with pytest.raises(ApiError):
        issue(app, devices[1], policy, clock(), group="games")
    day = local_day(clock(), policy)
    assert balance(app, kid, day) == (0, 5, None)
    finish(app, devices[0], g, clock(), 3)
    assert balance(app, kid, day, "group:games") == (3, 0, 2)
    study = issue(app, devices[1], policy, clock())
    finish(app, devices[1], study, clock(), 10)
    assert balance(app, kid, day, "group:games")[0] == 3


def test_quota_decrease_keeps_escrow_and_reward_idempotent(app, client, clock, family):
    kid, devices, policy = family
    grant = issue(app, devices[0], policy, clock(), seconds=120, mode="offline")
    from server.app.models import Child
    with transaction(app.state.engine) as db:
        current = current_revision(db, kid["id"])
        draft = default_draft(SimpleNamespace(timezone=policy["timezone"]))
        draft.quota.weekday_sec = draft.quota.weekend_sec = 30
        revised = save_revision(db, db.get(Child, kid["id"]), draft, kid["id"], clock(), current)
        db.flush()
        row = account(db, kid["id"], local_day(clock(), policy), "common", revised, clock())
        assert available(row) == 0 and row.reserved_sec == 120
        reward(db, kid["id"], 15, "same-operation", clock())
        reward(db, kid["id"], 15, "same-operation", clock())
        assert row.reward_sec == 15
    finish(app, devices[0], grant, clock(), 100)
    assert balance(app, kid, local_day(clock(), policy)) == (100, 0, 0)


@pytest.mark.parametrize("duration,grace,deadline,warnings", [(180, "within_quota", 180, [60]),
    (1200, "within_quota", 1200, [600, 300, 60]), (180, "after_quota", 240, [60])])
def test_exact_deadline_warnings_grace(app, client, clock, family, tmp_path, duration, grace, deadline, warnings):
    kid, devices, policy = family
    # Use real reservation with a policy of the requested duration.
    from server.app.models import Child
    with transaction(app.state.engine) as db:
        draft = default_draft(SimpleNamespace(timezone=policy["timezone"]))
        draft.quota.weekday_sec = draft.quota.weekend_sec = duration
        draft.warnings.grace_mode = grace
        rev = save_revision(db, db.get(Child, kid["id"]), draft, kid["id"], clock(), current_revision(db,kid["id"]))
        db.flush()
        policy = rev.payload
    grant = issue(app, devices[0], policy, clock(), seconds=deadline, mode="offline")
    c = wallet(tmp_path, devices[0], policy, grant)
    seen = []
    for t in range(deadline+1):
        result = step(c, devices[0], policy, clock()+t, t)
        seen += [(t, n[1]) for n in result["notices"] if n[0] == "warning"]
        assert result["reason"] == ("quota" if t == deadline else None)
    assert seen == [(duration-w, w) for w in warnings]
    assert c.data["leases"][grant["payload"]["id"]]["consumed"] == deadline
    assert sum(x["duration_sec"] for x in c.store.batch(clock()+deadline)["events"] if x["type"] == "app_stop") == deadline


def test_idle_lock_pause_schedule_and_eye(app, client, clock, family, tmp_path):
    kid, devices, policy = family
    grant = issue(app, devices[0], policy, clock(), seconds=180, mode="offline")
    c = wallet(tmp_path, devices[0], policy, grant)
    for t in range(10):
        step(c, devices[0], policy, clock()+t, t, sample={"app":"study.exe", "idle_sec":295+t})
    row = c.data["leases"][grant["payload"]["id"]]
    assert row["consumed"] == 5
    for t in range(10, 20):
        step(c, devices[0], policy, clock()+t, t, locked=True)
    assert row["consumed"] == 5
    for t in range(20, 30):
        step(c, devices[0], policy, clock()+t, t, pause_until=clock()+30)
    assert row["consumed"] == 5
    c.data["eye_seconds"] = 1199
    step(c, devices[0], policy, clock()+30, 30)
    assert ("eye",20) in step(c, devices[0], policy, clock()+31,31)["notices"]
    policy["schedule"]["days"] = [[False]*48 for _ in range(7)]
    assert step(c, devices[0], policy, clock()+32,32)["reason"] == "schedule"
    assert step(c, devices[0], policy, clock()+33,33, pause_until=clock()+7200)["reason"] is None


def test_unlock_waits_for_fresh_online_grant_before_quota_lock(app, client, clock, family, tmp_path):
    # Locking the session seals the unspent online grant. On unlock the empty local
    # wallet must not read as an exhausted quota before the next lease request settles,
    # otherwise the child is locked again forever (a renewal needs an active session).
    kid, devices, policy = family
    tokens = devices[0]
    first = issue(app, tokens, policy, clock(), seconds=10)
    c = wallet(tmp_path, tokens, policy, first)
    for t in range(3):
        assert step(c, tokens, policy, clock()+t, t)["reason"] is None
    for t in range(3, 6):
        step(c, tokens, policy, clock()+t, t, locked=True)
    assert c.data["leases"][first["payload"]["id"]]["sealed"]
    # The prepaid fraction from before the lock may cover the first second after unlock.
    resumed = [step(c, tokens, policy, clock()+t, t) for t in range(6, 9)]
    assert all(r["reason"] is None for r in resumed) and resumed[-1]["waiting_budget"]
    keys = {tokens["policy_key"]["key_id"]: tokens["policy_key"]["key"]}
    # The agent's server-anchored clock truncates, so a fresh grant is often valid only
    # from the next second: keep waiting until it becomes usable instead of locking.
    c.renew(lambda method, path, body: issue(app, tokens, policy, clock()+10, seconds=10),
            tokens, keys, clock()+9, policy)
    for t in range(9, 12):
        assert step(c, tokens, policy, clock()+t, t)["reason"] is None
    assert sum(r["consumed"] for r in c.data["leases"].values()) >= 5
    # Without any renewal the wait is bounded and a genuinely empty wallet still locks.
    for t in range(12, 22):
        step(c, tokens, policy, clock()+t, t, locked=True)
    results = [step(c, tokens, policy, clock()+t, t) for t in range(22, 32)]
    assert results[2]["reason"] is None and results[-1]["reason"] == "quota"


def test_policy_edit_waits_for_grant_under_new_version_before_quota_lock(app, client, clock, family, tmp_path):
    # Any parent edit (even a website rule) bumps the policy version, which retires the
    # unspent online grant. The child must keep the session while the agent requests a
    # grant for the new version instead of being locked out on every save.
    kid, devices, policy = family
    tokens = devices[0]
    first = issue(app, tokens, policy, clock(), seconds=10)
    c = wallet(tmp_path, tokens, policy, first)
    for t in range(3):
        assert step(c, tokens, policy, clock()+t, t)["reason"] is None
    from server.app.models import Child
    with transaction(app.state.engine) as db:
        draft = default_draft(SimpleNamespace(timezone=policy["timezone"]))
        draft.quota.weekday_sec = draft.quota.weekend_sec = 180
        rev = save_revision(db, db.get(Child, kid["id"]), draft, kid["id"], clock(), current_revision(db, kid["id"]))
        db.flush()
        edited = copy.deepcopy(rev.payload)
    assert edited["version"] > policy["version"]
    resumed = [step(c, tokens, edited, clock()+t, t) for t in range(3, 6)]
    assert c.data["leases"][first["payload"]["id"]]["sealed"]
    assert all(r["reason"] is None for r in resumed) and resumed[-1]["waiting_budget"]
    keys = {tokens["policy_key"]["key_id"]: tokens["policy_key"]["key"]}
    c.renew(lambda method, path, body: issue(app, tokens, edited, clock()+6, seconds=10),
            tokens, keys, clock()+6, edited)
    for t in range(6, 12):
        assert step(c, tokens, edited, clock()+t, t)["reason"] is None
    # Without a grant under the new version the wait stays bounded.
    newer = {**edited, "version": edited["version"] + 1}
    results = [step(c, tokens, newer, clock()+t, t) for t in range(12, 30)]
    assert results[0]["reason"] is None and results[-1]["reason"] == "quota"


def test_midnight_waits_for_next_day_online_grant_before_quota_lock(app, client, clock, family, tmp_path):
    kid, devices, policy = family
    tokens = devices[0]
    midnight = int(datetime(2026,11,13,tzinfo=ZoneInfo(policy["timezone"])).timestamp()) + 86400
    first = issue(app, tokens, policy, midnight-5, seconds=10)
    assert first["payload"]["expires_at"] == midnight  # the server ends online grants at midnight
    c = wallet(tmp_path, tokens, policy, first)
    for t in range(5):
        assert step(c, tokens, policy, midnight-5+t, t)["reason"] is None
    resumed = [step(c, tokens, policy, midnight+t, 5+t) for t in range(3)]
    assert all(r["reason"] is None for r in resumed) and resumed[-1]["waiting_budget"]
    keys = {tokens["policy_key"]["key_id"]: tokens["policy_key"]["key"]}
    c.renew(lambda method, path, body: issue(app, tokens, policy, midnight+3, seconds=10),
            tokens, keys, midnight+3, policy)
    for t in range(3, 8):
        assert step(c, tokens, policy, midnight+t, 5+t)["reason"] is None


def test_reboot_no_refund_rollback_and_sleep_fail_open(app, client, clock, family, tmp_path):
    kid, devices, policy = family
    grant = issue(app, devices[0], policy, clock(), seconds=180, mode="offline")
    c = wallet(tmp_path, devices[0], policy, grant)
    for t in range(20):
        step(c, devices[0], policy, clock()+t,t, wall=clock()+t-10800)
    assert c.data["alerts"][0]["code"] == "clock_tamper"
    used = c.data["leases"][grant["payload"]["id"]]["consumed"]
    reboot = Counter(c.store)
    result = step(reboot, devices[0], policy, None, 0)
    assert result["reason"] is None and result["time_uncertain"]
    assert reboot.data["leases"][grant["payload"]["id"]]["consumed"] == used
    reboot.accept(grant, devices[0], {devices[0]["policy_key"]["key_id"]:devices[0]["policy_key"]["key"]})
    assert reboot.data["leases"][grant["payload"]["id"]]["consumed"] == used
    reboot.ready = True
    step(reboot, devices[0], policy, clock()+20,1)
    result = step(reboot, devices[0], policy, clock()+4000,4000)
    assert result["time_uncertain"] and result["reason"] is None


def test_midnight_weekday_weekend_and_offline_grants(app, client, clock, family, tmp_path):
    kid, devices, policy = family
    stamp = int(datetime(2026,11,13,23,59,58,tzinfo=ZoneInfo(policy["timezone"])).timestamp())
    day = local_day(stamp, policy)
    first = issue(app, devices[0], policy, stamp, seconds=10, mode="offline")
    second = issue(app, devices[0], policy, stamp, seconds=10, mode="offline", day=day+timedelta(days=1))
    c = wallet(tmp_path, devices[0], policy, first)
    c.accept(second, devices[0], {devices[0]["policy_key"]["key_id"]:devices[0]["policy_key"]["key"]})
    for t in range(5):
        assert step(c, devices[0], policy, stamp+t,t)["reason"] is None
    assert c.data["leases"][first["payload"]["id"]]["consumed"] == 2
    assert c.data["leases"][second["payload"]["id"]]["consumed"] == 3
    from server.app.quota import limit
    policy["quota"] = {"weekday_sec":90,"weekend_sec":180}
    assert limit(policy,day,"common") == 90 and limit(policy,day+timedelta(days=1),"common") == 180


def test_tasks_pause_scope_and_reward_concurrent(client, app, clock, family):
    kid, devices, policy = family
    base = f"/children/{kid['id']}"
    task = expect(mutation(client,"POST",base+"/tasks",dict(operation_id=str(uuid4()), title="Đọc sách",description="20 phút",
                      reward_sec=900,deadline=clock()+3600)),200)
    expect(client.post(API+f"/tasks/{task['id']}/submit",headers=bearer(devices[0])),200)
    with ThreadPoolExecutor(2) as pool:
        responses=list(pool.map(lambda _: mutation(client,"POST",f"/tasks/{task['id']}/decision",{"approve":True}),range(2)))
    assert all(r.status_code==200 for r in responses)
    data=expect(client.get(API+f"/quota/{kid['id']}"),200)
    assert data["pools"]["common"]["reward"]==900
    operation=str(uuid4())
    p=expect(mutation(client,"POST",base+"/pause",{"operation_id":operation}),200)
    assert p["ends_at"]==clock()+7200
    assert expect(mutation(client,"POST",base+"/pause",{"operation_id":operation}),200)==p
    for token in devices:
        response=expect(client.post(API+"/agent/control",headers=bearer(token),json={"device_id":token["device_id"],"nonce":"a"*32}),200)
        assert response["pause_until"]==p["ends_at"]
    expect(mutation(client,"DELETE",base+"/pause"),200)
    assert expect(client.post(API+"/agent/control",headers=bearer(devices[0]),json={"device_id":devices[0]["device_id"],"nonce":"b"*32}),200)["pause_until"]==0
    expect(mutation(client,"POST",f"/tasks/{task['id']}/decision",{"approve":False}),409)


def test_online_agent_sync_duplicate_reports_and_lost_response(app, client, clock, family, tmp_path):
    kid, devices, policy = family
    token=devices[0]
    c=Counter(Store(tmp_path,DPAPI()))
    keys={token["policy_key"]["key_id"]:token["policy_key"]["key"]}
    client.cookies.clear()  # Agent transport never sends a parent's browser cookies.
    def api(method,path,body=None):
        response=client.request(method,API+path,headers=bearer(token),json=body) if body else client.request(method,API+path,headers=bearer(token))
        if response.status_code>=400: raise HTTPError(response.status_code,response.json())
        return response.json()
    # Start context before reservation, as the live loop does.
    c.reconcile(api,token,keys,clock(),policy)
    step(c,token,policy,clock(),0)
    c.renew(api,token,keys,clock(),policy)
    start=clock()
    seen=[]
    for t in range(181):
        clock.value=start+t
        result=step(c,token,policy,clock(),t)
        seen += [(t, amount) for kind, amount in result["notices"] if kind=="warning"]
        if t%2==0:
            c.reconcile(api,token,keys,clock(),policy)
            c.renew(api,token,keys,clock(),policy)
        assert result["reason"] == ("quota" if t==180 else None), (t,result)
    c.reconcile(api,token,keys,clock(),policy)
    assert balance(app,kid,local_day(clock(),policy))==(180,0,0)
    assert seen==[(120,60)]


def test_policy_freshness_exact_72_hours_and_reboot(tmp_path):
    from threading import Event
    mono=SimpleNamespace(value=100)
    agent=Agent(Store(tmp_path,DPAPI()),None,TrayBridge(),Event(),clock=lambda:mono.value)
    agent.anchor=(1800000000,100)
    mono.value=100+FRESH_SECONDS-1
    assert agent.now()==1800000000+FRESH_SECONDS-1
    mono.value+=1
    assert agent.now() is None
    assert Agent(agent.store,None,TrayBridge(),Event(),clock=lambda:0).now() is None


def test_signed_grant_binding_and_immutable_ledger(app,client,clock,family,tmp_path):
    kid,devices,policy=family
    grant=issue(app,devices[0],policy,clock())
    c=Counter(Store(tmp_path,DPAPI()))
    key={devices[0]["policy_key"]["key_id"]:devices[0]["policy_key"]["key"]}
    with pytest.raises(ValueError): c.accept(grant,devices[1],key)
    altered=copy.deepcopy(grant); altered["payload"]["seconds"]+=100
    with pytest.raises(ValueError): c.accept(altered,devices[0],key)
    from sqlalchemy.exc import IntegrityError
    with Session(app.state.engine) as db, pytest.raises(IntegrityError):
        db.execute(text("UPDATE quota_ledger SET reserved=0"))


def test_crash_after_committed_close_lost_ack_replays_exact_receipt(app,client,clock,family,tmp_path):
    kid,devices,policy=family
    token=devices[0]
    g=issue(app,token,policy,clock(),seconds=120,mode="offline")
    c=wallet(tmp_path,token,policy,g)
    for t in range(5): step(c,token,policy,clock()+t,t)
    with c.guard: c.seal(c.data["leases"][g["payload"]["id"]])
    keys={token["policy_key"]["key_id"]:token["policy_key"]["key"]}
    client.cookies.clear()
    bodies=[]
    lose=[True]
    def api(method,path,body=None):
        response=client.request(method,API+path,headers=bearer(token),json=body) if body else client.request(method,API+path,headers=bearer(token))
        assert response.status_code==200,response.text
        if method=="POST":
            bodies.append(copy.deepcopy(body))
            if lose[0]:
                lose[0]=False
                raise OSError("response lost after COMMIT")
        return response.json()
    with pytest.raises(OSError): c.reconcile(api,token,keys,clock()+5,policy)
    assert balance(app,kid,local_day(clock(),policy))==(5,0,175)
    restarted=Counter(c.store)
    assert not restarted.ready
    restarted.reconcile(api,token,keys,clock()+5,policy)
    assert bodies[0]==bodies[1]
    assert balance(app,kid,local_day(clock(),policy))==(5,0,175)
    restarted.accept(g,token,keys)
    assert g["payload"]["id"] not in restarted.data["leases"]


def test_lost_grant_response_recovers_same_reservation(app,client,clock,family,tmp_path):
    kid,devices,policy=family
    token=devices[0]; client.cookies.clear()
    c=Counter(Store(tmp_path,DPAPI())); c.ready=True
    keys={token["policy_key"]["key_id"]:token["policy_key"]["key"]}
    step(c,token,policy,clock(),0)
    lose=[True]
    def api(method,path,body=None):
        response=client.request(method,API+path,headers=bearer(token),json=body) if body else client.request(method,API+path,headers=bearer(token))
        assert response.status_code==200,response.text
        if path=="/quota/leases" and method=="POST" and lose[0]:
            lose[0]=False; raise OSError("lost grant response")
        return response.json()
    with pytest.raises(OSError): c.renew(api,token,keys,clock(),policy)
    assert balance(app,kid,local_day(clock(),policy))==(0,10,170)
    reboot=Counter(c.store)
    reboot.reconcile(api,token,keys,clock(),policy)
    assert reboot.data.get("request") is None
    assert sum(r["grant"]["seconds"] for r in reboot.data["leases"].values())==10
    assert balance(app,kid,local_day(clock(),policy))==(0,10,170)


def test_two_offline_wallets_and_reboot_cannot_borrow_unallocated(app,client,clock,family,tmp_path):
    kid,devices,policy=family
    grants=[issue(app,token,policy,clock(),seconds=30,mode="offline") for token in devices]
    for i,(token,g) in enumerate(zip(devices,grants)):
        folder=tmp_path/str(i); folder.mkdir()
        c=wallet(folder,token,policy,g)
        for t in range(31): result=step(c,token,policy,clock()+t,t)
        assert result["reason"]=="quota"
        reboot=Counter(c.store); reboot.ready=True
        assert step(reboot,token,policy,clock()+32,0)["reason"]=="quota"
        finish(app,token,g,clock()+33,30)
    assert balance(app,kid,local_day(clock(),policy))==(60,0,120)


def test_fractional_counter_one_hour_and_foreground_switches(app,client,clock,family,tmp_path):
    kid,devices,policy=family
    from server.app.models import Child
    with transaction(app.state.engine) as db:
        draft=default_draft(SimpleNamespace(timezone=policy["timezone"]))
        draft.quota.weekday_sec=draft.quota.weekend_sec=4000
        rev=save_revision(db,db.get(Child,kid["id"]),draft,kid["id"],clock(),current_revision(db,kid["id"]))
        db.flush();policy=rev.payload
    g=issue(app,devices[0],policy,clock(),seconds=4000,mode="offline")
    c=wallet(tmp_path,devices[0],policy,g)
    eye=0
    for n in range(14401):
        t=n/4
        sample={"app":"study.exe" if n%3 else "other.exe","idle_sec":0}
        result=step(c,devices[0],policy,clock()+t,t,sample=sample)
        eye+=sum(kind=="eye" for kind,_ in result["notices"])
    assert abs(c.data["leases"][g["payload"]["id"]]["consumed"]-3600)<=1
    assert eye==3


def test_all_336_schedule_slots_and_pause_expiry(app,client,clock,family,tmp_path):
    kid,devices,policy=family
    c=Counter(Store(tmp_path,DPAPI()));c.ready=True
    start=datetime(2026,11,9,tzinfo=ZoneInfo(policy["timezone"]))
    for d in range(7):
        for s in range(48):
            policy["schedule"]["days"]=[[False]*48 for _ in range(7)]
            policy["schedule"]["days"][d][s]=True
            stamp=(start+timedelta(days=d,minutes=s*30)).timestamp()
            c.last=None
            assert step(c,devices[0],policy,stamp,0,locked=True)["reason"] is None
            policy["schedule"]["days"][d][s]=False
            assert step(c,devices[0],policy,stamp,0,locked=True)["reason"]=="schedule"
            assert step(c,devices[0],policy,stamp,0,pause_until=stamp+1)["reason"] is None
            assert step(c,devices[0],policy,stamp+1,1,pause_until=stamp+1)["reason"]=="schedule"


def test_group_exhaustion_does_not_request_desktop_lock(app,client,clock,family,tmp_path):
    kid,devices,policy=family
    policy["group_budgets"]=[{"group_id":"games","daily_limit_sec":0}]
    policy["application_rules"]=[{"id":str(uuid4()),"name":"game.exe","sha256":None,"group_id":"games","action":"allow"}]
    g=issue(app,devices[0],policy,clock(),seconds=180,mode="offline")
    c=wallet(tmp_path,devices[0],policy,g)
    result=step(c,devices[0],policy,clock(),0,sample={"app":"game.exe","idle_sec":0})
    assert result["reason"]=="group"
    assert step(c,devices[0],policy,clock()+1,1)["reason"] is None


def test_warning_claim_security_audit_and_parent_scope(app,client,clock,family):
    kid,devices,policy=family
    body={"day":str(local_day(clock(),policy)),"version":policy["version"],"threshold":60}
    assert expect(client.post(API+"/quota/warnings/claim",headers=bearer(devices[0]),json=body),200)["claimed"]
    assert not expect(client.post(API+"/quota/warnings/claim",headers=bearer(devices[1]),json=body),200)["claimed"]
    signal={"operation_id":str(uuid4()),"code":"clock_tamper","ts":clock()}
    for _ in range(2): expect(client.post(API+"/agent/security",headers=bearer(devices[0]),json=signal),200)
    from server.app.models import Audit
    with Session(app.state.engine) as db:
        assert db.scalar(select(func.count()).select_from(Audit).where(Audit.action=="agent.clock_tamper"))==1
    other=child(client); foreign=enroll(client,other["id"])
    expect(client.get(API+f"/quota/{kid['id']}",headers=bearer(foreign)),404)
    expect(client.post(API+f"/children/{kid['id']}/pause",headers=bearer(devices[0]),json={"operation_id":str(uuid4())}),403)


def test_f1_page_and_ipc_activity_validation(client):
    page=client.get('/f1')
    assert page.status_code==200
    assert 'id="schedule"' in page.text and page.headers['x-frame-options'] == 'DENY'
    assert '<script src="/dashboard.js"></script>' in page.text
    assert 'function renderSchedule(' in client.get('/dashboard.js').text
    from agent.ipc import validate
    assert validate({"op":"pulse","activity":{"pid":1,"idle_sec":300}})["activity"]["idle_sec"]==300
    for activity in ({"pid":-1,"idle_sec":0},{"pid":1,"idle_sec":float('nan')},{"pid":1,"idle_sec":0,"title":"forbidden"}):
        with pytest.raises(ValueError): validate({"op":"pulse","activity":activity})


def test_fractional_group_switch_does_not_double_charge_common(app,client,clock,family,tmp_path):
    kid,devices,policy=family
    from server.app.models import Child
    from server.app.schemas import GroupBudget,AppRule
    with transaction(app.state.engine) as db:
        draft=default_draft(SimpleNamespace(timezone=policy["timezone"]))
        draft.quota.weekday_sec=draft.quota.weekend_sec=180
        draft.group_budgets=[GroupBudget(group_id="games",daily_limit_sec=90)]
        draft.application_rules=[AppRule(id=uuid4(),name="game.exe",action="allow",group_id="games")]
        rev=save_revision(db,db.get(Child,kid["id"]),draft,kid["id"],clock(),current_revision(db,kid["id"]))
        db.flush();policy=rev.payload
    g=issue(app,devices[0],policy,clock(),seconds=90,mode="offline",group="games")
    c=wallet(tmp_path,devices[0],policy,g)
    for n in range(241):
        result=step(c,devices[0],policy,clock()+n/4,n/4,
                    sample={"app":"game.exe" if n%2 else "study.exe","idle_sec":0})
        assert result["reason"] is None
    row=c.data["leases"][g["payload"]["id"]]
    assert row["consumed"]==61
    assert row["group_consumed"]==30
    with transaction(app.state.engine) as db:
        settle(db,db.get(Device,devices[0]["device_id"]),g["payload"]["id"],
               Usage(sequence=1,cumulative=61,group_cumulative=30,sealed=True),clock()+61)
    assert balance(app,kid,local_day(clock(),policy))==(61,0,119)
    assert balance(app,kid,local_day(clock(),policy),"group:games")== (30,0,60)


def test_short_suspend_uses_awake_clock(app,client,clock,family,tmp_path):
    kid,devices,policy=family
    g=issue(app,devices[0],policy,clock(),seconds=30,mode="offline")
    c=wallet(tmp_path,devices[0],policy,g)
    sample={"app":"study.exe","idle_sec":0,"awake_mono":0}
    step(c,devices[0],policy,clock(),0,sample=sample)
    step(c,devices[0],policy,clock()+1,1,sample=sample)
    assert c.credit==1  # an entire second asleep is not charged as active
    sample["awake_mono"]=1
    step(c,devices[0],policy,clock()+2,2,sample=sample)
    assert c.data["leases"][g["payload"]["id"]]["consumed"]==2


def test_deadline_thread_survives_blocked_network(app,client,clock,family,tmp_path):
    import time
    from threading import Event,Thread
    kid,devices,policy=family
    g=issue(app,devices[0],policy,clock(),seconds=3,mode="offline")
    stop=Event();blocked=Event();release=Event()
    bridge=TrayBridge();bridge.attach(9)
    class Adapter:
        def sample(self,*_): return {"app":"study.exe","idle_sec":0}
    agent=Agent(Store(tmp_path,DPAPI()),None,bridge,stop,activity=Adapter())
    agent.state={"credentials":devices[0]};agent.policy=policy
    start=time.monotonic();agent.anchor=(clock(),start)
    agent.counter.accept(g,devices[0],{devices[0]["policy_key"]["key_id"]:devices[0]["policy_key"]["key"]})
    agent.counter.ready=True
    def network():
        def api(*args): blocked.set();release.wait(6);raise OSError("offline")
        try: agent.counter.reconcile(api,devices[0],{},clock(),policy)
        except OSError: pass
    worker=Thread(target=agent.quota_loop);net=Thread(target=network)
    worker.start();net.start();assert blocked.wait(1)
    try:
        while time.monotonic()-start<4:
            bridge.receive(9,{"op":"pulse","activity":{"pid":1,"idle_sec":0}})
            if bridge.quota_action: break
            time.sleep(.02)
        elapsed=time.monotonic()-start
        assert bridge.quota_action and 2.9<=elapsed<=3.6,elapsed
        assert not release.is_set()
    finally:
        stop.set();release.set();worker.join(3);net.join(3)


def test_group_exhaustion_runtime_dispatches_only_group_adapter(app,client,clock,family,tmp_path):
    from threading import Event,Thread
    import time
    kid,devices,policy=family
    policy=copy.deepcopy(policy)
    policy["group_budgets"]=[{"group_id":"games","daily_limit_sec":0}]
    policy["application_rules"]=[{"name":"game.exe","sha256":None,"group_id":"games"}]
    g=issue(app,devices[0],policy,clock(),seconds=30,mode="offline")
    stop=Event();blocked=Event();bridge=TrayBridge();bridge.attach(9)
    bridge.receive(9,{"op":"pulse","activity":{"pid":123,"idle_sec":0}})
    class Adapter:
        def sample(self,*_):return {"app":"game.exe","idle_sec":0,"pid":123}
        def block_group(self,sample,session):
            assert sample["app"]=="game.exe" and session==9
            blocked.set();return True
    agent=Agent(Store(tmp_path,DPAPI()),None,bridge,stop,activity=Adapter())
    agent.state={"credentials":devices[0]};agent.policy=policy;agent.anchor=(clock(),time.monotonic())
    agent.counter.accept(g,devices[0],{devices[0]["policy_key"]["key_id"]:devices[0]["policy_key"]["key"]})
    agent.counter.ready=True
    worker=Thread(target=agent.quota_loop);worker.start()
    try:
        assert blocked.wait(2)
        assert bridge.quota_action is None and bridge.action is None
        assert balance(app,kid,local_day(clock(),policy))==(0,30,150)
    finally:
        stop.set();worker.join(3)


def test_f1_real_https_agent_control_and_lease_reconciliation(app,client,clock,family,tmp_path):
    from test_windows_agent import tls_server
    from agent.transport import Transport
    from threading import Event
    kid,devices,policy=family;token=devices[0]
    with tls_server(app,tmp_path) as (origin,pin,ca):
        bridge=TrayBridge();bridge.attach(9);bridge.receive(9,{"op":"pulse"})
        agent=Agent(Store(tmp_path,DPAPI()),Transport(origin,[pin],ca),bridge,Event(),clock=lambda:100)
        agent._save(credentials=token,active_key=token["policy_key"]["key_id"],
                    keys={token["policy_key"]["key_id"]:token["policy_key"]["key"]})
        agent.access_deadline=1000
        agent._controls(heartbeat=True)
        assert agent.policy["version"]==policy["version"] and agent.now()==clock()
        agent.sync_quota()
        step(agent.counter,token,policy,clock(),0)
        agent.sync_quota()
        for t in range(7):step(agent.counter,token,policy,clock()+t,t)
        for row in agent.counter.data["leases"].values():agent.counter.seal(row)
        agent.sync_quota()
        agent.sync_quota()
        assert balance(app,kid,local_day(clock(),policy))[0]==7


def test_windows_identity_and_clocks_for_test_process_only():
    import os,sys,time
    if sys.platform!='win32':pytest.skip('Windows API required')
    import win32ts
    from agent.activity_windows import Identity,elapsed_clock,awake_clock
    session=win32ts.ProcessIdToSessionId(os.getpid())
    if session==0 or session!=win32ts.WTSGetActiveConsoleSessionId():
        pytest.skip('No matching interactive Windows session')
    adapter=Identity()
    try:
        sample=adapter.sample({"pid":os.getpid(),"idle_sec":2},session)
        assert sample and sample["app"].endswith('.exe') and sample["idle_sec"]==2
        assert sample["sid"].startswith('S-1-')
        assert adapter.sample({"pid":os.getpid(),"idle_sec":2},session,'S-1-5-18') is None
        before=(elapsed_clock(),awake_clock());time.sleep(.05);after=(elapsed_clock(),awake_clock())
        assert all(b>a for a,b in zip(before,after))
    finally:adapter.close()


def test_scheduler_jitter_does_not_accumulate_at_quantum_boundaries(app,client,clock,family,tmp_path):
    _,devices,policy=family
    grant=issue(app,devices[0],policy,clock(),seconds=180,mode="offline")
    counter=wallet(tmp_path,devices[0],policy,grant)
    observed=[]
    for n in range(2000):
        elapsed=n*0.103
        result=step(counter,devices[0],policy,clock()+elapsed,elapsed)
        observed += [(elapsed,amount) for kind,amount in result["notices"] if kind=="warning"]
        if result["reason"]=="quota":break
    assert 180<=elapsed<180.103
    assert len(observed)==1 and 120<=observed[0][0]<120.103 and observed[0][1]==60
    assert counter.data["daily_consumed"][grant["payload"]["day"]]==180
