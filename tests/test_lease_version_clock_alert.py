"""Fixes for two findings of the VM measurements on 21/12/2026 (D102, D103).

D102: a lease request that names an older policy version gets 409 quota_day_version. That
must not end the funding wait (it used to lock the child during rapid policy edits).
D103: a clock change after the clock was corrected is a new clock_tamper episode and is
queued for the audit again.
"""
import copy
from threading import Event

import pytest

from agent.quota import Counter, STALE_RETRY_SECONDS
from agent.runtime import Agent, TrayBridge
from agent.storage import DPAPI, Store
from agent.transport import HTTPError
from server.app.db import transaction
from server.app.models import Child
from server.app.policy import current_revision, save_revision
from server.app.schemas import PolicyDraft
from tests.conftest import API, bearer
from tests.test_f1 import family as family  # noqa: F401  (pytest fixture)
from tests.test_f1 import issue, step, wallet


def _keys(tokens):
    return {tokens["policy_key"]["key_id"]: tokens["policy_key"]["key"]}


def _new_revision(app, kid, clock):
    with transaction(app.state.engine) as db:
        current = current_revision(db, kid["id"])
        draft = PolicyDraft.model_validate({key: value for key, value in current.payload.items()
                                            if key in PolicyDraft.model_fields})
        return copy.deepcopy(save_revision(db, db.get(Child, kid["id"]), draft, kid["id"], clock(), current).payload)


def test_stale_version_409_keeps_the_funding_wait(clock, family, tmp_path):
    _kid, devices, policy = family
    tokens = devices[0]
    counter = Counter(Store(tmp_path, DPAPI()))
    counter.ready = True
    first = step(counter, tokens, policy, clock(), 0.0)
    assert first["reason"] is None and first["waiting_budget"]
    calls = []

    def stale(method, path, body=None):
        calls.append((method, path))
        raise HTTPError(409, {"code": "quota_day_version", "message_vi": "Cần đồng bộ ngày và chính sách hiện tại."})

    counter.renew(stale, tokens, _keys(tokens), clock(), policy)
    assert calls == [("POST", "/quota/leases")]
    assert counter.policy_stale and not counter.funding_checked and counter.data["request"] is None
    # Backoff: no second request before the runtime had a chance to fetch the policy.
    counter.renew(stale, tokens, _keys(tokens), clock() + STALE_RETRY_SECONDS - 1, policy)
    assert len(calls) == 1
    later = step(counter, tokens, policy, clock(), 0.1)
    assert later["reason"] is None and later["waiting_budget"], "a stale-version 409 must not lock the child"


def test_stale_version_against_server_then_new_policy_is_funded(app, client, clock, family, tmp_path):
    kid, devices, old_policy = family
    tokens = devices[0]
    status = []

    def call(method, path, body=None):
        response = client.request(method, API + path, headers=bearer(tokens), json=body)
        if path == "/quota/leases":
            status.append(response.status_code)
        if response.status_code >= 400:
            raise HTTPError(response.status_code, response.json())
        return response.json()

    counter = Counter(Store(tmp_path, DPAPI()))
    counter.ready = True
    step(counter, tokens, old_policy, clock(), 0.0)
    new_policy = _new_revision(app, kid, clock)  # the parent saved again before the agent noticed
    assert new_policy["version"] == old_policy["version"] + 1
    counter.renew(call, tokens, _keys(tokens), clock(), old_policy)
    assert status == [409] and counter.policy_stale
    assert step(counter, tokens, old_policy, clock(), 0.1)["reason"] is None
    # What sync_quota does next: fetch the policy and restart the funding wait for it.
    counter.policy_stale = False
    counter.reset_funding_wait(seal_common_online=True, keep_credit=True)
    step(counter, tokens, new_policy, clock(), 0.2)
    counter.renew(call, tokens, _keys(tokens), clock(), new_policy)
    assert status == [409, 200]
    result = step(counter, tokens, new_policy, clock(), 0.3)
    assert result["reason"] is None and counter.active


def test_sync_quota_fetches_the_policy_after_a_stale_version_409(clock, family, tmp_path):
    _kid, devices, policy = family
    tokens = devices[0]
    agent = Agent(Store(tmp_path, DPAPI()), None, TrayBridge(), Event())
    agent.state.update(credentials=tokens, keys=_keys(tokens))
    agent.policy = policy
    agent.now = clock
    agent._back_online = lambda: None
    agent.counter.reconcile = lambda *args, **kwargs: None
    renewed = []

    def renew(*args, **kwargs):
        renewed.append(1)
        agent.counter.policy_stale = True

    agent.counter.renew = renew
    fetched = []

    def fetch_policy():
        fetched.append(1)
        agent.policy = policy | {"version": policy["version"] + 1}

    agent.fetch_policy = fetch_policy
    agent.counter.funding_checked.add(("day", None, policy["version"]))
    agent.counter.stale_retry_at = clock() + STALE_RETRY_SECONDS
    agent.sync_quota()
    assert renewed == [1] and fetched == [1]
    assert not agent.counter.policy_stale and agent.quota_needed.is_set()
    assert not agent.counter.funding_checked and agent.counter.stale_retry_at == 0


def test_clock_tamper_is_audited_again_after_the_clock_was_corrected(app, clock, family, tmp_path):
    _kid, devices, policy = family
    tokens = devices[0]
    counter = wallet(tmp_path, tokens, policy, issue(app, tokens, policy, clock(), seconds=180, mode="offline"))
    mono = 0.0

    def run(seconds, offset):
        nonlocal mono
        for _ in range(seconds):
            step(counter, tokens, policy, clock() + mono, mono, wall=clock() + mono + offset)
            mono += 1

    def tamper_codes():
        return [row["code"] for row in counter.data["alerts"] if row["code"] == "clock_tamper"]

    run(5, -10800)                    # T1: clock set back 3 hours
    assert tamper_codes() == ["clock_tamper"]
    run(5, 0)                         # clock corrected
    assert counter.data["alerts"][-1].get("ended")
    run(5, 86400)                     # T2: clock set forward 1 day
    assert tamper_codes() == ["clock_tamper", "clock_tamper"]
    run(5, 86400)                     # still wrong: same episode, no repeat
    assert len(tamper_codes()) == 2
    run(3, 60)                        # inside the 120 s threshold counts as corrected
    assert counter.data["alerts"][-1].get("ended")


def test_coarse_service_clock_does_not_lose_screen_time(app, client, clock, family, tmp_path):
    """D104: time.monotonic() moves in 15.6 ms ticks on Python 3.12; the awake clock is precise."""
    _, devices, policy = family
    grant = issue(app, devices[0], policy, clock(), seconds=120, mode="offline")
    counter = wallet(tmp_path, devices[0], policy, grant)
    tick, real = 0.015625, 0.0
    for n in range(601):
        real = n * 0.1003
        step(counter, devices[0], policy, clock() + int(real), real // tick * tick,
             sample={"app": "study.exe", "idle_sec": 0, "awake_mono": real})
    counted = counter.data["leases"][grant["payload"]["id"]]["consumed"] - counter.credit
    assert counted == pytest.approx(real, abs=0.01)
