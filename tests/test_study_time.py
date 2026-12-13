from datetime import datetime, timedelta
from http.client import HTTPConnection
from threading import Event, Thread
from uuid import uuid4
from zoneinfo import ZoneInfo
import time

import pytest

from agent.browser_study import BrowserStudy, ORIGIN, SIGNAL_TTL, StudySignalServer
from agent.filter_policy import DomainFilter, load_catalog
from agent.quota import Counter, FUNDING_WAIT_SECONDS
from agent.runtime import Agent, TrayBridge
from agent.storage import DPAPI, Store
from server.app.http import ApiError
from server.app.policy import draft_from_payload
from server.app.quota import local_day
from conftest import API, bearer, expect, mutation
from test_f1 import balance, family, issue, step, wallet
from test_policy_device_integration import verify


STUDY_SAMPLE = {"app": "study.exe", "sha256": "a" * 64, "idle_sec": 0}


def configure(client, kid, *, window="shared_schedule"):
    path = "/policy/" + kid["id"]
    existing = client.get(API + path)
    body = draft_from_payload(expect(existing, 200)["payload"])
    body["quota"] = {"weekday_sec": 2, "weekend_sec": 2}
    body["access"] = {"study": window}
    headers = {"If-Match": existing.headers["etag"]}
    expect(mutation(client, "PUT", path, body, headers=headers), 422)
    body["group_budgets"] = [{"group_id": "education", "daily_limit_sec": 5}]
    body["application_rules"] = [
        {"id": str(uuid4()), "name": "study.exe", "sha256": STUDY_SAMPLE["sha256"],
         "action": "allow", "group_id": "education"},
        {"id": str(uuid4()), "name": "chrome.exe", "sha256": "b" * 64,
         "action": "allow", "group_id": "education"},
    ]
    expect(mutation(client, "PUT", path, body, headers=headers), 200)
    return expect(client.get(API + path), 200)["payload"]


def test_study_escrow_and_reports_are_separate_from_common(client, app, clock, family, tmp_path):
    kid, devices, _ = family
    first, second = devices
    policy = configure(client, kid)
    envelope = expect(client.get(f"{API}/policy/{kid['id']}", headers=bearer(first)), 200)
    assert verify(envelope, first)
    start = clock()
    day = local_day(start, policy)
    general = issue(app, first, policy, start)
    study = issue(app, first, policy, start, seconds=5, mode="offline", group="education")
    assert general["payload"]["pools"] == ["common"]
    assert study["payload"]["pools"] == ["study"]
    assert balance(app, kid, day) == (0, 2, 0)
    assert balance(app, kid, day, "study") == (0, 5, 0)
    with pytest.raises(ApiError) as exhausted:
        issue(app, second, policy, start, group="education")
    assert exhausted.value.status == 409

    counter = wallet(tmp_path, first, policy, general)
    counter.accept(study, first, {first["policy_key"]["key_id"]: first["policy_key"]["key"]})
    play = {"app": "game.exe", "idle_sec": 0}
    assert step(counter, first, policy, start, 0, sample=play)["reason"] is None
    assert step(counter, first, policy, start + 1, 1, sample=play)["reason"] is None
    assert step(counter, first, policy, start + 2, 2, sample=play)["reason"] == "quota"
    assert not counter.website_budget(start + 2, policy, "education")
    browser = {"app": "chrome.exe", "sha256": "b" * 64, "idle_sec": 0}
    assert step(counter, first, policy, start + 3, 3, sample=browser)["reason"] == "quota"
    assert step(counter, first, policy, start + 4, 4, sample=STUDY_SAMPLE | {"sha256": "c" * 64})["reason"] == "quota"
    for offset in range(5, 10):
        assert step(counter, first, policy, start + offset, offset, sample=STUDY_SAMPLE)["reason"] is None
    assert step(counter, first, policy, start + 10, 10, sample=STUDY_SAMPLE)["reason"] == "group"
    assert counter.data["daily_consumed"][str(day)] == 2
    assert counter.data["leases"][study["payload"]["id"]]["consumed"] == 5

    clock.advance(11)
    rows = counter.store.batch(clock())["events"]
    expect(client.post(API + "/events/batch", headers=bearer(first),
                       json={"batch_id": str(uuid4()), "events": rows}), 200)

    def api(method, path, body=None):
        return expect(client.request(method, API + path, headers=bearer(first), json=body), 200)

    counter.reconcile(api, first, {first["policy_key"]["key_id"]: first["policy_key"]["key"]}, clock(), policy)
    report_path = f"{API}/reports/{kid['id']}"
    report = expect(client.get(report_path), 200)
    assert report["separate_study"]
    assert report["today"]["used_sec"] == 7
    assert report["today"]["remaining_sec"] == 0
    assert report["today"]["common_used_sec"] == 2 and report["today"]["study_used_sec"] == 5
    assert report["today_apps"] == [{"name": "study.exe", "seconds": 5}, {"name": "game.exe", "seconds": 2}]

    current = client.get(f"{API}/policy/{kid['id']}")
    document = draft_from_payload(expect(current, 200)["payload"])
    document["access"].pop("study")
    expect(mutation(client, "PUT", f"/policy/{kid['id']}", document, headers={"If-Match": current.headers["etag"]}), 200)
    after = expect(client.get(report_path), 200)
    assert not after["separate_study"]
    assert after["today"]["used_sec"] == 7 and after["today"]["remaining_sec"] == 0
    next_day = issue(app, first, policy, clock(), group="education", mode="offline", day=day + timedelta(days=1))
    assert next_day["payload"]["pools"] == ["common", "group:education"]


def test_study_windows_and_unfunded_study(app, client, clock, family, tmp_path):
    kid, devices, _ = family
    local = datetime.fromtimestamp(clock(), ZoneInfo(kid["timezone"]))
    current_slot = local.hour * 2 + local.minute // 30
    other_slot = (current_slot + 1) % 48
    policy = configure(client, kid, window={"start_slot": other_slot, "end_slot": other_slot + 1})
    counter = Counter(Store(tmp_path, DPAPI()))
    counter.ready = True
    assert step(counter, devices[0], policy, clock(), 0, sample=STUDY_SAMPLE)["reason"] == "study_schedule"
    unrestricted = policy | {"access": {"study": "shared_schedule"}}
    first = step(counter, devices[0], unrestricted, clock(), 1, sample=STUDY_SAMPLE)
    assert first["waiting_budget"]
    for offset in range(2, 1 + FUNDING_WAIT_SECONDS):
        assert step(counter, devices[0], unrestricted, clock(), offset, sample=STUDY_SAMPLE)["waiting_budget"]
    assert step(counter, devices[0], unrestricted, clock(), 1 + FUNDING_WAIT_SECONDS,
                sample=STUDY_SAMPLE)["reason"] == "group"
    assert not counter.data["daily_consumed"]


def test_switching_to_study_keeps_prepaid_common_credit(client, app, clock, family, tmp_path):
    kid, devices, _ = family
    first = devices[0]
    policy = configure(client, kid)
    general = issue(app, first, policy, clock())
    study = issue(app, first, policy, clock(), seconds=2, group="education")
    refill = issue(app, first, policy, clock(), group="education")
    assert refill["payload"]["seconds"] == 3
    with pytest.raises(ApiError) as open_limit:
        issue(app, first, policy, clock(), group="education")
    assert open_limit.value.code == "reconcile_first"

    counter = wallet(tmp_path, first, policy, general)
    counter.accept(study, first, {first["policy_key"]["key_id"]: first["policy_key"]["key"]})
    play = {"app": "game.exe", "idle_sec": 0}
    assert step(counter, first, policy, clock(), 0, sample=play)["reason"] is None
    assert step(counter, first, policy, clock() + 0.5, 0.5, sample=STUDY_SAMPLE)["reason"] is None
    assert not counter.data["leases"][general["payload"]["id"]]["sealed"]
    for offset in (1, 1.5):
        assert step(counter, first, policy, clock() + offset, offset, sample=play)["reason"] is None


def test_foreground_learning_tab_switches_between_study_and_common(client, app, clock, family, tmp_path):
    kid, (device, _), _ = family
    policy = configure(client, kid)
    start = clock()
    day = local_day(start, policy)
    common = issue(app, device, policy, start, mode="offline")
    study = issue(app, device, policy, start, seconds=5, mode="offline", group="education")
    counter = wallet(tmp_path, device, policy, common)
    counter.accept(study, device, {device["policy_key"]["key_id"]: device["policy_key"]["key"]})
    browser = {"app": "chrome.exe", "idle_sec": 0}
    lesson = browser | {"study_website": True}
    game = {"app": "game.exe", "idle_sec": 0}

    for offset, (sample, expected) in enumerate((
        (lesson, "education"), (STUDY_SAMPLE, "education"), (browser, None), (game, None), (lesson, "education"),
    )):
        result = step(counter, device, policy, start + offset, offset, sample=sample)
        assert result["reason"] is None
        assert result["group"] == expected
    assert counter.data["daily_consumed"][str(day)] == 2
    assert counter.data["leases"][study["payload"]["id"]]["consumed"] == 3
    assert not counter.website_budget(start + 4, policy, None)
    assert counter.website_budget(start + 4, policy, "education", study=True)

    category_filter = DomainFilter(load_catalog())
    assert category_filter.study_site(policy, "khanacademy.org", start)
    assert not category_filter.study_site(policy, "pbskids.org", start)
    classified = policy | {"domain_rules": [{
        "domain": "school.example.test", "action": "category", "category": "education", "include_subdomains": True,
    }]}
    assert category_filter.study_site(classified, "lesson.school.example.test", start)
    blocked = policy | {"domain_rules": [{
        "domain": "khanacademy.org", "action": "block", "category": "education", "include_subdomains": True,
    }]}
    assert not category_filter.study_site(blocked, "khanacademy.org", start)


def test_browser_study_observation_requires_foreground_identity_and_expires():
    now = [1.0]
    state = BrowserStudy(clock=lambda: now[0])
    identity = (4, 123, 42.0)
    assert not state.update(identity, "school.example")
    assert state.current((4, 124, 42.0)) is None
    assert state.current((4, 123, 43.0)) is None
    assert state.current(identity) == (identity, "school.example")
    state.restrict(state.current(identity), True)
    assert state.update(identity, "school.example")
    assert not state.update(identity, "play.example")
    now[0] += SIGNAL_TTL + 0.01
    assert not state.connected(4, 123)
    assert state.current(identity) is None and state.host is None
    state.clear()
    assert not state.connected(4, 123)


def test_browser_study_listener_only_accepts_hostnames_from_expected_origin():
    seen = []

    def update(remote, local, host):
        seen.append(host)
        return {"enabled": True, "blocked": False}

    server = StudySignalServer(update, port=0)
    try:
        def post(origin, body):
            connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            try:
                connection.request("POST", "/study", body,
                                   headers={"Origin": origin, "Content-Type": "application/json"})
                response = connection.getresponse()
                response.read()
                return response.status
            finally:
                connection.close()

        assert post("https://other.example", '{"host":"school.example"}') == 403
        assert post(ORIGIN, '{"host":"https://school.example/path?test=1"}') == 400
        assert post(ORIGIN, '{"host":"school.example","url":"https://school.example/"}') == 400
        assert post(ORIGIN, '{"host":"school.example"}') == 200
        assert seen == ["school.example"]
    finally:
        server.close()


@pytest.mark.parametrize("web_only", [False, True])
def test_common_exhaustion_blocks_app_instead_of_locking_during_study(client, app, clock, family, tmp_path, web_only):
    kid, devices, _ = family
    policy = configure(client, kid)
    if web_only:
        policy = policy | {"application_rules": []}
    stop = Event()
    blocked = Event()
    bridge = TrayBridge()
    bridge.attach(9)
    bridge.receive(9, {"op": "pulse", "activity": {"pid": 123, "idle_sec": 0}})

    class Adapter:
        def sample(self, *_):
            return {"app": "game.exe", "idle_sec": 0}

        def block_group(self, sample, session):
            assert sample["app"] == "game.exe" and session == 9
            blocked.set()
            return True

    agent = Agent(Store(tmp_path, DPAPI()), None, bridge, stop, activity=Adapter())
    if web_only:
        agent.browser_study = BrowserStudy()
    agent.state = {"credentials": devices[0]}
    agent.policy = policy
    agent.anchor = (clock(), time.monotonic())
    agent.counter.ready = True
    agent.counter.funding_checked.add((str(local_day(clock(), policy)), None, policy["version"]))
    worker = Thread(target=agent.quota_loop)
    worker.start()
    try:
        assert blocked.wait(2)
        assert bridge.quota_action is None
    finally:
        stop.set()
        worker.join(3)
