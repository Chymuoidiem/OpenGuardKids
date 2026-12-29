from datetime import datetime, timezone
from uuid import uuid4

from agent.filter_policy import DomainFilter, decide_app, load_catalog
from conftest import API, bearer, child, enroll, expect, mutation, parent
from test_policy_device_integration import draft, verify


def test_presets_create_and_switch_using_the_same_signed_revision(client, clock):
    clock.value = int(datetime(2027, 1, 4, 9, tzinfo=timezone.utc).timestamp())
    parent(client)
    profile = child(client, preset="strict", timezone="UTC")
    path = f"/policy/{profile['id']}"
    initial = client.get(API + path)
    strict = expect(initial, 200)["payload"]
    assert strict["quota"] == {"weekday_sec": 3600, "weekend_sec": 5400}
    assert strict["access"]["preset"] == "strict"
    assert decide_app(strict, "scratch.exe", None, stamp=clock()).action == "allow"
    assert decide_app(strict, "other.exe", None, stamp=clock()).action == "block"
    assert decide_app(strict, "steam.exe", None, stamp=clock()).action == "block"
    filter_ = DomainFilter(load_catalog())
    assert filter_.decide(strict, "khanacademy.org", clock(), lambda _: True).action == "allow"
    assert filter_.decide(strict, "cdn.kastatic.org", clock(), lambda _: True).action == "allow"
    assert filter_.decide(strict, "notkastatic.org", clock(), lambda _: True).action == "block"
    assert filter_.decide(strict, "www.youtube.com", clock(), lambda _: True).action == "block"

    body = draft(strict)
    body["domain_rules"] = [{"id": str(uuid4()), "domain": "classroom.test", "action": "allow"}]
    saved = mutation(client, "PUT", path, body, headers={"If-Match": initial.headers["etag"]})
    expect(saved, 200)
    headers = {"If-Match": saved.headers["etag"], "Idempotency-Key": str(uuid4())}
    changed = mutation(client, "PUT", path, {"preset": "balanced"}, headers=headers)
    assert expect(changed, 200) == expect(mutation(client, "PUT", path, {"preset": "balanced"}, headers=headers), 200)
    expect(mutation(client, "PUT", path, {"preset": "relaxed"}, headers={"If-Match": headers["If-Match"]}), 412)
    balanced = expect(client.get(API + path), 200)["payload"]
    assert balanced["quota"] == {"weekday_sec": 7200, "weekend_sec": 7200}
    assert balanced["domain_rules"][0]["domain"] == "classroom.test"
    assert decide_app(balanced, "steam.exe", None, stamp=clock()).action == "block"
    assert filter_.decide(balanced, "roblox.com", clock(), lambda _: True).action == "block"
    report = expect(client.get(f"{API}/reports/{profile['id']}"), 200)
    assert {row["category"]: row["allowed"] for row in report["allowed_categories_today"]} == {
        "education": True, "entertainment": True, "games": False, "social": True,
        "adult": False, "gambling": False, "violence": False, "age_inappropriate": False, "uncategorized": False,
    }
    weekend = clock() + 5 * 86400
    assert decide_app(balanced, "steam.exe", None, stamp=weekend).action == "allow"
    assert filter_.decide(balanced, "roblox.com", weekend, lambda group: group == "games").action == "allow"

    device = enroll(client, profile["id"])
    envelope = expect(client.get(API + path, headers=bearer(device)), 200)
    assert verify(envelope, device)
    expect(mutation(client, "PUT", path, {"preset": "relaxed"}, headers={"If-Match": changed.headers["etag"]}), 200)
    relaxed = expect(client.get(API + path), 200)["payload"]
    assert relaxed["quota"] == {"weekday_sec": None, "weekend_sec": None}
    assert relaxed["access"]["preset"] == "relaxed"
    assert filter_.decide(relaxed, "unknown-service.test", clock(), lambda _: False).action == "allow"
    for domain in ("simulated-adult.test", "simulated-gambling.test", "simulated-violence.test"):
        assert filter_.decide(relaxed, domain, clock(), lambda _: True).action == "block"


def test_category_switch_and_named_rules_are_independent(client, clock):
    parent(client)
    profile = child(client)
    path = f"/policy/{profile['id']}"
    existing = client.get(API + path)
    original = expect(existing, 200)["payload"]
    assert "access" not in original
    document = draft(original)
    document["access"] = {"category_filter_enabled": True, "category_actions": {"violence": "allow"}}
    document["domain_rules"] = [
        {"id": str(uuid4()), "domain": "example.test", "action": "category", "category": "gambling"},
        {"id": str(uuid4()), "domain": "blocked.test", "action": "block"},
    ]
    saved = mutation(client, "PUT", path, document, headers={"If-Match": existing.headers["etag"]})
    expect(saved, 200)
    enabled = expect(client.get(API + path), 200)["payload"]
    filter_ = DomainFilter(load_catalog())
    assert filter_.decide(enabled, "sub.example.test", clock(), lambda _: True).action == "block"
    assert filter_.decide(enabled, "simulated-violence.test", clock(), lambda _: True).action == "allow"
    document["access"]["category_filter_enabled"] = False
    expect(mutation(client, "PUT", path, document, headers={"If-Match": saved.headers["etag"]}), 200)
    disabled = expect(client.get(API + path), 200)["payload"]
    assert filter_.decide(disabled, "sub.example.test", clock(), lambda _: False).action == "allow"
    assert filter_.decide(disabled, "blocked.test", clock(), lambda _: True).action == "block"
    assert filter_.decide(disabled, "www.youtube.com", clock(), lambda _: False).action == "rewrite"
    assert filter_.decide(disabled, "dns.google", clock(), lambda _: True).action == "block"


def test_category_windows_are_enforced_and_reported_to_both_roles(client, clock):
    clock.value = int(datetime(2027, 1, 4, 8, 45, tzinfo=timezone.utc).timestamp())
    parent(client)
    profile = child(client, timezone="Asia/Ho_Chi_Minh")
    path = f"/policy/{profile['id']}"
    report_path = f"{API}/reports/{profile['id']}"
    initial = client.get(API + path)
    body = draft(expect(initial, 200)["payload"])
    body["schedule"]["days"][0][33] = False
    body["group_budgets"] = [{"group_id": "education", "daily_limit_sec": 600},
                             {"group_id": "games", "daily_limit_sec": 0}]
    body["access"] = {
        "category_actions": {"education": "timed"},
        "category_windows": {"entertainment": {"start_slot": 32, "end_slot": 34}},
    }
    headers = {"If-Match": initial.headers["etag"]}
    invalid = body | {"access": {"category_windows": {"entertainment": {"start_slot": 34, "end_slot": 32}}}}
    expect(mutation(client, "PUT", path, invalid, headers=headers), 422)
    expect(mutation(client, "PUT", path, body, headers=headers), 200)

    def entries():
        report = expect(client.get(report_path), 200)
        return {row["category"]: row for row in report["allowed_categories_today"]}

    device = enroll(client, profile["id"])
    envelope = expect(client.get(API + path, headers=bearer(device)), 200)
    assert verify(envelope, device)
    policy = envelope["payload"]
    filter_ = DomainFilter(load_catalog())
    assert filter_.decide(policy, "pbskids.org", clock(), lambda _: True).action == "block"
    before = entries()["entertainment"]
    assert before["state"] == "outside_schedule" and before["remaining_sec"] == 0
    assert before["opens_at"] == clock() + 15 * 60
    assert before["reset_at"] == int(datetime(2027, 1, 4, 17, tzinfo=timezone.utc).timestamp())

    clock.advance(20 * 60)
    parent_rows = entries()
    assert parent_rows["entertainment"]["remaining_sec"] == 25 * 60
    assert parent_rows["entertainment"]["remaining_basis"] == "schedule"
    assert parent_rows["entertainment"]["closes_at"] == clock() + 25 * 60
    assert parent_rows["education"]["remaining_sec"] == 600
    assert parent_rows["education"]["remaining_basis"] == "group"
    assert parent_rows["games"]["state"] == "exhausted"
    assert parent_rows["games"]["remaining_sec"] == 0
    assert filter_.decide(policy, "pbskids.org", clock(), lambda _: True).timed
    assert filter_.decide(policy, "pbskids.org", clock() + 25 * 60, lambda _: True).action == "block"

    expect(mutation(client, "POST", "/auth/child-session", {"child_id": profile["id"]}), 201)
    assert entries() == parent_rows
    expect(mutation(client, "PUT", path, body, headers=headers), 403)


def test_web_study_time_identifies_study_or_common_quota(client, clock):
    clock.value = int(datetime(2027, 1, 4, 11, 20, tzinfo=timezone.utc).timestamp())
    parent(client)
    profile = child(client, timezone="Asia/Ho_Chi_Minh")
    path = f"/policy/{profile['id']}"
    report_path = f"{API}/reports/{profile['id']}"
    current = client.get(API + path)
    body = draft(expect(current, 200)["payload"])
    body["quota"] = {"weekday_sec": None, "weekend_sec": None}
    body["schedule"]["days"] = [[True] * 48 for _ in range(7)]
    body["group_budgets"] = [{"group_id": "education", "daily_limit_sec": 6 * 3600}]
    body["access"] = {"study": "shared_schedule", "category_actions": {"education": "timed", "games": "block"}}
    updated = mutation(client, "PUT", path, body, headers={"If-Match": current.headers["etag"]})
    expect(updated, 200)
    policy = expect(client.get(API + path), 200)["payload"]
    assert decide_app(policy, "steam.exe", None, stamp=clock()).action == "allow"

    def entries():
        report = expect(client.get(report_path), 200)
        return {row["category"]: row for row in report["allowed_categories_today"]}

    rows = entries()
    assert rows["games"]["state"] == "blocked"
    education = rows["education"]
    assert education["remaining_basis"] == "schedule"
    assert education["remaining_sec"] == 5 * 3600 + 40 * 60
    assert education["closes_at"] == education["reset_at"] == clock() + education["remaining_sec"]

    assert education["uses_study"]

    body["quota"]["weekday_sec"] = 3600
    body["group_budgets"][0]["daily_limit_sec"] = 7200
    updated = mutation(client, "PUT", path, body, headers={"If-Match": updated.headers["etag"]})
    expect(updated, 200)
    education = entries()["education"]
    assert education["remaining_basis"] == "study"
    assert education["remaining_sec"] == 7200

    body["access"].pop("study")
    body["group_budgets"] = []
    expect(mutation(client, "PUT", path, body, headers={"If-Match": updated.headers["etag"]}), 200)
    education = entries()["education"]
    assert not education["uses_study"]
    assert education["remaining_basis"] == "common"
    assert education["remaining_sec"] == 3600
