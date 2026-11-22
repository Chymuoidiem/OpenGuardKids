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
