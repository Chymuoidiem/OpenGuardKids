from copy import deepcopy
from uuid import uuid4

from fastapi.testclient import TestClient

from conftest import API, ORIGIN, child, enroll, expect, mutation, parent
from test_dashboard_shell import DashboardMarkup
from test_policy_device_integration import draft


def test_parent_policy_editors_and_overview_are_served_at_both_routes(client):
    for route in ("/", "/f1"):
        markup = DashboardMarkup()
        markup.feed(client.get(route).text)
        assert "hidden" in markup.ids["overviewData"][1]
        for control in ("quotaForm", "groupQuotaForm", "appForm"):
            assert markup.ids[control][0] == "form"
        for control in ("scopeStatus", "quotaSaveState", "scheduleSaveState", "appSaveState", "appDialogState"):
            assert markup.ids[control][1]["role"] == "status"
        assert markup.ids["schedule"][0] == "table"
        assert markup.ids["scheduleView"][0] == "select"
        assert markup.ids["appDialog"][0] == "dialog"
        assert {"overviewWeek", "studyRemainingNote", "overviewBlocks", "recentRequests",
                "studySeparate", "studyStart", "studyEnd"} <= markup.ids.keys()
        assert "gamesRemaining" not in markup.ids
        assert markup.ids["balances"][1]["aria-labelledby"] == "quotaBalancesTitle"
        assert markup.ids["schools"][1]["aria-describedby"] == "schoolsHelp"
        assert "required" not in markup.ids["education"][1]


def test_app_group_picker_exposes_two_choices_and_hides_legacy_section(client):
    markup = DashboardMarkup()
    markup.feed(client.get("/").text)

    assert markup.ids["appGroupPicker"][0] == "fieldset"
    for control, value in (("appGroupEducation", "education"), ("appGroupEntertainment", "games")):
        tag, attributes = markup.ids[control]
        assert tag == "input"
        assert attributes["type"] == "radio"
        assert attributes["name"] == "appGroupView"
        assert attributes["value"] == value
        assert attributes["aria-controls"] == "apps"
        assert ("checked" in attributes) == (value == "education")

    assert markup.ids["legacyAppRules"][0] == "details"
    assert "hidden" in markup.ids["legacyAppRules"][1]


def test_ui3_policy_round_trip_and_write_scope(client, app):
    parent(client)
    profile = child(client)
    child_id = profile["id"]
    path = f"/policy/{child_id}"
    device = enroll(client, child_id)
    before = client.get(API + path)
    original = expect(before, 200)["payload"]
    update = draft(original)
    update["quota"] = {"weekday_sec": 180, "weekend_sec": 0}
    week = [[False] * 48 for _ in range(7)]
    week[0][14:16] = week[6][46:48] = [True, True]
    update["schedule"] = {"encoding": "weekly_boolean_matrix", "days": week}
    update["group_budgets"] = [
        {"group_id": "education", "daily_limit_sec": None},
        {"group_id": "games", "daily_limit_sec": 60},
    ]
    update["application_rules"] = [{
        "id": str(uuid4()),
        "name": "sample-game.exe",
        "sha256": "a" * 64,
        "group_id": "games",
        "action": "allow",
        "reason": "Quy tắc kiểm thử",
    }, {
        "id": str(uuid4()),
        "name": "sample-study.exe",
        "sha256": None,
        "group_id": "education",
        "action": "allow",
        "reason": None,
    }, {
        "id": str(uuid4()),
        "name": "sample-legacy.exe",
        "sha256": None,
        "group_id": None,
        "action": "block",
        "reason": None,
    }]

    headers = {"If-Match": before.headers["etag"], "Idempotency-Key": str(uuid4())}
    invalid = deepcopy(update)
    invalid["schedule"]["days"][0].pop()
    expect(mutation(client, "PUT", path, invalid, headers=headers), 422)
    invalid = deepcopy(update)
    invalid["application_rules"][0]["sha256"] = "incorrect"
    expect(mutation(client, "PUT", path, invalid, headers=headers), 422)
    assert client.get(API + path).headers["etag"] == before.headers["etag"]

    response = mutation(client, "PUT", path, update, headers=headers)
    revision = expect(response, 200)
    assert expect(mutation(client, "PUT", path, update, headers=headers), 200) == revision
    saved = expect(client.get(API + path, params={"version": revision["version"]}), 200)["payload"]
    assert saved["quota"] == update["quota"]
    assert saved["schedule"] == update["schedule"]
    assert saved["group_budgets"] == update["group_budgets"]
    assert {row["id"]: {k: v for k, v in row.items() if k != "actor"} for row in saved["application_rules"]} == {
        row["id"]: row for row in update["application_rules"]
    }
    assert saved["warnings"] == original["warnings"]
    assert saved["freshness"] == original["freshness"]

    quota = expect(client.get(API + f"/quota/{child_id}"), 200)
    assert quota["pools"]["group:games"]["available"] == 60
    report = expect(client.get(API + f"/reports/{child_id}"), 200)
    assert report["policy_version"] == revision["version"]
    assert [(row["id"], row["applied_version"]) for row in report["devices"]] == [(device["device_id"], 0)]

    with TestClient(app, base_url=ORIGIN) as other:
        parent(other, "ui3.other")
        expect(other.get(API + f"/reports/{child_id}"), 404)
        expect(other.get(API + f"/quota/{child_id}"), 404)
        expect(mutation(other, "PUT", path, update, headers={"If-Match": response.headers["etag"]}), 404)

    expect(mutation(client, "POST", "/auth/child-session", {"child_id": child_id}), 201)
    expect(client.get(API + path), 200)
    expect(mutation(client, "PUT", path, update, headers={"If-Match": response.headers["etag"]}), 403)


def test_clearing_group_quotas_restores_common_pool_and_keeps_weekly_schedule(client):
    parent(client)
    profile = child(client)
    path = f"/policy/{profile['id']}"
    original = client.get(API + path)
    update = draft(expect(original, 200)["payload"])
    update["access"] = {**(update.get("access") or {}), "study": "shared_schedule"}
    update["group_budgets"] = [
        {"group_id": "education", "daily_limit_sec": 1800},
        {"group_id": "games", "daily_limit_sec": 900},
    ]
    configured = mutation(client, "PUT", path, update, headers={"If-Match": original.headers["etag"]})
    expect(configured, 200)

    saved = client.get(API + path)
    common = draft(expect(saved, 200)["payload"])
    common["access"]["study"] = None
    for group in common["group_budgets"]:
        group["daily_limit_sec"] = None
    expect(mutation(client, "PUT", path, common, headers={"If-Match": saved.headers["etag"]}), 200)

    final = expect(client.get(API + path), 200)["payload"]
    assert (final.get("access") or {}).get("study") is None
    assert final["schedule"] == update["schedule"]
    assert final["quota"] == update["quota"]
    pools = expect(client.get(API + f"/quota/{profile['id']}"), 200)["pools"]
    assert "study" not in pools
    assert pools["common"]["base"] in final["quota"].values()
    for key in ("group:education", "group:games"):
        assert pools[key]["base"] is None
        assert pools[key]["available"] is None
