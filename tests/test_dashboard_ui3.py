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
    assert {k: v for k, v in saved["application_rules"][0].items() if k != "actor"} == update["application_rules"][0]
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
