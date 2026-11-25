from uuid import uuid4

from fastapi.testclient import TestClient
from agent.notices import LOCK_NOTICE, PRIVACY, block_message, friendly_notice

from conftest import API, ORIGIN, child, expect, login, mutation, parent
from test_dashboard_shell import DashboardMarkup
from test_policy_device_integration import draft


def test_child_dashboard_entry_points(client):
    for route in ("/", "/f1"):
        markup = DashboardMarkup()
        markup.feed(client.get(route).text)
        ids = markup.ids
        assert {"childRing", "childDate", "childStats", "childApps", "childNoticePanel", "childReportSlot"} <= ids.keys()
        assert ids["childPrivacyLink"][1]["href"] == "#childPrivacy"
        assert ids["falseBlock"][0] == "form"
        assert ids["childQuickActions"][1]["role"] == "group"
        assert ids["childQuickActions"][1]["aria-label"] == "Thao tác nhanh"
        assert ids["moreTime"][0] == "button"
        for action, destination in (("childReportMistake", "childRequestsPanel"), ("childReportShortcut", "reports"),
                                    ("childInboxShortcut", "childResponses")):
            tag, attrs = ids[action]
            assert tag == "a"
            assert attrs["href"] == "#" + destination
            assert destination in ids
        assert ids["childResponses"][0] == "section"
        assert ids["childResponses"][1]["aria-labelledby"] == "childResponsesTitle"
        assert ids["childRequestsPanel"][1]["aria-labelledby"] == "childRequestsTitle"
        assert ids["childHistory"][1]["role"] == "list"
        assert ids["childRuleQuota"][0] == "dl"
        assert ids["themeToggle"][0] == "button"
        assert ids["themeToggle"][1]["aria-pressed"] == "false"
        for field in ("childRequestResult", "falseBlockResult", "childAuditStatus", "childHistoryStatus"):
            assert ids[field][1]["role"] == "status"


def test_tray_copy_explains_existing_notifications_and_privacy():
    for minutes in (10, 5, 1):
        rendered = friendly_notice(f"Còn {minutes} phút. Em hãy lưu bài trước khi hết giờ.")
        assert f"Còn {minutes} phút" in rendered and "bố mẹ đặt" in rendered
    assert "Ngoài giờ dùng máy" in friendly_notice("Đã hết khung giờ được phép sử dụng.")
    assert "Đã hết thời gian" in friendly_notice("Đã hết ngân sách trên máy này.")
    assert "20-20-20" in friendly_notice("Em hãy nhìn một vật ở xa khoảng 6 mét trong 20 giây nhé!")
    assert friendly_notice(LOCK_NOTICE) == LOCK_NOTICE
    website = block_message({"kind": "domain", "subject": "school.example", "rule": "Quy tắc website",
                             "actor": "Mặc định hệ thống", "reason": "Cần xem xét tên miền này."})
    assert all(value in website for value in ("Website school.example đã bị chặn", "Quy tắc website",
                                               "Mặc định hệ thống", "Cần xem xét tên miền này", "Báo trang bị chặn nhầm"))
    app = block_message({"kind": "application", "subject": "game.exe", "rule": "Ngân sách nhóm",
                         "actor": "Phụ huynh", "reason": "Nhóm ứng dụng đã hết giờ."})
    assert all(value in app for value in ("Ứng dụng game.exe đã bị chặn", "Ngân sách nhóm", "Phụ huynh", "xin thêm giờ"))
    assert "không đọc tin nhắn, email hay tài liệu" in PRIVACY
    assert "không chụp màn hình, ghi phím em gõ" in PRIVACY


def test_child_overview_requests_and_audit_use_the_scoped_api(client, app):
    parent(client)
    own = child(client, "Bé An")
    sibling = child(client, "Hồ sơ khác")
    own_id, sibling_id = own["id"], sibling["id"]
    original = client.get(API + f"/policy/{own_id}")
    policy = draft(expect(original, 200)["payload"])
    policy["quota"] = {"weekday_sec": 1200, "weekend_sec": 1200}
    policy["group_budgets"] = [{"group_id": "games", "daily_limit_sec": 300}]
    headers = {"If-Match": original.headers["etag"]}
    expect(mutation(client, "PUT", f"/policy/{own_id}", policy, headers=headers), 200)

    with TestClient(app, base_url=ORIGIN) as child_browser:
        expect(login(child_browser, "parent.one"), 200)
        expect(mutation(child_browser, "POST", "/auth/child-session", {"child_id": own_id}), 201)
        assert [item["id"] for item in expect(child_browser.get(API + "/children"), 200)["items"]] == [own_id]
        for sibling_path in (f"/children/{sibling_id}", f"/reports/{sibling_id}", f"/policy/{sibling_id}",
                             f"/quota/{sibling_id}", f"/children/{sibling_id}/agent-requests", f"/audit?child_id={sibling_id}"):
            expect(child_browser.get(API + sibling_path), 404)

        current = expect(child_browser.get(API + f"/policy/{own_id}"), 200)
        assert set(current) == {"digest", "payload"}
        report = expect(child_browser.get(API + f"/reports/{own_id}"), 200)
        quota = expect(child_browser.get(API + f"/quota/{own_id}"), 200)
        assert "devices" not in report
        assert report["today"]["day"] == quota["day"]
        assert report["today"]["quota_sec"] == report["today"]["remaining_sec"] == 1200
        assert quota["pools"]["group:games"]["base"] == 300
        expect(mutation(child_browser, "PUT", f"/policy/{own_id}", policy, headers=headers), 403)
        expect(child_browser.get(API + f"/reports/{own_id}/weekly.csv", params={"week": report["week"]}), 403)

        requests_path = f"/children/{own_id}/agent-requests"
        request = {"operation_id": str(uuid4()), "kind": "more_time", "domain": None}
        more_time = expect(mutation(child_browser, "POST", requests_path, request), 201)
        assert expect(mutation(child_browser, "POST", requests_path, request), 201) == more_time
        expect(mutation(child_browser, "POST", f"/children/{sibling_id}/agent-requests", request), 404)
        blocked = {"operation_id": str(uuid4()), "kind": "blocked_by_mistake", "domain": "school.example"}
        false_block = expect(mutation(child_browser, "POST", requests_path, blocked), 201)
        assert false_block["domain"] == "school.example"
        assert all(row["status"] == "pending" for row in (more_time, false_block))

        for item, status in ((more_time, "approved"), (false_block, "rejected")):
            path = f"/agent/requests/{item['id']}"
            decision = {"status": status, "feedback": "Bố mẹ đã đọc yêu cầu."}
            expect(mutation(child_browser, "PATCH", path, decision), 403)
            expect(mutation(client, "PATCH", path, decision), 200)
        rows = expect(child_browser.get(API + requests_path), 200)["items"]
        assert {row["status"] for row in rows} == {"approved", "rejected"}
        assert all(row["feedback"] == "Bố mẹ đã đọc yêu cầu." for row in rows)
        assert expect(child_browser.get(API + f"/reports/{own_id}"), 200)["today"]["remaining_sec"] == 2100

        audit = expect(child_browser.get(API + "/audit", params={"child_id": own_id, "limit": 1}), 200)
        assert audit["next_cursor"]
        older = expect(child_browser.get(API + "/audit", params={"child_id": own_id, "cursor": audit["next_cursor"]}), 200)
        rows = audit["items"] + older["items"]
        assert {row["action"] for row in rows} == {"policy.updated", "agent.request_reviewed"}
        assert all(set(row) == {"id", "actor", "action", "target", "timestamp", "old", "new"} for row in rows)
