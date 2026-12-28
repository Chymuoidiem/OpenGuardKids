from uuid import uuid4

from fastapi.testclient import TestClient

from conftest import API, ORIGIN, bearer, child, enroll, expect, login, mutation, parent
from test_policy_device_integration import draft


def test_domain_form_adds_to_list_before_final_save(client):
    page = client.get("/").text
    editor = page.split('id="filterEdit"', 1)[1].split('id="filterSaveState"', 1)[0]
    form, after_form = editor.split('<form id="domainForm"', 1)[1].split("</form>", 1)
    assert form.index('id="domainName"') < form.index('id="addDomain" type="submit">Thêm vào danh sách lọc')
    assert after_form.index('id="domains"') < after_form.index('id="saveFilters" type="button">Lưu thay đổi')
    assert 'id="saveFilters"' not in form


def test_ui4_website_policy_round_trip_keeps_other_f2_settings(client):
    parent(client)
    profile = child(client)
    path = f"/policy/{profile['id']}"
    previous = client.get(API + path)
    original = expect(previous, 200)["payload"]
    payload = draft(original)
    payload["domain_rules"] = [
        {"id": str(uuid4()), "domain": "Learn.Example.", "action": "allow", "include_subdomains": True},
        {"id": str(uuid4()), "domain": "screen.example", "action": "block", "include_subdomains": False,
         "reason": "Quy tắc kiểm thử"},
    ]
    payload["safesearch"] = {"enabled": True, "providers": ["google", "youtube"]}
    payload["default_unknown_domain_action"] = "allow"
    payload["f2"] = {**(original.get("f2") or {}), "verified_schools": ["school.example"]}
    headers = {"If-Match": previous.headers["etag"], "Idempotency-Key": str(uuid4())}
    revision = expect(mutation(client, "PUT", path, payload, headers=headers), 200)
    assert expect(mutation(client, "PUT", path, payload, headers=headers), 200) == revision

    stored = expect(client.get(API + path), 200)["payload"]
    assert [(row["domain"], row["action"], row["include_subdomains"]) for row in stored["domain_rules"]] == [
        ("learn.example", "allow", True), ("screen.example", "block", False),
    ]
    assert stored["safesearch"] == payload["safesearch"]
    assert stored["default_unknown_domain_action"] == "allow"
    assert stored["f2"]["verified_schools"] == ["school.example"]
    assert stored["f2"]["default_app_action"] == (original.get("f2") or {}).get("default_app_action", "allow")
    assert stored["application_rules"] == original["application_rules"]
    assert stored["schedule"] == original["schedule"]


def test_ui4_website_rule_toggle_unblocks_and_blocks_again(client):
    # The dashboard's "Ngưng chặn" / "Chặn" buttons resend the saved policy with one rule's action flipped.
    assert "'Ngưng chặn'" in client.get("/dashboard.js").text
    parent(client)
    profile = child(client)
    path = f"/policy/{profile['id']}"

    def save(update):
        current = client.get(API + path)
        payload = draft(expect(current, 200)["payload"])
        update(payload)
        for rule in payload["domain_rules"]:
            rule.pop("actor", None)
        headers = {"If-Match": current.headers["etag"], "Idempotency-Key": str(uuid4())}
        expect(mutation(client, "PUT", path, payload, headers=headers), 200)
        return expect(client.get(API + path), 200)["payload"]["domain_rules"]

    rule_id = str(uuid4())
    other = {"id": str(uuid4()), "domain": "learn.example", "action": "allow", "include_subdomains": True}
    stored = save(lambda p: p.__setitem__("domain_rules", [
        {"id": rule_id, "domain": "wikipedia.org", "action": "block", "include_subdomains": True,
         "category": "education"}, other]))
    assert {row["domain"]: row["action"] for row in stored} == {"wikipedia.org": "block", "learn.example": "allow"}

    def flip(target):
        def update(payload):
            next(row for row in payload["domain_rules"] if row["id"] == rule_id)["action"] = target
        return update

    stored = save(flip("allow"))
    assert {row["domain"]: (row["action"], row["include_subdomains"]) for row in stored} == {
        "wikipedia.org": ("allow", True), "learn.example": ("allow", True)}
    stored = save(flip("block"))
    assert {row["domain"]: row["action"] for row in stored} == {"wikipedia.org": "block", "learn.example": "allow"}


def test_ui4_review_and_task_history_preserve_scope_and_single_reward(client, app, clock):
    parent(client, "ui4.owner")
    profile = child(client)
    child_id = profile["id"]
    base = f"/children/{child_id}"
    device = enroll(client, child_id)

    def make_task(title, deadline):
        task = expect(mutation(client, "POST", base + "/tasks", {
            "operation_id": str(uuid4()), "title": title, "deadline": deadline, "reward_sec": 600,
        }), 200)
        submitted = expect(client.post(f"{API}/tasks/{task['id']}/submit", headers=bearer(device)), 200)
        assert submitted["state"] == "submitted"
        return f"/tasks/{task['id']}/decision"

    task_approve = make_task("Read a book", clock() + 300)
    task_reject = make_task("Tidy the desk", clock() + 300)
    task_expire = make_task("Finish a puzzle", clock() + 5)
    request_list = base + "/agent-requests"
    expect(mutation(client, "POST", "/auth/child-session", {"child_id": child_id}), 201)
    subjects = [
        {"kind": "more_time", "operation_id": str(uuid4())},
        {"kind": "blocked_by_mistake", "domain": "sample.test", "operation_id": str(uuid4())},
    ]
    first, second = [expect(client.post(API + "/agent/requests", headers=bearer(device), json=body), 201)
                     for body in subjects]
    request_approve = f"/agent/requests/{first['id']}"
    request_reject = f"/agent/requests/{second['id']}"
    approve = {"status": "approved", "feedback": "Đồng ý thêm giờ."}
    reject = {"status": "rejected", "feedback": "Giữ quy tắc hiện tại."}
    expect(mutation(client, "PATCH", request_approve, approve), 403)
    expect(mutation(client, "POST", task_approve, {"approve": True}), 403)

    with TestClient(app, base_url=ORIGIN) as stranger:
        parent(stranger, "ui4.stranger")
        for path in (request_list, base + "/tasks", f"/reports/{child_id}"):
            expect(stranger.get(API + path), 404)
        expect(mutation(stranger, "PATCH", request_approve, approve), 404)
        expect(mutation(stranger, "POST", task_approve, {"approve": True}), 404)

    expect(login(client, "ui4.owner"), 200)
    clock.advance(6)
    expect(mutation(client, "POST", task_expire, {"approve": True}), 409)
    for _ in range(2):
        done = expect(mutation(client, "PATCH", request_approve, approve), 200)
        assert done["status"] == "approved" and done["feedback"] == approve["feedback"]
        assert expect(mutation(client, "POST", task_approve, {"approve": True}), 200)["approved_day"]
    expect(mutation(client, "PATCH", request_approve, reject), 409)
    expect(mutation(client, "POST", task_approve, {"approve": False}), 409)
    assert expect(mutation(client, "PATCH", request_reject, reject), 200)["status"] == "rejected"
    assert expect(mutation(client, "POST", task_reject, {"approve": False}), 200)["state"] == "rejected"
    tasks = expect(client.get(API + base + "/tasks"), 200)["items"]
    assert {row["state"] for row in tasks} == {"approved", "rejected", "expired"}
    assert expect(client.get(f"{API}/reports/{child_id}"), 200)["today"]["reward_sec"] == 1500


def test_request_pages_include_older_pending_and_preserve_device_contract(client, app, clock):
    from server.app.agent_models import AgentChildRequest
    from server.app.db import transaction

    parent(client)
    scope = child(client)["id"]
    other = child(client, "Bé Lan")["id"]
    headers = bearer(enroll(client, scope))
    endpoint = f"{API}/children/{scope}/agent-requests"
    ids = sorted(str(uuid4()) for _ in range(52))
    with transaction(app.state.engine) as db:
        for i, request_id in enumerate(ids):
            db.add(AgentChildRequest(id=request_id, child_id=scope, kind="more_time",
                                     created_at=clock(), status="pending" if i == 0 else "approved"))
    first = expect(client.get(endpoint), 200)
    assert first["pending_count"] == 1 and first["next_cursor"] == ids[2]
    assert [x["id"] for x in first["items"]] == ids[:1:-1]
    second = expect(client.get(endpoint, params={"cursor": first["next_cursor"]}), 200)
    assert second["next_cursor"] is None and second["items"][-1]["status"] == "pending"
    assert [x["id"] for x in second["items"]] == ids[1::-1]
    expect(client.get(endpoint.replace(scope, other), params={"cursor": first["next_cursor"]}), 404)
    assert expect(client.get(endpoint, headers=headers), 200) == {"items": first["items"]}


def test_parent_live_tasks_follow_submission_and_expiration(client, clock):
    parent(client)
    scope = child(client)["id"]
    headers = bearer(enroll(client, scope))
    path = f"{API}/reports/{scope}/live"
    assert expect(client.get(path), 200)["task_counts"] == {}
    task = expect(mutation(client, "POST", f"/children/{scope}/tasks", {
        "operation_id": str(uuid4()), "title": "Đọc sách", "reward_sec": 60, "deadline": clock()+10}), 200)
    assert expect(client.get(path), 200)["task_counts"] == {"open": 1}
    expect(client.post(f"{API}/tasks/{task['id']}/submit", headers=headers), 200)
    assert expect(client.get(path), 200)["task_counts"] == {"submitted": 1}
    assert "task_counts" not in expect(client.get(path, headers={"X-Child-Preview": scope}), 200)
    clock.advance(10)
    assert expect(client.get(path), 200)["task_counts"] == {}
