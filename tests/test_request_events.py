"""D113: `unlock_request` and `override_granted` reach the server. D114: a rule's old reason does not outlive its action."""
from threading import Event
import time
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent.filter_policy import DomainFilter, load_catalog
from agent.protocol import AGENT_APP_NAME
from agent.runtime import Agent
from agent.transport import Transport
from server.app.models import events

from conftest import API, bearer, child, create_code, enroll, expect, mutation, parent
from test_windows_agent import live_bridge, store, tls_server  # noqa: F401


def test_requests_and_parent_overrides_are_recorded_once(app, client, tmp_path, store, live_bridge):  # noqa: F811
    app.state.clock = time.time
    parent(client)
    child_id = child(client)["id"]
    code = create_code(client, child_id)
    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        transport = Transport(origin, [pin], ca_path)
        live_bridge.receive(9, {"op": "pulse"})
        agent = Agent(store, transport, live_bridge, Event())
        agent.enroll(code)
        agent._controls(heartbeat=True)
        device_id = agent.credentials["device_id"]

        def ask(kind, domain=None):
            body = {"op": "request", "id": str(uuid4()), "kind": kind}
            live_bridge.jobs.put((9, body | ({"domain": domain} if domain else {})))
            agent.process_job()

        def pending(kind):
            rows = expect(client.get(f"{API}/children/{child_id}/agent-requests"), 200)["items"]
            return next(row["id"] for row in rows if row["kind"] == kind and row["status"] == "pending")

        def recorded():
            agent._controls(heartbeat=False)
            agent._controls(heartbeat=False)  # the same state again must not add an event
            agent._send_pending()
            with Session(app.state.engine) as db:
                rows = db.execute(select(events)).mappings().all()
            assert all(set(row) == {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}
                       and row["subject"] == AGENT_APP_NAME and row["duration_sec"] == 0
                       and (row["device_id"], row["child_id"]) == (device_id, child_id) for row in rows)
            kinds = [row["type"] for row in rows]
            assert set(kinds) <= {"unlock_request", "override_granted"}
            return kinds.count("unlock_request"), kinds.count("override_granted")

        assert recorded() == (0, 0)
        ask("more_time")
        assert recorded() == (1, 0)
        ask("blocked_by_mistake", "school.example")
        assert recorded() == (2, 0)

        expect(mutation(client, "PATCH", f"/agent/requests/{pending('more_time')}",
                        {"status": "approved", "feedback": "Con làm bài tiếp nhé."}), 200)
        assert recorded() == (2, 1)
        # A corrected filter is a new policy version, not extra time.
        expect(mutation(client, "PATCH", f"/agent/requests/{pending('blocked_by_mistake')}",
                        {"status": "approved", "feedback": "Bố mẹ mở rồi."}), 200)
        assert recorded() == (2, 1)

        def command(kind):
            expect(mutation(client, "POST", "/commands",
                            {"operation_id": str(uuid4()), "device_id": device_id, "kind": kind}), 201)

        command("add_15_minutes")
        assert recorded() == (2, 2)
        command("unlock")
        assert recorded() == (2, 3)
        command("cancel_unlock")
        assert recorded() == (2, 3)

        # A restarted service knows what it already recorded.
        agent = Agent(store, transport, live_bridge, Event())
        agent._controls(heartbeat=True)
        assert recorded() == (2, 3)
        # Extra time given while the agent was not running is still recorded, once.
        command("add_15_minutes")
        agent = Agent(store, transport, live_bridge, Event())
        agent._controls(heartbeat=True)
        assert recorded() == (2, 4)

        expect(mutation(client, "POST", f"/children/{child_id}/pause", {"operation_id": str(uuid4())}), 200)
        assert recorded() == (2, 5)


def test_a_rejected_request_is_no_override_and_nothing_is_recorded_without_the_tray(app, client, tmp_path, store, live_bridge):  # noqa: F811
    app.state.clock = time.time
    parent(client)
    child_id = child(client)["id"]
    code = create_code(client, child_id)
    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        live_bridge.receive(9, {"op": "pulse"})
        agent = Agent(store, Transport(origin, [pin], ca_path), live_bridge, Event())
        agent.enroll(code)
        agent._controls(heartbeat=True)
        live_bridge.jobs.put((9, {"op": "request", "id": str(uuid4()), "kind": "more_time"}))
        agent.process_job()
        assert [row["type"] for row in store.batch(agent.now())["events"]] == ["unlock_request"]
        agent._send_pending()
        row = expect(client.get(f"{API}/children/{child_id}/agent-requests"), 200)["items"][0]
        expect(mutation(client, "PATCH", f"/agent/requests/{row['id']}",
                        {"status": "rejected", "feedback": "Mai con dùng tiếp nhé."}), 200)
        agent._controls(heartbeat=False)
        assert store.count() == 0
        live_bridge.presence = lambda: (False, False, None)  # NT1: no tray, no recording
        assert agent._record_request_event("override_granted") is False
        assert store.count() == 0


def _save(client, kid, change):
    current = client.get(f"{API}/policy/{kid}")
    payload = expect(current, 200)["payload"]
    draft = {key: payload[key] for key in ("timezone", "quota", "schedule", "safesearch", "warnings", "domain_rules",
                                           "application_rules", "default_unknown_domain_action")}
    for field in ("domain_rules", "application_rules"):
        draft[field] = [{key: value for key, value in rule.items() if key != "actor"} for rule in draft[field]]
    change(draft)
    expect(mutation(client, "PUT", f"/policy/{kid}", draft, headers={"If-Match": current.headers["ETag"]}), 200)
    return expect(client.get(f"{API}/policy/{kid}"), 200)["payload"]


def test_blocking_an_approved_site_again_drops_the_old_reason(client):
    parent(client)
    kid = child(client)["id"]
    headers = bearer(enroll(client, kid))
    report = expect(client.post(API + "/agent/requests", headers=headers, json={
        "operation_id": str(uuid4()), "kind": "blocked_by_mistake", "domain": "wikipedia.org"}), 201)
    expect(mutation(client, "PATCH", f"/agent/requests/{report['id']}",
                    {"status": "approved", "feedback": "Bố mẹ mở rồi."}), 200)
    app_id = str(uuid4())

    def block(draft):
        assert draft["domain_rules"][0]["reason"].startswith("Bố mẹ đã duyệt")
        draft["domain_rules"][0]["action"] = "block"  # what the "Chặn" button used to send
        draft["application_rules"] = [{"id": app_id, "name": "game.exe", "action": "allow", "reason": "Trò chơi học toán."}]

    payload = _save(client, kid, block)
    assert (payload["domain_rules"][0]["action"], payload["domain_rules"][0]["reason"]) == ("block", None)
    decision = DomainFilter(load_catalog()).decide(payload, "en.wikipedia.org", 1_800_000_000, None)
    assert decision.action == "block" and decision.reason == "Phụ huynh đã giới hạn mục này."

    def explain(draft):
        draft["domain_rules"][0]["reason"] = "Em làm xong bài rồi hãy đọc nhé."
        draft["application_rules"][0]["action"] = "block"

    payload = _save(client, kid, explain)
    assert payload["application_rules"][0]["reason"] is None
    assert payload["domain_rules"][0]["reason"] == "Em làm xong bài rồi hãy đọc nhé."

    def switch_with_new_reason(draft):
        draft["domain_rules"][0].update(action="allow", reason="Em cần trang này để làm bài.")

    payload = _save(client, kid, switch_with_new_reason)
    assert payload["domain_rules"][0]["reason"] == "Em cần trang này để làm bài."
    # Unrelated edits keep the reason.
    payload = _save(client, kid, lambda draft: draft["quota"].update(weekday_sec=3600))
    assert payload["domain_rules"][0]["reason"] == "Em cần trang này để làm bài."
