"""Regression checks for the Windows acceptance findings. No machine-wide settings."""
import ssl
from threading import Event, Thread
import time
from uuid import uuid4

import dns.rcode
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session
import trustme

from agent.dns_proxy import DNSListeners, DNSProxy
from agent.filter_policy import DomainFilter, load_catalog
from agent.notices import block_message
from agent.runtime import Agent, FRESH_SECONDS
from agent.transport import HTTPError, Transport, spki_pin
from server.app.models import events
from conftest import API, child, create_code, expect, mutation, parent
from test_f2 import ask
from test_request_events import _save
from test_sync_fixes import _LiveTLSServer, _free_port
from test_windows_agent import live_bridge, store, tls_server  # noqa: F401


def test_reblock_and_task_reward_from_agent_to_server(app, client, tmp_path, store, live_bridge):
    app.state.clock = time.time
    parent(client)
    kid = child(client)["id"]
    code = create_code(client, kid)
    with tls_server(app, tmp_path) as (origin, pin, ca):
        agent = Agent(store, Transport(origin, [pin], ca), live_bridge, Event())
        agent.domain_filter = DomainFilter(load_catalog())
        agent.enroll(code)
        agent._controls(heartbeat=True)

        def send(**body):
            job = str(uuid4())
            live_bridge.receive(9, dict(id=job, **body))
            agent.process_job()
            assert not live_bridge.results[job].get("retryable")

        send(op="request", kind="blocked_by_mistake", domain="wikipedia.org")
        request = expect(client.get(f"{API}/children/{kid}/agent-requests"), 200)["items"][0]
        expect(mutation(client, "PATCH", f"/agent/requests/{request['id']}",
                        {"status": "approved", "feedback": "Đã cho phép."}), 200)
        agent._controls(heartbeat=False)
        assert agent.domain_decision("en.wikipedia.org").action == "allow"
        _save(client, kid, lambda draft: draft["domain_rules"][0].update(action="block"))
        agent._controls(heartbeat=False)
        proxy = DNSListeners(DNSProxy(None, agent.domain_decision, agent.domain_blocked), 0)
        try:
            assert ask(proxy.port, "en.wikipedia.org").rcode() == dns.rcode.NXDOMAIN
            notice = live_bridge.receive(9, {"op": "pulse"})["block"]
            assert notice["version"] == agent.policy["version"]
            text = block_message(notice)
            assert "Phụ huynh đã giới hạn mục này." in text and "đã duyệt" not in text
        finally:
            proxy.close()
        task = expect(mutation(client, "POST", f"/children/{kid}/tasks", {
            "operation_id": str(uuid4()), "title": "Đọc sách", "description": "20 phút",
            "reward_sec": 900, "deadline": int(time.time()) + 3600}), 200)
        send(op="task_submit", task_id=task["id"])
        for _ in range(2):
            expect(mutation(client, "POST", f"/tasks/{task['id']}/decision", {"approve": True}), 200)
            agent._controls(heartbeat=False)
            agent._send_pending()
            assert agent.last_credit == 900
        assert expect(client.get(f"{API}/quota/{kid}"), 200)["pools"]["common"]["reward"] == 900
        with Session(app.state.engine) as db:
            rows = db.execute(select(events)).mappings().all()
        assert all(len(row) == 7 and row["child_id"] == kid for row in rows)
        assert sorted(row["type"] for row in rows) == ["blocked_domain", "override_granted", "unlock_request"]


def test_spki_overlap_and_retirement_on_one_https_origin(app, tmp_path):
    ca = trustme.CA()
    ca_path = tmp_path / "root.pem"
    ca.cert_pem.write_to_path(ca_path)
    port = _free_port()
    origin = f"https://127.0.0.1:{port}"

    def issue(name):
        cert = ca.issue_cert("127.0.0.1")
        leaf, key = tmp_path / (name + ".pem"), tmp_path / (name + ".key")
        cert.cert_chain_pems[0].write_to_path(leaf)
        cert.private_key_pem.write_to_path(key)
        return leaf, key, spki_pin(ssl.PEM_cert_to_DER_cert(leaf.read_text()))

    old_leaf, old_key, old = issue("old")
    new_leaf, new_key, new = issue("new")
    both = Transport(origin, [old, new], ca_path)
    first = Transport(origin, [old], ca_path)
    last = Transport(origin, [new], ca_path)
    with _LiveTLSServer(app, port, old_leaf, old_key):
        assert first.http("GET", "/auth/csrf")["csrf_token"]
        assert both.http("GET", "/auth/csrf")["csrf_token"]
        with pytest.raises(ssl.SSLCertVerificationError, match="pin mismatch"):
            last.http("GET", "/auth/csrf")
    with _LiveTLSServer(app, port, new_leaf, new_key):
        assert both.http("GET", "/auth/csrf")["csrf_token"]
        assert last.http("GET", "/auth/csrf")["csrf_token"]
        with pytest.raises(ssl.SSLCertVerificationError, match="pin mismatch"):
            first.http("GET", "/auth/csrf")


def test_warning_claim_never_replays_the_previous_text(store, live_bridge):
    agent = Agent(store, None, live_bridge, Event())
    agent.ws_ready.set()
    agent._warn_remaining(300)

    def read():
        agent.publish()
        reply = live_bridge.receive(9, {"op": "pulse"})
        return reply["notice"], reply["notice_id"]

    previous = read()
    assert previous[0].startswith("Còn 5 phút.")
    agent._quota_notices([("warning", 60)])
    assert read() == previous
    agent._warn_remaining(60)
    assert read()[0].startswith("Còn 1 phút.") and read()[1] != previous[1]


def test_throttled_report_does_not_stop_commands(store, live_bridge, monkeypatch):
    stop, throttled, resumed = Event(), Event(), Event()
    agent = Agent(store, None, live_bridge, stop)
    agent.state["credentials"] = {"device_id": str(uuid4()), "access_token": "test"}
    agent.anchor = (int(time.time()), agent.clock())
    for name in ("quota_loop", "socket_loop", "_send_pending", "sync_quota", "rotate_policy_key"):
        monkeypatch.setattr(agent, name, lambda: None)

    def control(**kwargs):
        if throttled.is_set():
            resumed.set()

    def limited():
        throttled.set()
        raise HTTPError(429)

    monkeypatch.setattr(agent, "_controls", control)
    monkeypatch.setattr(agent, "refresh_view", limited)
    worker = Thread(target=agent.run, daemon=True)
    worker.start()
    try:
        assert throttled.wait(3)
        agent.changed.set()
        assert resumed.wait(2)
        assert agent.offline_since is None
    finally:
        stop.set()
        worker.join(3)


def test_policy_boundary_stops_filtering_and_recording(store, live_bridge):
    elapsed = [0]
    agent = Agent(store, None, live_bridge, Event(), clock=lambda: elapsed[0])
    agent.anchor = (int(time.time()), 0)
    agent.policy = {"policy_id": str(uuid4()), "version": 1, "quota": {"weekday_sec": 60, "weekend_sec": 60},
                    "permanent_exceptions": []}
    agent.state["credentials"] = {"device_id": str(uuid4()), "child_id": str(uuid4())}
    assert FRESH_SECONDS == 72 * 3600
    elapsed[0] = FRESH_SECONDS - 1
    assert agent.publish() == "active" and agent.filter_context()
    assert agent._record_request_event("unlock_request")
    elapsed[0] += 1
    assert agent.publish() == "fail_open" and not agent.filter_context()
    assert not agent._record_request_event("unlock_request")
    assert store.count() == 1
