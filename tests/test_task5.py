"""Reporting, scoped request workflows and profile erasure across API and agent."""
import csv
import hashlib
from io import StringIO
from threading import Event
from uuid import uuid4

from fastapi.testclient import TestClient
import dns.message
import dns.rcode
import pyotp
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from agent.dns_proxy import DNSProxy
from agent.filter_policy import Decision
from agent.runtime import Agent, TrayBridge
from agent.storage import DPAPI, Store
from agent.transport import HTTPError
from conftest import (API, ORIGIN, PASSWORD, bearer, child, create_code, enroll, enrollment_body,
                      expect, login, mutation, parent)


from server.app.models import Audit, Child, Device, events
from server.app.privacy import ACTIVITY_AGE, clean_expired
from server.app.quota import local_day
from test_f1 import family, finish, issue


def event(clock, token, policy, kind, subject, seconds=0):
    return {"ts": clock(), "device_id": token["device_id"], "child_id": token["child_id"],
            "type": kind, "subject": subject, "duration_sec": seconds, "policy_id": policy["policy_id"]}


def post_events(client, token, *rows, batch_id=None, status=200):
    return expect(client.post(API + "/events/batch", headers=bearer(token),
                  json={"batch_id": batch_id or str(uuid4()), "events": rows}), status)


def capability(client, purpose):
    result = expect(mutation(client, "POST", "/auth/reauth", {"password": PASSWORD, "purpose": purpose}), 200)
    return {"reauth_token": result["reauth_token"]}


def test_report_csv_common_ledger_scope_and_formula_injection(client, app, clock, family):
    kid, devices, policy = family
    stamp = clock()
    for device in devices:
        grant = issue(app, device, policy, stamp)
        finish(app, device, grant, stamp, 8)
    first, second = devices
    clock.advance(10)
    app1 = event(lambda: stamp, first, policy, "app_stop", "=study.exe", 8)
    app2 = event(lambda: stamp, second, policy, "app_stop", "draw.exe", 99)
    dns = event(clock, first, policy, "domain_query", "example.co.uk")
    block = event(clock, first, policy, "blocked_domain", "example.co.uk")
    batch_id = str(uuid4())
    for _ in range(2):
        assert post_events(client, first, app1, dns, block, batch_id=batch_id)["accepted"] == 3
    post_events(client, first, {**dns, "subject": "other.example"}, batch_id=batch_id, status=409)
    post_events(client, first, {**dns, "subject": "nested.example.co.uk"}, status=422)
    post_events(client, first, {**block, "duration_sec": 5}, status=422)
    post_events(client, first, app1, {**app1, "subject": "fake.exe", "ts": stamp + 1})
    post_events(client, second, app2)
    scope = kid["id"]
    path = API + "/reports/" + scope
    data = expect(client.get(path), 200)
    assert data["today"]["used_sec"] == 16
    assert data["today"]["remaining_sec"] == 164
    assert data["today"]["blocked_domains"] == 1
    assert data["top_apps"] == [{"name": "=study.exe", "seconds": 8}, {"name": "draw.exe", "seconds": 8}]
    assert data["top_domains"] == [{"name": "example.co.uk", "queries": 1}]
    assert data["today"]["day"] == str(local_day(stamp, policy))
    csv_response = client.get(path + "/weekly.csv?week=" + data["week"])
    assert csv_response.status_code == 200
    assert csv_response.content.startswith(b"\xef\xbb\xbf")
    rows = list(csv.DictReader(StringIO(csv_response.content.decode("utf-8-sig"))))
    row = next(row for row in rows if row["day"] == data["today"]["day"])
    assert all(int(row[key]) == data["today"][key] for key in ("used_sec", "blocked_domains", "remaining_sec"))
    assert any(row["subject"] == "'=study.exe" for row in rows)
    assert any(row["subject"] == "example.co.uk" and row["dns_queries"] == "1" for row in rows)
    assert {row["timezone"] for row in rows} == {kid["timezone"]}
    with TestClient(app, base_url=ORIGIN) as outsider:
        parent(outsider, "parent.outside")
        expect(outsider.get(path), 404)
        expect(outsider.get(path + "/weekly.csv?week=" + data["week"]), 404)
    expect(mutation(client, "POST", "/auth/child-session", {"child_id": scope}), 201)
    assert expect(client.get(path), 200)["today"] == data["today"]
    expect(client.get(path + "/weekly.csv?week=" + data["week"]), 403)


def test_retention_and_week_boundaries(client, app, clock, family):
    kid, devices, policy = family
    token = devices[0]
    fresh = event(clock, token, policy, "domain_query", "example.com")
    old = {**fresh, "ts": clock() - ACTIVITY_AGE}
    post_events(client, token, old, status=422)
    post_events(client, token, fresh)
    clock.advance(ACTIVITY_AGE)
    clean_expired(app.state.engine, clock())
    with Session(app.state.engine) as db:
        assert db.scalar(select(func.count()).select_from(events)) == 0
        assert db.scalar(text("SELECT count(*) FROM event_deliveries")) == 0
    expect(login(client, "parent.one"), 200)
    response = expect(client.get(API + "/reports/" + kid["id"]), 200)
    assert response["top_domains"] == []
    assert len(response["days"]) == 7 and len(response["weeks"]) == 4


def test_offline_queue_retention_and_dns_query_metadata(clock, family, tmp_path):
    _, devices, policy = family
    token = devices[0]
    store = Store(tmp_path, DPAPI())
    fresh = event(clock, token, policy, "domain_query", "example.com")
    store.add_event({**fresh, "ts": clock() - ACTIVITY_AGE})
    store.add_event(fresh)
    store.prune(clock())
    assert store.count() == 1
    assert store.batch(clock())["events"] == [fresh]

    queried, blocked = [], []
    proxy = DNSProxy(None, lambda _: Decision("block", "rule", "rule", "parent"),
                     lambda domain, _: blocked.append(domain), queried.append)
    for kind in ("A", "AAAA"):
        packet = dns.message.make_query("www.example.com", kind)
        assert dns.message.from_wire(proxy.answer(packet.to_wire())).rcode() == dns.rcode.NXDOMAIN
    assert queried == blocked == ["www.example.com", "www.example.com"]


class APITestTransport:
    def __init__(self, client):
        self.client = client
        self.fail_ack = False
        self.paths = []

    def http(self, method, path, body=None, token=None):
        self.paths.append(path)
        if self.fail_ack and path == "/device-control/deletion-ack":
            raise OSError("offline before acknowledgement")
        response = self.client.request(method, API + path, json=body,
                                       headers={"Authorization": "Bearer " + token} if token else {})
        if response.is_error:
            raise HTTPError(response.status_code)
        return response.json() if response.content else None


def test_full_deletion_offline_reconnect_retries_and_tombstone(client, app, clock, tmp_path):
    parent(client)
    kid, sibling = child(client), child(client, "Em khác")
    first, second = Agent(Store(tmp_path, DPAPI()), APITestTransport(client), TrayBridge(), Event()), enroll(client, kid["id"])
    first.enroll(create_code(client, kid["id"]))
    first._controls(heartbeat=True)
    former_credentials = first.credentials
    former_proof = first.state["proof"]
    policy = expect(client.get(API + "/policy/" + kid["id"]), 200)["payload"]
    old_event = event(clock, former_credentials, policy, "domain_query", "example.com")
    first.store.add_event(old_event)
    first.store.write_quota({"local": True})
    first.bridge.block_notice = {"subject": "example.com"}
    post_events(client, former_credentials, old_event)
    cap = capability(client, "data-delete")
    delete_body = {"child_id": kid["id"], "confirm": True, **cap}
    expect(client.post(API + "/privacy/deletion", json=delete_body), 403)
    job = expect(mutation(client, "POST", "/privacy/deletion", delete_body), 202)
    assert job["server_deleted"] and job["completed_at"] is None and len(job["devices"]) == 2
    expect(client.get(API + "/children/" + kid["id"]), 404)
    expect(client.get(API + "/children/" + sibling["id"]), 200)
    post_events(client, former_credentials, old_event, status=401)
    with Session(app.state.engine) as db:
        assert db.get(Child, kid["id"]) is None and db.get(Device, second["device_id"]) is None
        assert db.scalar(select(func.count()).select_from(events)) == 0
        assert db.execute(text("PRAGMA foreign_key_check")).all() == []
    first.transport.fail_ack = True
    first.transport.paths.clear()
    with pytest.raises(OSError, match="offline"):
        first._controls(heartbeat=True)
    assert first.transport.paths == ["/device-control/check", "/device-control/deletion-ack"]
    assert first.store.count() == 0 and first.store.read_quota() == {}
    assert first.bridge.block_notice is None
    assert first.credentials is None and first.store.read()["deletion"]["job_id"] == job["id"]
    retry = Agent(first.store, APITestTransport(client), TrayBridge(), Event())
    assert retry._deletion_control() and retry.store.read() == {}
    path = API + "/privacy/deletion/" + job["id"]
    assert expect(client.get(path), 200)["completed_at"] is None
    with TestClient(app, base_url=ORIGIN) as outsider:
        parent(outsider, "delete.outside")
        expect(outsider.get(path), 404)
    expect(client.post(API + "/device-control/deletion-ack", json={"job_id": job["id"], "proof": "a" * 64}), 404)
    replacement_code = create_code(client, sibling["id"])
    expect(client.post(API + "/enroll/complete", json={"code": replacement_code, "device_proof": former_proof,
           "installation_id_hash": hashlib.sha256(bytes.fromhex(former_proof)).hexdigest()}), 400)


def test_child_approval_and_audit_are_scoped(client, app):
    parent(client)
    kid, sibling = child(client), child(client, "Em khác")
    with TestClient(app, base_url=ORIGIN) as child_browser:
        expect(login(child_browser, "parent.one"), 200)
        expect(mutation(child_browser, "POST", "/auth/child-session", {"child_id": kid["id"]}), 201)
        body = {"operation_id": str(uuid4()), "kind": "more_time"}
        endpoint = "/children/" + kid["id"] + "/agent-requests"
        expect(mutation(child_browser, "POST", endpoint, body), 405)
        expect(child_browser.get(API + "/children/" + sibling["id"] + "/agent-requests"), 404)
        device = bearer(enroll(client, kid["id"]))
        request = expect(client.post(API + "/agent/requests", headers=device, json=body), 201)
        expect(mutation(child_browser, "PATCH", "/agent/requests/" + request["id"],
                        {"status": "approved", "feedback": "Đồng ý"}), 403)
        for _ in range(2):
            expect(mutation(client, "PATCH", "/agent/requests/" + request["id"],
                            {"status": "approved", "feedback": "Đồng ý"}), 200)
        assert expect(child_browser.get(API + endpoint), 200)["items"][0]["status"] == "approved"
        data = expect(client.get(API + "/reports/" + kid["id"]), 200)
        assert data["today"]["reward_sec"] == 900
        audit = expect(child_browser.get(API + "/audit?child_id=" + kid["id"]), 200)
        assert all("source_ip" not in row for row in audit["items"])


def test_totp_qr_local_and_uninstall_revokes_with_audit(client, app, clock):
    parent(client)
    kid = child(client)
    device_body = enrollment_body(create_code(client, kid["id"]))
    device = expect(client.post(API + "/enroll/complete", json=device_body), 201)
    cap = capability(client, "totp-setup")
    configured = expect(mutation(client, "POST", "/auth/totp/setup", cap), 200)
    qr = client.get(API + "/auth/totp/qr")
    assert qr.status_code == 200 and qr.headers["content-type"] == "image/svg+xml"
    assert qr.headers["cache-control"] == "no-store" and configured["secret"] not in qr.text
    otp = pyotp.TOTP(configured["secret"])
    codes = expect(mutation(client, "POST", "/auth/totp/verify", {"otp": otp.at(clock())}), 200)["recovery_codes"]
    expect(client.get(API + "/auth/totp/qr"), 401)
    request = {"login": "parent.one", "password": PASSWORD, "installation_proof": device_body["device_proof"]}
    with TestClient(app, base_url=ORIGIN) as local:
        expect(local.post(API + "/devices/authorize-uninstall", json=request), 401)
        response = local.post(API + "/devices/authorize-uninstall", json={**request, "recovery_code": codes[0]})
        assert expect(response, 200)["authorized"] and "set-cookie" not in response.headers
    expect(client.get(API + "/policy/" + kid["id"], headers=bearer(device)), 401)
    expect(client.post(API + "/auth/device/refresh", json={"refresh_token": device["refresh_token"]}), 401)
    with Session(app.state.engine) as db:
        row = db.scalar(select(Audit).where(Audit.action == "device.uninstall_authorized"))
        assert row.target == device["device_id"] and row.source_ip_cipher
