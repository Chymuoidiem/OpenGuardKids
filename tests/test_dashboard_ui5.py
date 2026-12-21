import re
import secrets
from datetime import datetime
from uuid import uuid4

from conftest import API, bearer, child, enroll, enrollment_body, expect, mutation, parent


def test_ui5_commands_distinguish_receipt_acknowledgment_and_expiry(client, clock):
    parent(client)
    profile = child(client)
    code = expect(mutation(client, "POST", "/enroll/create", {
        "child_id": profile["id"], "consent_version": "privacy-v1",
    }), 201)
    assert re.fullmatch(r"[A-Z0-9]{8}", code["code"])
    assert datetime.fromisoformat(code["expires_at"]).timestamp() == clock() + 600
    installation = enrollment_body(code["code"])
    device = expect(client.post(API + "/enroll/complete", json=installation), 201)
    expect(client.post(API + "/enroll/complete", json=installation), 400)

    def issue(kind):
        body = {"device_id": device["device_id"], "kind": kind, "ttl_seconds": 60, "operation_id": str(uuid4())}
        command = expect(mutation(client, "POST", "/commands", body), 201)
        assert command["status"] == "pending" and command["applied_at"] is None
        assert expect(mutation(client, "POST", "/commands", body), 201) == command
        return command

    def control():
        return expect(client.post(API + "/agent/control", headers=bearer(device),
                                  json={"device_id": device["device_id"], "nonce": secrets.token_hex(16)}), 200)

    for kind, result in (("lock_now", "failed"), ("unlock", "applied")):
        command = issue(kind)
        path = f"/commands/{command['id']}"
        assert control()["commands"][0]["status"] == "delivered"
        delivered = expect(client.get(API + path), 200)
        assert delivered["status"] == "delivered" and delivered["applied_at"] is None
        ack = expect(client.post(API + path + "/ack", headers=bearer(device), json={"result": result}), 200)
        assert ack["status"] == result
        assert ack["applied_at"] == (clock() if result == "applied" else None)

    command = issue("add_15_minutes")
    assert control()["bonus_seconds_today"] == 900
    clock.advance(60)
    assert expect(client.get(API + f"/commands/{command['id']}"), 200)["status"] == "expired"

    # The same button can cancel even before the device has picked up the lock.
    def lock_state():
        return expect(client.get(f"{API}/reports/{profile['id']}/live"), 200)["devices"][0]["remote_lock"]

    lock = issue("lock_now")
    assert lock_state() == "pending"
    cancel = issue("cancel_lock")
    assert lock_state() is None
    superseded = expect(client.get(API + f"/commands/{lock['id']}"), 200)
    assert (superseded["status"], superseded["result"]) == ("expired", "superseded")
    assert [row["kind"] for row in control()["commands"]] == ["cancel_lock"]
    ack = expect(client.post(API + f"/commands/{cancel['id']}/ack", headers=bearer(device),
                             json={"result": "applied"}), 200)
    assert ack["status"] == "applied"


def test_remote_lock_follows_device_latest_command_and_deadline(client, clock):
    parent(client)
    profile = child(client)
    first, second = (enroll(client, profile["id"]) for _ in range(2))
    report = f"{API}/reports/{profile['id']}"

    def states():
        devices = expect(client.get(report), 200)["devices"]
        assert expect(client.get(report + "/live"), 200)["devices"] == devices
        by_id = {row["id"]: row["remote_lock"] for row in devices}
        return by_id[first["device_id"]], by_id[second["device_id"]]

    def issue(kind, result=None):
        command = expect(mutation(client, "POST", "/commands", {
            "device_id": first["device_id"], "operation_id": str(uuid4()), "kind": kind, "ttl_seconds": 60,
        }), 201)
        if result:
            expect(client.post(API + "/agent/control", headers=bearer(first),
                               json={"device_id": first["device_id"], "nonce": secrets.token_hex(16)}), 200)
            if kind == "lock_now":
                assert states() == ("delivered", None)
            expect(client.post(f"{API}/commands/{command['id']}/ack", headers=bearer(first),
                               json={"result": result}), 200)

    assert states() == (None, None)
    issue("lock_now", "failed")
    assert states() == (None, None)
    issue("lock_now", "applied")
    issue("add_15_minutes")
    assert states() == ("applied", None)
    issue("cancel_lock", "applied")
    assert states() == (None, None)
    issue("lock_now", "applied")
    issue("unlock", "applied")
    assert states() == (None, None)
    issue("lock_now", "applied")
    clock.advance(59)
    assert states() == ("applied", None)
    clock.advance(1)
    assert states() == (None, None)


def test_remote_unlock_tracks_delivery_and_override_per_device(client, clock):
    parent(client)
    profile = child(client)
    first, second = (enroll(client, profile["id"]) for _ in range(2))
    report = f"{API}/reports/{profile['id']}"

    def state():
        devices = expect(client.get(report + "/live"), 200)["devices"]
        assert devices == expect(client.get(report), 200)["devices"]
        by_id = {row["id"]: row["remote_unlock"] for row in devices}
        assert by_id[second["device_id"]] is None
        return by_id[first["device_id"]]

    def issue(kind, result=None):
        command = expect(mutation(client, "POST", "/commands", {
            "device_id": first["device_id"], "operation_id": str(uuid4()), "kind": kind, "ttl_seconds": 60,
        }), 201)
        if result:
            expect(client.post(API + "/agent/control", headers=bearer(first),
                               json={"device_id": first["device_id"], "nonce": secrets.token_hex(16)}), 200)
            if kind == "unlock":
                assert state() == "delivered"
                clock.advance(5)
            expect(client.post(f"{API}/commands/{command['id']}/ack", headers=bearer(first),
                               json={"result": result}), 200)

    issue("unlock")
    assert state() == "pending"
    issue("cancel_unlock")
    assert state() is None
    issue("unlock")
    clock.advance(60)
    assert state() is None
    issue("unlock", "failed")
    assert state() is None
    issue("unlock", "applied")
    issue("cancel_unlock", "applied")
    assert state() is None
    issue("unlock", "applied")
    issue("lock_now", "applied")
    assert state() is None
    issue("unlock", "applied")
    issue("add_15_minutes")
    assert state() == "applied"
    issue("cancel_unlock", "failed")
    assert state() == "applied"
    clock.advance(899)
    assert state() == "applied"
    clock.advance(1)
    assert state() is None


def test_ui5_pause_and_audit_remain_scoped(client, clock):
    parent(client)
    first, second = child(client), child(client, "Hồ sơ khác")
    base = f"/children/{first['id']}"
    profile = expect(mutation(client, "PATCH", base, {"nickname": "Bé Mây mới"}), 200)
    assert profile["nickname"] == "Bé Mây mới" and profile["age_band"] == "6-11"
    body = {"operation_id": str(uuid4())}
    pause = expect(mutation(client, "POST", base + "/pause", body), 200)
    assert pause["ends_at"] == clock() + 7200
    assert expect(mutation(client, "POST", base + "/pause", body), 200) == pause
    assert expect(client.get(API + f"/quota/{second['id']}"), 200)["pause_until"] == 0
    assert expect(mutation(client, "DELETE", base + "/pause"), 200)["ends_at"] == 0

    audit_path = f"/audit?child_id={first['id']}"
    data = expect(client.get(API + audit_path), 200)["items"]
    update = next(row for row in data if row["action"] == "child.updated")
    assert update["old"]["nickname"] == first["nickname"]
    assert update["new"]["nickname"] == profile["nickname"]
    expect(mutation(client, "POST", "/auth/child-session", {"child_id": first["id"]}), 201)
    data = expect(client.get(API + audit_path), 200)["items"]
    assert {row["action"] for row in data} == {"quota.pause", "quota.pause_cancelled"}
    assert all("source_ip" not in row for row in data)
    expect(client.get(API + f"/audit?child_id={second['id']}"), 404)
    expect(client.get(API + "/privacy/deletion"), 403)
