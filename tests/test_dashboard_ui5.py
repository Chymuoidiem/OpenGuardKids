import re
import secrets
from datetime import datetime
from uuid import uuid4

from conftest import API, bearer, child, enrollment_body, expect, mutation, parent
from test_dashboard_shell import DashboardMarkup


def test_ui5_controls_use_the_existing_dashboard(client):
    for route in ("/", "/f1"):
        markup = DashboardMarkup()
        markup.feed(client.get(route).text)
        controls = markup.ids
        assert {"remotePanel", "devices", "profiles", "changes", "security", "privacy"} <= controls.keys()
        assert controls["remoteDevice"][0] == "select"
        for field in ("pairForm", "editProfile", "totpVerify"):
            assert controls[field][0] == "form"
        for status in ("remoteDeviceStatus", "pauseResult", "totpStatus", "deletionStatus", "auditStatus"):
            assert controls[status][1]["role"] == "status"
        assert "src" not in controls["totpQr"][1]
        assert "totpSecret" not in controls
        assert "disabled" in controls["deleteProfile"][1]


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
