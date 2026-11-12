from concurrent.futures import ThreadPoolExecutor
import base64
from threading import Barrier

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.models import Audit, DeviceCredential, DevicePolicyKey, Enrollment, Outbox, PolicyVersion
from server.app.policy import verify_envelope
from server.app.security import secret_hash

from conftest import API, ORIGIN, PASSWORD, bearer, child, create_code, enroll, enrollment_body, expect, mutation, parent


def policy_path(profile):
    return "/policy/" + profile["id"]


def draft(payload):
    return {name: value for name, value in payload.items()
            if name not in {"policy_id", "child_id", "version", "issued_at", "effective_at",
                            "freshness", "offline_grant_refs", "permanent_exceptions"}}


def verify(envelope, enrollment, *, key=None, **options):
    key = key or enrollment["policy_key"]
    return verify_envelope(envelope, base64.urlsafe_b64decode(key["key"] + "="),
                           device_id=enrollment["device_id"], child_id=enrollment["child_id"],
                           credential_epoch=enrollment["credential_epoch"], key_id=key["key_id"], **options)


def test_ownership_from_queries_and_many_devices(client, app):
    parent(client)
    first = child(client)
    device_a, device_b = enroll(client, first["id"]), enroll(client, first["id"])
    assert device_a["device_id"] != device_b["device_id"]
    with TestClient(app, base_url=ORIGIN) as other:
        parent(other, "parent.two")
        second = child(other, "Khác")
        assert [row["id"] for row in expect(other.get(API + "/children"), 200)["items"]] == [second["id"]]
        expect(other.get(API + "/devices/" + device_a["device_id"]), 404)
        expect(other.get(API + "/devices", params={"child_id": first["id"]}), 404)
        expect(other.get(API + policy_path(first)), 404)
        existing = expect(client.get(API + policy_path(first)), 200)
        expect(mutation(other, "PUT", policy_path(first), draft(existing["payload"]),
                        headers={"If-Match": '"1"'}), 404)
        expect(other.get(API + policy_path(first) + "/history"), 404)
        expect(mutation(other, "PATCH", "/children/" + first["id"], {"nickname": "Edit"}), 404)
        expect(mutation(other, "POST", "/enroll/create",
                        {"child_id": first["id"], "consent_version": "v1"}), 404)
        expect(other.get(API + policy_path(second), headers=bearer(device_a)), 404)
    assert len(expect(client.get(API + "/devices"), 200)["items"]) == 2
    expect(mutation(client, "PATCH", "/children/" + first["id"], {"nickname": None}), 422)


def test_code_expiry_and_attempts_are_persisted(client, clock, app):
    parent(client)
    profile = child(client)
    expired = create_code(client, profile["id"])
    assert len(expired) == 8 and expired.isalnum()
    clock.advance(600)
    expect(client.post(API + "/enroll/complete", json=enrollment_body(expired)), 400)
    code = create_code(client, profile["id"])
    correct = enrollment_body(code)
    for _ in range(5):
        wrong = correct | {"installation_id_hash": "0" * 64}
        expect(client.post(API + "/enroll/complete", json=wrong), 400)
    expect(client.post(API + "/enroll/complete", json=correct), 400)
    with Session(app.state.engine) as db:
        stored = db.scalars(select(Enrollment)).all()
        assert sorted(item.attempts for item in stored) == [0, 5]
        assert all(item.code_hash not in {code, expired} and item.used_at is None for item in stored)


def test_enrollment_concurrency_only_one_commits(client, app):
    parent(client)
    profile = child(client)
    code = create_code(client, profile["id"])
    gate = Barrier(2)

    def claim(_):
        request = enrollment_body(code)
        gate.wait(timeout=5)
        return client.post(API + "/enroll/complete", json=request).status_code

    with ThreadPoolExecutor(2) as executor:
        assert sorted(executor.map(claim, range(2))) == [201, 400]
    with Session(app.state.engine) as db:
        assert len(db.scalars(select(DeviceCredential)).all()) == 1
        assert db.scalar(select(Enrollment)).consent_version == "privacy-v1"
        assert db.scalar(select(Audit).where(Audit.action == "device.enrolled")) is not None


def test_policy_fetch_update_history_ack_and_outbox(client, app, clock):
    parent(client)
    profile = child(client)
    enrollment = enroll(client, profile["id"])
    path = policy_path(profile)
    owner_result = client.get(API + path)
    owner_policy = expect(owner_result, 200)
    auth = bearer(enrollment)
    first = expect(client.get(API + path, headers=auth), 200)
    assert verify(first, enrollment, trusted_now=clock())
    assert len(first["payload"]["schedule"]["days"]) == 7
    assert all(len(day) == 48 for day in first["payload"]["schedule"]["days"])
    change = draft(owner_policy["payload"])
    change["quota"]["weekday_sec"] = 180
    change["timezone"] = "UTC"
    match = {"If-Match": owner_result.headers["etag"], "Idempotency-Key": "set-3-minutes"}
    update = mutation(client, "PUT", path, change, headers=match)
    revision = expect(update, 200)
    assert revision["version"] == 2
    assert expect(mutation(client, "PUT", path, change, headers=match), 200) == revision
    expect(mutation(client, "PUT", path, change, headers={"If-Match": '"1"'}), 412)
    expect(mutation(client, "PUT", path, change), 428)
    malformed = change | {"schedule": {"days": [[1] * 48] * 7}}
    expect(mutation(client, "PUT", path, malformed, headers={"If-Match": '"2"'}), 422)
    result = client.get(API + path, headers=auth)
    second = expect(result, 200)
    assert verify(second, enrollment, previous_version=1, previous_digest=owner_policy["digest"])
    assert not verify(first, enrollment, previous_version=2, previous_digest=revision["digest"])
    assert second["payload"]["quota"]["weekday_sec"] == 180
    expect(client.get(API + path, headers=auth | {"If-None-Match": result.headers["etag"]}), 304)
    assert expect(client.get(API + "/children/" + profile["id"]), 200)["timezone"] == "UTC"
    history = expect(client.get(API + path + "/history", params={"limit": 1}), 200)
    assert history["next_cursor"] == 2 and history["items"][0]["version"] == 2
    assert expect(client.get(API + path + "/history", params={"cursor": 2}), 200)["items"][0]["version"] == 1
    ack = {"version": 2, "digest": revision["digest"], "result": "failed"}
    expect(client.post(API + path + "/ack", headers=auth, json=ack), 204)
    device_path = API + "/devices/" + enrollment["device_id"]
    assert expect(client.get(device_path), 200)["current_policy_version"] == 0
    expect(client.post(API + path + "/ack", headers=auth, json=ack | {"digest": "0" * 64}), 409)
    for _ in range(2):
        expect(client.post(API + path + "/ack", headers=auth, json=ack | {"result": "applied"}), 204)
    assert expect(client.get(device_path), 200)["current_policy_version"] == 2
    owner_audit = expect(client.get(API + "/audit", params={"child_id": profile["id"]}), 200)
    assert all("source_ip" in row for row in owner_audit["items"])
    expect(mutation(client, "POST", "/auth/child-session", {"child_id": profile["id"]}), 201)
    child_audit = expect(client.get(API + "/audit", params={"child_id": profile["id"]}), 200)
    assert {row["action"] for row in child_audit["items"]} == {"policy.updated", "policy.applied"}
    assert all("source_ip" not in row for row in child_audit["items"])
    with Session(app.state.engine) as db:
        assert len(db.scalars(select(PolicyVersion)).all()) == 2
        assert len(db.scalars(select(Outbox).where(Outbox.topic == "policy.updated")).all()) == 2
        assert len(db.scalars(select(Audit).where(Audit.action == "policy.applied")).all()) == 1


def test_refresh_expiry_rotation_and_family_replay(client, clock, app):
    parent(client)
    profile = child(client)
    initial = enroll(client, profile["id"])
    unaffected = enroll(client, profile["id"])
    path = API + policy_path(profile)
    endpoint = API + "/auth/device/refresh"
    clock.advance(899)
    expect(client.get(path, headers=bearer(initial)), 200)
    clock.advance(1)
    expect(client.get(path, headers=bearer(initial)), 401)
    raw = {"refresh_token": initial["refresh_token"]}
    rotated = expect(client.post(endpoint, json=raw), 200)
    expect(client.get(path, headers=bearer(rotated)), 200)
    expect(client.post(endpoint, json=raw), 401)
    expect(client.get(path, headers=bearer(rotated)), 401)
    expect(client.post(endpoint, json={"refresh_token": rotated["refresh_token"]}), 401)
    expect(client.post(endpoint, json={"refresh_token": unaffected["refresh_token"]}), 200)
    extra = enroll(client, profile["id"])
    expect(client.post(endpoint, json={"refresh_token": extra["refresh_token"]}), 200)
    expect(client.get(path, headers=bearer(extra)), 401)
    expired = enroll(client, profile["id"])
    clock.advance(30 * 86400)
    expect(client.post(endpoint, json={"refresh_token": expired["refresh_token"]}), 401)
    with Session(app.state.engine) as db:
        old = db.scalar(select(DeviceCredential).where(
            DeviceCredential.refresh_hash == secret_hash(initial["refresh_token"]),
        ))
        assert old.revoked_at and old.rotated_at
        assert old.access_hash == secret_hash(initial["access_token"])


def test_device_key_rotation_and_parent_revocation(client, clock, app):
    parent(client)
    profile = child(client)
    enrollment = enroll(client, profile["id"])
    auth = bearer(enrollment)
    path = API + policy_path(profile)
    first = expect(client.get(path, headers=auth), 200)
    base = API + "/devices/" + enrollment["device_id"] + "/policy-key"
    key = expect(client.post(base + "/prepare", headers=auth), 200)
    assert expect(client.post(base + "/prepare", headers=auth), 200) == key
    assert expect(client.get(path, headers=auth), 200) == first
    for _ in range(2):
        expect(client.post(base + "/" + key["key_id"] + "/activate", headers=auth), 204)
    signed = expect(client.get(path, headers=auth), 200)
    assert verify(signed, enrollment, key=key)
    assert not verify(signed, enrollment)
    with Session(app.state.engine) as db:
        old = db.get(DevicePolicyKey, (enrollment["device_id"], enrollment["policy_key"]["key_id"]))
        assert old.retire_at == clock() + 259200
        assert base64.urlsafe_b64decode(enrollment["policy_key"]["key"] + "=") not in old.encrypted_hmac_key

    cap = expect(mutation(client, "POST", "/auth/reauth",
                          {"password": PASSWORD, "purpose": "device-revoke"}), 200)
    revoke_path = "/devices/" + enrollment["device_id"]
    revoked = expect(mutation(client, "DELETE", revoke_path, {"reauth_token": cap["reauth_token"]}), 200)
    assert revoked["status"] == "revoked"
    expect(client.get(path, headers=auth), 401)
    expect(client.post(API + "/auth/device/refresh", json={"refresh_token": enrollment["refresh_token"]}), 401)


def test_policy_concurrent_put_has_one_winner(client):
    parent(client)
    profile = child(client)
    path = policy_path(profile)
    original = expect(client.get(API + path), 200)
    gate = Barrier(2)

    def update(quota):
        body = draft(original["payload"].copy())
        body["quota"] = {"weekday_sec": quota, "weekend_sec": quota}
        gate.wait(timeout=5)
        return mutation(client, "PUT", path, body, headers={"If-Match": '"1"'}).status_code

    with ThreadPoolExecutor(2) as executor:
        assert sorted(executor.map(update, (180, 360))) == [200, 412]
