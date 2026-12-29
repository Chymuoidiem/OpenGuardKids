from uuid import uuid4

from fastapi.testclient import TestClient
import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.db import transaction
from server.app.models import Audit, AuthSession, RecoveryCode, Totp, User
from server.app.security import COOKIE, secret_hash, passwords

from conftest import API, ORIGIN, PASSWORD, child, expect, login, mutation, parent


def test_cookie_rotation_csrf_origin_and_logout(client, app):
    parent(client)
    old = client.cookies[COOKIE]
    result = login(client, "PARENT.ONE")
    expect(result, 200)
    cookie = next(item for item in result.headers.get_list("set-cookie") if item.startswith(COOKIE))
    assert all(flag in cookie.lower() for flag in ("httponly", "secure", "samesite=lax", "max-age=43200"))
    assert old != client.cookies[COOKIE]
    with Session(app.state.engine) as db:
        assert db.get(AuthSession, secret_hash(old)).revoked_at is not None
    expect(client.post(API + "/children", json={"nickname": "X"}), 403)
    expect(mutation(client, "POST", "/children", {"nickname": "X"},
                    headers={"Origin": "https://other.invalid"}), 403)
    current = client.cookies[COOKIE]
    expect(mutation(client, "POST", "/auth/logout"), 204)
    client.cookies.set(COOKIE, current)
    expect(client.get(API + "/auth/me"), 401)


def test_session_expiry_boundary(client, clock):
    parent(client)
    clock.advance(43199)
    expect(client.get(API + "/auth/me"), 200)
    clock.advance(1)
    expect(client.get(API + "/auth/me"), 401)


def test_login_lockout_generic_response_and_ip_rate(client, clock, app):
    parent(client)
    for _ in range(5):
        locked = expect(login(client, "parent.one", password="bad"), 401)
    unknown = expect(login(client, "unknown.one", password="bad"), 401)
    assert locked["message_vi"] == unknown["message_vi"]
    expect(login(client, "parent.one"), 401)
    with Session(app.state.engine) as db:
        user = db.scalar(select(User).where(User.login_normalized == "parent.one"))
        assert user.failed_count == 5 and user.locked_until == clock() + 900
        assert user.password_hash.startswith("$argon2id$") and PASSWORD not in user.password_hash
        failures = db.scalars(select(Audit).where(Audit.action == "auth.login_failed")).all()
        assert len(failures) == 7
        assert sum(entry.target == user.id for entry in failures) == 6
        assert sum(entry.target == "unknown" for entry in failures) == 1
        assert all(entry.actor == "anonymous" and entry.old_redacted is None
                   and entry.new_redacted is None and entry.source_ip_cipher for entry in failures)
        assert len(db.scalars(select(Audit).where(Audit.action == "auth.locked")).all()) == 1
    for index in range(2):
        expect(login(client, f"unknown.{index}"), 401)
    limited = login(client, "unknown.more")
    expect(limited, 429)
    assert int(limited.headers["Retry-After"]) > 0
    clock.advance(899)
    expect(login(client, "parent.one"), 401)
    clock.advance(1)
    expect(login(client, "parent.one"), 200)


def test_totp_setup_replay_recovery_and_disable(client, clock, app):
    parent(client)
    body = {"password": PASSWORD, "purpose": "totp-setup"}
    capability = expect(mutation(client, "POST", "/auth/reauth", body), 200)["reauth_token"]
    factor = expect(mutation(client, "POST", "/auth/totp/setup", {"reauth_token": capability}), 200)
    assert factor["otpauth_uri"].startswith("otpauth://totp/")
    otp = pyotp.TOTP(factor["secret"])
    first = otp.at(clock())
    recovered = expect(mutation(client, "POST", "/auth/totp/verify", {"otp": first}), 200)
    recovery = recovered["recovery_codes"][0]
    with Session(app.state.engine) as db:
        record = db.scalar(select(Totp))
        assert factor["secret"].encode() not in record.encrypted_secret
        assert db.get(RecoveryCode, secret_hash(recovery)) is not None
    expect(login(client, "parent.one", otp=first), 401)
    clock.advance(30)
    expect(login(client, "parent.one", otp=otp.at(clock())), 200)
    expect(login(client, "parent.one", recovery_code=recovery), 200)
    expect(login(client, "parent.one", recovery_code=recovery), 401)
    clock.advance(30)
    disable = expect(mutation(client, "POST", "/auth/reauth",
                              {"password": PASSWORD, "otp": otp.at(clock()), "purpose": "totp-disable"}), 200)
    expect(mutation(client, "DELETE", "/auth/totp", {"reauth_token": disable["reauth_token"]}), 204)
    expect(login(client, "parent.one"), 200)


def test_child_view_and_admin_have_no_parent_permissions(client, app):
    parent(client)
    first, second = child(client, "Một"), child(client, "Hai")
    session = expect(mutation(client, "POST", "/auth/child-session", {"child_id": first["id"]}), 201)
    assert session["role"] == "child-view"
    assert [row["id"] for row in expect(client.get(API + "/children"), 200)["items"]] == [first["id"]]
    expect(client.get(API + "/children/" + second["id"]), 404)
    expect(mutation(client, "PATCH", "/children/" + first["id"], {"nickname": "Edit"}), 403)
    expect(mutation(client, "POST", "/enroll/create", {"child_id": first["id"], "consent_version": "v1"}), 403)

    with transaction(app.state.engine) as db:
        db.add(User(id=str(uuid4()), role="admin", login_normalized="local.admin",
                    password_hash=passwords.hash(PASSWORD), created_at=app.state.clock()))
    with TestClient(app, base_url=ORIGIN) as admin:
        assert expect(login(admin, "local.admin"), 200)["role"] == "admin"
        expect(admin.get(API + "/children"), 403)
        expect(admin.get(API + "/devices"), 403)
        expect(admin.get(API + "/policy/" + first["id"]), 403)


def test_payload_validation_does_not_echo_password(client):
    expect(client.get(API + "/auth/csrf"), 200)
    result = mutation(client, "POST", "/auth/register",
                      {"login": "parent.one", "password": "secret", "role": "admin"})
    error = expect(result, 422)
    assert "secret" not in result.text
    assert {row["field"] for row in error["field_errors"]} == {"password", "role"}
    malformed = client.post(API + "/auth/login", content=b'{"login":"one","login":"two"}',
                            headers={"Content-Type": "application/json"})
    assert expect(malformed, 400)["code"] == "malformed_json"
    oversized = client.post(API + "/auth/login", content=b" " * (256 * 1024 + 1),
                            headers={"Content-Type": "application/json"})
    assert expect(oversized, 413)["code"] == "body_too_large"
