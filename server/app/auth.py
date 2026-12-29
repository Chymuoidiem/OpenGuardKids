import base64
import hmac
import os

from fastapi import APIRouter, Request, Response
import pyotp
import qrcode
from qrcode.image.svg import SvgPathFillImage
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .db import transaction
from .http import (
    ApiError, audit, browser, cookie_token, engine, forbidden, mint_session, now,
    owned_child, peer, rate, require_csrf, set_cookie, settings, unauthorized,
)
from .models import AuthSession, ParentProfile, Reauth, RecoveryCode, Totp, User
from .schemas import (
    Capability, ChildView, Login, Reauthenticate, Register, SessionView, UserView, VerifyTotp, utc_text,
)
from .security import (
    COOKIE, CSRF_COOKIE, decrypt, encrypt, keyed_hash, new_id, password_ok, passwords,
    secret_hash, token,
)


router = APIRouter(prefix="/auth", tags=["auth"])


def find_user(db, login):
    return db.scalar(select(User).where(User.login_normalized == login))


def create_parent(db, login, password_hash, display_name, timestamp):
    user = User(id=new_id(), role="parent", login_normalized=login, password_hash=password_hash,
                created_at=timestamp)
    db.add(user)
    db.flush()
    db.add(ParentProfile(user_id=user.id, display_name=display_name))
    db.flush()
    return user


def totp_key(request, record):
    return decrypt(settings(request).master_key, f"totp/{record.user_id}/secret",
                   record.encrypted_secret).decode("ascii")


def provisioning_uri(user, secret):
    return pyotp.TOTP(secret).provisioning_uri(name=user.login_normalized, issuer_name="OpenGuard Kids")


@router.get("/totp/status")
def totp_status(request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent"})
        record = db.get(Totp, actor.user.id)
        return {"enabled": bool(record and record.enabled)}


@router.get("/totp/qr")
def totp_qr(request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent"})
        record = db.get(Totp, actor.user.id)
        if not record or record.enabled or record.pending_until <= now(request):
            raise unauthorized()
        qr = qrcode.make(provisioning_uri(actor.user, totp_key(request, record)),
                         image_factory=SvgPathFillImage)
        return Response(qr.to_string(), media_type="image/svg+xml",
                        headers={"Content-Security-Policy": "default-src 'none'; sandbox"})


def accept_otp(request, record, candidate, timestamp):
    if not candidate:
        return False
    otp = pyotp.TOTP(totp_key(request, record))
    current = timestamp // 30
    for step in (current, current - 1, current + 1):
        if (record.last_step is None or step > record.last_step) and hmac.compare_digest(
            otp.generate_otp(step), candidate
        ):
            record.last_step = step
            return True
    return False


def accept_second_factor(db, request, user, body, timestamp):
    record = db.get(Totp, user.id)
    if not record or not record.enabled:
        return not (body.otp or body.recovery_code)
    if body.recovery_code and not body.otp:
        recovery = db.get(RecoveryCode, secret_hash(body.recovery_code))
        if recovery and recovery.user_id == user.id and recovery.used_at is None:
            recovery.used_at = timestamp
            audit(db, request, user.id, "totp.recovery_used", user.id)
            return True
        return False
    return not body.recovery_code and accept_otp(request, record, body.otp, timestamp)


def use_capability(db, actor, raw_token, purpose, timestamp):
    record = db.get(Reauth, secret_hash(raw_token))
    if (not record or record.session_hash != actor.session.token_hash or record.purpose != purpose
            or record.used_at is not None or record.expires_at <= timestamp):
        raise forbidden()
    record.used_at = timestamp


@router.get("/csrf")
def csrf(request: Request, response: Response):
    with Session(engine(request)) as db:
        actor = browser(db, request, required=False)
        if actor:
            value = cookie_token(request, CSRF_COOKIE)
            if not value or not hmac.compare_digest(actor.session.csrf_hash, secret_hash(value)):
                raise unauthorized()
            return {"csrf_token": value}
    expires = now(request) + 900
    value = f"{token()}.{expires}"
    value += "." + keyed_hash(settings(request).master_key, "csrf-bootstrap", value)
    set_cookie(response, CSRF_COOKIE, value, 900, http_only=False)
    return {"csrf_token": value}


@router.post("/register", status_code=201)
def register(body: Register, request: Request):
    if not settings(request).allow_registration:
        raise forbidden()
    rate(request, "register-ip", peer(request), 5, 3600)
    with Session(engine(request)) as db:
        actor = browser(db, request, required=False)
        require_csrf(request, actor.session if actor else None)
    login = body.login.lower()
    password_hash = passwords.hash(body.password)
    with transaction(engine(request)) as db:
        if find_user(db, login):
            raise ApiError(409, "registration_conflict", "Không thể đăng ký tên đăng nhập này.")
        user = create_parent(db, login, password_hash, body.display_name or login, now(request))
        audit(db, request, user.id, "parent.registered", user.id)
        return {"user_id": user.id}


@router.post("/login", response_model=SessionView)
def login(body: Login, request: Request, response: Response):
    return verify_login(body, request, response)


def verify_login(body, request, response=None, *, uninstall_proof=None):
    rate(request, "login-ip", peer(request), 10, 60)
    normalized = body.login.lower()
    with Session(engine(request)) as db:
        actor = browser(db, request, required=False) if uninstall_proof is None else None
        if uninstall_proof is None:
            require_csrf(request, actor.session if actor else None)
        snapshot = find_user(db, normalized)
        password_hash = snapshot.password_hash if snapshot else request.app.state.dummy_password_hash
        known_user = snapshot.id if snapshot else None
    rate(request, "login-account", normalized, 15, 900)
    valid_password = password_ok(password_hash, body.password)
    timestamp = now(request)
    result = None
    with transaction(engine(request)) as db:
        actor = browser(db, request, required=False) if uninstall_proof is None else None
        if uninstall_proof is None:
            require_csrf(request, actor.session if actor else None)
        user = find_user(db, normalized)
        if user and user.id == known_user and user.password_hash == password_hash and (
            user.locked_until is None or user.locked_until <= timestamp
        ):
            if user.locked_until is not None:
                user.failed_count = 0
                user.locked_until = None
            if valid_password and accept_second_factor(db, request, user, body, timestamp):
                user.failed_count = 0
                if uninstall_proof is not None:
                    from .devices import authorize_local_removal

                    result = authorize_local_removal(db, request, user, uninstall_proof, timestamp)
                else:
                    if actor:
                        actor.session.revoked_at = timestamp
                    audit(db, request, user.id, "auth.login", user.id)
                    result = mint_session(db, response, user, timestamp)
            else:
                user.failed_count += 1
                if user.failed_count == 5:
                    user.locked_until = timestamp + 900
                    audit(db, request, user.id, "auth.locked", user.id)
        if result is None:
            # No authenticated actor. Keep only the internal target ID, never
            # the supplied login, password, OTP or recovery code.
            action = "auth.login_failed" if uninstall_proof is None else "auth.uninstall_failed"
            audit(db, request, "anonymous", action, user.id if user else "unknown")
    if result is None:
        raise unauthorized()
    return result


@router.get("/me", response_model=UserView)
def me(request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request)
        return {"user_id": actor.user.id, "role": actor.session.role,
                "child_scope_id": actor.session.child_scope_id,
                "expires_at": utc_text(actor.session.expires_at)}


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response):
    with transaction(engine(request)) as db:
        actor = browser(db, request, write=True)
        actor.session.revoked_at = now(request)
    for name in (COOKIE, CSRF_COOKIE):
        response.delete_cookie(name, secure=True, httponly=name == COOKIE, samesite="lax", path="/")


@router.post("/reauth")
def reauthenticate(body: Reauthenticate, request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        user_id, password_hash = actor.user.id, actor.user.password_hash
    rate(request, "reauth-ip", peer(request), 15, 900)
    rate(request, "reauth", user_id, 5, 900)
    valid_password = password_ok(password_hash, body.password)
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        timestamp = now(request)
        record = db.get(Totp, actor.user.id)
        if (not valid_password or actor.user.password_hash != password_hash or
                (record and record.enabled and not accept_otp(request, record, body.otp, timestamp))):
            raise unauthorized()
        raw = token()
        db.add(Reauth(token_hash=secret_hash(raw), session_hash=actor.session.token_hash,
                      purpose=body.purpose, expires_at=timestamp + 300))
        return {"reauth_token": raw, "expires_at": utc_text(timestamp + 300)}


@router.post("/totp/setup")
def totp_setup(body: Capability, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        timestamp = now(request)
        use_capability(db, actor, body.reauth_token, "totp-setup", timestamp)
        record = db.get(Totp, actor.user.id)
        if record and record.enabled:
            raise ApiError(409, "totp_enabled", "TOTP đang được bật.")
        secret = base64.b32encode(os.urandom(20)).decode("ascii")
        if record is None:
            record = Totp(user_id=actor.user.id)
            db.add(record)
        record.encrypted_secret = encrypt(settings(request).master_key, f"totp/{actor.user.id}/secret",
                                          secret.encode("ascii"))
        record.pending_until = timestamp + 300
        record.last_step = None
        return {"secret": secret, "otpauth_uri": provisioning_uri(actor.user, secret)}


@router.post("/totp/verify")
def totp_verify(body: VerifyTotp, request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        user_id = actor.user.id
    rate(request, "totp-verify-ip", peer(request), 15, 300)
    rate(request, "totp-verify", user_id, 5, 300)
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        timestamp = now(request)
        record = db.get(Totp, actor.user.id)
        if (not record or record.enabled or record.pending_until <= timestamp
                or not accept_otp(request, record, body.otp, timestamp)):
            raise unauthorized()
        record.enabled = True
        record.pending_until = None
        recovery = [token() for _ in range(8)]
        db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == actor.user.id))
        db.add_all(RecoveryCode(code_hash=secret_hash(raw), user_id=actor.user.id) for raw in recovery)
        db.execute(update(AuthSession).where(
            AuthSession.user_id == actor.user.id, AuthSession.token_hash != actor.session.token_hash,
            AuthSession.revoked_at.is_(None),
        ).values(revoked_at=timestamp))
        db.execute(delete(Reauth).where(Reauth.session_hash == actor.session.token_hash))
        audit(db, request, actor.user.id, "totp.enabled", actor.user.id)
        return {"enabled": True, "recovery_codes": recovery}


@router.delete("/totp", status_code=204)
def totp_disable(body: Capability, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        use_capability(db, actor, body.reauth_token, "totp-disable", now(request))
        db.execute(delete(Totp).where(Totp.user_id == actor.user.id))
        db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == actor.user.id))
        db.execute(delete(Reauth).where(Reauth.session_hash == actor.session.token_hash))
        audit(db, request, actor.user.id, "totp.disabled", actor.user.id)


@router.post("/child-session", status_code=201, response_model=SessionView)
def child_session(body: ChildView, request: Request, response: Response):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        child = owned_child(db, actor, body.child_id)
        actor.session.revoked_at = now(request)
        return mint_session(db, response, actor.user, now(request), scope=child.id)
