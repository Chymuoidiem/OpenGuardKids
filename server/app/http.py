from dataclasses import dataclass
import hmac

import re


from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy import delete, select


from .db import transaction
from .json_input import MAX_JSON_BYTES, parse_json
from .models import Audit, AuthSession, Child, Device, DeviceCredential, RateBucket, User
from .schemas import utc_text
from .security import COOKIE, CSRF_COOKIE, encrypt, keyed_hash, new_id, secret_hash, token


API = "/api/v1"
SESSION_SECONDS = 12 * 3600
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")


class ApiError(Exception):
    def __init__(self, status, code, message, *, retry=None):
        self.status = status
        self.code = code
        self.message = message
        self.retry = retry


def missing():
    return ApiError(404, "not_found", "Không tìm thấy tài nguyên.")


def unauthorized():
    return ApiError(401, "unauthorized", "Thông tin xác thực không hợp lệ hoặc đã hết hạn.")


def forbidden():
    return ApiError(403, "forbidden", "Phiên hiện tại không có quyền thực hiện thao tác.")


def error_response(request, error, fields=None):
    headers = {"Retry-After": str(error.retry)} if error.retry is not None else {}
    return JSONResponse(
        {"code": error.code, "message_vi": error.message,
         "request_id": request.state.request_id, "field_errors": fields or []},
        status_code=error.status, headers=headers,
    )


def engine(request):
    return request.app.state.engine


def settings(request):
    return request.app.state.settings


def now(request):
    return int(request.app.state.clock())


def peer(request):
    return request.client.host if request.client else "unknown"


def rate(request, purpose, subject, limit, seconds):
    timestamp = now(request)
    key = keyed_hash(settings(request).master_key, "rate", f"{purpose}:{subject}")
    with transaction(engine(request)) as db:
        db.execute(delete(RateBucket).where(RateBucket.expires_at <= timestamp))
        bucket = db.get(RateBucket, key)
        if bucket is None:
            db.add(RateBucket(subject=key, window_start=timestamp,
                              expires_at=timestamp + seconds, hits=1))

        elif bucket.hits >= limit:
            raise ApiError(429, "rate_limited", "Quá nhiều yêu cầu.", retry=bucket.expires_at - timestamp)
        else:
            bucket.hits += 1


def cookie_token(request, name):
    value = request.cookies.get(name, "")
    return value if TOKEN_PATTERN.fullmatch(value) else ""


def require_origin(request):
    if request.headers.get("origin") not in settings(request).browser_origins:
        raise ApiError(403, "origin", "Origin không hợp lệ.")


def require_csrf(request, session=None):
    require_origin(request)
    cookie = request.cookies.get(CSRF_COOKIE, "")
    presented = request.headers.get("X-CSRF-Token", "")
    if not cookie or len(cookie) > 140 or not presented.isascii() or not cookie.isascii():
        raise ApiError(403, "csrf", "Mã CSRF không hợp lệ.")
    if hmac.compare_digest(cookie, presented):
        if session and hmac.compare_digest(session.csrf_hash, secret_hash(cookie)):
            return
        if not session:
            pieces = cookie.split(".")
            if len(pieces) == 3:
                nonce, expires, mac = pieces
                expected = keyed_hash(settings(request).master_key, "csrf-bootstrap", f"{nonce}.{expires}")
                if (TOKEN_PATTERN.fullmatch(nonce) and expires.isdecimal()
                        and int(expires) > now(request) and hmac.compare_digest(mac, expected)):
                    return
    raise ApiError(403, "csrf", "Mã CSRF không hợp lệ.")


@dataclass
class Browser:
    user: User
    session: AuthSession
    preview_id: str | None = None

    @property
    def is_parent(self):
        return self.session.role == "parent" and self.preview_id is None


def browser(db, request, *, roles=None, write=False, required=True):
    value = cookie_token(request, COOKIE)
    row = db.execute(
        select(User, AuthSession).join(AuthSession, AuthSession.user_id == User.id)
        .where(AuthSession.token_hash == secret_hash(value), AuthSession.revoked_at.is_(None),
               AuthSession.expires_at > now(request))
    ).one_or_none() if value else None
    if row is None:
        if required:
            raise unauthorized()
        return None
    user, session = row
    if session.role != user.role and not (
        user.role == "parent" and session.role == "child-view" and session.child_scope_id
    ):
        raise unauthorized()
    # A preview narrows this request only. Never rotate the parent cookie or
    # change the stored session, including in other tabs.
    preview_id = request.headers.get("X-Child-Preview")
    if preview_id is not None:
        if (session.role != "parent" or not preview_id or request.method != "GET" or write
                or roles and "child-view" not in roles):
            raise forbidden()
    if roles and session.role not in roles:
        raise forbidden()
    if write:
        require_csrf(request, session)
    return Browser(user, session, preview_id)


def set_cookie(response, name, value, seconds, *, http_only):
    response.set_cookie(name, value, max_age=seconds, secure=True, httponly=http_only,
                        samesite="lax", path="/")


def mint_session(db, response, user, timestamp, *, scope=None):
    value, csrf = token(), token()
    lifetime = 1800 if scope else SESSION_SECONDS
    role = "child-view" if scope else user.role
    db.add(AuthSession(token_hash=secret_hash(value), user_id=user.id, role=role,
                       csrf_hash=secret_hash(csrf), child_scope_id=scope,
                       created_at=timestamp, expires_at=timestamp + lifetime))
    set_cookie(response, COOKIE, value, lifetime, http_only=True)
    set_cookie(response, CSRF_COOKIE, csrf, lifetime, http_only=False)
    return {"user_id": user.id, "role": role, "child_scope_id": scope,
            "expires_at": utc_text(timestamp + lifetime), "csrf_token": csrf}


def active_device(db, request):
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not TOKEN_PATTERN.fullmatch(value):
        raise unauthorized()
    row = db.execute(
        select(Device, DeviceCredential).join(DeviceCredential, DeviceCredential.device_id == Device.id)
        .join(Child, Device.child_id == Child.id)
        .where(DeviceCredential.access_hash == secret_hash(value),
               DeviceCredential.access_expires > now(request), DeviceCredential.revoked_at.is_(None),
               DeviceCredential.rotated_at.is_(None), Device.status == "active", Child.lifecycle == "active")
    ).one_or_none()
    if row is None:
        raise unauthorized()
    return row


def child_query(actor):
    query = select(Child).where(Child.lifecycle == "active")
    if actor.session.role == "parent":
        query = query.where(Child.parent_id == actor.user.id)
        if actor.preview_id is not None:
            query = query.where(Child.id == actor.preview_id)
        return query
    if actor.session.role == "child-view":
        return query.where(Child.id == actor.session.child_scope_id)
    raise forbidden()


def owned_child(db, actor, child_id):
    child = db.scalar(child_query(actor).where(Child.id == str(child_id)))
    if child is None:
        raise missing()
    return child


def device_query(actor):
    return select(Device).where(Device.child_id.in_(child_query(actor).with_only_columns(Child.id)))


def owned_device(db, actor, device_id):
    device = db.scalar(device_query(actor).where(Device.id == str(device_id)))
    if device is None:
        raise missing()
    return device


def audit(db, request, actor, action, target, *, child_id=None, old=None, new=None):
    entry = new_id()
    db.add(Audit(id=entry, actor=actor, action=action, target=target, child_id=child_id,
                 timestamp=now(request), old_redacted=old, new_redacted=new,
                 source_ip_cipher=encrypt(settings(request).master_key, f"audit/{entry}/ip",
                                          peer(request).encode())))


def page(db, query, column, cursor, limit, serialize, *, descending=False):
    if cursor:
        query = query.where(column < cursor if descending else column > cursor)
    query = query.order_by(column.desc() if descending else column).limit(limit + 1)
    values = db.scalars(query).all()
    return {"items": [serialize(value) for value in values[:limit]],
            "next_cursor": getattr(values[limit - 1], column.key) if len(values) > limit else None}


class ApiMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith(API + "/"):
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        request.state.request_id = new_id()

        async def with_headers(message):
            if message["type"] == "http.response.start":
                message["headers"] = [
                    *message.get("headers", []),
                    (b"cache-control", b"no-store"),
                    (b"x-request-id", request.state.request_id.encode()),
                    (b"x-content-type-options", b"nosniff"),
                ]
            await send(message)

        if scope["scheme"] != "https":
            error = ApiError(400, "https_required", "API yêu cầu HTTPS.")
            await error_response(request, error)(scope, receive, with_headers)
            return
        if scope["method"] in {"POST", "PUT", "PATCH", "DELETE"}:
            chunks = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunks.extend(message.get("body", b""))
                if len(chunks) > MAX_JSON_BYTES:
                    error = ApiError(413, "body_too_large", "Nội dung yêu cầu quá lớn.")
                    await error_response(request, error)(scope, receive, with_headers)
                    return
                if not message.get("more_body"):
                    break
            if chunks:
                try:
                    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                        raise ApiError(415, "content_type", "Yêu cầu nội dung application/json.")
                    parse_json(chunks)
                except ApiError as error:
                    await error_response(request, error)(scope, receive, with_headers)
                    return
                except (ValueError, RecursionError):
                    error = ApiError(400, "malformed_json", "JSON không hợp lệ.")
                    await error_response(request, error)(scope, receive, with_headers)
                    return
            delivered = False

            async def replay():
                nonlocal delivered
                if delivered:
                    return await receive()
                delivered = True
                return {"type": "http.request", "body": bytes(chunks), "more_body": False}

            await self.app(scope, replay, with_headers)
            return
        await self.app(scope, receive, with_headers)
