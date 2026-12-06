from dataclasses import dataclass
import re

import _ogk_rust
from fastapi import Request

from .json_input import MAX_JSON_BYTES
from .models import AuthSession, User
from .security import COOKIE, CSRF_COOKIE, new_id


API = "/api/v1"
SESSION_SECONDS = 12 * 3600
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")


class ApiError(Exception):
    def __init__(self, status, code, message, *, retry=None):
        _ogk_rust.api_error_init(self, status, code, message, retry=retry)


def missing():
    return _ogk_rust.http_missing()


def unauthorized():
    return _ogk_rust.http_unauthorized()


def forbidden():
    return _ogk_rust.http_forbidden()


def error_response(request, error, fields=None):
    return _ogk_rust.http_error_response(request, error, fields)


def engine(request):
    return _ogk_rust.http_engine(request)


def settings(request):
    return _ogk_rust.http_settings(request)


def now(request):
    return _ogk_rust.http_now(request)


def peer(request):
    return _ogk_rust.http_peer(request)


def rate(request, purpose, subject, limit, seconds):
    return _ogk_rust.http_rate(request, purpose, subject, limit, seconds)


def cookie_token(request, name):
    return _ogk_rust.http_cookie_token(request, name)


def require_origin(request):
    return _ogk_rust.http_require_origin(request)


def require_csrf(request, session=None):
    return _ogk_rust.http_require_csrf(request, session)


@dataclass
class Browser:
    user: User
    session: AuthSession


def browser(db, request, *, roles=None, write=False, required=True):
    return _ogk_rust.http_browser(db, request, roles=roles, write=write, required=required)


def set_cookie(response, name, value, seconds, *, http_only):
    return _ogk_rust.http_set_cookie(response, name, value, seconds, http_only=http_only)


def mint_session(db, response, user, timestamp, *, scope=None):
    return _ogk_rust.http_mint_session(db, response, user, timestamp, scope=scope)


def active_device(db, request):
    return _ogk_rust.http_active_device(db, request)


def child_query(actor):
    return _ogk_rust.http_child_query(actor)


def owned_child(db, actor, child_id):
    return _ogk_rust.http_owned_child(db, actor, child_id)


def device_query(actor):
    return _ogk_rust.http_device_query(actor)


def owned_device(db, actor, device_id):
    return _ogk_rust.http_owned_device(db, actor, device_id)


def audit(db, request, actor, action, target, *, child_id=None, old=None, new=None):
    return _ogk_rust.http_audit(db, request, actor, action, target, child_id=child_id, old=old, new=new)


def page(db, query, column, cursor, limit, serialize, *, descending=False):
    return _ogk_rust.http_page(db, query, column, cursor, limit, serialize, descending=descending)


class ApiMiddleware:
    def __init__(self, app):
        _ogk_rust.api_mw_init(self, app)

    async def __call__(self, scope, receive, send):
        return await _ogk_rust.api_mw_call(self, scope, receive, send)
