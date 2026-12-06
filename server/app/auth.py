import _ogk_rust
from fastapi import APIRouter, Request, Response

from .schemas import Capability, ChildView, Login, Reauthenticate, Register, SessionView, UserView, VerifyTotp


router = APIRouter(prefix="/auth", tags=["auth"])


def find_user(db, login):
    return _ogk_rust.auth_find_user(db, login)


def create_parent(db, login, password_hash, display_name, timestamp):
    return _ogk_rust.auth_create_parent(db, login, password_hash, display_name, timestamp)


def totp_key(request, record):
    return _ogk_rust.auth_totp_key(request, record)


def provisioning_uri(user, secret):
    return _ogk_rust.auth_provisioning_uri(user, secret)


@router.get("/totp/status")
def totp_status(request: Request):
    return _ogk_rust.auth_totp_status(request)


@router.get("/totp/qr")
def totp_qr(request: Request):
    return _ogk_rust.auth_totp_qr(request)


def accept_otp(request, record, candidate, timestamp):
    return _ogk_rust.auth_accept_otp(request, record, candidate, timestamp)


def accept_second_factor(db, request, user, body, timestamp):
    return _ogk_rust.auth_accept_second_factor(db, request, user, body, timestamp)


def use_capability(db, actor, raw_token, purpose, timestamp):
    return _ogk_rust.auth_use_capability(db, actor, raw_token, purpose, timestamp)


@router.get("/csrf")
def csrf(request: Request, response: Response):
    return _ogk_rust.auth_csrf(request, response)


@router.post("/register", status_code=201)
def register(body: Register, request: Request):
    return _ogk_rust.auth_register(body, request)


@router.post("/login", response_model=SessionView)
def login(body: Login, request: Request, response: Response):
    return _ogk_rust.auth_verify_login(body, request, response)


def verify_login(body, request, response=None, *, uninstall_proof=None):
    return _ogk_rust.auth_verify_login(body, request, response, uninstall_proof=uninstall_proof)


@router.get("/me", response_model=UserView)
def me(request: Request):
    return _ogk_rust.auth_me(request)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response):
    return _ogk_rust.auth_logout(request, response)


@router.post("/reauth")
def reauthenticate(body: Reauthenticate, request: Request):
    return _ogk_rust.auth_reauthenticate(body, request)


@router.post("/totp/setup")
def totp_setup(body: Capability, request: Request):
    return _ogk_rust.auth_totp_setup(body, request)


@router.post("/totp/verify")
def totp_verify(body: VerifyTotp, request: Request):
    return _ogk_rust.auth_totp_verify(body, request)


@router.delete("/totp", status_code=204)
def totp_disable(body: Capability, request: Request):
    return _ogk_rust.auth_totp_disable(body, request)


@router.post("/child-session", status_code=201, response_model=SessionView)
def child_session(body: ChildView, request: Request, response: Response):
    return _ogk_rust.auth_child_session(body, request, response)
