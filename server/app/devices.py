from uuid import UUID

import _ogk_rust
from fastapi import APIRouter, Query, Request

from .schemas import (
    Capability, DeviceTokens, DeviceViewResponse, EnrollmentCode, EnrollmentResult,
    EnrollComplete, EnrollCreate, PolicyKey, Refresh, UninstallLogin,
)


router = APIRouter(tags=["devices"])
ACCESS_SECONDS = 900
REFRESH_SECONDS = 30 * 86400


def serialize_device(device):
    return _ogk_rust.dev_serialize_device(device)


def issue_tokens(db, device, timestamp, *, family=None):
    return _ogk_rust.dev_issue_tokens(db, device, timestamp, family=family)


def create_policy_key(db, request, device, timestamp):
    return _ogk_rust.dev_create_policy_key(db, request, device, timestamp)


def key_bytes(request, record):
    return _ogk_rust.dev_key_bytes(request, record)


def current_key(db, device, timestamp):
    return _ogk_rust.dev_current_key(db, device, timestamp)


@router.get("/devices")
def devices(request: Request, child_id: UUID | None = None, cursor: UUID | None = None,
            limit: int = Query(50, ge=1, le=100)):
    return _ogk_rust.dev_list_devices(request, child_id=child_id, cursor=cursor, limit=limit)


@router.get("/devices/{device_id}", response_model=DeviceViewResponse)
def device(device_id: UUID, request: Request):
    return _ogk_rust.dev_get_device(device_id, request)


@router.delete("/devices/{device_id}", response_model=DeviceViewResponse)
def revoke(device_id: UUID, body: Capability, request: Request):
    return _ogk_rust.dev_revoke_route(device_id, body, request)


def revoke_device(db, request, actor_id, device, timestamp, *, action="device.revoked"):
    return _ogk_rust.dev_revoke_device(db, request, actor_id, device, timestamp, action=action)


def authorize_local_removal(db, request, user, proof, stamp):
    return _ogk_rust.dev_authorize_local_removal(db, request, user, proof, stamp)


@router.post("/devices/authorize-uninstall")
def authorize_uninstall(body: UninstallLogin, request: Request):
    return _ogk_rust.dev_authorize_uninstall(body, request)


@router.post("/enroll/create", status_code=201, response_model=EnrollmentCode)
def enroll_create(body: EnrollCreate, request: Request):
    return _ogk_rust.dev_enroll_create(body, request)


@router.post("/enroll/complete", status_code=201, response_model=EnrollmentResult)
def enroll_complete(body: EnrollComplete, request: Request):
    return _ogk_rust.dev_enroll_complete(body, request)


@router.post("/auth/device/refresh", response_model=DeviceTokens)
def refresh(body: Refresh, request: Request):
    return _ogk_rust.dev_refresh(body, request)


@router.post("/devices/{device_id}/policy-key/prepare", response_model=PolicyKey)
def prepare_key(device_id: UUID, request: Request):
    return _ogk_rust.dev_prepare_key(device_id, request)


@router.post("/devices/{device_id}/policy-key/{key_id}/activate", status_code=204)
def activate_key(device_id: UUID, key_id: UUID, request: Request):
    return _ogk_rust.dev_activate_key(device_id, key_id, request)
