import hmac
import os
import secrets
from uuid import UUID

from fastapi import APIRouter, Query, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .auth import use_capability, verify_login
from .db import transaction
from .http import (
    ApiError, active_device, audit, browser, device_query, engine, missing, now,
    owned_child, owned_device, page, peer, rate, settings, unauthorized,
)
from .live import publish_live
from .models import Child, Device, DeviceCredential, DevicePolicyKey, Enrollment, Outbox
from .schemas import (
    Capability, DeviceTokens, DeviceViewResponse, EnrollmentCode, EnrollmentResult,
    EnrollComplete, EnrollCreate, PolicyKey, Refresh, UninstallLogin, utc_text,
)
from .security import ALPHABET, decrypt, digest, encode, encrypt, keyed_hash, new_id, secret_hash, token


router = APIRouter(tags=["devices"])
ACCESS_SECONDS = 900
REFRESH_SECONDS = 30 * 86400


def serialize_device(device):
    return {"id": device.id, "child_id": device.child_id, "status": device.status,
            "enrolled_at": utc_text(device.enrolled_at),
            "last_seen": utc_text(device.last_seen) if device.last_seen is not None else None,
            "current_policy_version": device.current_policy_version}


def issue_tokens(db, device, timestamp, *, family=None):
    access, refresh = token(), token()
    db.add(DeviceCredential(
        id=new_id(), device_id=device.id, access_hash=secret_hash(access),
        refresh_hash=secret_hash(refresh), access_expires=timestamp + ACCESS_SECONDS,
        refresh_expires=timestamp + REFRESH_SECONDS, token_family=family or new_id(),
    ))
    return {"device_id": device.id, "token_type": "Bearer", "access_token": access,
            "refresh_token": refresh, "access_expires_at": utc_text(timestamp + ACCESS_SECONDS),
            "refresh_expires_at": utc_text(timestamp + REFRESH_SECONDS)}


def create_policy_key(db, request, device, timestamp):
    key_id, raw = new_id(), os.urandom(32)
    record = DevicePolicyKey(
        device_id=device.id, key_id=key_id, activate_at=timestamp,
        encrypted_hmac_key=encrypt(settings(request).master_key, f"policy/{device.id}/{key_id}", raw),
    )
    db.add(record)
    return record, raw


def key_bytes(request, record):
    return decrypt(settings(request).master_key, f"policy/{record.device_id}/{record.key_id}",
                   record.encrypted_hmac_key)


def current_key(db, device, timestamp):
    return db.scalar(select(DevicePolicyKey).where(
        DevicePolicyKey.device_id == device.id, DevicePolicyKey.activate_at <= timestamp,
        DevicePolicyKey.retire_at.is_(None),
    ))


@router.get("/devices")
def devices(request: Request, child_id: UUID | None = None, cursor: UUID | None = None,
            limit: int = Query(50, ge=1, le=100)):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent", "child-view"})
        query = device_query(actor)
        if child_id:
            child = owned_child(db, actor, child_id)
            query = query.where(Device.child_id == child.id)
        return page(db, query, Device.id, str(cursor) if cursor else None, limit, serialize_device)


@router.get("/devices/{device_id}", response_model=DeviceViewResponse)
def device(device_id: UUID, request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent", "child-view"})
        return serialize_device(owned_device(db, actor, device_id))


@router.delete("/devices/{device_id}", response_model=DeviceViewResponse)
def revoke(device_id: UUID, body: Capability, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        device = owned_device(db, actor, device_id)
        if device.status == "revoked":
            return serialize_device(device)
        timestamp = now(request)
        use_capability(db, actor, body.reauth_token, "device-revoke", timestamp)
        revoke_device(db, request, actor.user.id, device, timestamp)
        child_id = device.child_id
        result = serialize_device(device)
    publish_live(request, child_id)
    return result


def revoke_device(db, request, actor_id, device, timestamp, *, action="device.revoked"):
    previous = device.status
    if previous != "revoked":
        device.status = "revoked"
        device.credential_epoch += 1
        db.execute(update(DeviceCredential).where(
            DeviceCredential.device_id == device.id,
            DeviceCredential.revoked_at.is_(None)).values(revoked_at=timestamp))
        db.execute(update(DevicePolicyKey).where(
            DevicePolicyKey.device_id == device.id,
            DevicePolicyKey.retire_at.is_(None) | (DevicePolicyKey.retire_at > timestamp)
        ).values(retire_at=timestamp))
        db.add(Outbox(id=new_id(), topic="device.revoked", target=device.id, payload={}, created_at=timestamp))
    audit(db, request, actor_id, action, device.id, child_id=device.child_id,
          old={"status": previous}, new={"status": "revoked"})


def authorize_local_removal(db, request, user, proof, stamp):
    if user.role != "parent":
        return None
    device = db.scalar(select(Device).join(Child, Child.id == Device.child_id).where(
        Device.installation_fingerprint_hash == digest(bytes.fromhex(proof)),
        Child.parent_id == user.id, Child.lifecycle == "active"))
    if device:
        revoke_device(db, request, user.id, device, stamp, action="device.uninstall_authorized")
        return {"authorized": True}


@router.post("/devices/authorize-uninstall")
def authorize_uninstall(body: UninstallLogin, request: Request):
    if "origin" in request.headers or "cookie" in request.headers:
        raise unauthorized()
    return verify_login(body, request, uninstall_proof=body.installation_proof)


@router.post("/enroll/create", status_code=201, response_model=EnrollmentCode)
def enroll_create(body: EnrollCreate, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        child = owned_child(db, actor, body.child_id)
        timestamp = now(request)
        while True:
            code = "".join(secrets.choice(ALPHABET) for _ in range(8))
            lookup = keyed_hash(settings(request).master_key, "enrollment", code)
            if not db.scalar(select(Enrollment.id).where(Enrollment.code_hash == lookup)):
                break
        enrollment = Enrollment(id=new_id(), code_hash=lookup, parent_id=actor.user.id, child_id=child.id,
                                consent_version=body.consent_version, consent_at=timestamp,
                                expires_at=timestamp + 600)
        db.add(enrollment)
        audit(db, request, actor.user.id, "enrollment.created", enrollment.id, child_id=child.id,
              new={"consent_version": body.consent_version})
        return {"code": code, "expires_at": utc_text(enrollment.expires_at)}


@router.post("/enroll/complete", status_code=201, response_model=EnrollmentResult)
def enroll_complete(body: EnrollComplete, request: Request):
    rate(request, "enrollment-ip", peer(request), 15, 60)
    lookup = keyed_hash(settings(request).master_key, "enrollment", body.code)
    timestamp = now(request)
    valid_proof = hmac.compare_digest(digest(bytes.fromhex(body.device_proof)), body.installation_id_hash)
    with transaction(engine(request)) as db:
        record = db.scalar(
            select(Enrollment).join(Child, (Enrollment.child_id == Child.id)
                                   & (Enrollment.parent_id == Child.parent_id))
            .where(Enrollment.code_hash == lookup, Enrollment.used_at.is_(None),
                   Enrollment.expires_at > timestamp, Enrollment.attempts < 5, Child.lifecycle == "active")
        )
        if record:
            record.attempts += 1
            installation_exists = db.scalar(select(Device.id).where(
                Device.installation_fingerprint_hash == body.installation_id_hash,
            ))
            from .privacy import proof_hash
            from .privacy_models import DeletionTarget
            deleted_installation = db.get(DeletionTarget, proof_hash(
                settings(request).master_key, body.installation_id_hash))
            if valid_proof and not installation_exists and deleted_installation is None:
                device = Device(id=new_id(), child_id=record.child_id, enrolled_at=timestamp,
                                installation_fingerprint_hash=body.installation_id_hash)
                db.add(device)
                db.flush()
                record.device_id = device.id
                record.used_at = timestamp
                key, raw = create_policy_key(db, request, device, timestamp)
                audit(db, request, record.parent_id, "device.enrolled", device.id, child_id=record.child_id,
                      new={"enrollment_id": record.id, "consent_version": record.consent_version})
                enrolled_child_id = record.child_id
                result = {
                    **issue_tokens(db, device, timestamp), "child_id": record.child_id,
                    "credential_epoch": device.credential_epoch,
                    "policy_key": {"key_id": key.key_id, "key": encode(raw)},
                }
            else:
                result = None
        else:
            result = None
    if result is not None:
        publish_live(request, enrolled_child_id)
        return result
    raise ApiError(400, "invalid_enrollment", "Mã ghép đôi hoặc chứng minh cài đặt không hợp lệ.")


@router.post("/auth/device/refresh", response_model=DeviceTokens)
def refresh(body: Refresh, request: Request):
    rate(request, "refresh-ip", peer(request), 60, 60)
    timestamp = now(request)
    with transaction(engine(request)) as db:
        row = db.execute(
            select(DeviceCredential, Device).join(Device, Device.id == DeviceCredential.device_id)
            .join(Child, Child.id == Device.child_id)
            .where(DeviceCredential.refresh_hash == secret_hash(body.refresh_token),
                   Device.status == "active", Child.lifecycle == "active",
                   DeviceCredential.refresh_expires > timestamp, DeviceCredential.revoked_at.is_(None))
        ).one_or_none()
        if row:
            credential, device = row
            if credential.rotated_at is None:
                credential.rotated_at = timestamp
                return issue_tokens(db, device, timestamp, family=credential.token_family)
            db.execute(update(DeviceCredential).where(
                DeviceCredential.device_id == device.id,
                DeviceCredential.token_family == credential.token_family,
                DeviceCredential.revoked_at.is_(None),
            ).values(revoked_at=timestamp))
            audit(db, request, device.id, "device.refresh_replay", device.id, child_id=device.child_id)
    raise unauthorized()


@router.post("/devices/{device_id}/policy-key/prepare", response_model=PolicyKey)
def prepare_key(device_id: UUID, request: Request):
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        if device.id != str(device_id):
            raise missing()
        pending = db.scalar(select(DevicePolicyKey).where(
            DevicePolicyKey.device_id == device.id, DevicePolicyKey.activate_at.is_(None),
            DevicePolicyKey.retire_at.is_(None),
        ))
        if pending:
            return {"key_id": pending.key_id, "key": encode(key_bytes(request, pending))}
        record, raw = create_policy_key(db, request, device, None)
        audit(db, request, device.id, "device.policy_key_prepared", device.id, child_id=device.child_id)
        return {"key_id": record.key_id, "key": encode(raw)}


@router.post("/devices/{device_id}/policy-key/{key_id}/activate", status_code=204)
def activate_key(device_id: UUID, key_id: UUID, request: Request):
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        if device.id != str(device_id):
            raise missing()
        pending = db.get(DevicePolicyKey, (device.id, str(key_id)))
        if not pending or pending.retire_at is not None:
            raise missing()
        if pending.activate_at is not None:
            return
        timestamp = now(request)
        previous = current_key(db, device, timestamp)
        previous.retire_at = timestamp + 259200
        db.flush()
        pending.activate_at = timestamp
        audit(db, request, device.id, "device.policy_key_activated", device.id, child_id=device.child_id)
