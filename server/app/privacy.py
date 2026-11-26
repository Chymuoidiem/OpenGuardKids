"""Profile erasure with proof-bound cleanup on an agent's next connection."""
from datetime import datetime, timedelta, timezone
import json
import os
from threading import RLock
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request
from pydantic import StringConstraints
from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from .agent_models import AgentChildRequest, AgentCommand, AgentPresence
from .auth import use_capability
from .db import transaction
from .http import ApiError, browser, engine, missing, now, owned_child, peer, rate, settings
from .live import publish_live
from .models import (Audit, AuthSession, Child, Device, DeviceCredential, DevicePolicyKey,
                     Enrollment, Outbox, ParentProfile, Policy, PolicyVersion, RateBucket, Reauth,
                     Receipt, Totp, events)
from .privacy_models import DeletionJob, DeletionTarget, EventDelivery
from .quota_models import (LeaseAllocation, LeaseReceipt, ParentPause, ParentTask, QuotaAccount,
                           QuotaLease, QuotaLedger, QuotaWarning)
from .schemas import Capability, Closed
from .security import digest, keyed_hash, new_id

router = APIRouter(tags=["privacy"])
ACTIVITY_AGE = 90 * 86400
# Backups are limited to ACTIVITY_AGE (PRIVACY.md), so older journal lines are already
# reflected in every backup that may still be restored.
JOURNAL_GUARD = RLock()


def append_journal(path, record):
    """Durably append one pseudonymous erasure record before the database commit."""
    line = json.dumps({"v": 1, **record}, separators=(",", ":"), sort_keys=True) + "\n"
    try:
        with JOURNAL_GUARD:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
    except OSError:
        raise ApiError(503, "deletion_journal", "Chưa ghi được nhật ký xóa. Hãy thử lại.", retry=5) from None


def read_journal(path):
    if not path.is_file():
        return []
    with JOURNAL_GUARD:
        lines = path.read_text(encoding="utf-8").splitlines()
    records = []
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            # Only the final line can be torn by a crash, and then its deletion never committed.
            if index == len(lines) - 1:
                break
            raise RuntimeError("Deletion journal is corrupt; refusing to start without erasure history") from None
        if record.get("v") != 1 or record.get("type") not in ("deletion", "ack"):
            raise RuntimeError("Unsupported deletion journal record")
        records.append(record)
    return records


def reapply_deletions(database, path):
    """Replay erasures and device ACKs recorded after the restored backup was taken."""
    records = read_journal(path)
    if not records:
        return 0
    acks = {row["proof_hash"]: row["acked_at"] for row in records if row["type"] == "ack"}
    purged = 0
    with transaction(database) as db:
        for row in (record for record in records if record["type"] == "deletion"):
            child = db.get(Child, row["child_id"])
            if child is not None:
                devices = db.scalars(select(Device).where(Device.child_id == child.id)).all()
                purge_child(db, child.id, devices)
                purged += 1
            job = db.get(DeletionJob, row["job_id"])
            if job is None:
                if db.get(ParentProfile, row["owner_id"]) is None:
                    continue
                job = DeletionJob(id=row["job_id"], owner_id=row["owner_id"],
                                  requested_at=row["requested_at"], completed_at=None)
                db.add(job)
                db.flush()
            stamps = []
            for proof, label in row["targets"]:
                target = db.get(DeletionTarget, proof)
                if target is None:
                    target = DeletionTarget(proof_hash=proof, job_id=job.id, label=label)
                    db.add(target)
                if target.acked_at is None and proof in acks:
                    target.acked_at = acks[proof]
                stamps.append(target.acked_at)
            if job.completed_at is None and all(stamp is not None for stamp in stamps):
                job.completed_at = max(stamps, default=row["requested_at"])
    return purged


def prune_journal(path, stamp):
    with JOURNAL_GUARD:
        if not path.is_file():
            return
        keep = [row for row in read_journal(path)
                if row.get("requested_at", row.get("acked_at", stamp)) > stamp - ACTIVITY_AGE]
        pending = path.with_name(path.name + ".pending")
        with open(pending, "w", encoding="utf-8") as stream:
            stream.writelines(json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n" for row in keep)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, path)


class Deletion(Capability):
    child_id: UUID
    confirm: Literal[True]


class InstallationProof(Closed):
    proof: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class DeletionAck(InstallationProof):
    job_id: UUID


def proof_hash(key, fingerprint):
    return keyed_hash(key, "deleted-installation", fingerprint)


def job_view(db, job):
    targets = db.scalars(select(DeletionTarget).where(DeletionTarget.job_id == job.id)
                         .order_by(DeletionTarget.label)).all()
    return {"id": job.id, "requested_at": job.requested_at, "completed_at": job.completed_at,
            "server_deleted": True, "devices": [{"number": row.label, "acked_at": row.acked_at}
                                                for row in targets]}


def purge_child(db, child_id, devices):
    device_ids = [device.id for device in devices]
    child_sessions = select(AuthSession.token_hash).where(AuthSession.child_scope_id == child_id)
    leases = select(QuotaLease.id).where(QuotaLease.child_id == child_id)
    revisions = select(PolicyVersion.id).where(PolicyVersion.child_id == child_id)
    db.execute(delete(Reauth).where(Reauth.session_hash.in_(child_sessions)))
    db.execute(delete(AuthSession).where(AuthSession.child_scope_id == child_id))
    db.execute(delete(LeaseReceipt).where(LeaseReceipt.lease_id.in_(leases)))
    db.execute(delete(LeaseAllocation).where(LeaseAllocation.lease_id.in_(leases)))
    db.execute(delete(events).where(events.c.child_id == child_id))
    db.execute(delete(Receipt).where(
        Receipt.scope.in_(select(EventDelivery.scope).where(EventDelivery.device_id.in_(device_ids)))
        | Receipt.result_ref.in_(revisions) | (Receipt.result_ref == child_id)))
    for model in (Audit, AgentChildRequest, AgentCommand, Enrollment, QuotaWarning, QuotaLease,
                  QuotaLedger, QuotaAccount, ParentTask, ParentPause):
        db.execute(delete(model).where(model.child_id == child_id))
    for model in (AgentPresence, DeviceCredential, DevicePolicyKey):
        db.execute(delete(model).where(model.device_id.in_(device_ids)))
    db.execute(delete(Outbox).where(Outbox.target.in_([child_id, *device_ids])))
    for model in (Device, PolicyVersion, Policy):
        db.execute(delete(model).where(model.child_id == child_id))
    db.execute(delete(Child).where(Child.id == child_id))


@router.post("/privacy/deletion", status_code=202)
def start_deletion(body: Deletion, request: Request):
    with Session(engine(request)) as db:
        owner = browser(db, request, roles={"parent"}, write=True).user.id
    rate(request, "deletion", owner, 3, 3600)
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        child = owned_child(db, actor, body.child_id)
        stamp = now(request)
        use_capability(db, actor, body.reauth_token, "data-delete", stamp)
        devices = db.scalars(select(Device).where(Device.child_id == child.id)
                             .order_by(Device.enrolled_at, Device.id)).all()
        job = DeletionJob(id=new_id(), owner_id=actor.user.id, requested_at=stamp,
                          completed_at=stamp if not devices else None)
        db.add(job)
        db.flush()
        targets = []
        for index, device in enumerate(devices, start=1):
            proof = proof_hash(settings(request).master_key, device.installation_fingerprint_hash)
            targets.append([proof, index])
            db.add(DeletionTarget(proof_hash=proof, job_id=job.id, label=index))
        purge_child(db, child.id, devices)
        db.flush()
        # Journal before commit: a restore of an older backup replays this erasure.
        append_journal(settings(request).journal_path, {
            "type": "deletion", "job_id": job.id, "owner_id": actor.user.id, "child_id": child.id,
            "requested_at": stamp, "targets": targets})
        child_id = child.id
        result = job_view(db, job)
    publish_live(request, child_id)
    return result


@router.get("/privacy/deletion")
def list_deletions(request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent"})
        jobs = db.scalars(select(DeletionJob).where(DeletionJob.owner_id == actor.user.id)
                          .order_by(DeletionJob.requested_at.desc()).limit(100)).all()
        return {"items": [job_view(db, job) for job in jobs]}


@router.get("/privacy/deletion/{job_id}")
def read_deletion(job_id: UUID, request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent"})
        job = db.scalar(select(DeletionJob).where(DeletionJob.id == str(job_id),
                                                  DeletionJob.owner_id == actor.user.id))
        if job is None:
            raise missing()
        return job_view(db, job)


def target_for(db, request, proof):
    fingerprint = digest(bytes.fromhex(proof))
    target = db.get(DeletionTarget, proof_hash(settings(request).master_key, fingerprint))
    if target is None:
        raise missing()
    return target


@router.post("/device-control/check")
def check(body: InstallationProof, request: Request):
    rate(request, "deletion-check", peer(request), 60, 60)
    with Session(engine(request)) as db:
        return {"job_id": target_for(db, request, body.proof).job_id}


@router.post("/device-control/deletion-ack", status_code=204)
def ack(body: DeletionAck, request: Request):
    rate(request, "deletion-ack", peer(request), 60, 60)
    with transaction(engine(request)) as db:
        target = target_for(db, request, body.proof)
        if target.job_id != str(body.job_id):
            raise missing()
        if target.acked_at is None:
            target.acked_at = now(request)
            db.flush()
            append_journal(settings(request).journal_path, {
                "type": "ack", "job_id": target.job_id, "proof_hash": target.proof_hash,
                "acked_at": target.acked_at})
            pending = db.scalar(select(func.count()).select_from(DeletionTarget).where(
                DeletionTarget.job_id == target.job_id, DeletionTarget.acked_at.is_(None)))
            if pending == 0:
                db.get(DeletionJob, target.job_id).completed_at = target.acked_at


def clean_expired(database, stamp, journal=None):
    """Prune raw activity and expired operational metadata on every maintenance run."""
    cutoff = stamp - ACTIVITY_AGE
    if journal is not None:
        prune_journal(journal, stamp)
    # Use a conservative UTC day boundary for F1 rows in all supported timezones.
    # No grant older than this can be used offline or restored to today's quota.
    old_day = (datetime.fromtimestamp(cutoff, timezone.utc).date() - timedelta(days=1)).isoformat()
    with transaction(database) as db:
        db.execute(delete(events).where(events.c.ts <= cutoff))
        old_leases = select(QuotaLease.id).where(QuotaLease.day < old_day)
        db.execute(delete(LeaseReceipt).where(LeaseReceipt.lease_id.in_(old_leases)))
        db.execute(delete(LeaseAllocation).where(LeaseAllocation.lease_id.in_(old_leases)))
        for model in (QuotaLease, QuotaLedger, QuotaAccount, QuotaWarning):
            db.execute(delete(model).where(model.day < old_day))
        db.execute(delete(AgentCommand).where(AgentCommand.created_at <= cutoff))
        db.execute(delete(ParentPause).where(ParentPause.ends_at <= cutoff))
        db.execute(delete(ParentTask).where(ParentTask.deadline <= cutoff))
        db.execute(delete(Enrollment).where(Enrollment.used_at.is_(None), Enrollment.expires_at <= stamp))
        db.execute(delete(DeviceCredential).where(DeviceCredential.refresh_expires <= stamp))
        db.execute(delete(RateBucket).where(RateBucket.expires_at <= stamp))
        db.execute(delete(Totp).where(Totp.enabled.is_(False), Totp.pending_until <= stamp))
        expired_sessions = select(AuthSession.token_hash).where(
            (AuthSession.expires_at <= stamp) | (AuthSession.revoked_at.is_not(None)))
        db.execute(delete(Reauth).where((Reauth.expires_at <= stamp) | Reauth.session_hash.in_(expired_sessions)))
        db.execute(delete(AuthSession).where(AuthSession.token_hash.in_(expired_sessions)))
        db.execute(delete(Receipt).where(Receipt.expires_at <= stamp))
        db.execute(delete(AgentChildRequest).where(AgentChildRequest.created_at <= cutoff))
        db.execute(delete(Audit).where(Audit.timestamp <= cutoff))
        db.execute(delete(Outbox).where(Outbox.created_at <= cutoff))
    with database.connect() as connection:
        connection.execute(text("PRAGMA wal_checkpoint(PASSIVE)"))


def main():
    """Operator command after restoring a database backup; the server also replays on start."""
    from .config import Settings
    from .db import make_engine

    config = Settings.from_env()
    database = make_engine(config.database_url)
    try:
        print(f"Reapplied erasures: {reapply_deletions(database, config.journal_path)}")
    finally:
        database.dispose()


if __name__ == "__main__":
    main()
