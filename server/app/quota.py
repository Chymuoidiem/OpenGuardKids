"""Atomic child/day/pool accounting and authenticated F1 APIs."""
from datetime import date, datetime, time, timedelta
import hmac
from typing import Annotated, Literal
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request
from pydantic import Field
from sqlalchemy import func, select

from .agent_control import child_context, conflict, authenticate
from .db import transaction
from .devices import current_key, key_bytes
from .http import active_device, audit, browser, engine, missing, now, owned_child, owned_device, rate, settings, ApiError
from .live import publish_live
from .models import Device, Outbox, Receipt
from .policy import canonical, current_revision, study_setting
from .quota_models import (QuotaAccount, QuotaLedger, QuotaLease, LeaseAllocation, LeaseReceipt,
                           ParentPause, ParentTask, QuotaWarning)
from .schemas import Closed, ShortText
from .security import digest, encode, new_id, encrypt, decrypt

router = APIRouter(tags=["quota"])
Positive = Annotated[int, Field(strict=True, ge=1, le=86400)]
STUDY_POOL = "study"


class LeaseDraft(Closed):
    operation_id: UUID
    day: date
    version: Annotated[int, Field(strict=True, ge=1)]
    group_id: ShortText | None = None
    requested_sec: Annotated[int, Field(strict=True, ge=1, le=10)] = 10


class OfflineDraft(Closed):
    operation_id: UUID
    device_id: UUID
    day: date
    group_id: ShortText | None = None
    requested_sec: Positive


class Usage(Closed):
    sequence: Annotated[int, Field(strict=True, ge=1, le=2**53-1)]
    cumulative: Annotated[int, Field(strict=True, ge=0, le=86400)]
    group_cumulative: Annotated[int, Field(strict=True, ge=0, le=86400)] | None = None
    sealed: bool = False


class TaskDraft(Closed):
    operation_id: UUID
    title: Annotated[str, Field(min_length=1, max_length=80)]
    description: Annotated[str, Field(max_length=400)] = ""
    reward_sec: Positive
    deadline: Annotated[int, Field(strict=True, ge=1)]


class Operation(Closed):
    operation_id: UUID


class TaskDecision(Closed):
    approve: bool


class Warning(Closed):
    day: date
    version: Annotated[int, Field(strict=True, ge=1)]
    threshold: Literal[600, 300, 60]


class SecuritySignal(Closed):
    operation_id: UUID
    code: Literal["clock_tamper", "elapsed_gap"]
    ts: Annotated[int, Field(strict=True, ge=0)]


@router.post("/agent/security")
def security_signal(body: SecuritySignal, request: Request):
    rate(request, "agent-security", authenticate(request), 20, 60)
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        key = digest(f"security/{device.id}/{body.operation_id}".encode())
        hashed = digest(canonical(body.model_dump(mode="json")))
        old = db.get(Receipt, key)
        if old and old.request_hash != hashed:
            raise conflict()
        if old is None:
            audit(db, request, device.id, "agent."+body.code, device.id, child_id=device.child_id, new={"ts": body.ts})
            db.add(Receipt(scope=key, request_hash=hashed, result_ref=device.id, expires_at=now(request)+90*86400))
        return {"accepted": True}


def local_day(stamp, policy):
    return datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"])).date()


def day_bounds(day, policy):
    zone = ZoneInfo(policy["timezone"])
    return tuple(int(datetime.combine(day + timedelta(days=n), time.min, zone).timestamp()) for n in (0, 1))


def lease_pools(policy, group):
    if group == "education" and study_setting(policy) is not None:
        return [STUDY_POOL]
    return ["common", f"group:{group}"] if group else ["common"]


def limit(policy, day, pool):
    if pool == "common":
        amount = policy["quota"]["weekend_sec" if day.weekday() >= 5 else "weekday_sec"]
        warnings = policy["warnings"]
        return (amount + warnings["grace_duration_sec"] if amount is not None and
                warnings["grace_mode"] == "after_quota" else amount)
    if pool == STUDY_POOL:
        pool = "group:education"
    groups = {"group:" + row["group_id"]: row["daily_limit_sec"] for row in policy["group_budgets"]}
    if pool not in groups:
        raise ApiError(422, "group", "Nhóm ứng dụng chưa có trong chính sách.")
    return groups[pool]


def entry(db, account, operation, kind, stamp, *, entitled=0, reserved=0, consumed=0):
    db.add(QuotaLedger(id=new_id(), child_id=account.child_id, day=account.day, pool=account.pool,
                       operation=operation, kind=kind, entitled=entitled, reserved=reserved,
                       consumed=consumed, created_at=stamp))


def account(db, child_id, day, pool, revision, stamp):
    key = (child_id, day.isoformat(), pool)
    row = db.get(QuotaAccount, key)
    amount = limit(revision.payload, day, pool)
    if row is None:
        row = QuotaAccount(child_id=child_id, day=key[1], pool=pool, base_sec=amount,
                           reward_sec=0, consumed_sec=0, reserved_sec=0, version=revision.version)
        db.add(row)
        entry(db, row, f"base/{child_id}/{day}/{revision.version}", "base", stamp, entitled=amount)
        if pool == "common":
            from .agent_models import AgentCommand
            start, end = day_bounds(day, revision.payload)
            for command in db.scalars(select(AgentCommand).where(AgentCommand.child_id == child_id,
                    AgentCommand.kind == "add_15_minutes", AgentCommand.status == "applied",
                    AgentCommand.created_at >= start, AgentCommand.created_at < end)):
                row.reward_sec += 900
                entry(db, row, "command/" + command.id, "reward", stamp, entitled=900)
    elif row.version < revision.version and day >= local_day(stamp, revision.payload):
        entry(db, row, f"base/{child_id}/{day}/{revision.version}", "base", stamp, entitled=amount)
        row.base_sec, row.version = amount, revision.version
    db.flush()
    return row


def available(row):
    return None if row.base_sec is None else max(0, row.base_sec + row.reward_sec - row.consumed_sec - row.reserved_sec)


def reward(db, child_id, seconds, operation, stamp):
    revision = current_revision(db, child_id)
    day = local_day(stamp, revision.payload)
    row = account(db, child_id, day, "common", revision, stamp)
    if not db.scalar(select(QuotaLedger.id).where(QuotaLedger.operation == operation, QuotaLedger.pool == "common")):
        row.reward_sec += seconds
        entry(db, row, operation, "reward", stamp, entitled=seconds)
    return day.isoformat()


def notify(db, child_id, stamp):
    for target in db.scalars(select(Device.id).where(Device.child_id == child_id, Device.status == "active")):
        db.add(Outbox(id=new_id(), topic="agent.command", target=target, payload={}, created_at=stamp))


def grant_mac(key, payload):
    return encode(hmac.digest(key, b"OGK:quota:v1\0" + canonical(payload), "sha256"))


def reserve(db, device, draft, mode, stamp, sign):
    operation = str(draft.operation_id)
    request_hash = digest(canonical({"mode": mode, **draft.model_dump(mode="json")}))
    old = db.get(QuotaLease, operation)
    if old:
        if old.device_id != device.id or old.epoch != device.credential_epoch or old.request_hash != request_hash:
            raise conflict()
        return old.envelope
    revision = current_revision(db, device.child_id)
    today = local_day(stamp, revision.payload)
    if (mode == "online" and (draft.day != today or draft.version != revision.version)
            or mode == "offline" and not today <= draft.day <= today + timedelta(days=2)):
        raise ApiError(409, "quota_day_version", "Cần đồng bộ ngày và chính sách hiện tại.")
    pools = lease_pools(revision.payload, draft.group_id)
    if mode == "online":
        unsettled = db.scalar(select(func.count()).select_from(QuotaLease)
            .join(LeaseAllocation, LeaseAllocation.lease_id == QuotaLease.id).where(
                QuotaLease.device_id == device.id, QuotaLease.mode == "online", QuotaLease.state == "open",
                LeaseAllocation.pool == pools[0]))
        if unsettled >= 2:
            raise ApiError(409, "reconcile_first", "Đối soát các lease trước khi nhận thêm.")
    rows = [account(db, device.child_id, draft.day, pool, revision, stamp) for pool in pools]
    seconds = min([draft.requested_sec] + [available(row) for row in rows if available(row) is not None])
    if seconds <= 0:
        exhausted = [row.pool for row in rows if available(row) == 0]
        raise ApiError(409, "quota_exhausted", ",".join(exhausted))
    start, end = day_bounds(draft.day, revision.payload)
    expires = min(end, stamp + (30 if mode == "online" else 259200))
    key_id, key = sign()
    device_consumed = db.scalar(select(func.sum(LeaseAllocation.consumed)).join(
        QuotaLease, QuotaLease.id == LeaseAllocation.lease_id).where(
            QuotaLease.device_id == device.id, QuotaLease.day == draft.day.isoformat(),
            LeaseAllocation.pool == "common")) or 0
    payload = dict(id=operation, device_id=device.id, child_id=device.child_id,
                   credential_epoch=device.credential_epoch, version=revision.version,
                   day=draft.day.isoformat(), mode=mode, pools=pools, seconds=seconds,
                   valid_from=max(start, stamp), expires_at=expires, key_id=key_id,
                   device_consumed=device_consumed,
                   remaining={row.pool: None if row.base_sec is None else
                              max(0, row.base_sec + row.reward_sec - row.consumed_sec) for row in rows})
    envelope = {"payload": payload, "mac": grant_mac(key, payload)}
    lease = QuotaLease(id=operation, device_id=device.id, child_id=device.child_id, day=draft.day.isoformat(),
                       mode=mode, epoch=device.credential_epoch, version=revision.version, expires_at=expires,
                       state="open", request_hash=request_hash, envelope=envelope)
    db.add(lease)
    db.flush()
    for row in rows:
        row.reserved_sec += seconds
        entry(db, row, "grant/" + operation, "reserve", stamp, reserved=seconds)
        db.add(LeaseAllocation(lease_id=operation, pool=row.pool, granted=seconds, consumed=0))
    return envelope


def settle(db, device, lease_id, body, stamp):
    lease = db.get(QuotaLease, str(lease_id))
    if lease is None or lease.device_id != device.id or lease.epoch != device.credential_epoch:
        raise missing()
    hashed = digest(canonical(body.model_dump(mode="json")))
    receipt = db.get(LeaseReceipt, (lease.id, body.sequence))
    if receipt:
        if receipt.digest != hashed:
            raise conflict()
        return {"accepted": True, "closed": lease.state == "closed"}
    last = db.scalar(select(func.max(LeaseReceipt.sequence)).where(LeaseReceipt.lease_id == lease.id)) or 0
    allocations = list(db.scalars(select(LeaseAllocation).where(LeaseAllocation.lease_id == lease.id)))
    def total(item):
        return body.cumulative if item.pool in {"common", STUDY_POOL} or body.group_cumulative is None else body.group_cumulative
    if (lease.state == "closed" or body.sequence <= last or
            any(not item.consumed <= total(item) <= item.granted for item in allocations)):
        raise ApiError(409, "usage_conflict", "Số liệu đã chốt hoặc không tăng đơn điệu.")
    for item in allocations:
        row = db.get(QuotaAccount, (lease.child_id, lease.day, item.pool))
        delta = total(item) - item.consumed
        released = item.granted - total(item) if body.sealed else 0
        row.consumed_sec += delta
        row.reserved_sec -= delta + released
        item.consumed = total(item)
        entry(db, row, f"usage/{lease.id}/{body.sequence}", "close" if body.sealed else "consume", stamp,
              reserved=-delta-released, consumed=delta)
    if body.sealed:
        lease.state = "closed"
    db.add(LeaseReceipt(lease_id=lease.id, sequence=body.sequence, digest=hashed))
    return {"accepted": True, "closed": body.sealed}


def signer(db, request, device):
    key = current_key(db, device, now(request))
    return lambda: (key.key_id, key_bytes(request, key))


def serialize_pool(base, reward, consumed, reserved):
    return {
        "base": base,
        "reward": reward,
        "consumed": consumed,
        "reserved": reserved,
        "available": None if base is None else max(0, base + reward - consumed - reserved),
    }


def read_pools(db, child_id, policy, day, *, historical=False):
    """Read a quota snapshot without creating accounts or adding ledger entries."""
    pools = ["common", *(lease_pools(policy, group["group_id"])[-1] for group in policy["group_budgets"])]
    accounts = {row.pool: row for row in db.scalars(select(QuotaAccount).where(
        QuotaAccount.child_id == child_id, QuotaAccount.day == day.isoformat(),
        QuotaAccount.pool.in_(set(pools) | {STUDY_POOL})))}
    balances = {}
    for pool in dict.fromkeys(pools):
        row = accounts.get(pool)
        base = row.base_sec if historical and row else limit(policy, day, pool)
        reward, consumed, reserved = (row.reward_sec, row.consumed_sec, row.reserved_sec) if row else (0, 0, 0)
        balances[pool] = serialize_pool(base, reward, consumed, reserved)
    study = accounts.get(STUDY_POOL)
    return balances, study.consumed_sec if study else 0


def open_reservations(db, child_id, day_iso, stamp):
    return [
        {
            "id": lease.id,
            "device_id": lease.device_id,
            "mode": lease.mode,
            "expired_unsettled": lease.expires_at <= stamp,
        }
        for lease in db.scalars(
            select(QuotaLease).where(
                QuotaLease.child_id == child_id,
                QuotaLease.day == day_iso,
                QuotaLease.state == "open",
            )
        )
    ]


@router.post("/quota/leases")
def online_lease(body: LeaseDraft, request: Request):
    rate(request, "quota-lease", authenticate(request), 30, 60)
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        child_id = device.child_id
        result = reserve(db, device, body, "online", now(request), signer(db, request, device))
    publish_live(request, child_id)
    return result


@router.post("/quota/offline-grants")
def offline_grant(body: OfflineDraft, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        device = owned_device(db, actor, body.device_id)
        if device.status != "active":
            raise missing()
        child_id = device.child_id
        result = reserve(db, device, body, "offline", now(request), signer(db, request, device))
        audit(db, request, actor.user.id, "quota.offline_reserved", str(body.operation_id), child_id=child_id)
        notify(db, child_id, now(request))
    publish_live(request, child_id)
    return result


@router.get("/quota/leases")
def outstanding(request: Request):
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        return {"items": [{"envelope": row.envelope, "consumed": db.scalar(select(func.max(LeaseAllocation.consumed)).where(
            LeaseAllocation.lease_id == row.id)), "sequence": db.scalar(select(func.max(LeaseReceipt.sequence)).where(
            LeaseReceipt.lease_id == row.id)) or 0} for row in db.scalars(select(QuotaLease).where(
                QuotaLease.device_id == device.id, QuotaLease.epoch == device.credential_epoch,
                QuotaLease.state == "open"))]}


@router.post("/quota/leases/{lease_id}/usage")
def usage(lease_id: UUID, body: Usage, request: Request):
    rate(request, "quota-usage", authenticate(request), 90, 60)
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        child_id = device.child_id
        result = settle(db, device, lease_id, body, now(request))
    publish_live(request, child_id)
    return result


@router.post("/quota/leases/{lease_id}/close")
def close(lease_id: UUID, body: Usage, request: Request):
    if not body.sealed:
        raise ApiError(422, "seal_required", "Phải niêm phong lease trước khi hoàn phần chưa dùng.")
    return usage(lease_id, body, request)


@router.get("/quota/{child_id}")
def balances(child_id: UUID, request: Request, day: date | None = None):
    with transaction(engine(request)) as db:
        if request.headers.get("authorization"):
            child = child_context(db, request, child_id)
            child_view = False
        else:
            actor = browser(db, request, roles={"parent", "child-view"})
            child = owned_child(db, actor, child_id)
            child_view = not actor.is_parent
        revision = current_revision(db, child.id)
        stamp = now(request)
        today = local_day(stamp, revision.payload)
        chosen = day or today
        if not today - timedelta(days=7) <= chosen <= today + timedelta(days=2):
            raise ApiError(422, "quota_day", "Ngày nằm ngoài phạm vi ngân sách.")
        if child_view:
            pools, _ = read_pools(db, child.id, revision.payload, chosen, historical=chosen < today)
            return {"day": chosen.isoformat(), "pause_until": pause_until(db, child.id, stamp), "pools": pools}
        pools = ["common"] + [lease_pools(revision.payload, row["group_id"])[-1]
                              for row in revision.payload["group_budgets"]]
        rows = [account(db, child.id, chosen, pool, revision, stamp) for pool in pools]
        return {"day": chosen.isoformat(), "pause_until": pause_until(db, child.id, stamp),
                "pools": {row.pool: serialize_pool(row.base_sec, row.reward_sec, row.consumed_sec, row.reserved_sec) for row in rows},
                "reservations": open_reservations(db, child.id, chosen.isoformat(), stamp)}


def pause_until(db, child_id, stamp):
    return db.scalar(select(func.max(ParentPause.ends_at)).where(ParentPause.child_id == child_id,
        ParentPause.cancelled_at.is_(None), ParentPause.starts_at <= stamp, ParentPause.ends_at > stamp)) or 0


@router.post("/children/{child_id}/pause")
def pause(child_id: UUID, body: Operation, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        child = owned_child(db, actor, child_id)
        row = db.get(ParentPause, str(body.operation_id))
        if row and row.child_id != child.id:
            raise conflict()
        if row is None:
            stamp = now(request)
            row = ParentPause(id=str(body.operation_id), child_id=child.id, starts_at=stamp, ends_at=stamp+7200)
            db.add(row)
            audit(db, request, actor.user.id, "quota.pause", row.id, child_id=child.id)
            notify(db, child.id, stamp)
        result = {"id": row.id, "ends_at": row.ends_at, "cancelled": row.cancelled_at is not None}
    publish_live(request, child_id)
    return result


@router.delete("/children/{child_id}/pause")
def cancel_pause(child_id: UUID, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        child = owned_child(db, actor, child_id)
        for row in db.scalars(select(ParentPause).where(ParentPause.child_id == child.id, ParentPause.cancelled_at.is_(None))):
            row.cancelled_at = now(request)
        audit(db, request, actor.user.id, "quota.pause_cancelled", child.id, child_id=child.id)
        notify(db, child.id, now(request))
    publish_live(request, child_id)
    return {"ends_at": 0}


def task_view(row, stamp, key):
    return {"id": row.id, "title": row.title,
            "description": decrypt(key, "task/"+row.id, row.description_cipher).decode(), "reward_sec": row.reward_sec,
            "deadline": row.deadline, "state": "expired" if row.deadline <= stamp and row.state in ("open", "submitted") else row.state,
            "approved_day": row.approved_day}


@router.post("/children/{child_id}/tasks")
def create_task(child_id: UUID, body: TaskDraft, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        child = owned_child(db, actor, child_id)
        hashed = digest(canonical(body.model_dump(mode="json")))
        row = db.get(ParentTask, str(body.operation_id))
        if row and (row.child_id != child.id or row.request_hash != hashed):
            raise conflict()
        if row is None:
            if body.deadline <= now(request):
                raise ApiError(422, "deadline", "Hạn nhiệm vụ phải ở tương lai.")
            row = ParentTask(id=str(body.operation_id), child_id=child.id, state="open", request_hash=hashed,
                             description_cipher=encrypt(settings(request).master_key, "task/"+str(body.operation_id), body.description.encode()),
                             **body.model_dump(exclude={"operation_id", "description"}))
            db.add(row)
            audit(db, request, actor.user.id, "quota.task_created", row.id, child_id=child.id)
        result = task_view(row, now(request), settings(request).master_key)
    publish_live(request, child_id)
    return result


@router.get("/children/{child_id}/tasks")
def tasks(child_id: UUID, request: Request):
    with transaction(engine(request)) as db:
        child = child_context(db, request, child_id)
        stamp = now(request)
        pending = ParentTask.state.in_(("open", "submitted")) & (ParentTask.deadline > stamp)
        rows = db.scalars(select(ParentTask).where(ParentTask.child_id == child.id).order_by(
            pending.desc(), ParentTask.deadline.desc(), ParentTask.id.desc()).limit(100))
        return {"items": [task_view(row, stamp, settings(request).master_key) for row in rows]}


@router.post("/tasks/{task_id}/submit")
def submit_task(task_id: UUID, request: Request):
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        row = db.get(ParentTask, str(task_id))
        if row is None or row.child_id != device.child_id:
            raise missing()
        if row.deadline <= now(request) or row.state not in ("open", "submitted"):
            raise conflict()
        row.state = "submitted"
        child_id = row.child_id
        result = task_view(row, now(request), settings(request).master_key)
    publish_live(request, child_id)
    return result


@router.post("/tasks/{task_id}/decision")
def decide_task(task_id: UUID, body: TaskDecision, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        row = db.get(ParentTask, str(task_id))
        if row is None:
            raise missing()
        owned_child(db, actor, row.child_id)
        state = "approved" if body.approve else "rejected"
        if row.state == state:
            return task_view(row, now(request), settings(request).master_key)
        if row.state != "submitted" or row.deadline <= now(request):
            raise conflict()
        row.state = state
        if body.approve:
            row.approved_day = reward(db, row.child_id, row.reward_sec, "task/" + row.id, now(request))
        audit(db, request, actor.user.id, "quota.task_" + state, row.id, child_id=row.child_id)
        notify(db, row.child_id, now(request))
        child_id = row.child_id
        result = task_view(row, now(request), settings(request).master_key)
    publish_live(request, child_id)
    return result


@router.post("/quota/warnings/claim")
def claim_warning(body: Warning, request: Request):
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        revision = current_revision(db, device.child_id)
        if body.day != local_day(now(request), revision.payload) or body.version != revision.version:
            raise conflict()
        key = (device.child_id, body.day.isoformat(), body.version, body.threshold)
        row = db.get(QuotaWarning, key)
        if row is None:
            row = QuotaWarning(child_id=key[0], day=key[1], version=key[2], threshold=key[3], device_id=device.id)
            db.add(row)
        return {"claimed": row.device_id == device.id}
