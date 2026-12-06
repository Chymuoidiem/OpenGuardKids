"""Atomic child/day/pool accounting and authenticated F1 APIs."""
from datetime import date
from typing import Annotated, Literal
from uuid import UUID

import _ogk_rust
from fastapi import APIRouter, Request
from pydantic import Field

from .schemas import Closed, ShortText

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
    return _ogk_rust.quota_security_signal(body, request)


def local_day(stamp, policy):
    return _ogk_rust.local_day(stamp, policy)


def day_bounds(day, policy):
    return _ogk_rust.day_bounds(day, policy["timezone"])


def lease_pools(policy, group):
    return _ogk_rust.quota_lease_pools(policy, group)


def limit(policy, day, pool):
    return _ogk_rust.quota_limit(policy, day, pool)


def entry(db, account, operation, kind, stamp, *, entitled=0, reserved=0, consumed=0):
    return _ogk_rust.quota_entry(
        db, account, operation, kind, stamp,
        entitled=entitled, reserved=reserved, consumed=consumed,
    )


def account(db, child_id, day, pool, revision, stamp):
    return _ogk_rust.quota_account(db, child_id, day, pool, revision, stamp)


def available(row):
    return _ogk_rust.quota_available(row)


def reward(db, child_id, seconds, operation, stamp):
    return _ogk_rust.quota_reward(db, child_id, seconds, operation, stamp)


def notify(db, child_id, stamp):
    return _ogk_rust.quota_notify(db, child_id, stamp)


def grant_mac(key, payload):
    return _ogk_rust.quota_grant_mac(key, payload)


def reserve(db, device, draft, mode, stamp, sign):
    return _ogk_rust.quota_reserve(db, device, draft, mode, stamp, sign)


def settle(db, device, lease_id, body, stamp):
    return _ogk_rust.quota_settle(db, device, lease_id, body, stamp)


def signer(db, request, device):
    return _ogk_rust.quota_signer(db, request, device)


def serialize_pool(base, reward, consumed, reserved):
    return _ogk_rust.quota_serialize_pool(base, reward, consumed, reserved)


def open_reservations(db, child_id, day_iso, stamp):
    return _ogk_rust.quota_open_reservations(db, child_id, day_iso, stamp)


@router.post("/quota/leases")
def online_lease(body: LeaseDraft, request: Request):
    return _ogk_rust.quota_online_lease(body, request)


@router.post("/quota/offline-grants")
def offline_grant(body: OfflineDraft, request: Request):
    return _ogk_rust.quota_offline_grant(body, request)


@router.get("/quota/leases")
def outstanding(request: Request):
    return _ogk_rust.quota_outstanding(request)


@router.post("/quota/leases/{lease_id}/usage")
def usage(lease_id: UUID, body: Usage, request: Request):
    return _ogk_rust.quota_usage(lease_id, body, request)


@router.post("/quota/leases/{lease_id}/close")
def close(lease_id: UUID, body: Usage, request: Request):
    return _ogk_rust.quota_close(lease_id, body, request)


@router.get("/quota/{child_id}")
def balances(child_id: UUID, request: Request, day: date | None = None):
    return _ogk_rust.quota_balances(child_id, request, day=day)


def pause_until(db, child_id, stamp):
    return _ogk_rust.quota_pause_until(db, child_id, stamp)


@router.post("/children/{child_id}/pause")
def pause(child_id: UUID, body: Operation, request: Request):
    return _ogk_rust.quota_pause(child_id, body, request)


@router.delete("/children/{child_id}/pause")
def cancel_pause(child_id: UUID, request: Request):
    return _ogk_rust.quota_cancel_pause(child_id, request)


def task_view(row, stamp, key):
    return _ogk_rust.quota_task_view(row, stamp, key)


@router.post("/children/{child_id}/tasks")
def create_task(child_id: UUID, body: TaskDraft, request: Request):
    return _ogk_rust.quota_create_task(child_id, body, request)


@router.get("/children/{child_id}/tasks")
def tasks(child_id: UUID, request: Request):
    return _ogk_rust.quota_list_tasks(child_id, request)


@router.post("/tasks/{task_id}/submit")
def submit_task(task_id: UUID, request: Request):
    return _ogk_rust.quota_submit_task(task_id, request)


@router.post("/tasks/{task_id}/decision")
def decide_task(task_id: UUID, body: TaskDecision, request: Request):
    return _ogk_rust.quota_decide_task(task_id, body, request)


@router.post("/quota/warnings/claim")
def claim_warning(body: Warning, request: Request):
    return _ogk_rust.quota_claim_warning(body, request)
