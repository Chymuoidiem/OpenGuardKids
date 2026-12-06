"""Shared read model for reports, child transparency and weekly exports."""
import asyncio
from datetime import date
import json
from uuid import UUID

import _ogk_rust
from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from agent.filter_policy import load_catalog

from .http import ApiError

router = APIRouter(tags=["reports"])
CATALOG = load_catalog()


def rank(counter, field):
    return _ogk_rust.rep_rank(counter, field)


def applied_policy(db, child_id, start):
    return _ogk_rust.rep_applied_policy(db, child_id, start)


def next_slot_change(policy, category, stamp, reset_at, local, is_open, *, study=False):
    return _ogk_rust.rep_next_slot_change(policy, category, stamp, reset_at, local, is_open, study=study)


def allowed_categories_today(db, child_id, policy, today, stamp, reset_at, paused):
    return _ogk_rust.rep_allowed_categories_today(db, child_id, policy, today, stamp, reset_at, paused)


def day_quota_summary(day_iso, base, reward, used, reserved, study_used, blocked_apps, blocked_domains):
    return _ogk_rust.rep_day_quota_summary(day_iso, base, reward, used, reserved, study_used, blocked_apps, blocked_domains)


def device_presences(db, child_id, stamp):
    return _ogk_rust.rep_device_presences(db, child_id, stamp)


def report(db, child, stamp, week=None, *, include_devices=False):
    return _ogk_rust.rep_report(db, child, stamp, week=week, include_devices=include_devices)


def live_report(db, child, stamp, *, include_devices=False):
    """Build a lightweight read-only snapshot of today's quota, categories, and device presence."""
    return _ogk_rust.rep_live_report(db, child, stamp, include_devices=include_devices)


def _read_live_snapshot(request: Request, child_id: UUID):
    return _ogk_rust.rep_read_live_snapshot(request, child_id)


@router.get("/reports/{child_id}/live")
def read_live_report(child_id: UUID, request: Request):
    return _ogk_rust.rep_read_live_snapshot(request, child_id)


@router.get("/reports/{child_id}/stream")
async def stream_report(child_id: UUID, request: Request):
    return await _ogk_rust.rep_stream_report(child_id, request)


@router.get("/reports/{child_id}")
def read_report(child_id: UUID, request: Request, week: date | None = None):
    return _ogk_rust.rep_read_report(child_id, request, week=week)


def csv_cell(value):
    return _ogk_rust.rep_csv_cell(value)


@router.get("/reports/{child_id}/weekly.csv")
def weekly_csv(child_id: UUID, request: Request, week: date):
    return _ogk_rust.rep_weekly_csv(child_id, request, week)
