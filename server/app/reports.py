"""Shared read model for reports, child transparency and weekly exports."""
import asyncio
import csv
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from io import StringIO
import json
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import case, func, select, text
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from agent.filter_policy import (CATEGORY_NAMES, catalog_category, category_action, category_budget_group,
                                 category_slot_open, decide_category, load_catalog, match_domain_rule, study_slot_open, suffixes)

from .agent_models import AgentChildRequest, AgentCommand, AgentPresence
from .http import ApiError, browser, engine, now, owned_child
from .privacy import ACTIVITY_AGE
from .models import Device, PolicyVersion, events
from .policy import current_revision, study_setting
from .quota import STUDY_POOL, day_bounds, limit, local_day, open_reservations, pause_until, read_pools
from .quota_models import LeaseAllocation, ParentTask, QuotaAccount, QuotaLease

router = APIRouter(tags=["reports"])
CATALOG = load_catalog()


def rank(counter, field):
    return [{"name": name, field: value} for name, value in
            sorted(counter.items(), key=lambda row: (-row[1], row[0]))[:10]]


def applied_policy(db, child_id, start):
    return db.scalar(select(PolicyVersion).where(
        PolicyVersion.child_id == child_id, PolicyVersion.effective_at < start
    ).order_by(PolicyVersion.version.desc()).limit(1))


def next_slot_change(policy, category, stamp, reset_at, local, is_open, *, study=False):
    timed = category_action(policy, category) == "timed"
    slot_seconds = 1800
    next_slot = stamp + slot_seconds - (local.minute % 30 * 60 + local.second)
    for point in range(next_slot, reset_at, slot_seconds):
        clock = datetime.fromtimestamp(point, local.tzinfo)
        slot = clock.hour * 2 + clock.minute // 30
        weekday = clock.weekday()
        open_web = not timed or category_slot_open(policy, category, weekday, slot)
        if (open_web and (not study or study_slot_open(policy, weekday, slot))) != is_open:
            return point
    return reset_at if is_open else None


def group_balances(db, child_id, policy, today):
    groups = {f"group:{row['group_id']}": row["daily_limit_sec"] for row in policy["group_budgets"]}
    separate_study = study_setting(policy) is not None
    accounts = {row.pool: row for row in db.scalars(select(QuotaAccount).where(
        QuotaAccount.child_id == child_id, QuotaAccount.day == today["day"],
        QuotaAccount.pool.in_([*groups, STUDY_POOL])))}

    balances = {}
    for pool, base in groups.items():
        group = pool.removeprefix("group:")
        row = accounts.get(STUDY_POOL if group == "education" and separate_study else pool)
        balances[group] = max(0, base + row.reward_sec - row.consumed_sec) if row and base is not None else base
    return balances


def allowed_categories_today(db, child_id, policy, today, stamp, reset_at, paused):
    balances = group_balances(db, child_id, policy, today)
    separate_study = study_setting(policy) is not None

    def remaining_budget(group):
        if group == "education" and separate_study:
            return balances.get(group), "study"
        limits = [(today["remaining_sec"], "common")]
        if group:
            limits.append((balances.get(group), "group"))
        return min((item for item in limits if item[0] is not None), key=lambda item: item[0], default=(None, None))

    rows = []
    local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
    for category in CATEGORY_NAMES:
        study = separate_study and category == "education"
        action = category_action(policy, category)
        budget, budget_basis = remaining_budget(category_budget_group(category))
        decision = decide_category(policy, category, stamp, lambda _: budget != 0)
        slot = local.hour * 2 + local.minute // 30
        study_open = not study or (budget != 0 and study_slot_open(policy, local.weekday(), slot))
        allowed = paused or (decision.action == "allow" and study_open)
        row = {"category": category, "allowed": allowed, "state": "allowed" if allowed else "blocked",
               "remaining_sec": None if allowed else 0, "remaining_basis": None,
               "reset_at": None, "opens_at": None, "closes_at": None, "uses_study": study,
               "reason": "Đang tạm dừng giới hạn." if paused else decision.reason}
        if paused:
            row["state"] = "paused"
        elif action == "timed" or (study and action == "allow"):
            row["reset_at"] = reset_at
            if allowed:
                closes_at = next_slot_change(policy, category, stamp, reset_at, local, True, study=study)
                row["closes_at"] = closes_at
                schedule_remaining = closes_at - stamp
                if budget is None or schedule_remaining <= budget:
                    row["remaining_sec"] = schedule_remaining
                    row["remaining_basis"] = "schedule"
                else:
                    row["remaining_sec"] = budget
                    row["remaining_basis"] = budget_basis
            elif budget == 0:
                row["state"] = "exhausted"
            else:
                row["state"] = "outside_schedule"
                row["opens_at"] = next_slot_change(policy, category, stamp, reset_at, local, False, study=study)
                if study:
                    row["reason"] = "Ngoài khung giờ học tập hoặc khung giờ website."
        rows.append(row)
    return rows


def day_quota_summary(day_iso, base, reward, used, reserved, study_used, blocked_apps, blocked_domains):
    return {
        "day": day_iso,
        "used_sec": used + study_used,
        "common_used_sec": used,
        "study_used_sec": study_used,
        "quota_sec": base,
        "reward_sec": reward,
        "reserved_sec": reserved,
        "remaining_sec": None if base is None else max(0, base + reward - used),
        "available_sec": None if base is None else max(0, base + reward - used - reserved),
        "blocked_apps": blocked_apps,
        "blocked_domains": blocked_domains,
    }


def device_presences(db, child_id, stamp):
    # A locked Windows session can also be caused by quota or schedule. Only a
    # live lock_now command can be cancelled by the parent's lock button.
    active_lock = (
        (AgentCommand.kind == "lock_now")
        & (AgentCommand.expires_at > stamp)
        & AgentCommand.status.in_(("pending", "delivered", "applied"))
    )
    lock_status = (
        select(case((active_lock, AgentCommand.status)))
        .where(AgentCommand.device_id == Device.id, AgentCommand.child_id == child_id,
               AgentCommand.kind.in_(("lock_now", "cancel_lock", "unlock")))
        # Commands have second-resolution timestamps. SQLite rowid breaks ties.
        .order_by(AgentCommand.created_at.desc(), text("agent_commands.rowid DESC"))
        .limit(1).scalar_subquery()
    )
    # An acknowledged unlock lasts 15 minutes from application. Until then,
    # the delivery deadline applies. A failed or timed-out cancellation does
    # not revoke an override that was already applied on the device.
    in_flight = AgentCommand.status.in_(("pending", "delivered")) & (AgentCommand.expires_at > stamp)
    applied = AgentCommand.status == "applied"
    active_unlock = (AgentCommand.kind == "unlock") & (in_flight | (AgentCommand.applied_at + 900 > stamp))
    unlock_status = (
        select(case((active_unlock, AgentCommand.status)))
        .where(AgentCommand.device_id == Device.id, AgentCommand.child_id == child_id,
               AgentCommand.kind.in_(("unlock", "cancel_unlock", "lock_now")), in_flight | applied)
        .order_by(AgentCommand.created_at.desc(), text("agent_commands.rowid DESC"))
        .limit(1).scalar_subquery()
    )
    return [
        {
            "id": device.id,
            "status": device.status,
            "online": bool(device.status == "active" and presence and presence.last_heartbeat > stamp - 125),
            "last_heartbeat": presence.last_heartbeat if presence else None,
            "agent_state": presence.agent_state if presence else None,
            "remote_lock": lock if device.status == "active" else None,
            "remote_unlock": unlock if device.status == "active" else None,
            "queued_events": presence.queued_events if presence else 0,
            "applied_version": device.current_policy_version,
        }
        for device, presence, lock, unlock in db.execute(
            select(Device, AgentPresence, lock_status, unlock_status)
            .outerjoin(AgentPresence, AgentPresence.device_id == Device.id)
            .where(Device.child_id == child_id)
            .order_by(Device.enrolled_at, Device.id)
        )
    ]


def report(db, child, stamp, week=None, *, include_devices=False):
    revision = current_revision(db, child.id)
    today = datetime.fromtimestamp(stamp, ZoneInfo(child.timezone)).date()
    monday = (week or today) - timedelta(days=(week or today).weekday())
    if monday > today or monday + timedelta(days=7) <= today - timedelta(days=90):
        raise ApiError(422, "report_week", "Tuần đã chọn nằm ngoài phạm vi báo cáo.")
    first = min(monday - timedelta(days=21), today)
    last = max(monday + timedelta(days=6), today)
    days = [first + timedelta(days=i) for i in range((last - first).days + 1)]
    zone = {"timezone": child.timezone}
    bounds = {day: day_bounds(day, zone) for day in days}
    cutoff = stamp - ACTIVITY_AGE
    accounts = {(row.day, row.pool): row for row in db.scalars(select(QuotaAccount).where(
        QuotaAccount.child_id == child.id, QuotaAccount.pool.in_(("common", STUDY_POOL)),
        QuotaAccount.day.between(first.isoformat(), last.isoformat())))}
    allowance = dict(((device, day), seconds) for device, day, seconds in db.execute(
        select(QuotaLease.device_id, QuotaLease.day, func.sum(LeaseAllocation.consumed))
        .join(LeaseAllocation, LeaseAllocation.lease_id == QuotaLease.id)
        .where(QuotaLease.child_id == child.id, LeaseAllocation.pool.in_(("common", STUDY_POOL)),
               QuotaLease.day.between(first.isoformat(), last.isoformat()))
        .group_by(QuotaLease.device_id, QuotaLease.day)))
    apps = defaultdict(Counter)
    domains = defaultdict(Counter)
    blocks = defaultdict(Counter)
    ends = {}
    blocked_examples = []
    for event in db.execute(select(events).where(
            events.c.child_id == child.id, events.c.ts > cutoff,
            events.c.ts >= bounds[first][0], events.c.ts <= stamp,
            events.c.type.in_(("app_stop", "domain_query", "blocked_app", "blocked_domain"))
    ).order_by(events.c.ts, events.c.device_id, events.c.subject, events.c.duration_sec.desc())):
        day = local_day(event.ts, zone)
        if event.type == "app_stop":
            key = event.device_id, day.isoformat()
            start = max(event.ts, ends.get(key, 0))
            end = min(event.ts + event.duration_sec, bounds[day][1], stamp + 1)
            seconds = min(max(0, end - start), allowance.get(key, 0))
            if seconds:
                apps[day][event.subject] += seconds
                allowance[key] -= seconds
                ends[key] = end
        elif event.type == "domain_query":
            domains[day][event.subject] += 1
        else:
            blocks[day][event.type] += 1
            if day == today:
                blocked_examples.append((event.type, event.subject, event.ts))
                if len(blocked_examples) > 5:
                    blocked_examples.pop(0)

    daily = {}
    for day in reversed(days):
        _, end = bounds[day]
        row = accounts.get((day.isoformat(), "common")) if end > cutoff else None
        study = accounts.get((day.isoformat(), STUDY_POOL)) if end > cutoff else None
        historical = applied_policy(db, child.id, end) if day < today and row is None and end > cutoff else None
        base = (limit(revision.payload, day, "common") if day >= today else
                row.base_sec if row else limit(historical.payload, day, "common") if historical else None)
        reward, used, reserved = (row.reward_sec, row.consumed_sec, row.reserved_sec) if row else (0, 0, 0)
        study_used = study.consumed_sec if study else 0
        daily[day] = day_quota_summary(
            day.isoformat(), base, reward, used, reserved, study_used,
            blocks[day]["blocked_app"], blocks[day]["blocked_domain"],
        )

    selected = [monday + timedelta(days=i) for i in range(7)]
    weekly_apps, weekly_domains, categories = Counter(), Counter(), Counter()
    for day in selected:
        weekly_apps.update(apps[day])
        weekly_domains.update(domains[day])
    domain_rules = {rule["domain"]: rule for rule in revision.payload["domain_rules"]}
    for domain, count in domains[today].items():
        parents = tuple(suffixes(domain))
        rule = match_domain_rule(domain_rules, parents)
        category = rule["category"] if rule and rule["action"] == "category" else catalog_category(CATALOG, parents)
        categories[category] += count
    weekly = []
    for offset in range(-3, 1):
        week_start = monday + timedelta(weeks=offset)
        weekly.append({"week": week_start.isoformat(), "used_sec": sum(
            daily[week_start + timedelta(days=i)]["used_sec"] for i in range(7))})
    result = {
        "timezone": child.timezone, "week": monday.isoformat(), "today": daily[today],
        "days": [daily[day] for day in selected], "weeks": weekly,
        "top_apps": rank(weekly_apps, "seconds"), "top_domains": rank(weekly_domains, "queries"),
        "today_apps": rank(apps[today], "seconds"),
        "today_categories": [{"name": CATEGORY_NAMES[key], "queries": count}
                             for key, count in sorted(categories.items())],
        "recent_blocks": [{"type": kind, "subject": subject, "ts": ts}
                          for kind, subject, ts in reversed(blocked_examples[-5:])],
        "pause_until": pause_until(db, child.id, stamp), "policy_version": revision.version,
        "day_reset_at": bounds[today][1],
        "separate_study": study_setting(revision.payload) is not None,
    }
    result["allowed_categories_today"] = allowed_categories_today(
        db, child.id, revision.payload, daily[today], stamp, result["day_reset_at"], bool(result["pause_until"]))
    if include_devices:
        result["devices"] = device_presences(db, child.id, stamp)
    return result


def live_report(db, child, stamp, *, include_devices=False):
    """Build a lightweight read-only snapshot of today's quota, categories, and device presence."""
    revision = current_revision(db, child.id)
    today = datetime.fromtimestamp(stamp, ZoneInfo(child.timezone)).date()
    today_iso = today.isoformat()
    start, end = day_bounds(today, {"timezone": child.timezone})
    pools, study_used = read_pools(db, child.id, revision.payload, today)
    common = pools["common"]
    block_counts = dict(db.execute(
        select(events.c.type, func.count())
        .where(
            events.c.child_id == child.id,
            events.c.ts >= start,
            events.c.ts <= stamp,
            events.c.type.in_(("blocked_app", "blocked_domain")),
        )
        .group_by(events.c.type)
    ).all())
    today_summary = day_quota_summary(
        today_iso, common["base"], common["reward"], common["consumed"], common["reserved"],
        study_used, block_counts.get("blocked_app", 0), block_counts.get("blocked_domain", 0),
    )
    pause = pause_until(db, child.id, stamp)
    result = {
        "timezone": child.timezone,
        "day": today_iso,
        "today": today_summary,
        "pause_until": pause,
        "policy_version": revision.version,
        "day_reset_at": end,
        "separate_study": study_setting(revision.payload) is not None,
        "allowed_categories_today": allowed_categories_today(
            db, child.id, revision.payload, today_summary, stamp, end, bool(pause),
        ),
    }
    if include_devices:
        # Include expiry so a submitted task disappears from review at its deadline.
        result["task_counts"] = dict(db.execute(select(ParentTask.state, func.count()).where(
            ParentTask.child_id == child.id, ParentTask.deadline > stamp
        ).group_by(ParentTask.state).order_by(ParentTask.state)).all())
        result["pools"] = pools
        result["reservations"] = open_reservations(db, child.id, today_iso, stamp)
        result["devices"] = device_presences(db, child.id, stamp)
        result["pending_requests"] = db.scalar(
            select(func.count()).select_from(AgentChildRequest).where(
                AgentChildRequest.child_id == child.id,
                AgentChildRequest.status == "pending",
            )
        ) or 0
    return result


def _read_live_snapshot(request: Request, child_id: UUID):
    with Session(engine(request)) as db:
        db.execute(text("BEGIN"))
        actor = browser(db, request, roles={"parent", "child-view"})
        return live_report(db, owned_child(db, actor, child_id), now(request),
                           include_devices=actor.is_parent)


@router.get("/reports/{child_id}/live")
def read_live_report(child_id: UUID, request: Request):
    return _read_live_snapshot(request, child_id)


@router.get("/reports/{child_id}/stream")
async def stream_report(child_id: UUID, request: Request):
    target_id = str(child_id)
    hub = getattr(request.app.state, "live", None)
    shutdown = getattr(request.app.state, "shutdown", None)
    ver_before = hub.version(target_id) if hub is not None else 0
    initial = await run_in_threadpool(_read_live_snapshot, request, child_id)

    async def event_stream():
        loop = asyncio.get_running_loop()
        wakeup = asyncio.Event()
        subscribed = hub.subscribe(target_id, loop, wakeup) if hub is not None else False
        if subscribed and hub.version(target_id) != ver_before:
            wakeup.set()
        last_sent = json.dumps(initial, separators=(",", ":"), sort_keys=True)
        idle_ticks = 0
        try:
            yield f"event: snapshot\ndata: {last_sent}\n\n"
            while not (shutdown and shutdown.is_set()):
                if await request.is_disconnected():
                    break
                if not wakeup.is_set():
                    try:
                        await asyncio.wait_for(wakeup.wait(), timeout=1.0)
                    except TimeoutError:
                        pass
                if (shutdown and shutdown.is_set()) or await request.is_disconnected():
                    break
                wakeup.clear()
                try:
                    snapshot = await run_in_threadpool(_read_live_snapshot, request, child_id)
                except ApiError as exc:
                    event = "unauthorized" if exc.status in (401, 403) else "close"
                    yield f"event: {event}\ndata: {{}}\n\n"
                    break
                encoded = json.dumps(snapshot, separators=(",", ":"), sort_keys=True)
                if encoded != last_sent:
                    last_sent = encoded
                    idle_ticks = 0
                    yield f"event: snapshot\ndata: {encoded}\n\n"
                else:
                    idle_ticks += 1
                    if idle_ticks >= 15:
                        idle_ticks = 0
                        yield ": keepalive\n\n"
        except asyncio.CancelledError:
            return
        finally:
            if subscribed and hub is not None:
                hub.unsubscribe(target_id, loop, wakeup)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"X-Accel-Buffering": "no"},
    )


@router.get("/reports/{child_id}")
def read_report(child_id: UUID, request: Request, week: date | None = None):
    with Session(engine(request)) as db:
        db.execute(text("BEGIN"))
        actor = browser(db, request, roles={"parent", "child-view"})
        return report(db, owned_child(db, actor, child_id), now(request), week,
                      include_devices=actor.is_parent)


def csv_cell(value):
    if isinstance(value, str) and (value.startswith(("\t", "\r", "\n"))
            or value.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠"))):
        return "'" + value
    return value


@router.get("/reports/{child_id}/weekly.csv")
def weekly_csv(child_id: UUID, request: Request, week: date):
    with Session(engine(request)) as db:
        db.execute(text("BEGIN"))
        actor = browser(db, request, roles={"parent"})
        data = report(db, owned_child(db, actor, child_id), now(request), week)
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("section", "timezone", "week", "day", "subject", "used_sec", "quota_sec",
                     "reward_sec", "reserved_sec", "remaining_sec", "available_sec",
                     "dns_queries", "blocked_apps", "blocked_domains"))
    prefix = (data["timezone"], data["week"])
    for row in data["days"]:
        writer.writerow(("day", *prefix, row["day"], "", row["used_sec"],
                         "unlimited" if row["quota_sec"] is None else row["quota_sec"], row["reward_sec"],
                         row["reserved_sec"], row["remaining_sec"], row["available_sec"], "",
                         row["blocked_apps"], row["blocked_domains"]))
    for row in data["top_apps"]:
        writer.writerow(("app", *prefix, "", csv_cell(row["name"]), row["seconds"], *[""] * 8))
    for row in data["top_domains"]:
        writer.writerow(("domain", *prefix, "", csv_cell(row["name"]), *[""] * 6, row["queries"], "", ""))
    return Response(output.getvalue().encode("utf-8-sig"), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="openguard-{data["week"]}.csv"'})
