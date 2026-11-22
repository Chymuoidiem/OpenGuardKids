"""Shared read model for reports, child transparency and weekly exports."""
import csv
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from io import StringIO
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request, Response
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from agent.filter_policy import (CATEGORY_NAMES, catalog_category, decide_category, load_catalog,
                                 match_domain_rule, suffixes)

from .agent_models import AgentPresence
from .http import ApiError, browser, engine, now, owned_child
from .privacy import ACTIVITY_AGE
from .models import Device, PolicyVersion, events
from .policy import current_revision
from .quota import day_bounds, limit, local_day, pause_until
from .quota_models import LeaseAllocation, QuotaAccount, QuotaLease

router = APIRouter(tags=["reports"])
CATALOG = load_catalog()


def rank(counter, field):
    return [{"name": name, field: value} for name, value in
            sorted(counter.items(), key=lambda row: (-row[1], row[0]))[:10]]


def applied_policy(db, child_id, start):
    return db.scalar(select(PolicyVersion).where(
        PolicyVersion.child_id == child_id, PolicyVersion.effective_at < start
    ).order_by(PolicyVersion.version.desc()).limit(1))


def allowed_categories_today(db, child_id, policy, today, stamp, paused):
    groups = {f"group:{row['group_id']}": row["daily_limit_sec"] for row in policy["group_budgets"]}
    accounts = {row.pool: row for row in db.scalars(select(QuotaAccount).where(
        QuotaAccount.child_id == child_id, QuotaAccount.day == today["day"],
        QuotaAccount.pool.in_(groups)))}

    def budget(group):
        if today["remaining_sec"] == 0:
            return False
        if not group:
            return True
        pool = f"group:{group}"
        base = groups.get(pool)
        row = accounts.get(pool)
        return base is None or (base + row.reward_sec - row.consumed_sec if row else base) > 0

    rows = []
    for category in ("education", "entertainment", "games", "social"):
        decision = decide_category(policy, category, stamp, budget)
        rows.append({"category": category, "allowed": paused or decision.action == "allow",
                     "reason": "Đang tạm dừng giới hạn." if paused else decision.reason})
    return rows


def report(db, child, stamp, week=None, *, include_devices=False):
    revision = current_revision(db, child.id)
    today = datetime.fromtimestamp(stamp, ZoneInfo(child.timezone)).date()
    monday = (week or today) - timedelta(days=(week or today).weekday())
    if monday > today or monday + timedelta(days=7) <= today - timedelta(days=90):
        raise ApiError(422, "report_week", "Tuần đã chọn nằm ngoài phạm vi báo cáo.")
    # Keep four calendar weeks ending at the selected week for the weekly chart.
    first = min(monday - timedelta(days=21), today)
    last = max(monday + timedelta(days=6), today)
    days = [first + timedelta(days=i) for i in range((last - first).days + 1)]
    zone = {"timezone": child.timezone}
    bounds = {day: day_bounds(day, zone) for day in days}
    cutoff = stamp - ACTIVITY_AGE
    accounts = {row.day: row for row in db.scalars(select(QuotaAccount).where(
        QuotaAccount.child_id == child.id, QuotaAccount.pool == "common",
        QuotaAccount.day.between(first.isoformat(), last.isoformat())))}
    allowance = dict(((device, day), seconds) for device, day, seconds in db.execute(
        select(QuotaLease.device_id, QuotaLease.day, func.sum(LeaseAllocation.consumed))
        .join(LeaseAllocation, LeaseAllocation.lease_id == QuotaLease.id)
        .where(QuotaLease.child_id == child.id, LeaseAllocation.pool == "common",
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
            # F1 timestamps a segment at its start and splits at midnight.
            # Attribute only non-overlapping foreground seconds covered by settled usage.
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
        row = accounts.get(day.isoformat()) if end > cutoff else None
        historical = applied_policy(db, child.id, end) if day < today and row is None and end > cutoff else None
        base = (limit(revision.payload, day, "common") if day >= today else
                row.base_sec if row else limit(historical.payload, day, "common") if historical else None)
        reward, used, reserved = (row.reward_sec, row.consumed_sec, row.reserved_sec) if row else (0, 0, 0)
        daily[day] = {"day": day.isoformat(), "used_sec": used, "quota_sec": base, "reward_sec": reward,
                      "reserved_sec": reserved, "remaining_sec": None if base is None else max(0, base + reward - used),
                      "available_sec": None if base is None else max(0, base + reward - used - reserved),
                      "blocked_apps": blocks[day]["blocked_app"], "blocked_domains": blocks[day]["blocked_domain"]}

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
    }
    if include_devices:
        result["allowed_categories_today"] = allowed_categories_today(
            db, child.id, revision.payload, daily[today], stamp, bool(result["pause_until"]))
        result["devices"] = [
            {"id": device.id, "status": device.status,
             "online": bool(device.status == "active" and presence and presence.last_heartbeat > stamp - 125),
             "last_heartbeat": presence.last_heartbeat if presence else None,
             "agent_state": presence.agent_state if presence else None,
             "queued_events": presence.queued_events if presence else 0,
             "applied_version": device.current_policy_version}
            for device, presence in db.execute(select(Device, AgentPresence)
                .outerjoin(AgentPresence, AgentPresence.device_id == Device.id)
                .where(Device.child_id == child.id).order_by(Device.enrolled_at, Device.id))]
    return result


@router.get("/reports/{child_id}")
def read_report(child_id: UUID, request: Request, week: date | None = None):
    with Session(engine(request)) as db:
        db.execute(text("BEGIN"))
        actor = browser(db, request, roles={"parent", "child-view"})
        return report(db, owned_child(db, actor, child_id), now(request), week,
                      include_devices=actor.session.role == "parent")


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
