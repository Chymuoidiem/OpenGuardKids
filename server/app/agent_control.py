"""Authenticated control and transparency APIs for the Windows agent."""
import asyncio
from datetime import datetime, time, timedelta
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Query, Request, WebSocket, WebSocketDisconnect
from sqlalchemy import func, insert, select, text, tuple_, update
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from agent.protocol import (
    AGENT_APP_NAME, LEGACY_AGENT_SUBJECTS, AgentStatus, ChildRequestCreate,
    ChildRequestDecision, ChildRequestView, Command, CommandAck,
    CommandCreate, Control, ControlRequest, EventBatch, EventReceipt, Heartbeat,
    RequestHistory, Transparency,
)

from .agent_models import AgentChildRequest, AgentCommand, AgentPresence
from .db import transaction
from .http import ApiError, active_device, audit, browser, child_query, engine, missing, now, owned_child, owned_device, peer, rate
from .live import publish_live
from .models import Audit, Child, Device, Outbox, Policy, PolicyVersion, Receipt, events
from .policy import canonical
from .privacy_models import EventDelivery
from .security import digest, new_id

router = APIRouter(tags=["windows-agent"])
socket_router = APIRouter()
PENDING = ("pending", "delivered")


def authenticate(request, path_device=None):
    with Session(engine(request)) as db:
        device, _ = active_device(db, request)
        if path_device is not None and device.id != str(path_device):
            raise missing()
        return device.id


def control(body, request, *, heartbeat):
    from .quota import pause_until
    device_id = authenticate(request, body.device_id)
    rate(request, "heartbeat" if heartbeat else "agent-control", device_id, 6 if heartbeat else 45, 60)
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        timestamp = now(request)
        if heartbeat:
            row = db.get(AgentPresence, device_id)
            boot_id = str(body.boot_id)
            if row is not None and row.boot_id == boot_id and body.sequence <= row.sequence:
                raise ApiError(409, "stale_heartbeat", "Nhịp tim đã được xử lý hoặc đến sai thứ tự.")
            if row is None:
                row = AgentPresence(device_id=device_id)
                db.add(row)
            row.previous_heartbeat = row.last_heartbeat if row.boot_id == boot_id else None
            row.last_heartbeat, row.boot_id = timestamp, boot_id
            for field in ("sequence", "policy_version", "agent_state", "tray_present", "queued_events", "quota_used_sec"):
                setattr(row, field, getattr(body, field))
            device.last_seen = timestamp
        db.execute(update(AgentCommand).where(AgentCommand.device_id == device.id,
                   AgentCommand.status.in_(PENDING), AgentCommand.expires_at <= timestamp)
                   .values(status="expired", result="expired"))
        waiting = db.scalars(select(AgentCommand).where(AgentCommand.device_id == device.id,
                             AgentCommand.status.in_(PENDING)).order_by(AgentCommand.created_at)).all()
        for command in waiting:
            command.status = "delivered"
        child_id = device.child_id
        result = dict(device_id=device.id, credential_epoch=device.credential_epoch, nonce=body.nonce,
                      server_time=timestamp, latest_version=db.get(Policy, child_id).current_version,
                      bonus_seconds_today=bonus_seconds(db, db.get(Child, child_id), timestamp),
                      pause_until=pause_until(db, child_id, timestamp),
                      commands=[command_view(item) for item in waiting])
    if heartbeat:
        publish_live(request, child_id)
    return result


@router.post("/heartbeat", response_model=Control)
def heartbeat(body: Heartbeat, request: Request):
    return control(body, request, heartbeat=True)


@router.get("/devices/{device_id}/agent-status", response_model=AgentStatus)
def agent_status(device_id: UUID, request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent", "child-view"})
        device = owned_device(db, actor, device_id)
        state = db.get(AgentPresence, device.id)
        if state is None or device.status != "active":
            raise missing()
        return {field: getattr(state, field) for field in AgentStatus.model_fields}


@router.post("/agent/control", response_model=Control)
def poll(body: ControlRequest, request: Request):
    return control(body, request, heartbeat=False)


def hint(websocket, device_id):
    with Session(engine(websocket)) as db:
        device, _ = active_device(db, websocket)
        if device.id != str(device_id):
            raise missing()
        version = db.get(Policy, device.child_id).current_version
        marker = db.scalar(select(func.max(Outbox.created_at)).where(
            Outbox.target == device.id, Outbox.topic == "agent.command"))
        count = db.scalar(select(func.count()).select_from(Outbox).where(
            Outbox.target == device.id, Outbox.topic == "agent.command", Outbox.created_at == marker))
        return version, marker, count


@socket_router.websocket("/ws/device/{device_id}")
async def device_socket(websocket: WebSocket, device_id: UUID):
    if websocket.scope.get("scheme") != "wss" or "origin" in websocket.headers:
        await websocket.close(code=1008)
        return
    try:
        await run_in_threadpool(rate, websocket, "agent-ws-ip", peer(websocket), 60, 60)
        current = await run_in_threadpool(hint, websocket, device_id)
        await websocket.accept()
        await websocket.send_json({"type": "control_changed"})
        idle = 0
        while True:
            try:
                message = await asyncio.wait_for(websocket.receive(), timeout=0.5)
            except TimeoutError:
                message = None
            if message is not None:
                if message["type"] != "websocket.disconnect":
                    await websocket.close(code=1008)
                return
            latest = await run_in_threadpool(hint, websocket, device_id)
            idle += 1
            if latest != current or idle >= 40:
                await websocket.send_json({"type": "control_changed"})
                current, idle = latest, 0
    except ApiError:
        await websocket.close(code=1008)
    except WebSocketDisconnect:
        return


def command_view(row):
    return {field: getattr(row, field) for field in Command.model_fields}


def conflict():
    return ApiError(409, "operation_conflict", "Mã thao tác đã được dùng với nội dung khác.")


@router.post("/commands", response_model=Command, status_code=201)
def issue_command(body: CommandCreate, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        device = owned_device(db, actor, body.device_id)
        if device.status != "active":
            raise missing()
        existing = db.get(AgentCommand, str(body.operation_id))
        if existing:
            if (existing.actor, existing.device_id, existing.kind, existing.ttl_seconds) != (
                    actor.user.id, device.id, body.kind, body.ttl_seconds):
                raise conflict()
            return command_view(existing)
        timestamp = now(request)
        is_credit = body.kind == "add_15_minutes"
        if not is_credit:
            db.execute(update(AgentCommand).where(AgentCommand.device_id == device.id,
                       AgentCommand.kind.in_(("lock_now", "cancel_lock", "unlock", "cancel_unlock")),
                       AgentCommand.status.in_(PENDING)).values(status="expired", result="superseded"))
        row = AgentCommand(id=str(body.operation_id), actor=actor.user.id, device_id=device.id,
                           child_id=device.child_id, kind=body.kind, created_at=timestamp,
                           ttl_seconds=body.ttl_seconds, expires_at=timestamp + body.ttl_seconds,
                           status="pending")
        db.add(row)
        if is_credit:
            from .quota import reward
            reward(db, device.child_id, 900, "command/" + row.id, timestamp)
        targets = db.scalars(select(Device.id).where(
            Device.child_id == device.child_id, Device.status == "active")).all() if is_credit else [device.id]
        for target in targets:
            db.add(Outbox(id=new_id(), topic="agent.command", target=target, payload={}, created_at=timestamp))
        audit(db, request, actor.user.id, "agent.command_created", row.id, child_id=device.child_id,
              new={"kind": body.kind, "expires_at": row.expires_at, "device_id": device.id})
        child_id = device.child_id
        result = command_view(row)
    if is_credit:
        publish_live(request, child_id)
    return result


@router.get("/commands/{command_id}", response_model=Command)
def get_command(command_id: UUID, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"})
        row = db.scalar(select(AgentCommand).where(AgentCommand.id == str(command_id),
            AgentCommand.child_id.in_(child_query(actor).with_only_columns(Child.id))))
        if row is None:
            raise missing()
        if row.status in PENDING and row.expires_at <= now(request):
            row.status, row.result = "expired", "expired"
        return command_view(row)


@router.post("/commands/{command_id}/ack", response_model=Command)
def acknowledge_command(command_id: UUID, body: CommandAck, request: Request):
    device_id = authenticate(request)
    rate(request, "command-ack", device_id, 60, 60)
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        row = db.get(AgentCommand, str(command_id))
        if row is None or row.device_id != device.id:
            raise missing()
        timestamp = now(request)
        if row.status == "delivered":
            if row.expires_at <= timestamp:
                row.status, row.result = "expired", "expired"
            else:
                row.status = row.result = body.result
                row.applied_at = timestamp if body.result == "applied" else None
                audit(db, request, device.id, "agent.command_result", row.id, child_id=device.child_id,
                      new={"result": body.result})
        return command_view(row)


@router.post("/events/batch", response_model=EventReceipt)
def batch_events(body: EventBatch, request: Request):
    device_id = authenticate(request)
    rate(request, "agent-events", device_id, 60, 60)
    data = [event.model_dump(mode="json") for event in body.events]
    request_hash = digest(canonical(data))
    receipt_key = digest(f"agent-events/{device_id}/{body.batch_id}".encode())
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        timestamp = now(request)
        existing = db.get(Receipt, receipt_key)
        notify_child = None
        if existing:
            if existing.request_hash != request_hash:
                raise conflict()
        else:
            valid_revisions = set(db.scalars(select(PolicyVersion.id).where(
                PolicyVersion.child_id == device.child_id,
                PolicyVersion.id.in_({event["policy_id"] for event in data}))).all())
            if any(event["device_id"] != device.id or event["child_id"] != device.child_id
                   or event["policy_id"] not in valid_revisions or event["ts"] > timestamp + 30
                   or event["ts"] <= timestamp - 90 * 86400 for event in data):
                raise ApiError(422, "event_scope", "Sự kiện ngoài phạm vi hoặc thời hạn.")
            for event in data:
                if event["subject"] in LEGACY_AGENT_SUBJECTS:
                    event["subject"] = AGENT_APP_NAME
            db.execute(insert(events), data)
            db.add(Receipt(scope=receipt_key, request_hash=request_hash, result_ref=str(len(data)),
                           expires_at=max(event["ts"] for event in data) + 90 * 86400))
            db.flush()
            db.add(EventDelivery(scope=receipt_key, device_id=device.id))
            if any(event["type"] in ("blocked_app", "blocked_domain") for event in data):
                notify_child = device.child_id
    if notify_child:
        publish_live(request, notify_child)
    return {"batch_id": body.batch_id, "accepted": len(data)}


def bonus_seconds(db, child, timestamp):
    from .quota_models import QuotaAccount
    zone = ZoneInfo(child.timezone)
    day = datetime.fromtimestamp(timestamp, zone).date()
    start = int(datetime.combine(day, time.min, zone).timestamp())
    end = int(datetime.combine(day + timedelta(days=1), time.min, zone).timestamp())
    account = db.get(QuotaAccount, (child.id, day.isoformat(), "common"))
    if account:
        return account.reward_sec
    count = db.scalar(select(func.count()).select_from(AgentCommand).where(
        AgentCommand.child_id == child.id, AgentCommand.kind == "add_15_minutes",
        AgentCommand.status == "applied", AgentCommand.created_at >= start, AgentCommand.created_at < end))
    return 900 * count


def child_context(db, request, child_id):
    if request.headers.get("authorization"):
        device, _ = active_device(db, request)
        if device.child_id != str(child_id):
            raise missing()
        return db.get(Child, device.child_id)
    actor = browser(db, request, roles={"parent", "child-view"})
    return owned_child(db, actor, child_id)


def child_access(policy, data, stamp, balances):
    """Show only child-facing rules, never the executable hashes or parent identifiers."""
    from agent.filter_policy import (CATEGORY_NAMES, app_group, app_rule, school_or_safety,
                                     study_slot_open, suffixes)

    settings = policy.get("access") or {}
    local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
    day, slot = local.weekday(), local.hour * 2 + local.minute // 30
    slots = policy["schedule"]["days"][day]
    study_slots = [study_slot_open(policy, day, i) for i in range(48)] if data["separate_study"] else None
    groups = dict(balances)
    preset = settings.get("preset")
    if preset in ("strict", "balanced"):
        groups.setdefault("games", None)

    web = []
    for row in data["allowed_categories_today"]:
        key = row["category"]
        custom = key in settings.get("category_actions", {}) or row["state"] != "blocked"
        web.append({**row, "name": CATEGORY_NAMES[key], "actor": "Bố mẹ" if custom else "Hệ thống"})

    excluded = {r["subject"] for r in policy["permanent_exceptions"] if r["kind"] == "application"}
    by_name = {}
    for rule in policy["application_rules"]:
        if rule["name"] not in excluded:
            by_name.setdefault(rule["name"], []).append(rule)
    apps = []
    for name, rules in by_name.items():
        if any(rule.get("sha256") for rule in rules):
            apps.append({"name": name, "action": "conditional"})
            continue
        rule = app_rule(rules, name, None)
        group = app_group(rules, name, None)
        if group == "education" and data["separate_study"]:
            group = None  # Only verified versions qualify for separate study time.
        apps.append({"name": name, "action": rule["action"], "group": group, "reason": rule.get("reason")})

    sites = [{"name": rule["domain"], "action": rule["action"], "reason": rule.get("reason"),
              "subdomains": rule["include_subdomains"]}
             for rule in policy["domain_rules"] if rule["action"] in ("allow", "block")
             and not school_or_safety(policy, tuple(suffixes(rule["domain"])))]
    return {"web_groups": web, "access": {
        "slot": slot, "open": slots[slot], "study_slots": study_slots, "groups": groups,
        "paused": bool(data["pause_until"]), "preset": preset,
        "default_block": (policy.get("f2") or {}).get("default_app_action") == "block",
        "apps": apps, "sites": sites,
    }}


def child_changes(db, child_id, stamp):
    """Only project safe labels. Do not send audit actors, targets, IPs or raw policies to the tray."""
    from .resources import CHILD_AUDIT_ACTIONS

    rows = db.execute(select(Audit.timestamp, Audit.action,
                             Audit.new_redacted["version"].as_integer(),
                             Audit.new_redacted["changed"]).where(
        Audit.child_id == child_id, Audit.action.in_(CHILD_AUDIT_ACTIONS),
        Audit.timestamp > stamp - 90 * 86400
    ).order_by(Audit.timestamp.desc(), Audit.id.desc()).limit(50))
    return [{"ts": ts, "action": action, "version": version, "changed": changed or []}
            for ts, action, version, changed in rows]


@router.get("/children/{child_id}/transparency", response_model=Transparency)
def transparency(child_id: UUID, request: Request):
    if request.headers.get("authorization"):
        rate(request, "agent-transparency", authenticate(request), 20, 60)
    from .policy import current_revision
    from .reports import group_balances, report

    with Session(engine(request)) as db:
        db.execute(text("BEGIN"))
        child = child_context(db, request, child_id)
        revisions = db.execute(select(PolicyVersion.version, PolicyVersion.created_at).where(
            PolicyVersion.child_id == child.id, PolicyVersion.created_at > now(request) - 90 * 86400
        ).order_by(PolicyVersion.version.desc()).limit(50)).all()
        timestamp = now(request)
        data = report(db, child, timestamp)
        policy = current_revision(db, child.id).payload
        summary = {key: data[key] for key in ("today", "today_apps", "today_categories", "recent_blocks",
                                             "timezone", "policy_version", "separate_study",
                                             "days", "weeks", "top_apps", "top_domains")}
        summary["changes"] = child_changes(db, child.id, timestamp)
        # Only child-facing fields, from the same transaction as the web report.
        summary.update(nickname=child.nickname, schedule=policy["schedule"]["days"],
                       limits=[policy["quota"]["weekday_sec"], policy["quota"]["weekend_sec"]],
                       **child_access(policy, data, timestamp, group_balances(db, child.id, policy, data["today"])))
        return {"revisions": [tuple(row) for row in revisions],
                "app_usage": [{"day": row["day"], "app_seconds": row["used_sec"]} for row in data["days"]],
                "bonus_seconds_today": bonus_seconds(db, child, timestamp), "report": summary}


def request_view(row):
    return {field: getattr(row, field) for field in ChildRequestView.model_fields}


def save_request(db, request, child_id, device_id, body, actor_id):
    row = db.get(AgentChildRequest, str(body.operation_id))
    if row is not None:
        if (row.child_id, row.device_id, row.kind, row.domain) != (child_id, device_id, body.kind, body.domain):
            raise conflict()
    else:
        row = AgentChildRequest(id=str(body.operation_id), device_id=device_id, child_id=child_id,
                                kind=body.kind, domain=body.domain, status="pending", created_at=now(request))
        db.add(row)
        audit(db, request, actor_id, "agent.request_created", row.id, child_id=child_id, new={"kind": body.kind})
    return request_view(row)


@router.post("/agent/requests", response_model=ChildRequestView, status_code=201)
def submit_request(body: ChildRequestCreate, request: Request):
    rate(request, "agent-request", authenticate(request), 10, 60)
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        child_id = device.child_id
        result = save_request(db, request, child_id, device.id, body, device.id)
    publish_live(request, child_id)
    return result


class BrowserHistory(RequestHistory):
    next_cursor: UUID | None
    pending_count: int


@router.get("/children/{child_id}/agent-requests", response_model=BrowserHistory | RequestHistory)
def request_history(child_id: UUID, request: Request, limit: int = Query(50, ge=1, le=100),
                    cursor: UUID | None = None):
    device = request.headers.get("authorization")
    if device:
        rate(request, "agent-request-history", authenticate(request), 20, 60)
    with Session(engine(request)) as db:
        db.execute(text("BEGIN"))
        child = child_context(db, request, child_id)
        model = AgentChildRequest
        query = select(model).where(model.child_id == child.id)
        if cursor:
            anchor = db.scalar(query.where(model.id == str(cursor)))
            if anchor is None:
                raise missing()
            query = query.where(tuple_(model.created_at, model.id) < (anchor.created_at, anchor.id))
        rows = db.scalars(query.order_by(model.created_at.desc(), model.id.desc()).limit(limit + 1)).all()
        result = {"items": [request_view(row) for row in rows[:limit]]}
        if not device:  # Installed agents validate the original, closed RequestHistory contract.
            result["next_cursor"] = rows[limit - 1].id if len(rows) > limit else None
            result["pending_count"] = db.scalar(select(func.count()).select_from(model).where(
                model.child_id == child.id, model.status == "pending"))
        return result


REPORTED_DOMAIN_REASON = "Bố mẹ đã duyệt báo chặn nhầm của em."


def allow_reported_domain(db, request, actor_id, child_id, domain):
    """D95: approving a "blocked by mistake" report opens the domain at once.

    Adds (or turns into) an explicit allow rule for the reported domain and its subdomains and
    publishes it as a new policy revision, exactly like a parent edit in Lọc website. Returns
    the new revision, or None when the domain was already allowed."""
    from .policy import current_revision, draft_from_payload, save_revision
    from .resources import filter_audit, summarize
    from .schemas import PolicyDraft

    child = db.get(Child, child_id)
    current = current_revision(db, child_id)
    if child is None or current is None or not domain:
        return None
    draft = draft_from_payload(current.payload)
    rules = draft["domain_rules"]
    existing = next((rule for rule in rules if rule["domain"] == domain), None)
    if existing is not None:
        if existing["action"] == "allow":
            return None
        existing.update(action="allow", reason=REPORTED_DOMAIN_REASON)
    else:
        if len(rules) >= 200:
            raise ApiError(409, "domain_rules_full",
                           "Bộ lọc đã có 200 quy tắc tên miền. Hãy xóa bớt quy tắc trước khi duyệt.")
        rules.append({"id": new_id(), "domain": domain, "include_subdomains": True,
                      "action": "allow", "reason": REPORTED_DOMAIN_REASON})
    revision = save_revision(db, child, PolicyDraft.model_validate(draft), actor_id, now(request),
                             previous=current)
    before, after = filter_audit(current.payload), filter_audit(revision.payload)
    changed = sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))
    audit(db, request, actor_id, "policy.updated", revision.id, child_id=child_id,
          old=summarize(current) | {"filters": before},
          new=summarize(revision) | {"filters": after, "changed": changed})
    return revision


@router.patch("/agent/requests/{request_id}", response_model=ChildRequestView)
def review_request(request_id: UUID, body: ChildRequestDecision, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        row = db.scalar(select(AgentChildRequest).where(AgentChildRequest.id == str(request_id),
            AgentChildRequest.child_id.in_(child_query(actor).with_only_columns(Child.id))))
        if row is None:
            raise missing()
        if row.status == "pending":
            row.status, row.feedback = body.status, body.feedback
            if row.kind == "more_time" and row.status == "approved":
                from .quota import notify, reward
                reward(db, row.child_id, 900, "request/" + row.id, now(request))
                notify(db, row.child_id, now(request))
            elif row.kind == "blocked_by_mistake" and row.status == "approved":
                allow_reported_domain(db, request, actor.user.id, row.child_id, row.domain)
            audit(db, request, actor.user.id, "agent.request_reviewed", row.id, child_id=row.child_id,
                  old={"status": "pending"}, new={"status": row.status})
        elif (row.status, row.feedback) != (body.status, body.feedback):
            raise conflict()
        child_id = row.child_id
        result = request_view(row)
    publish_live(request, child_id)
    return result
