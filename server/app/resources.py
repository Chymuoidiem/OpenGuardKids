from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, Response
from sqlalchemy import delete, select, tuple_
from sqlalchemy.orm import Session

from .db import transaction
from .devices import current_key, key_bytes
from .http import (
    ApiError, active_device, audit, browser, child_query, engine, missing, now, owned_child,
    page, settings,
)
from .live import publish_live
from .models import Audit, Child, PolicyVersion, Receipt
from .policy import (apply_preset, current_revision, default_draft, draft_from_payload, policy_digest,
                     policy_document, save_revision, signed_envelope)
from .schemas import (
    ChildDraft, ChildPatch, ChildViewResponse, PolicyAck, PolicyDraft, PolicyEnvelope, PolicyView,
    PresetChange, RevisionView, utc_text,
)
from .security import decrypt, keyed_hash, new_id


router = APIRouter(tags=["profiles and policies"])
CHILD_AUDIT_ACTIONS = (
    "policy.updated", "policy.applied", "quota.pause", "quota.pause_cancelled",
    "quota.task_created", "quota.task_approved", "quota.task_rejected", "quota.offline_reserved",
    "agent.command_created", "agent.request_reviewed",
)


def serialize_child(child):
    return {"id": child.id, "nickname": child.nickname, "age_band": child.age_band,
            "timezone": child.timezone, "lifecycle": child.lifecycle}


def receipt(db, request, actor, resource, key, body):
    if key is None:
        return None
    if not 1 <= len(key) <= 128 or any(not 33 <= ord(char) <= 126 for char in key):
        raise ApiError(400, "idempotency_key", "Idempotency-Key không hợp lệ.")
    scope = keyed_hash(settings(request).master_key, "idempotency",
                       f"{actor.user.id}:{request.method}:{resource}:{key}")
    timestamp = now(request)
    db.execute(delete(Receipt).where(Receipt.expires_at <= timestamp))
    existing = db.get(Receipt, scope)
    request_hash = policy_digest(body)
    if existing and existing.request_hash != request_hash:
        raise ApiError(409, "idempotency_conflict", "Khóa lặp yêu cầu đã gắn với nội dung khác.")
    if existing:
        return existing
    return Receipt(scope=scope, request_hash=request_hash, expires_at=timestamp + 86400)


def save_receipt(db, record, reference):
    if record is not None:
        record.result_ref = reference
        db.add(record)


@router.get("/children")
def children(request: Request, cursor: UUID | None = None, limit: int = Query(50, ge=1, le=100)):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent", "child-view"})
        return page(db, child_query(actor), Child.id, str(cursor) if cursor else None, limit, serialize_child)


@router.post("/children", status_code=201, response_model=ChildViewResponse)
def create_child(body: ChildDraft, request: Request, idempotency_key: str | None = Header(None)):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        replay = receipt(db, request, actor, "children", idempotency_key,
                         body.model_dump(mode="json", exclude_none=True))
        if replay and replay.result_ref:
            return serialize_child(owned_child(db, actor, replay.result_ref))
        child = Child(id=new_id(), parent_id=actor.user.id, **body.model_dump(exclude={"preset"}))
        db.add(child)
        db.flush()
        draft = default_draft(child)
        if body.preset is not None:
            draft = apply_preset(draft.model_dump(), body.preset)
        save_revision(db, child, draft, actor.user.id, now(request))
        public = serialize_child(child)
        audit(db, request, actor.user.id, "child.created", child.id, child_id=child.id, new=public)
        save_receipt(db, replay, child.id)
        return public


@router.get("/children/{child_id}", response_model=ChildViewResponse)
def child(child_id: UUID, request: Request):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent", "child-view"})
        return serialize_child(owned_child(db, actor, child_id))


@router.patch("/children/{child_id}", response_model=ChildViewResponse)
def edit_child(child_id: UUID, body: ChildPatch, request: Request):
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        child = owned_child(db, actor, child_id)
        old = serialize_child(child)
        for name, value in body.model_dump(exclude_unset=True).items():
            setattr(child, name, value)
        current = serialize_child(child)
        if old != current:
            audit(db, request, actor.user.id, "child.updated", child.id,
                  child_id=child.id, old=old, new=current)
        return current


def summarize(revision):
    return {"policy_id": revision.id, "version": revision.version, "digest": revision.digest,
            "created_at": utc_text(revision.created_at), "effective_at": utc_text(revision.effective_at)}


def filter_audit(payload):
    fields = ("quota", "schedule", "timezone", "warnings", "group_budgets", "application_rules",
              "domain_rules", "safesearch", "f2", "default_unknown_domain_action", "permanent_exceptions",
              "access")
    return {field: payload[field] for field in fields if field in payload}


def tag(revision):
    return f'"{revision.version}"'


@router.get("/policy/{child_id}", response_model=PolicyView | PolicyEnvelope, response_model_exclude_unset=True)
def read_policy(child_id: UUID, request: Request, response: Response, version: int | None = Query(None, ge=1)):
    if request.headers.get("authorization"):
        if version is not None:
            raise ApiError(400, "current_policy_only", "Thiết bị chỉ được tải phiên bản hiện hành.")
        with transaction(engine(request)) as db:
            device, _ = active_device(db, request)
            if device.child_id != str(child_id):
                raise missing()
            timestamp = now(request)
            revision = current_revision(db, device.child_id)
            key = current_key(db, device, timestamp)
            if key is None or revision is None:
                raise missing()
            device.last_seen = timestamp
            etag = f'"{revision.version}.{device.credential_epoch}.{key.key_id}"'
            if request.headers.get("if-none-match") == etag:
                return Response(status_code=304, headers={"ETag": etag})
            response.headers["ETag"] = etag
            return signed_envelope(revision, device, key.key_id, key_bytes(request, key))
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent", "child-view"})
        child = owned_child(db, actor, child_id)
        revision = current_revision(db, child.id) if version is None else db.scalar(
            select(PolicyVersion).where(PolicyVersion.child_id == child.id, PolicyVersion.version == version)
        )
        if revision is None:
            raise missing()
        etag = tag(revision)
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})
        response.headers["ETag"] = etag
        return {"digest": revision.digest, "payload": revision.payload}


@router.put("/policy/{child_id}", response_model=RevisionView)
def replace_policy(child_id: UUID, body: PolicyDraft | PresetChange, request: Request, response: Response,
                   if_match: str | None = Header(None), idempotency_key: str | None = Header(None)):
    if if_match is None:
        raise ApiError(428, "version_required", "Cần gửi If-Match của policy hiện hành.")
    with transaction(engine(request)) as db:
        actor = browser(db, request, roles={"parent"}, write=True)
        child = owned_child(db, actor, child_id)
        draft = body.model_dump(mode="json") if isinstance(body, PresetChange) else policy_document(body)
        replay = receipt(db, request, actor, f"policy/{child.id}", idempotency_key,
                         {"if_match": if_match, "draft": draft})
        if replay and replay.result_ref:
            previous_result = db.scalar(select(PolicyVersion).where(
                PolicyVersion.child_id == child.id, PolicyVersion.id == replay.result_ref,
            ))
            response.headers["ETag"] = tag(previous_result)
            return summarize(previous_result)
        current = current_revision(db, child.id)
        if if_match != tag(current):
            raise ApiError(412, "stale_version", "Phiên bản policy đã thay đổi.")
        if isinstance(body, PresetChange):
            body = apply_preset(draft_from_payload(current.payload), body.preset)
        elif "access" not in body.model_fields_set and "access" in current.payload:
            draft["access"] = current.payload["access"]
            body = PolicyDraft.model_validate(draft)
        try:
            revision = save_revision(db, child, body, actor.user.id, now(request), previous=current)
        except ValueError:
            raise ApiError(422, "policy_invalid", "Policy chứa quy tắc trùng hoặc giá trị không hợp lệ.") from None
        child.timezone = body.timezone
        before, after = filter_audit(current.payload), filter_audit(revision.payload)
        changed = sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))
        audit(db, request, actor.user.id, "policy.updated", revision.id, child_id=child.id,
              old=summarize(current) | {"filters": before},
              new=summarize(revision) | {"filters": after, "changed": changed})
        save_receipt(db, replay, revision.id)
        response.headers["ETag"] = tag(revision)
        result = summarize(revision)
    publish_live(request, child_id)
    return result


@router.get("/policy/{child_id}/history")
def policy_history(child_id: UUID, request: Request, cursor: int | None = Query(None, ge=1),
                   limit: int = Query(50, ge=1, le=100)):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent", "child-view"})
        child = owned_child(db, actor, child_id)
        query = select(PolicyVersion).where(PolicyVersion.child_id == child.id)
        return page(db, query, PolicyVersion.version, cursor, limit, summarize, descending=True)


@router.post("/policy/{child_id}/ack", status_code=204)
def acknowledge_policy(child_id: UUID, body: PolicyAck, request: Request):
    with transaction(engine(request)) as db:
        device, _ = active_device(db, request)
        if device.child_id != str(child_id):
            raise missing()
        revision = db.scalar(select(PolicyVersion).where(
            PolicyVersion.child_id == device.child_id, PolicyVersion.version == body.version,
        ))
        if revision is None or revision.digest != body.digest:
            raise ApiError(409, "policy_ack_mismatch", "Phiên bản hoặc digest xác nhận không khớp.")
        device.last_seen = now(request)
        if body.result == "applied" and device.current_policy_version < revision.version:
            device.current_policy_version = revision.version
            audit(db, request, device.id, "policy.applied", revision.id,
                  child_id=device.child_id, new={"version": revision.version})
    publish_live(request, child_id)


@router.get("/audit")
def audit_history(child_id: UUID, request: Request, cursor: UUID | None = None,
                  limit: int = Query(50, ge=1, le=100)):
    with Session(engine(request)) as db:
        actor = browser(db, request, roles={"parent", "child-view"})
        child = owned_child(db, actor, child_id)
        query = select(Audit).where(Audit.child_id == child.id)
        if not actor.is_parent:
            query = query.where(Audit.action.in_(CHILD_AUDIT_ACTIONS))

        if cursor:
            anchor = db.scalar(query.where(Audit.id == str(cursor)))
            if anchor is None:
                raise missing()
            query = query.where(tuple_(Audit.timestamp, Audit.id) < (anchor.timestamp, anchor.id))
        rows = db.scalars(query.order_by(Audit.timestamp.desc(), Audit.id.desc()).limit(limit + 1)).all()
        items = []
        for row in rows[:limit]:
            item = {"id": row.id, "actor": row.actor, "action": row.action, "target": row.target,
                    "timestamp": utc_text(row.timestamp), "old": row.old_redacted, "new": row.new_redacted}
            if actor.is_parent and row.source_ip_cipher:
                item["source_ip"] = decrypt(
                    settings(request).master_key, f"audit/{row.id}/ip", row.source_ip_cipher,
                ).decode()
            items.append(item)
        return {"items": items, "next_cursor": rows[limit - 1].id if len(rows) > limit else None}
