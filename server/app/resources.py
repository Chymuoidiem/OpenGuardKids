from uuid import UUID

import _ogk_rust
from fastapi import APIRouter, Header, Query, Request, Response

from .schemas import (
    ChildDraft, ChildPatch, ChildViewResponse, PolicyAck, PolicyDraft, PolicyEnvelope, PolicyView,
    PresetChange, RevisionView,
)


router = APIRouter(tags=["profiles and policies"])
CHILD_AUDIT_ACTIONS = (
    "policy.updated", "policy.applied", "quota.pause", "quota.pause_cancelled",
    "quota.task_created", "quota.task_approved", "quota.task_rejected", "quota.offline_reserved",
    "agent.command_created", "agent.request_reviewed",
)


def serialize_child(child):
    return _ogk_rust.res_serialize_child(child)


def receipt(db, request, actor, resource, key, body):
    return _ogk_rust.res_receipt(db, request, actor, resource, key, body)


def save_receipt(db, record, reference):
    return _ogk_rust.res_save_receipt(db, record, reference)


@router.get("/children")
def children(request: Request, cursor: UUID | None = None, limit: int = Query(50, ge=1, le=100)):
    return _ogk_rust.res_children(request, cursor=cursor, limit=limit)


@router.post("/children", status_code=201, response_model=ChildViewResponse)
def create_child(body: ChildDraft, request: Request, idempotency_key: str | None = Header(None)):
    return _ogk_rust.res_create_child(body, request, idempotency_key=idempotency_key)


@router.get("/children/{child_id}", response_model=ChildViewResponse)
def child(child_id: UUID, request: Request):
    return _ogk_rust.res_get_child(child_id, request)


@router.patch("/children/{child_id}", response_model=ChildViewResponse)
def edit_child(child_id: UUID, body: ChildPatch, request: Request):
    return _ogk_rust.res_edit_child(child_id, body, request)


def summarize(revision):
    return _ogk_rust.res_summarize(revision)


def filter_audit(payload):
    return _ogk_rust.res_filter_audit(payload)


def tag(revision):
    return _ogk_rust.res_tag(revision)


@router.get("/policy/{child_id}", response_model=PolicyView | PolicyEnvelope, response_model_exclude_unset=True)
def read_policy(child_id: UUID, request: Request, response: Response, version: int | None = Query(None, ge=1)):
    return _ogk_rust.res_read_policy(child_id, request, response, version=version)


@router.put("/policy/{child_id}", response_model=RevisionView)
def replace_policy(child_id: UUID, body: PolicyDraft | PresetChange, request: Request, response: Response,
                   if_match: str | None = Header(None), idempotency_key: str | None = Header(None)):
    return _ogk_rust.res_replace_policy(
        child_id, body, request, response, if_match=if_match, idempotency_key=idempotency_key,
    )


@router.get("/policy/{child_id}/history")
def policy_history(child_id: UUID, request: Request, cursor: int | None = Query(None, ge=1),
                   limit: int = Query(50, ge=1, le=100)):
    return _ogk_rust.res_policy_history(child_id, request, cursor=cursor, limit=limit)


@router.post("/policy/{child_id}/ack", status_code=204)
def acknowledge_policy(child_id: UUID, body: PolicyAck, request: Request):
    return _ogk_rust.res_acknowledge_policy(child_id, body, request)


@router.get("/audit")
def audit_history(child_id: UUID, request: Request, cursor: UUID | None = None,
                  limit: int = Query(50, ge=1, le=100)):
    return _ogk_rust.res_audit_history(child_id, request, cursor=cursor, limit=limit)
