"""Authenticated control and transparency APIs for the Windows agent."""
import asyncio
from uuid import UUID

import _ogk_rust
from fastapi import APIRouter, Query, Request, WebSocket, WebSocketDisconnect
from starlette.concurrency import run_in_threadpool

from agent.protocol import (
    AgentStatus, ChildRequestCreate, ChildRequestDecision, ChildRequestView, Command, CommandAck,
    CommandCreate, Control, ControlRequest, EventBatch, EventReceipt, Heartbeat,
    RequestHistory, Transparency,
)

from .http import ApiError, peer, rate

router = APIRouter(tags=["windows-agent"])
socket_router = APIRouter()
PENDING = ("pending", "delivered")


def authenticate(request, path_device=None):
    return _ogk_rust.ac_authenticate(request, path_device)


def control(body, request, *, heartbeat):
    return _ogk_rust.ac_control(body, request, heartbeat=heartbeat)


@router.post("/heartbeat", response_model=Control)
def heartbeat(body: Heartbeat, request: Request):
    return _ogk_rust.ac_control(body, request, heartbeat=True)


@router.get("/devices/{device_id}/agent-status", response_model=AgentStatus)
def agent_status(device_id: UUID, request: Request):
    return _ogk_rust.ac_agent_status(device_id, request)


@router.post("/agent/control", response_model=Control)
def poll(body: ControlRequest, request: Request):
    return _ogk_rust.ac_control(body, request, heartbeat=False)


def hint(websocket, device_id):
    return _ogk_rust.ac_hint(websocket, device_id)


@socket_router.websocket("/ws/device/{device_id}")
async def device_socket(websocket: WebSocket, device_id: UUID):
    return await _ogk_rust.ac_device_socket(websocket, device_id)


def command_view(row):
    return _ogk_rust.ac_command_view(row)


def conflict():
    return _ogk_rust.ac_conflict_err()


@router.post("/commands", response_model=Command, status_code=201)
def issue_command(body: CommandCreate, request: Request):
    return _ogk_rust.ac_issue_command(body, request)


@router.get("/commands/{command_id}", response_model=Command)
def get_command(command_id: UUID, request: Request):
    return _ogk_rust.ac_get_command(command_id, request)


@router.post("/commands/{command_id}/ack", response_model=Command)
def acknowledge_command(command_id: UUID, body: CommandAck, request: Request):
    return _ogk_rust.ac_acknowledge_command(command_id, body, request)


@router.post("/events/batch", response_model=EventReceipt)
def batch_events(body: EventBatch, request: Request):
    return _ogk_rust.ac_batch_events(body, request)


def bonus_seconds(db, child, timestamp):
    return _ogk_rust.ac_bonus_seconds(db, child, timestamp)


def child_context(db, request, child_id):
    return _ogk_rust.ac_child_context(db, request, child_id)


@router.get("/children/{child_id}/transparency", response_model=Transparency)
def transparency(child_id: UUID, request: Request):
    return _ogk_rust.ac_transparency(child_id, request)


def request_view(row):
    return _ogk_rust.ac_request_view(row)


@router.post("/children/{child_id}/agent-requests", response_model=ChildRequestView, status_code=201)
def submit_child_view(child_id: UUID, body: ChildRequestCreate, request: Request):
    return _ogk_rust.ac_submit_child_view(child_id, body, request)


def save_request(db, request, child_id, device_id, body, actor_id):
    return _ogk_rust.ac_save_request(db, request, child_id, device_id, body, actor_id)


@router.post("/agent/requests", response_model=ChildRequestView, status_code=201)
def submit_request(body: ChildRequestCreate, request: Request):
    return _ogk_rust.ac_submit_request(body, request)


@router.get("/children/{child_id}/agent-requests", response_model=RequestHistory)
def request_history(child_id: UUID, request: Request, limit: int = Query(50, ge=1, le=100)):
    return _ogk_rust.ac_request_history(child_id, request, limit=limit)


@router.patch("/agent/requests/{request_id}", response_model=ChildRequestView)
def review_request(request_id: UUID, body: ChildRequestDecision, request: Request):
    return _ogk_rust.ac_review_request(request_id, body, request)
