"""Data contracts shared by the agent and the server control plane."""
from typing import Annotated, ClassVar, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from server.app.schemas import normalize_domain


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")


HexNonce = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
Natural = Annotated[int, Field(strict=True, ge=0, le=2**53 - 1)]
State = Literal["waiting_tray", "waiting_policy", "active", "fail_open", "locked"]
CommandKind = Literal["lock_now", "cancel_lock", "unlock", "cancel_unlock", "add_15_minutes"]
Result = Literal["applied", "failed"]
COMMAND_MAX_SECONDS = 3600
LOCK_MAX_SECONDS = 12 * 3600


class ControlRequest(Message):
    device_id: UUID
    nonce: HexNonce


class Heartbeat(ControlRequest):
    boot_id: UUID
    sequence: Natural
    policy_version: Natural
    agent_state: State
    tray_present: bool
    queued_events: Natural
    quota_used_sec: Natural | None = None


class AgentStatus(Message):
    last_heartbeat: Natural
    previous_heartbeat: Natural | None
    boot_id: UUID
    sequence: Natural
    policy_version: Natural
    agent_state: State
    tray_present: bool
    queued_events: Natural
    quota_used_sec: Natural | None = None


class CommandCreate(Message):
    operation_id: UUID
    device_id: UUID
    kind: CommandKind
    # How long the command may still be delivered. For lock_now this is also how long the
    # computer stays locked: it is locked again after every sign-in until expires_at (D106).
    ttl_seconds: Annotated[int, Field(strict=True, ge=30, le=LOCK_MAX_SECONDS)] = 900

    @model_validator(mode="after")
    def only_locks_last_for_hours(self):
        if self.kind != "lock_now" and self.ttl_seconds > COMMAND_MAX_SECONDS:
            raise ValueError("Only lock_now may last longer than one hour")
        return self


class Command(Message):
    id: UUID
    device_id: UUID
    child_id: UUID
    kind: CommandKind
    created_at: Natural
    expires_at: Natural
    status: Literal["pending", "delivered", "applied", "failed", "expired"]
    result: str | None = None
    applied_at: Natural | None = None


class CommandAck(Message):
    result: Result


class Control(Message):
    device_id: UUID
    credential_epoch: Natural
    nonce: HexNonce
    server_time: Natural
    latest_version: Natural
    bonus_seconds_today: Natural
    pause_until: Natural = 0
    commands: list[Command]


EventType = Literal["app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
                    "quota_warning", "locked", "unlock_request", "override_granted"]
AppName = Annotated[str, StringConstraints(pattern=r"^[^\\/:?*<>\"|\x00-\x1f]{1,120}\.exe$")]
AGENT_APP_NAME = "OpenGuard Kids"
LEGACY_AGENT_SUBJECTS = frozenset({
    "OpenGuardKids", "screen_time", "schedule", "eye_break", "parent_command", "child_request",
})


class Event(Message):
    accept_legacy_subjects: ClassVar[bool] = False
    ts: Natural
    device_id: UUID
    child_id: UUID
    type: EventType
    subject: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    duration_sec: Natural
    policy_id: UUID

    @model_validator(mode="after")
    def minimal_subject(self):
        from pydantic import TypeAdapter

        if self.type != "app_stop" and self.duration_sec:
            raise ValueError("Only app_stop can carry duration")
        if self.type in ("domain_query", "blocked_domain"):
            from .filter_policy import event_domain

            if self.subject != normalize_domain(self.subject) or self.subject != event_domain(self.subject):
                raise ValueError("Use a normalized domain only")
        elif self.type in ("app_start", "app_stop", "blocked_app"):
            TypeAdapter(AppName).validate_python(self.subject)
        elif (self.subject != AGENT_APP_NAME
              and not (self.accept_legacy_subjects and self.subject in LEGACY_AGENT_SUBJECTS)):
            raise ValueError("Expected the OpenGuard Kids application name")
        return self


class LegacyEvent(Event):
    """Wire compatibility for devices with queued batches from an older release."""

    accept_legacy_subjects = True


class EventBatch(Message):
    batch_id: UUID
    events: Annotated[list[LegacyEvent], Field(min_length=1, max_length=100)]


class EventReceipt(Message):
    batch_id: UUID
    accepted: Natural


class ChildRequestCreate(Message):
    operation_id: UUID
    kind: Literal["more_time", "blocked_by_mistake"]
    domain: Annotated[str, StringConstraints(max_length=253)] | None = None

    @model_validator(mode="after")
    def subject(self):
        if self.kind == "more_time" and self.domain is not None:
            raise ValueError("A time request cannot contain a domain")
        if self.kind == "blocked_by_mistake":
            if not self.domain or self.domain != normalize_domain(self.domain):
                raise ValueError("A normalized domain is required")
        return self


class ChildRequestDecision(Message):
    status: Literal["approved", "reviewed", "rejected"]
    feedback: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=240)]


class ChildRequestView(Message):
    id: UUID
    kind: Literal["more_time", "blocked_by_mistake"]
    domain: str | None
    status: Literal["pending", "approved", "reviewed", "rejected"]
    feedback: str | None
    created_at: Natural


class RequestHistory(Message):
    items: list[ChildRequestView]


class UsageItem(Message):
    day: str
    app_seconds: Natural


class Transparency(Message):
    revisions: list[tuple[Natural, Natural]]
    app_usage: list[UsageItem]
    bonus_seconds_today: Natural
    report: dict = Field(default_factory=dict)
