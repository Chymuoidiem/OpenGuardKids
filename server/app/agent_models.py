"""Persistence used by the Windows agent control plane."""
from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Index, Integer, String

from .models import Base, col


class AgentPresence(Base):
    __tablename__ = "agent_presence"
    device_id = col(ForeignKey("devices.id"), primary_key=True)
    last_heartbeat = col(Integer, nullable=False)
    previous_heartbeat = col(Integer)
    boot_id = col(String(36), nullable=False)
    sequence = col(Integer, nullable=False)
    policy_version = col(Integer, nullable=False)
    agent_state = col(String(20), nullable=False)
    tray_present = col(Boolean, nullable=False)
    queued_events = col(Integer, nullable=False)
    quota_used_sec = col(Integer)


class AgentCommand(Base):
    __tablename__ = "agent_commands"
    id = col(String(36), primary_key=True)
    actor = col(String(36), nullable=False)
    device_id = col(ForeignKey("devices.id"), nullable=False)
    child_id = col(ForeignKey("children.id"), nullable=False)
    kind = col(String(24), nullable=False)
    ttl_seconds = col(Integer, nullable=False)
    created_at = col(Integer, nullable=False)
    expires_at = col(Integer, nullable=False)
    status = col(String(12), nullable=False)
    result = col(String(12))
    applied_at = col(Integer)
    __table_args__ = (
        Index("ix_agent_commands_device_status", "device_id", "status", "created_at"),
        Index("ix_agent_commands_child_credit", "child_id", "kind", "created_at"),
        CheckConstraint("kind IN ('lock_now','cancel_lock','unlock','cancel_unlock','add_15_minutes')", name="ck_agent_command_kind"),
        CheckConstraint("status IN ('pending','delivered','applied','failed','expired')", name="ck_agent_command_status"),
    )


class AgentChildRequest(Base):
    __tablename__ = "agent_child_requests"
    id = col(String(36), primary_key=True)
    device_id = col(ForeignKey("devices.id"))
    child_id = col(ForeignKey("children.id"), nullable=False)
    kind = col(String(24), nullable=False)
    domain = col(String(253))
    status = col(String(12), nullable=False)
    feedback = col(String(240))
    created_at = col(Integer, nullable=False)
    __table_args__ = (
        Index("ix_agent_child_requests_child_created", "child_id", "created_at"),
        CheckConstraint("kind IN ('more_time','blocked_by_mistake')", name="ck_agent_request_kind"),
        CheckConstraint("status IN ('pending','approved','reviewed','rejected')", name="ck_agent_request_status"),
    )
