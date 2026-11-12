from sqlalchemy import (
    Boolean, CheckConstraint, Column, ForeignKey, Index, Integer, JSON,
    LargeBinary, String, Table, UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, mapped_column as col


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id = col(String(36), primary_key=True)
    role = col(String(12), nullable=False)
    login_normalized = col(String(120), unique=True, nullable=False)
    password_hash = col(String(256), nullable=False)
    failed_count = col(Integer, nullable=False, default=0)
    locked_until = col(Integer)
    created_at = col(Integer, nullable=False)
    __table_args__ = (
        CheckConstraint("role IN ('parent','admin','child-view')", name="ck_user_role"),
        CheckConstraint("failed_count >= 0", name="ck_login_failures"),
    )


class ParentProfile(Base):
    __tablename__ = "parent_profiles"
    user_id = col(ForeignKey("users.id"), primary_key=True)
    display_name = col(String(120), nullable=False)


class Child(Base):
    __tablename__ = "children"
    id = col(String(36), primary_key=True)
    parent_id = col(ForeignKey("parent_profiles.user_id"), nullable=False)
    nickname = col(String(64), nullable=False)
    age_band = col(String(5), nullable=False)
    timezone = col(String(80), nullable=False)
    lifecycle = col(String(16), nullable=False, default="active")
    data_epoch = col(Integer, nullable=False, default=1)
    __table_args__ = (
        Index("ix_children_parent_id", "parent_id", "id"),
        CheckConstraint("age_band = '6-11'", name="ck_child_age_band"),
        CheckConstraint("lifecycle IN ('active','deleting') AND data_epoch > 0", name="ck_child_state"),
    )


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    token_hash = col(String(64), primary_key=True)
    user_id = col(ForeignKey("users.id"), nullable=False)
    child_scope_id = col(ForeignKey("children.id"))
    role = col(String(12), nullable=False)
    csrf_hash = col(String(64), nullable=False)
    created_at = col(Integer, nullable=False)
    expires_at = col(Integer, nullable=False)
    revoked_at = col(Integer)
    __table_args__ = (Index("ix_sessions_user_expiry", "user_id", "expires_at"),)


class Reauth(Base):
    __tablename__ = "reauth_capabilities"
    token_hash = col(String(64), primary_key=True)
    session_hash = col(ForeignKey("auth_sessions.token_hash"), nullable=False)
    purpose = col(String(32), nullable=False)
    expires_at = col(Integer, nullable=False)
    used_at = col(Integer)


class Totp(Base):
    __tablename__ = "totp_credentials"
    user_id = col(ForeignKey("users.id"), primary_key=True)
    encrypted_secret = col(LargeBinary, nullable=False)
    pending_until = col(Integer)
    enabled = col(Boolean, nullable=False, default=False)
    last_step = col(Integer)


class RecoveryCode(Base):
    __tablename__ = "recovery_codes"
    code_hash = col(String(64), primary_key=True)
    user_id = col(ForeignKey("users.id"), nullable=False, index=True)
    used_at = col(Integer)


class Device(Base):
    __tablename__ = "devices"
    id = col(String(36), primary_key=True)
    child_id = col(ForeignKey("children.id"), nullable=False)
    installation_fingerprint_hash = col(String(64), unique=True, nullable=False)
    status = col(String(12), nullable=False, default="active")
    enrolled_at = col(Integer, nullable=False)
    last_seen = col(Integer)
    current_policy_version = col(Integer, nullable=False, default=0)
    credential_epoch = col(Integer, nullable=False, default=1)
    __table_args__ = (
        Index("ix_devices_child_status", "child_id", "status"),
        CheckConstraint("status IN ('active','revoked') AND credential_epoch > 0", name="ck_device_state"),
    )


class Enrollment(Base):
    __tablename__ = "enrollments"
    id = col(String(36), primary_key=True)
    code_hash = col(String(64), unique=True, nullable=False)
    parent_id = col(ForeignKey("parent_profiles.user_id"), nullable=False)
    child_id = col(ForeignKey("children.id"), nullable=False)
    device_id = col(ForeignKey("devices.id"), unique=True)
    consent_version = col(String(32), nullable=False)
    consent_at = col(Integer, nullable=False)
    expires_at = col(Integer, nullable=False)
    used_at = col(Integer)
    attempts = col(Integer, nullable=False, default=0)
    __table_args__ = (CheckConstraint("attempts BETWEEN 0 AND 5", name="ck_enroll_attempts"),)


class DeviceCredential(Base):
    __tablename__ = "device_credentials"
    id = col(String(36), primary_key=True)
    device_id = col(ForeignKey("devices.id"), nullable=False, index=True)
    access_hash = col(String(64), unique=True, nullable=False)
    refresh_hash = col(String(64), unique=True, nullable=False)
    access_expires = col(Integer, nullable=False)
    refresh_expires = col(Integer, nullable=False)
    token_family = col(String(36), nullable=False, index=True)
    rotated_at = col(Integer)
    revoked_at = col(Integer)


class DevicePolicyKey(Base):
    __tablename__ = "device_policy_keys"
    device_id = col(ForeignKey("devices.id"), primary_key=True)
    key_id = col(String(36), primary_key=True)
    encrypted_hmac_key = col(LargeBinary, nullable=False)
    activate_at = col(Integer)
    retire_at = col(Integer)
    __table_args__ = (
        Index("uq_device_current_key", "device_id", unique=True,
              sqlite_where=activate_at.is_not(None) & retire_at.is_(None)),
        Index("uq_device_pending_key", "device_id", unique=True,
              sqlite_where=activate_at.is_(None) & retire_at.is_(None)),
    )


class Policy(Base):
    __tablename__ = "policies"
    child_id = col(ForeignKey("children.id"), primary_key=True)
    current_version = col(Integer, nullable=False)
    __table_args__ = (CheckConstraint("current_version >= 1", name="ck_policy_head"),)


class PolicyVersion(Base):
    __tablename__ = "policy_versions"
    id = col(String(36), primary_key=True)
    child_id = col(ForeignKey("policies.child_id"), nullable=False)
    version = col(Integer, nullable=False)
    payload = col(JSON, nullable=False)
    digest = col(String(64), nullable=False)
    created_at = col(Integer, nullable=False)
    effective_at = col(Integer, nullable=False)
    __table_args__ = (
        UniqueConstraint("child_id", "version", name="uq_child_policy_version"),
        CheckConstraint("version >= 1", name="ck_policy_version"),
    )


class Audit(Base):
    __tablename__ = "audit_logs"
    id = col(String(36), primary_key=True)
    actor = col(String(36), nullable=False)
    action = col(String(64), nullable=False)
    child_id = col(ForeignKey("children.id"))
    target = col(String(36), nullable=False)
    timestamp = col(Integer, nullable=False)
    source_ip_cipher = col(LargeBinary)
    old_redacted = col(JSON)
    new_redacted = col(JSON)
    __table_args__ = (Index("ix_audit_child_time", "child_id", "timestamp"),)


class Outbox(Base):
    __tablename__ = "outbox"
    id = col(String(36), primary_key=True)
    topic = col(String(64), nullable=False)
    target = col(String(36), nullable=False)
    payload = col(JSON, nullable=False)
    created_at = col(Integer, nullable=False)
    delivered_at = col(Integer)


class RateBucket(Base):
    __tablename__ = "rate_buckets"
    subject = col(String(64), primary_key=True)
    window_start = col(Integer, nullable=False)
    expires_at = col(Integer, nullable=False, index=True)
    hits = col(Integer, nullable=False)


class Receipt(Base):
    __tablename__ = "operation_receipts"
    scope = col(String(64), primary_key=True)
    request_hash = col(String(64), nullable=False)
    result_ref = col(String(64), nullable=False)
    expires_at = col(Integer, nullable=False, index=True)


EVENT_TYPES = (
    "app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
    "quota_warning", "locked", "unlock_request", "override_granted",
)

events = Table(
    "events", Base.metadata,
    Column("ts", Integer, nullable=False),
    Column("device_id", ForeignKey("devices.id"), nullable=False),
    Column("child_id", ForeignKey("children.id"), nullable=False),
    Column("type", String(24), nullable=False),
    Column("subject", String(253), nullable=False),
    Column("duration_sec", Integer, nullable=False),
    Column("policy_id", ForeignKey("policy_versions.id"), nullable=False),
    CheckConstraint(f"type IN {EVENT_TYPES}", name="ck_event_type"),
    CheckConstraint("duration_sec >= 0", name="ck_event_duration"),
    Index("ix_events_child_ts", "child_id", "ts"),
    Index("ix_events_child_type_ts", "child_id", "type", "ts"),
)
