"""F1 accounting. Amounts are integer seconds; reservations never expire into cash."""
from sqlalchemy import CheckConstraint, ForeignKey, Integer, JSON, LargeBinary, String, UniqueConstraint
from .models import Base, col


class QuotaAccount(Base):
    __tablename__ = "quota_accounts"
    child_id = col(ForeignKey("children.id"), primary_key=True)
    day = col(String(10), primary_key=True)
    pool = col(String(80), primary_key=True)
    base_sec = col(Integer)
    reward_sec = col(Integer, nullable=False, default=0)
    consumed_sec = col(Integer, nullable=False, default=0)
    reserved_sec = col(Integer, nullable=False, default=0)
    version = col(Integer, nullable=False)
    __table_args__ = (CheckConstraint("(base_sec IS NULL OR base_sec >= 0) AND reward_sec >= 0 AND consumed_sec >= 0 AND reserved_sec >= 0", name="ck_quota_nonnegative"),)


class QuotaLedger(Base):
    __tablename__ = "quota_ledger"
    id = col(String(36), primary_key=True)
    child_id = col(ForeignKey("children.id"), nullable=False)
    day = col(String(10), nullable=False)
    pool = col(String(80), nullable=False)
    operation = col(String(180), nullable=False)
    kind = col(String(16), nullable=False)
    entitled = col(Integer)  # NULL denotes an unlimited base entitlement.
    reserved = col(Integer, nullable=False)
    consumed = col(Integer, nullable=False)
    created_at = col(Integer, nullable=False)
    __table_args__ = (UniqueConstraint("operation", "pool", name="uq_quota_operation"),)


class QuotaLease(Base):
    __tablename__ = "quota_leases"
    id = col(String(36), primary_key=True)
    device_id = col(ForeignKey("devices.id"), nullable=False, index=True)
    child_id = col(ForeignKey("children.id"), nullable=False)
    day = col(String(10), nullable=False)
    mode = col(String(8), nullable=False)
    epoch = col(Integer, nullable=False)
    version = col(Integer, nullable=False)
    expires_at = col(Integer, nullable=False)
    state = col(String(8), nullable=False, default="open")
    request_hash = col(String(64), nullable=False)
    envelope = col(JSON, nullable=False)
    __table_args__ = (CheckConstraint("mode IN ('online','offline') AND state IN ('open','closed')", name="ck_lease_state"),)


class LeaseAllocation(Base):
    __tablename__ = "lease_allocations"
    lease_id = col(ForeignKey("quota_leases.id"), primary_key=True)
    pool = col(String(80), primary_key=True)
    granted = col(Integer, nullable=False)
    consumed = col(Integer, nullable=False, default=0)
    __table_args__ = (CheckConstraint("granted > 0 AND consumed >= 0 AND consumed <= granted", name="ck_lease_amount"),)


class LeaseReceipt(Base):
    __tablename__ = "lease_receipts"
    lease_id = col(ForeignKey("quota_leases.id"), primary_key=True)
    sequence = col(Integer, primary_key=True)
    digest = col(String(64), nullable=False)


class ParentTask(Base):
    __tablename__ = "parent_tasks"
    id = col(String(36), primary_key=True)
    child_id = col(ForeignKey("children.id"), nullable=False, index=True)
    title = col(String(80), nullable=False)
    description_cipher = col(LargeBinary, nullable=False)
    reward_sec = col(Integer, nullable=False)
    deadline = col(Integer, nullable=False)
    state = col(String(12), nullable=False)
    request_hash = col(String(64), nullable=False)
    approved_day = col(String(10))
    __table_args__ = (CheckConstraint("reward_sec > 0 AND reward_sec <= 86400 AND state IN ('open','submitted','approved','rejected','expired')", name="ck_task_state"),)


class ParentPause(Base):
    __tablename__ = "parental_pauses"
    id = col(String(36), primary_key=True)
    child_id = col(ForeignKey("children.id"), nullable=False, index=True)
    starts_at = col(Integer, nullable=False)
    ends_at = col(Integer, nullable=False)
    cancelled_at = col(Integer)


class QuotaWarning(Base):
    __tablename__ = "quota_warnings"
    child_id = col(ForeignKey("children.id"), primary_key=True)
    day = col(String(10), primary_key=True)
    version = col(Integer, primary_key=True)
    threshold = col(Integer, primary_key=True)
    device_id = col(ForeignKey("devices.id"), nullable=False)
