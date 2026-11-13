from sqlalchemy import ForeignKey, Index, Integer, String

from .models import Base, col


class DeletionJob(Base):
    __tablename__ = "deletion_jobs"
    id = col(String(36), primary_key=True)
    owner_id = col(ForeignKey("parent_profiles.user_id"), nullable=False)
    requested_at = col(Integer, nullable=False)
    completed_at = col(Integer)
    __table_args__ = (Index("ix_deletion_owner_time", "owner_id", "requested_at"),)


class DeletionTarget(Base):
    __tablename__ = "deletion_targets"
    proof_hash = col(String(64), primary_key=True)
    job_id = col(ForeignKey("deletion_jobs.id"), nullable=False, index=True)
    label = col(Integer, nullable=False)
    acked_at = col(Integer)


class EventDelivery(Base):
    __tablename__ = "event_deliveries"
    scope = col(ForeignKey("operation_receipts.scope", ondelete="CASCADE"), primary_key=True)
    device_id = col(ForeignKey("devices.id"), nullable=False, index=True)
