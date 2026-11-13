"""Deletion tombstones and scoped event receipts."""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = depends_on = None


def upgrade():
    with op.batch_alter_table("agent_child_requests") as batch:
        batch.alter_column("device_id", nullable=True)
        batch.drop_constraint("ck_agent_request_status", type_="check")
        batch.create_check_constraint("ck_agent_request_status",
            "status IN ('pending','approved','reviewed','rejected')")
    op.create_table("deletion_jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("owner_id", sa.String(36), sa.ForeignKey("parent_profiles.user_id"), nullable=False),
        sa.Column("requested_at", sa.Integer(), nullable=False),
        sa.Column("completed_at", sa.Integer()))
    op.create_index("ix_deletion_owner_time", "deletion_jobs", ["owner_id", "requested_at"])
    op.create_table("deletion_targets",
        sa.Column("proof_hash", sa.String(64), primary_key=True),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("deletion_jobs.id"), nullable=False),
        sa.Column("label", sa.Integer(), nullable=False),
        sa.Column("acked_at", sa.Integer()))
    op.create_index("ix_deletion_targets_job_id", "deletion_targets", ["job_id"])
    op.create_table("event_deliveries",
        sa.Column("scope", sa.String(64), sa.ForeignKey("operation_receipts.scope", ondelete="CASCADE"),
                  primary_key=True),
        sa.Column("device_id", sa.String(36), sa.ForeignKey("devices.id"), nullable=False))
    op.create_index("ix_event_deliveries_device_id", "event_deliveries", ["device_id"])


def downgrade():
    op.execute("DELETE FROM agent_child_requests WHERE device_id IS NULL")
    op.execute("UPDATE agent_child_requests SET status='reviewed' WHERE status='approved'")
    with op.batch_alter_table("agent_child_requests") as batch:
        batch.alter_column("device_id", nullable=False)
        batch.drop_constraint("ck_agent_request_status", type_="check")
        batch.create_check_constraint("ck_agent_request_status", "status IN ('pending','reviewed','rejected')")
    op.drop_table("event_deliveries")
    op.drop_table("deletion_targets")
    op.drop_table("deletion_jobs")
