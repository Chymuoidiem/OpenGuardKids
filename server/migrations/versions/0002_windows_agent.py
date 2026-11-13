"""Windows agent command and child feedback tables."""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "agent_presence",
        sa.Column("device_id", sa.String(36), sa.ForeignKey("devices.id"), primary_key=True),
        sa.Column("last_heartbeat", sa.Integer(), nullable=False),
        sa.Column("previous_heartbeat", sa.Integer()),
        sa.Column("boot_id", sa.String(36), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("agent_state", sa.String(20), nullable=False),
        sa.Column("tray_present", sa.Boolean(), nullable=False),
        sa.Column("queued_events", sa.Integer(), nullable=False),
    )
    op.create_table(
        "agent_commands",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("actor", sa.String(36), nullable=False),
        sa.Column("device_id", sa.String(36), sa.ForeignKey("devices.id"), nullable=False),
        sa.Column("child_id", sa.String(36), sa.ForeignKey("children.id"), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("ttl_seconds", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("result", sa.String(12)),
        sa.Column("applied_at", sa.Integer()),
        sa.CheckConstraint("kind IN ('lock_now','unlock','add_15_minutes')", name="ck_agent_command_kind"),
        sa.CheckConstraint("status IN ('pending','delivered','applied','failed','expired')", name="ck_agent_command_status"),
    )
    op.create_index("ix_agent_commands_device_status", "agent_commands", ["device_id", "status", "created_at"])
    op.create_index("ix_agent_commands_child_credit", "agent_commands", ["child_id", "kind", "created_at"])
    op.create_table(
        "agent_child_requests",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("device_id", sa.String(36), sa.ForeignKey("devices.id"), nullable=False),
        sa.Column("child_id", sa.String(36), sa.ForeignKey("children.id"), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("domain", sa.String(253)),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("feedback", sa.String(240)),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.CheckConstraint("kind IN ('more_time','blocked_by_mistake')", name="ck_agent_request_kind"),
        sa.CheckConstraint("status IN ('pending','reviewed','rejected')", name="ck_agent_request_status"),
    )
    op.create_index("ix_agent_child_requests_child_created", "agent_child_requests", ["child_id", "created_at"])


def downgrade():
    op.drop_table("agent_presence")
    op.drop_table("agent_child_requests")
    op.drop_table("agent_commands")
