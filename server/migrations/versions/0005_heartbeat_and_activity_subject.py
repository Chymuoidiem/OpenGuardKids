"""Store the heartbeat quota snapshot and normalize historical agent subjects."""
from alembic import op
import sqlalchemy as sa

revision = "0005"
down_revision = "0004"
branch_labels = depends_on = None


def upgrade():
    op.add_column("agent_presence", sa.Column("quota_used_sec", sa.Integer(), nullable=True))
    op.execute("""UPDATE events SET subject = 'OpenGuard Kids'
        WHERE type IN ('quota_warning','locked','unlock_request','override_granted')
            AND subject IN ('OpenGuardKids','screen_time','schedule','eye_break','parent_command','child_request')""")


def downgrade():
    op.drop_column("agent_presence", "quota_used_sec")
