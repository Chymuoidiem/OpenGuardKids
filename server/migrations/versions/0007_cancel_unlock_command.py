"""Allow the parent's "Hủy mở giới hạn tạm thời" command (cancel_unlock) next to unlock."""
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = depends_on = None

OLD_KINDS = "kind IN ('lock_now','cancel_lock','unlock','add_15_minutes')"
NEW_KINDS = "kind IN ('lock_now','cancel_lock','unlock','cancel_unlock','add_15_minutes')"


def _replace_kind_check(condition):
    # SQLite cannot alter a CHECK constraint in place; batch mode rebuilds the table
    # and keeps its columns, indexes, foreign keys and rows.
    with op.batch_alter_table("agent_commands", recreate="always") as batch:
        batch.drop_constraint("ck_agent_command_kind", type_="check")
        batch.create_check_constraint("ck_agent_command_kind", condition)


def upgrade():
    _replace_kind_check(NEW_KINDS)


def downgrade():
    op.execute("DELETE FROM agent_commands WHERE kind = 'cancel_unlock'")
    _replace_kind_check(OLD_KINDS)
