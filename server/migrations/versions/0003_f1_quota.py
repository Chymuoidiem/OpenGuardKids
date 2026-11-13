"""F1 shared quota ledger, reservations, tasks and pauses (frozen schema)."""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = depends_on = None


def upgrade():
    op.create_table('quota_accounts',
        sa.Column('child_id', sa.String(length=36), sa.ForeignKey('children.id'), primary_key=True, nullable=False),
        sa.Column('day', sa.String(length=10), primary_key=True, nullable=False),
        sa.Column('pool', sa.String(length=80), primary_key=True, nullable=False),
        sa.Column('base_sec', sa.Integer(), primary_key=False, nullable=True),
        sa.Column('reward_sec', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('consumed_sec', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('reserved_sec', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('version', sa.Integer(), primary_key=False, nullable=False),
        sa.CheckConstraint('(base_sec IS NULL OR base_sec >= 0) AND reward_sec >= 0 AND consumed_sec >= 0 AND reserved_sec >= 0', name='ck_quota_nonnegative'),
    )
    op.create_table('quota_ledger',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('child_id', sa.String(length=36), sa.ForeignKey('children.id'), primary_key=False, nullable=False),
        sa.Column('day', sa.String(length=10), primary_key=False, nullable=False),
        sa.Column('pool', sa.String(length=80), primary_key=False, nullable=False),
        sa.Column('operation', sa.String(length=180), primary_key=False, nullable=False),
        sa.Column('kind', sa.String(length=16), primary_key=False, nullable=False),
        sa.Column('entitled', sa.Integer(), primary_key=False, nullable=True),
        sa.Column('reserved', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('consumed', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('created_at', sa.Integer(), primary_key=False, nullable=False),
        sa.UniqueConstraint('operation', 'pool', name='uq_quota_operation'),
    )
    op.create_table('quota_leases',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('device_id', sa.String(length=36), sa.ForeignKey('devices.id'), primary_key=False, nullable=False),
        sa.Column('child_id', sa.String(length=36), sa.ForeignKey('children.id'), primary_key=False, nullable=False),
        sa.Column('day', sa.String(length=10), primary_key=False, nullable=False),
        sa.Column('mode', sa.String(length=8), primary_key=False, nullable=False),
        sa.Column('epoch', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('version', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('expires_at', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('state', sa.String(length=8), primary_key=False, nullable=False),
        sa.Column('request_hash', sa.String(length=64), primary_key=False, nullable=False),
        sa.Column('envelope', sa.JSON(), primary_key=False, nullable=False),
        sa.CheckConstraint("mode IN ('online','offline') AND state IN ('open','closed')", name='ck_lease_state'),
    )
    op.create_index('ix_quota_leases_device_id', 'quota_leases', ['device_id'], unique=False)
    op.create_table('lease_allocations',
        sa.Column('lease_id', sa.String(length=36), sa.ForeignKey('quota_leases.id'), primary_key=True, nullable=False),
        sa.Column('pool', sa.String(length=80), primary_key=True, nullable=False),
        sa.Column('granted', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('consumed', sa.Integer(), primary_key=False, nullable=False),
        sa.CheckConstraint('granted > 0 AND consumed >= 0 AND consumed <= granted', name='ck_lease_amount'),
    )
    op.create_table('lease_receipts',
        sa.Column('lease_id', sa.String(length=36), sa.ForeignKey('quota_leases.id'), primary_key=True, nullable=False),
        sa.Column('sequence', sa.Integer(), primary_key=True, nullable=False),
        sa.Column('digest', sa.String(length=64), primary_key=False, nullable=False),
    )
    op.create_table('parent_tasks',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('child_id', sa.String(length=36), sa.ForeignKey('children.id'), primary_key=False, nullable=False),
        sa.Column('title', sa.String(length=80), primary_key=False, nullable=False),
        sa.Column('description_cipher', sa.LargeBinary(), primary_key=False, nullable=False),
        sa.Column('reward_sec', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('deadline', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('state', sa.String(length=12), primary_key=False, nullable=False),
        sa.Column('request_hash', sa.String(length=64), primary_key=False, nullable=False),
        sa.Column('approved_day', sa.String(length=10), primary_key=False, nullable=True),
        sa.CheckConstraint("reward_sec > 0 AND reward_sec <= 86400 AND state IN ('open','submitted','approved','rejected','expired')", name='ck_task_state'),
    )
    op.create_index('ix_parent_tasks_child_id', 'parent_tasks', ['child_id'], unique=False)
    op.create_table('parental_pauses',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('child_id', sa.String(length=36), sa.ForeignKey('children.id'), primary_key=False, nullable=False),
        sa.Column('starts_at', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('ends_at', sa.Integer(), primary_key=False, nullable=False),
        sa.Column('cancelled_at', sa.Integer(), primary_key=False, nullable=True),
    )
    op.create_index('ix_parental_pauses_child_id', 'parental_pauses', ['child_id'], unique=False)
    op.create_table('quota_warnings',
        sa.Column('child_id', sa.String(length=36), sa.ForeignKey('children.id'), primary_key=True, nullable=False),
        sa.Column('day', sa.String(length=10), primary_key=True, nullable=False),
        sa.Column('version', sa.Integer(), primary_key=True, nullable=False),
        sa.Column('threshold', sa.Integer(), primary_key=True, nullable=False),
        sa.Column('device_id', sa.String(length=36), sa.ForeignKey('devices.id'), primary_key=False, nullable=False),
    )
    op.execute("CREATE TRIGGER quota_ledger_immutable BEFORE UPDATE ON quota_ledger BEGIN SELECT RAISE(ABORT, 'immutable ledger'); END")


def downgrade():
    op.execute("DROP TRIGGER quota_ledger_immutable")
    op.drop_table('quota_warnings')
    op.drop_table('parental_pauses')
    op.drop_table('parent_tasks')
    op.drop_table('lease_receipts')
    op.drop_table('lease_allocations')
    op.drop_table('quota_leases')
    op.drop_table('quota_ledger')
    op.drop_table('quota_accounts')
