"""Create the backend foundation schema."""

from alembic import op
import sqlalchemy as sa


revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'operation_receipts',
        sa.Column('scope', sa.String(length=64), nullable=False),
        sa.Column('request_hash', sa.String(length=64), nullable=False),
        sa.Column('result_ref', sa.String(length=64), nullable=False),
        sa.Column('expires_at', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('scope'),
    )
    op.create_index(op.f('ix_operation_receipts_expires_at'), 'operation_receipts', ['expires_at'], unique=False)

    op.create_table(
        'outbox',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('topic', sa.String(length=64), nullable=False),
        sa.Column('target', sa.String(length=36), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.Integer(), nullable=False),
        sa.Column('delivered_at', sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_table(
        'rate_buckets',
        sa.Column('subject', sa.String(length=64), nullable=False),
        sa.Column('window_start', sa.Integer(), nullable=False),
        sa.Column('expires_at', sa.Integer(), nullable=False),
        sa.Column('hits', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('subject'),
    )
    op.create_index(op.f('ix_rate_buckets_expires_at'), 'rate_buckets', ['expires_at'], unique=False)

    op.create_table(
        'users',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('role', sa.String(length=12), nullable=False),
        sa.Column('login_normalized', sa.String(length=120), nullable=False),
        sa.Column('password_hash', sa.String(length=256), nullable=False),
        sa.Column('failed_count', sa.Integer(), nullable=False),
        sa.Column('locked_until', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.Integer(), nullable=False),
        sa.CheckConstraint("role IN ('parent','admin','child-view')", name='ck_user_role'),
        sa.CheckConstraint('failed_count >= 0', name='ck_login_failures'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('login_normalized'),
    )
    op.create_table(
        'parent_profiles',
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('display_name', sa.String(length=120), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id']),
        sa.PrimaryKeyConstraint('user_id'),
    )
    op.create_table(
        'recovery_codes',
        sa.Column('code_hash', sa.String(length=64), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('used_at', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.id']),
        sa.PrimaryKeyConstraint('code_hash'),
    )
    op.create_index(op.f('ix_recovery_codes_user_id'), 'recovery_codes', ['user_id'], unique=False)

    op.create_table(
        'totp_credentials',
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('encrypted_secret', sa.LargeBinary(), nullable=False),
        sa.Column('pending_until', sa.Integer(), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('last_step', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.id']),
        sa.PrimaryKeyConstraint('user_id'),
    )
    op.create_table(
        'children',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('parent_id', sa.String(length=36), nullable=False),
        sa.Column('nickname', sa.String(length=64), nullable=False),
        sa.Column('age_band', sa.String(length=5), nullable=False),
        sa.Column('timezone', sa.String(length=80), nullable=False),
        sa.Column('lifecycle', sa.String(length=16), nullable=False),
        sa.Column('data_epoch', sa.Integer(), nullable=False),
        sa.CheckConstraint("age_band = '6-11'", name='ck_child_age_band'),
        sa.CheckConstraint("lifecycle IN ('active','deleting') AND data_epoch > 0", name='ck_child_state'),
        sa.ForeignKeyConstraint(['parent_id'], ['parent_profiles.user_id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_children_parent_id', 'children', ['parent_id', 'id'], unique=False)

    op.create_table(
        'audit_logs',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('actor', sa.String(length=36), nullable=False),
        sa.Column('action', sa.String(length=64), nullable=False),
        sa.Column('child_id', sa.String(length=36), nullable=True),
        sa.Column('target', sa.String(length=36), nullable=False),
        sa.Column('timestamp', sa.Integer(), nullable=False),
        sa.Column('source_ip_cipher', sa.LargeBinary(), nullable=True),
        sa.Column('old_redacted', sa.JSON(), nullable=True),
        sa.Column('new_redacted', sa.JSON(), nullable=True),
        sa.ForeignKeyConstraint(['child_id'], ['children.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_audit_child_time', 'audit_logs', ['child_id', 'timestamp'], unique=False)

    op.create_table(
        'auth_sessions',
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('child_scope_id', sa.String(length=36), nullable=True),
        sa.Column('role', sa.String(length=12), nullable=False),
        sa.Column('csrf_hash', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.Integer(), nullable=False),
        sa.Column('expires_at', sa.Integer(), nullable=False),
        sa.Column('revoked_at', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['child_scope_id'], ['children.id']),
        sa.ForeignKeyConstraint(['user_id'], ['users.id']),
        sa.PrimaryKeyConstraint('token_hash'),
    )
    op.create_index('ix_sessions_user_expiry', 'auth_sessions', ['user_id', 'expires_at'], unique=False)

    op.create_table(
        'devices',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('child_id', sa.String(length=36), nullable=False),
        sa.Column('installation_fingerprint_hash', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=12), nullable=False),
        sa.Column('enrolled_at', sa.Integer(), nullable=False),
        sa.Column('last_seen', sa.Integer(), nullable=True),
        sa.Column('current_policy_version', sa.Integer(), nullable=False),
        sa.Column('credential_epoch', sa.Integer(), nullable=False),
        sa.CheckConstraint("status IN ('active','revoked') AND credential_epoch > 0", name='ck_device_state'),
        sa.ForeignKeyConstraint(['child_id'], ['children.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('installation_fingerprint_hash'),
    )
    op.create_index('ix_devices_child_status', 'devices', ['child_id', 'status'], unique=False)

    op.create_table(
        'policies',
        sa.Column('child_id', sa.String(length=36), nullable=False),
        sa.Column('current_version', sa.Integer(), nullable=False),
        sa.CheckConstraint('current_version >= 1', name='ck_policy_head'),
        sa.ForeignKeyConstraint(['child_id'], ['children.id']),
        sa.PrimaryKeyConstraint('child_id'),
    )
    op.create_table(
        'device_credentials',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('device_id', sa.String(length=36), nullable=False),
        sa.Column('access_hash', sa.String(length=64), nullable=False),
        sa.Column('refresh_hash', sa.String(length=64), nullable=False),
        sa.Column('access_expires', sa.Integer(), nullable=False),
        sa.Column('refresh_expires', sa.Integer(), nullable=False),
        sa.Column('token_family', sa.String(length=36), nullable=False),
        sa.Column('rotated_at', sa.Integer(), nullable=True),
        sa.Column('revoked_at', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['device_id'], ['devices.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('access_hash'),
        sa.UniqueConstraint('refresh_hash'),
    )
    op.create_index(op.f('ix_device_credentials_device_id'), 'device_credentials', ['device_id'], unique=False)
    op.create_index(op.f('ix_device_credentials_token_family'), 'device_credentials', ['token_family'], unique=False)

    op.create_table(
        'device_policy_keys',
        sa.Column('device_id', sa.String(length=36), nullable=False),
        sa.Column('key_id', sa.String(length=36), nullable=False),
        sa.Column('encrypted_hmac_key', sa.LargeBinary(), nullable=False),
        sa.Column('activate_at', sa.Integer(), nullable=True),
        sa.Column('retire_at', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['device_id'], ['devices.id']),
        sa.PrimaryKeyConstraint('device_id', 'key_id'),
    )
    op.create_index('uq_device_current_key', 'device_policy_keys', ['device_id'], unique=True, sqlite_where=sa.text('activate_at IS NOT NULL AND retire_at IS NULL'))
    op.create_index('uq_device_pending_key', 'device_policy_keys', ['device_id'], unique=True, sqlite_where=sa.text('activate_at IS NULL AND retire_at IS NULL'))

    op.create_table(
        'enrollments',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('code_hash', sa.String(length=64), nullable=False),
        sa.Column('parent_id', sa.String(length=36), nullable=False),
        sa.Column('child_id', sa.String(length=36), nullable=False),
        sa.Column('device_id', sa.String(length=36), nullable=True),
        sa.Column('consent_version', sa.String(length=32), nullable=False),
        sa.Column('consent_at', sa.Integer(), nullable=False),
        sa.Column('expires_at', sa.Integer(), nullable=False),
        sa.Column('used_at', sa.Integer(), nullable=True),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.CheckConstraint('attempts BETWEEN 0 AND 5', name='ck_enroll_attempts'),
        sa.ForeignKeyConstraint(['child_id'], ['children.id']),
        sa.ForeignKeyConstraint(['device_id'], ['devices.id']),
        sa.ForeignKeyConstraint(['parent_id'], ['parent_profiles.user_id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('code_hash'),
        sa.UniqueConstraint('device_id'),
    )
    op.create_table(
        'policy_versions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('child_id', sa.String(length=36), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('digest', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.Integer(), nullable=False),
        sa.Column('effective_at', sa.Integer(), nullable=False),
        sa.CheckConstraint('version >= 1', name='ck_policy_version'),
        sa.ForeignKeyConstraint(['child_id'], ['policies.child_id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('child_id', 'version', name='uq_child_policy_version'),
    )
    op.create_table(
        'reauth_capabilities',
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('session_hash', sa.String(length=64), nullable=False),
        sa.Column('purpose', sa.String(length=32), nullable=False),
        sa.Column('expires_at', sa.Integer(), nullable=False),
        sa.Column('used_at', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['session_hash'], ['auth_sessions.token_hash']),
        sa.PrimaryKeyConstraint('token_hash'),
    )
    op.create_table(
        'events',
        sa.Column('ts', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.String(length=36), nullable=False),
        sa.Column('child_id', sa.String(length=36), nullable=False),
        sa.Column('type', sa.String(length=24), nullable=False),
        sa.Column('subject', sa.String(length=253), nullable=False),
        sa.Column('duration_sec', sa.Integer(), nullable=False),
        sa.Column('policy_id', sa.String(length=36), nullable=False),
        sa.CheckConstraint("type IN ('app_start', 'app_stop', 'domain_query', 'blocked_app', 'blocked_domain', 'quota_warning', 'locked', 'unlock_request', 'override_granted')", name='ck_event_type'),
        sa.CheckConstraint('duration_sec >= 0', name='ck_event_duration'),
        sa.ForeignKeyConstraint(['child_id'], ['children.id']),
        sa.ForeignKeyConstraint(['device_id'], ['devices.id']),
        sa.ForeignKeyConstraint(['policy_id'], ['policy_versions.id']),
    )
    op.create_index('ix_events_child_ts', 'events', ['child_id', 'ts'], unique=False)
    op.create_index('ix_events_child_type_ts', 'events', ['child_id', 'type', 'ts'], unique=False)
    op.execute("""
        CREATE TRIGGER policy_version_immutable
        BEFORE UPDATE ON policy_versions
        BEGIN
            SELECT RAISE(ABORT, 'policy versions are immutable');
        END
    """)


def downgrade():
    op.execute('DROP TRIGGER policy_version_immutable')
    op.drop_table('events')
    op.drop_table('reauth_capabilities')
    op.drop_table('policy_versions')
    op.drop_table('enrollments')
    op.drop_table('device_policy_keys')
    op.drop_table('device_credentials')
    op.drop_table('policies')
    op.drop_table('devices')
    op.drop_table('auth_sessions')
    op.drop_table('audit_logs')
    op.drop_table('children')
    op.drop_table('totp_credentials')
    op.drop_table('recovery_codes')
    op.drop_table('parent_profiles')
    op.drop_table('users')
    op.drop_table('rate_buckets')
    op.drop_table('outbox')
    op.drop_table('operation_receipts')
