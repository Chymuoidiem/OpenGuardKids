"""heartbeat quota_used_sec and activity_logs child_id"""

import _ogk_rust

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    _ogk_rust.mig_0005_upgrade()


def downgrade():
    _ogk_rust.mig_0005_downgrade()
