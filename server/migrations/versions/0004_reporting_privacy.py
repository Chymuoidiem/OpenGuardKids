"""reporting privacy events and approval request device tracking"""

import _ogk_rust

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    _ogk_rust.mig_0004_upgrade()


def downgrade():
    _ogk_rust.mig_0004_downgrade()
