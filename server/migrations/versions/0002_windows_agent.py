"""windows agent control, approval requests, presence"""

import _ogk_rust

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    _ogk_rust.mig_0002_upgrade()


def downgrade():
    _ogk_rust.mig_0002_downgrade()
