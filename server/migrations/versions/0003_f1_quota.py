"""f1 quota ledger, counters, reservations, pauses, warnings"""

import _ogk_rust

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    _ogk_rust.mig_0003_upgrade()


def downgrade():
    _ogk_rust.mig_0003_downgrade()
