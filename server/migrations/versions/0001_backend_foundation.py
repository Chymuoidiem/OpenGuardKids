"""backend foundation schema

Revision ID: 0001
Revises:
Create Date: 2026-04-06
"""

import _ogk_rust

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    _ogk_rust.mig_0001_upgrade()


def downgrade():
    _ogk_rust.mig_0001_downgrade()
