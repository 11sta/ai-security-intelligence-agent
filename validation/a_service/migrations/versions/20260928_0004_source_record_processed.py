"""Add source_records.processed to separate "stored" from "fully processed".

Revision ID: 20260928_0004
Revises: 20260926_0003
Create Date: 2026-09-28 00:00:00
"""

import sqlalchemy as sa
from alembic import op

revision = "20260928_0004"
down_revision = "20260926_0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "source_records",
        sa.Column("processed", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.create_index("ix_source_records_processed", "source_records", ["processed"])


def downgrade() -> None:
    op.drop_index("ix_source_records_processed", table_name="source_records")
    op.drop_column("source_records", "processed")
