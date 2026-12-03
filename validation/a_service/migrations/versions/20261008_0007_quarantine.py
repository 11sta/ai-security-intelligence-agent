"""Add traceable per-record quarantine state.

Revision ID: 20261008_0007
Revises: 20261008_0006
Create Date: 2026-10-08 00:10:00
"""

import sqlalchemy as sa
from alembic import op

revision = "20261008_0007"
down_revision = "20261008_0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "ingest_runs",
        sa.Column(
            "records_quarantined",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.add_column("source_records", sa.Column("processing_error_type", sa.String(100)))
    op.add_column("source_records", sa.Column("processing_error_message", sa.Text()))
    op.add_column("source_records", sa.Column("quarantined_at", sa.DateTime(timezone=True)))
    op.create_index("ix_source_records_quarantined_at", "source_records", ["quarantined_at"])


def downgrade() -> None:
    op.drop_index("ix_source_records_quarantined_at", table_name="source_records")
    op.drop_column("source_records", "quarantined_at")
    op.drop_column("source_records", "processing_error_message")
    op.drop_column("source_records", "processing_error_type")
    op.drop_column("ingest_runs", "records_quarantined")
