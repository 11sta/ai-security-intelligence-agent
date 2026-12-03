"""Add durable per-consumer Outbox acknowledgements.

Revision ID: 20261008_0008
Revises: 20261008_0007
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261008_0008"
down_revision = "20261008_0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "event_receipts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("consumer", sa.String(100), nullable=False),
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "acknowledged_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(["event_id"], ["outbox_events.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("consumer", "event_id", name="uq_event_receipt_consumer_event"),
    )
    op.create_index("ix_event_receipts_consumer", "event_receipts", ["consumer"])
    op.create_index("ix_event_receipts_event_id", "event_receipts", ["event_id"])


def downgrade() -> None:
    op.drop_table("event_receipts")
