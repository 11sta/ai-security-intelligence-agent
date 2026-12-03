"""Introduce two-phase cursors on source_checkpoints.

Revision ID: 20260926_0003
Revises: 20260926_0002
Create Date: 2026-09-27 00:00:00
"""

import sqlalchemy as sa
from alembic import op

revision = "20260926_0003"
down_revision = "20260926_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Rename the single cursor_value into observed_cursor, then add committed_cursor.
    # Existing rows (if any) treat their old cursor as both observed and committed,
    # which is safe for a fresh MVP: nothing has been partially processed.
    op.alter_column("source_checkpoints", "cursor_value", new_column_name="observed_cursor")
    op.add_column("source_checkpoints", sa.Column("committed_cursor", sa.Text()))
    op.add_column("source_checkpoints", sa.Column("window_start", sa.DateTime(timezone=True)))
    op.add_column(
        "source_checkpoints",
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
    )
    op.add_column(
        "source_checkpoints",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    # Backfill committed_cursor from observed_cursor for pre-existing rows.
    op.execute(
        "UPDATE source_checkpoints SET committed_cursor = observed_cursor "
        "WHERE committed_cursor IS NULL"
    )


def downgrade() -> None:
    op.drop_column("source_checkpoints", "updated_at")
    op.drop_column("source_checkpoints", "version")
    op.drop_column("source_checkpoints", "window_start")
    op.drop_column("source_checkpoints", "committed_cursor")
    op.alter_column("source_checkpoints", "observed_cursor", new_column_name="cursor_value")
