"""Add immutable document content versions without rewriting legacy evidence."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261009_0009"
down_revision = "20261008_0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for column in (
        sa.Column("logical_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("version", sa.Integer(), nullable=True),
        sa.Column("source_record_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("body_text", sa.Text(), nullable=True),
        sa.Column("body_kind", sa.String(20), nullable=True),
        sa.Column("document_metadata", postgresql.JSONB(), nullable=True),
    ):
        op.add_column("documents", column)
    op.create_foreign_key(
        "fk_document_source_record",
        "documents",
        "source_records",
        ["source_record_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_index("ix_documents_logical_id", "documents", ["logical_id"])
    op.create_index("ix_documents_source_record_id", "documents", ["source_record_id"])
    op.create_unique_constraint(
        "uq_document_logical_version", "documents", ["logical_id", "version"]
    )
    op.create_check_constraint("ck_document_positive_version", "documents", "version >= 1")


def downgrade() -> None:
    op.drop_constraint("ck_document_positive_version", "documents", type_="check")
    op.drop_constraint("uq_document_logical_version", "documents", type_="unique")
    op.drop_index("ix_documents_source_record_id", table_name="documents")
    op.drop_index("ix_documents_logical_id", table_name="documents")
    op.drop_constraint("fk_document_source_record", "documents", type_="foreignkey")
    for name in (
        "document_metadata",
        "body_kind",
        "body_text",
        "summary",
        "source_record_id",
        "version",
        "logical_id",
    ):
        op.drop_column("documents", name)
