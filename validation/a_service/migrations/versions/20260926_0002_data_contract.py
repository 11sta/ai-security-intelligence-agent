"""Add provenance, package-version, document and outbox contracts.

Revision ID: 20260926_0002
Revises: 20260926_0001
Create Date: 2026-09-26 00:00:00
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20260926_0002"
down_revision = "20260926_0001"
branch_labels = None
depends_on = None

UUID = postgresql.UUID(as_uuid=True)
JSONB = postgresql.JSONB(astext_type=sa.Text())


def _id() -> sa.Column:
    return sa.Column("id", UUID, primary_key=True, nullable=False)


def upgrade() -> None:
    op.add_column(
        "vulnerabilities",
        sa.Column("entity_version", sa.Integer(), nullable=False, server_default="1"),
    )

    op.create_table(
        "field_assertions",
        _id(),
        sa.Column("vulnerability_id", UUID, nullable=False),
        sa.Column("field_name", sa.String(100), nullable=False),
        sa.Column("value_json", JSONB, nullable=False),
        sa.Column("source_record_id", UUID, nullable=False),
        sa.Column("source_name", sa.String(100), nullable=False),
        sa.Column("extraction_method", sa.String(30), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("evidence_pointer", sa.Text()),
        sa.Column(
            "asserted_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("valid_from", sa.DateTime(timezone=True)),
        sa.Column("valid_to", sa.DateTime(timezone=True)),
        sa.Column("is_current", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_record_id"], ["source_records.id"], ondelete="RESTRICT"),
    )
    op.create_index(
        "ix_field_assertions_vulnerability_id", "field_assertions", ["vulnerability_id"]
    )
    op.create_index("ix_field_assertions_field_name", "field_assertions", ["field_name"])
    op.create_index(
        "ix_field_assertions_source_record_id", "field_assertions", ["source_record_id"]
    )
    op.create_index("ix_field_assertions_is_current", "field_assertions", ["is_current"])

    op.create_table(
        "affected_products",
        _id(),
        sa.Column("vulnerability_id", UUID, nullable=False),
        sa.Column("vendor", sa.String(255)),
        sa.Column("product", sa.String(255)),
        sa.Column("ecosystem", sa.String(100)),
        sa.Column("package_name", sa.String(255)),
        sa.Column("purl", sa.String(1000)),
        sa.Column("cpe", sa.String(1000)),
        sa.Column("version_scheme", sa.String(100)),
        sa.Column("version_start", sa.String(255)),
        sa.Column("version_start_type", sa.String(20)),
        sa.Column("version_end", sa.String(255)),
        sa.Column("version_end_type", sa.String(20)),
        sa.Column("fixed_version", sa.String(255)),
        sa.Column("status", sa.String(30), nullable=False, server_default="affected"),
        sa.Column("source_record_id", UUID, nullable=False),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_record_id"], ["source_records.id"], ondelete="RESTRICT"),
    )
    op.create_index(
        "ix_affected_products_vulnerability_id", "affected_products", ["vulnerability_id"]
    )
    op.create_index("ix_affected_products_purl", "affected_products", ["purl"])
    op.create_index(
        "ix_affected_products_source_record_id", "affected_products", ["source_record_id"]
    )

    op.create_table(
        "risk_metrics",
        _id(),
        sa.Column("vulnerability_id", UUID, nullable=False),
        sa.Column("metric_type", sa.String(30), nullable=False),
        sa.Column("metric_version", sa.String(50)),
        sa.Column("score", sa.Float()),
        sa.Column("percentile", sa.Float()),
        sa.Column("vector", sa.String(1000)),
        sa.Column("effective_date", sa.DateTime(timezone=True)),
        sa.Column("source", sa.String(100), nullable=False),
        sa.Column("source_record_id", UUID, nullable=False),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_record_id"], ["source_records.id"], ondelete="RESTRICT"),
    )
    op.create_index("ix_risk_metrics_vulnerability_id", "risk_metrics", ["vulnerability_id"])
    op.create_index("ix_risk_metrics_source_record_id", "risk_metrics", ["source_record_id"])

    op.create_table(
        "documents",
        _id(),
        sa.Column("source_id", UUID, nullable=False),
        sa.Column("native_id", sa.String(255), nullable=False),
        sa.Column("document_type", sa.String(30), nullable=False),
        sa.Column("title", sa.String(1000)),
        sa.Column("language", sa.String(20)),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.Column("updated_at", sa.DateTime(timezone=True)),
        sa.Column("canonical_url", sa.Text()),
        sa.Column("raw_object_uri", sa.Text(), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("ai_relevance_score", sa.Float()),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("source_id", "native_id", "content_hash", name="uq_document_version"),
    )
    op.create_index("ix_documents_source_id", "documents", ["source_id"])

    op.create_table(
        "outbox_events",
        _id(),
        sa.Column("event_type", sa.String(50), nullable=False),
        sa.Column("entity_type", sa.String(30), nullable=False),
        sa.Column("entity_id", UUID, nullable=False),
        sa.Column("entity_version", sa.Integer(), nullable=False),
        sa.Column("changed_fields", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("evidence_ids", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("payload", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("schema_version", sa.String(10), nullable=False, server_default="1.0"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.Column("publish_attempts", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_index("ix_outbox_events_event_type", "outbox_events", ["event_type"])
    op.create_index("ix_outbox_events_entity_id", "outbox_events", ["entity_id"])


def downgrade() -> None:
    op.drop_table("outbox_events")
    op.drop_table("documents")
    op.drop_table("risk_metrics")
    op.drop_table("affected_products")
    op.drop_table("field_assertions")
    op.drop_column("vulnerabilities", "entity_version")
