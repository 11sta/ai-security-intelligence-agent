"""Add versioned AI relevance assessments.

Revision ID: 20261008_0006
Revises: 20260928_0005
Create Date: 2026-10-08 00:00:00
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261008_0006"
down_revision = "20260928_0005"
branch_labels = None
depends_on = None

UUID = postgresql.UUID(as_uuid=True)
JSONB = postgresql.JSONB(astext_type=sa.Text())


def upgrade() -> None:
    op.create_table(
        "ai_relevance_assessments",
        sa.Column("id", UUID, primary_key=True, nullable=False),
        sa.Column("vulnerability_id", UUID, nullable=False),
        sa.Column("source_record_id", UUID, nullable=False),
        sa.Column("scope_status", sa.String(20), nullable=False),
        sa.Column("primary_label", sa.String(20), nullable=False),
        sa.Column("candidate_label", sa.String(20), nullable=False),
        sa.Column(
            "candidate_reasons", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")
        ),
        sa.Column(
            "matched_product_ids", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")
        ),
        sa.Column("mechanism_tags", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("defect_component", sa.String(255)),
        sa.Column(
            "affected_ai_products", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")
        ),
        sa.Column("relevance_confidence", sa.Float(), nullable=False),
        sa.Column("classification_confidence", sa.Float(), nullable=False),
        sa.Column("decision_method", sa.String(30), nullable=False),
        sa.Column("rule_version", sa.String(50), nullable=False),
        sa.Column("review_status", sa.String(30), nullable=False),
        sa.Column("evidence_refs", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_record_id"], ["source_records.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint(
            "source_record_id",
            "rule_version",
            "decision_method",
            name="uq_relevance_record_rule_method",
        ),
        sa.CheckConstraint(
            "scope_status IN ('include', 'review', 'exclude')",
            name="ck_relevance_scope_status",
        ),
        sa.CheckConstraint(
            "primary_label IN ('AI-core', 'AI-Apply', 'AI-supply', 'non-AI', 'unknown')",
            name="ck_relevance_primary_label",
        ),
        sa.CheckConstraint(
            "candidate_label IN ('AI-core', 'AI-Apply', 'AI-supply', 'non-AI', 'unknown')",
            name="ck_relevance_candidate_label",
        ),
        sa.CheckConstraint(
            "relevance_confidence >= 0 AND relevance_confidence <= 1",
            name="ck_relevance_confidence",
        ),
        sa.CheckConstraint(
            "classification_confidence >= 0 AND classification_confidence <= 1",
            name="ck_classification_confidence",
        ),
    )
    op.create_index(
        "ix_ai_relevance_assessments_vulnerability_id",
        "ai_relevance_assessments",
        ["vulnerability_id"],
    )
    op.create_index(
        "ix_ai_relevance_assessments_source_record_id",
        "ai_relevance_assessments",
        ["source_record_id"],
    )
    op.create_index(
        "ix_ai_relevance_assessments_scope_status",
        "ai_relevance_assessments",
        ["scope_status"],
    )
    op.create_index(
        "ix_ai_relevance_assessments_review_status",
        "ai_relevance_assessments",
        ["review_status"],
    )


def downgrade() -> None:
    op.drop_table("ai_relevance_assessments")
