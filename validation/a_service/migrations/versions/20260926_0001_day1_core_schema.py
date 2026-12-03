"""Create Day 1 core ingestion schema.

Revision ID: 20260926_0001
Revises:
Create Date: 2026-09-26 00:00:00
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20260926_0001"
down_revision = None
branch_labels = None
depends_on = None

UUID = postgresql.UUID(as_uuid=True)
JSONB = postgresql.JSONB(astext_type=sa.Text())


def _id() -> sa.Column:
    return sa.Column("id", UUID, primary_key=True, nullable=False)


def upgrade() -> None:
    op.create_table(
        "sources",
        _id(),
        sa.Column("code", sa.String(100), nullable=False, unique=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("category", sa.String(100), nullable=False),
        sa.Column("adapter", sa.String(100), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("config", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="50"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_table(
        "source_checkpoints",
        _id(),
        sa.Column("source_id", UUID, nullable=False),
        sa.Column("cursor_type", sa.String(50), nullable=False),
        sa.Column("cursor_value", sa.Text()),
        sa.Column("window_end", sa.DateTime(timezone=True)),
        sa.Column("etag", sa.String(512)),
        sa.Column("last_modified", sa.String(512)),
        sa.Column("last_checked_at", sa.DateTime(timezone=True)),
        sa.Column("last_success_at", sa.DateTime(timezone=True)),
        sa.Column("last_change_at", sa.DateTime(timezone=True)),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(30), nullable=False, server_default="active"),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("source_id", "cursor_type", name="uq_checkpoint_source_cursor"),
    )
    op.create_index("ix_source_checkpoints_source_id", "source_checkpoints", ["source_id"])
    op.create_table(
        "ingest_runs",
        _id(),
        sa.Column("source_id", UUID, nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(30), nullable=False, server_default="running"),
        sa.Column("window_start", sa.DateTime(timezone=True)),
        sa.Column("window_end", sa.DateTime(timezone=True)),
        *[
            sa.Column(name, sa.Integer(), nullable=False, server_default="0")
            for name in (
                "records_fetched",
                "records_new",
                "records_updated",
                "records_duplicate",
                "records_failed",
                "http_requests",
                "retry_count",
            )
        ],
        sa.Column("error_type", sa.String(100)),
        sa.Column("error_message", sa.Text()),
        sa.Column("trace_id", sa.String(128)),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="RESTRICT"),
    )
    op.create_index("ix_ingest_runs_source_id", "ingest_runs", ["source_id"])
    op.create_index("ix_ingest_runs_trace_id", "ingest_runs", ["trace_id"])
    op.create_table(
        "source_records",
        _id(),
        sa.Column("source_id", UUID, nullable=False),
        sa.Column("native_id", sa.String(255), nullable=False),
        sa.Column("canonical_url", sa.Text()),
        sa.Column("source_published_at", sa.DateTime(timezone=True)),
        sa.Column("source_modified_at", sa.DateTime(timezone=True)),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("content_type", sa.String(255), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("raw_object_uri", sa.Text(), nullable=False),
        sa.Column("schema_version", sa.String(50)),
        sa.Column("parser_version", sa.String(50)),
        sa.Column("status", sa.String(30), nullable=False, server_default="stored"),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint(
            "source_id", "native_id", "content_hash", name="uq_source_record_version"
        ),
    )
    op.create_index("ix_source_records_source_id", "source_records", ["source_id"])
    op.create_table(
        "vulnerabilities",
        _id(),
        sa.Column("canonical_cve", sa.String(32), unique=True),
        sa.Column("title", sa.String(500)),
        sa.Column("summary", sa.Text()),
        sa.Column("ai_relevant", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("ai_category", sa.String(100)),
        sa.Column("status", sa.String(30), nullable=False, server_default="active"),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "last_updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_vulnerabilities_ai_relevant", "vulnerabilities", ["ai_relevant"])
    op.create_index("ix_vulnerabilities_ai_category", "vulnerabilities", ["ai_category"])
    op.create_table(
        "identifiers",
        _id(),
        sa.Column("vulnerability_id", UUID, nullable=False),
        sa.Column("identifier_type", sa.String(50), nullable=False),
        sa.Column("identifier_value", sa.String(255), nullable=False),
        sa.Column("relation_type", sa.String(30), nullable=False, server_default="primary"),
        sa.Column("source_record_id", UUID),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_record_id"], ["source_records.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("identifier_type", "identifier_value", name="uq_identifier_global"),
    )
    op.create_index("ix_identifiers_vulnerability_id", "identifiers", ["vulnerability_id"])
    op.create_index("ix_identifiers_source_record_id", "identifiers", ["source_record_id"])


def downgrade() -> None:
    op.drop_table("identifiers")
    op.drop_table("vulnerabilities")
    op.drop_table("source_records")
    op.drop_table("ingest_runs")
    op.drop_table("source_checkpoints")
    op.drop_table("sources")
