"""A-only append-only replay audit; stop producers before schema maintenance."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261011_0011"
down_revision = "20261009_0010"
branch_labels = None
depends_on = None


def _prepare() -> sa.Connection:
    if op.get_context().as_sql:
        raise RuntimeError("0011 requires online PostgreSQL")
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        raise RuntimeError("0011 requires PostgreSQL transactional DDL")
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '15s'"))
    if not bind.scalar(sa.text("SELECT pg_try_advisory_xact_lock(1095322708, 1)")):
        raise RuntimeError("0011 ingestion writer busy")
    return bind


def upgrade() -> None:
    _prepare()
    op.create_table(
        "a_quarantine_replay_attempts",
        sa.Column("request", sa.String(80), primary_key=True),
        sa.Column(
            "source_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("a_sources.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "source_record_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("source_records.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        *[
            sa.Column(name, sa.String(64), nullable=False)
            for name in (
                "target_sha256",
                "permit_sha256",
                "plan_sha256",
                "raw_sha256",
                "parser_sha256",
            )
        ],
        sa.Column("parser_version", sa.String(80), nullable=False),
        sa.Column("operator", sa.String(80), nullable=False),
        sa.Column("old_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("outcome", sa.String(30), nullable=False),
        sa.Column("error_type", sa.String(100)),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "outcome IN ('succeeded', 'parse_failed', 'unknown_failed')", name="ck_replay_outcome"
        ),
    )
    op.create_index(
        "ix_a_quarantine_replay_attempts_source_record_id",
        "a_quarantine_replay_attempts",
        ["source_record_id"],
    )
    op.execute("""CREATE FUNCTION a_replay_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'replay audit is append-only'; END; $$""")
    op.execute("""CREATE TRIGGER a_replay_audit_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON a_quarantine_replay_attempts FOR EACH STATEMENT EXECUTE FUNCTION a_replay_audit_immutable()""")


def downgrade() -> None:
    bind = _prepare()
    if bind.scalar(sa.text("SELECT EXISTS(SELECT 1 FROM a_quarantine_replay_attempts)")):
        raise RuntimeError("0011 refuses to remove retained replay audit")
    op.drop_table("a_quarantine_replay_attempts")
    op.execute("DROP FUNCTION a_replay_audit_immutable()")
