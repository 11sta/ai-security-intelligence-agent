"""Free C's table/index names without copying or rewriting A facts.

Online PostgreSQL only. Stop old A processes before applying to business storage:
the old binaries still query sources/documents. No C table is adopted or deleted.
"""

import sqlalchemy as sa
from alembic import op

revision = "20261009_0010"
down_revision = "20261009_0009"
branch_labels = None
depends_on = None

DOC_INDEXES = (
    "ix_documents_source_id",
    "ix_documents_logical_id",
    "ix_documents_source_record_id",
)


def _prepare() -> sa.Connection:
    if op.get_context().as_sql:
        raise RuntimeError("0010 requires online table ownership/precondition checks")
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        raise RuntimeError("0010 requires PostgreSQL transactional DDL")
    bind.execute(sa.text("SET LOCAL lock_timeout = '5s'"))
    bind.execute(sa.text("SET LOCAL statement_timeout = '15s'"))
    # Frozen key matches the ingestion writer gate. Try once before any DDL lock;
    # contention rolls the migration back, never queues/retries against a live run.
    acquired = bind.scalar(sa.text("SELECT pg_try_advisory_xact_lock(1095322708, 1)"))
    if not acquired:
        raise RuntimeError("0010 ingestion writer busy; pause, do not automatically retry")
    return bind


def _check_tables(bind: sa.Connection, *, reverse: bool) -> None:
    inspector = sa.inspect(bind)
    existing = set(inspector.get_table_names(schema="public"))
    origin = ("a_sources", "a_documents") if reverse else ("sources", "documents")
    destination = ("sources", "documents") if reverse else ("a_sources", "a_documents")
    if not set(origin) <= existing or set(destination) & existing:
        raise RuntimeError("0010 table-name conflict/missing A table; no table overwritten")
    for name, fields in zip(
        origin,
        (
            {"id", "code", "adapter", "config"},
            {"id", "native_id", "source_id", "raw_object_uri", "logical_id"},
        ),
        strict=True,
    ):
        columns = {c["name"]: c for c in inspector.get_columns(name, schema="public")}
        if not fields <= columns.keys() or not isinstance(columns["id"]["type"], sa.UUID):
            raise RuntimeError("0010 refuses a non-A table; inspect schema ownership")
    expected_prefix = "a_" if reverse else ""
    if (
        inspector.get_pk_constraint(origin[0], schema="public")["name"]
        != expected_prefix + "sources_pkey"
    ):
        raise RuntimeError("0010 unexpected A source primary key; inspect before migration")
    if (
        inspector.get_pk_constraint(origin[1], schema="public")["name"]
        != expected_prefix + "documents_pkey"
    ):
        raise RuntimeError("0010 unexpected A document primary key; inspect before migration")


def upgrade() -> None:
    bind = _prepare()
    _check_tables(bind, reverse=False)
    op.rename_table("sources", "a_sources", schema="public")
    op.rename_table("documents", "a_documents", schema="public")
    # PG foreign keys follow table OIDs, retaining UUIDs/rows and all references.
    # PK/unique backing indexes must also release names for C create_all.
    op.execute("ALTER TABLE public.a_sources RENAME CONSTRAINT sources_pkey TO a_sources_pkey")
    op.execute(
        "ALTER TABLE public.a_sources RENAME CONSTRAINT sources_code_key TO a_sources_code_key"
    )
    op.execute(
        "ALTER TABLE public.a_documents RENAME CONSTRAINT documents_pkey TO a_documents_pkey"
    )
    for name in DOC_INDEXES:
        # All identifiers come from the fixed tuple above, never external data.
        op.execute(
            sa.text(f'ALTER INDEX public."{name}" RENAME TO "{name.replace("ix_", "ix_a_", 1)}"')
        )


def downgrade() -> None:
    bind = _prepare()
    # If C tables now occupy the freed names, abort before changing anything.
    _check_tables(bind, reverse=True)
    for name in DOC_INDEXES:
        renamed = name.replace("ix_", "ix_a_", 1)
        op.execute(sa.text(f'ALTER INDEX public."{renamed}" RENAME TO "{name}"'))
    op.execute(
        "ALTER TABLE public.a_documents RENAME CONSTRAINT a_documents_pkey TO documents_pkey"
    )
    op.execute(
        "ALTER TABLE public.a_sources RENAME CONSTRAINT a_sources_code_key TO sources_code_key"
    )
    op.execute("ALTER TABLE public.a_sources RENAME CONSTRAINT a_sources_pkey TO sources_pkey")
    op.rename_table("a_documents", "documents", schema="public")
    op.rename_table("a_sources", "sources", schema="public")
