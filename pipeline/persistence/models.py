import uuid
from datetime import datetime
from typing import Any, cast

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func
from sqlalchemy.types import CHAR, JSON, TypeEngine

from pipeline.persistence.base import Base


class UUIDType(TypeDecorator[uuid.UUID]):
    """UUID column that binds as a string on SQLite and as native UUID on Postgres.

    Production uses the PostgreSQL ``UUID`` type; the test suite runs on in-memory
    SQLite, which has no UUID type, so we store the canonical string form there.
    The ``process_bind_param`` conversion is what lets ``uuid.uuid4`` defaults work
    across both dialects.
    """

    impl = CHAR(36)
    cache_ok = True

    def load_dialect_impl(self, dialect: Dialect) -> TypeEngine[Any]:
        if dialect.name == "postgresql":
            return dialect.type_descriptor(UUID(as_uuid=True))
        return dialect.type_descriptor(CHAR(36))

    def process_bind_param(self, value: uuid.UUID | str | None, dialect: Dialect) -> uuid.UUID | str | None:
        if value is None:
            return value
        if dialect.name == "postgresql":
            return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
        return str(value)

    def process_result_value(self, value: uuid.UUID | str | None, dialect: Dialect) -> uuid.UUID | None:
        if value is None:
            return value
        if dialect.name == "postgresql":
            return cast(uuid.UUID, value)
        return uuid.UUID(str(value))


# JSONB cross-dialect: real JSONB on Postgres, plain JSON text on SQLite.
JSONBType = JSONB().with_variant(JSON, "sqlite")


class Source(Base):
    # C owns public.sources; A retains its UUID/config/cursor evidence model here.
    __tablename__ = "a_sources"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    code: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    adapter: Mapped[str] = mapped_column(String(100), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    config: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SourceCheckpoint(Base):
    __tablename__ = "source_checkpoints"
    __table_args__ = (UniqueConstraint("source_id", "cursor_type", name="uq_checkpoint_source_cursor"),)

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("a_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cursor_type: Mapped[str] = mapped_column(String(50), nullable=False)
    # Two-phase cursor: observed is "upstream has progressed to here"; committed is
    # "everything up to here is reliably persisted locally". They must never be
    # confused, otherwise a parser failure can silently drop records.
    observed_cursor: Mapped[str | None] = mapped_column(Text)
    committed_cursor: Mapped[str | None] = mapped_column(Text)
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    etag: Mapped[str | None] = mapped_column(String(512))
    last_modified: Mapped[str | None] = mapped_column(String(512))
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_change_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    status: Mapped[str] = mapped_column(String(30), default="active", nullable=False)


class IngestRun(Base):
    __tablename__ = "ingest_runs"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("a_sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(30), default="running", nullable=False)
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    records_fetched: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_new: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_updated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_duplicate: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_quarantined: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_failed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    http_requests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_type: Mapped[str | None] = mapped_column(String(100))
    error_message: Mapped[str | None] = mapped_column(Text)
    trace_id: Mapped[str | None] = mapped_column(String(128), index=True)


class SourceRecord(Base):
    __tablename__ = "source_records"
    __table_args__ = (
        UniqueConstraint("source_id", "native_id", "content_hash", name="uq_source_record_version"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("a_sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    native_id: Mapped[str] = mapped_column(String(255), nullable=False)
    canonical_url: Mapped[str | None] = mapped_column(Text)
    source_published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    content_type: Mapped[str] = mapped_column(String(255), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_object_uri: Mapped[str] = mapped_column(Text, nullable=False)
    schema_version: Mapped[str | None] = mapped_column(String(50))
    parser_version: Mapped[str | None] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(30), default="stored", nullable=False)
    processing_error_type: Mapped[str | None] = mapped_column(String(100))
    processing_error_message: Mapped[str | None] = mapped_column(Text)
    quarantined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    # ``processed`` marks that parse + entity upsert + outbox emission all committed
    # for this record. It is *not* the same as ``content_hash``: a record can be
    # stored (raw bytes saved, hash computed) but not yet processed (parser failed
    # mid-batch). The runner consults it on retry so a stored-but-unprocessed record
    # is re-processed instead of being skipped as a duplicate. The flag flips to True
    # in the same transaction as the outbox write (see the runner).
    processed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)


class QuarantineReplayAttempt(Base):
    """Append-only terminal replay audit; callers own the outer transaction."""

    __tablename__ = "a_quarantine_replay_attempts"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('succeeded', 'parse_failed', 'unknown_failed')", name="ck_replay_outcome"
        ),
    )

    request: Mapped[str] = mapped_column(String(80), primary_key=True)
    source_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("a_sources.id", ondelete="RESTRICT"), nullable=False
    )
    source_record_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("source_records.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    target_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    permit_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    plan_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    parser_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    parser_version: Mapped[str] = mapped_column(String(80), nullable=False)
    operator: Mapped[str] = mapped_column(String(80), nullable=False)
    old_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False)
    outcome: Mapped[str] = mapped_column(String(30), nullable=False)
    error_type: Mapped[str | None] = mapped_column(String(100))
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    canonical_cve: Mapped[str | None] = mapped_column(String(32), unique=True)
    title: Mapped[str | None] = mapped_column(String(500))
    summary: Mapped[str | None] = mapped_column(Text)
    ai_relevant: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    ai_category: Mapped[str | None] = mapped_column(String(100), index=True)
    status: Mapped[str] = mapped_column(String(30), default="active", nullable=False)
    entity_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    # The source ``dateUpdated`` of the record that last *won* the identity fields
    # (title/summary/status). Used as a version guard so a late-arriving older record
    # cannot overwrite a newer one (I6). NULL until the first identity upsert lands.
    source_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class Identifier(Base):
    __tablename__ = "identifiers"
    __table_args__ = (UniqueConstraint("identifier_type", "identifier_value", name="uq_identifier_global"),)

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    identifier_type: Mapped[str] = mapped_column(String(50), nullable=False)
    identifier_value: Mapped[str] = mapped_column(String(255), nullable=False)
    relation_type: Mapped[str] = mapped_column(String(30), default="primary", nullable=False)
    source_record_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("source_records.id", ondelete="SET NULL"), index=True
    )
    confidence: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FieldAssertion(Base):
    """Append-only field-level claim; resolver selects the current presentation value."""

    __tablename__ = "field_assertions"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    field_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    value_json: Mapped[dict] = mapped_column(JSONBType, nullable=False)
    source_record_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("source_records.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    source_name: Mapped[str] = mapped_column(String(100), nullable=False)
    extraction_method: Mapped[str] = mapped_column(String(30), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    evidence_pointer: Mapped[str | None] = mapped_column(Text)
    asserted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    is_current: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)


class AffectedProduct(Base):
    __tablename__ = "affected_products"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    vendor: Mapped[str | None] = mapped_column(String(255))
    product: Mapped[str | None] = mapped_column(String(255))
    ecosystem: Mapped[str | None] = mapped_column(String(100))
    package_name: Mapped[str | None] = mapped_column(String(255))
    purl: Mapped[str | None] = mapped_column(String(1000), index=True)
    cpe: Mapped[str | None] = mapped_column(String(1000))
    version_scheme: Mapped[str | None] = mapped_column(String(100))
    version_start: Mapped[str | None] = mapped_column(String(255))
    version_start_type: Mapped[str | None] = mapped_column(String(20))
    version_end: Mapped[str | None] = mapped_column(String(255))
    version_end_type: Mapped[str | None] = mapped_column(String(20))
    fixed_version: Mapped[str | None] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(30), default="affected", nullable=False)
    source_record_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("source_records.id", ondelete="RESTRICT"), nullable=False, index=True
    )


class RiskMetric(Base):
    __tablename__ = "risk_metrics"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    metric_type: Mapped[str] = mapped_column(String(30), nullable=False)
    metric_version: Mapped[str | None] = mapped_column(String(50))
    score: Mapped[float | None] = mapped_column(Float)
    percentile: Mapped[float | None] = mapped_column(Float)
    vector: Mapped[str | None] = mapped_column(String(1000))
    effective_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source: Mapped[str] = mapped_column(String(100), nullable=False)
    source_record_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("source_records.id", ondelete="RESTRICT"), nullable=False, index=True
    )


class Document(Base):
    # Immutable A facts, not C's mutable indexing/document delivery table.
    __tablename__ = "a_documents"
    __table_args__ = (
        UniqueConstraint("source_id", "native_id", "content_hash", name="uq_document_version"),
        UniqueConstraint("logical_id", "version", name="uq_document_logical_version"),
        CheckConstraint("version >= 1", name="ck_document_positive_version"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    source_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("a_sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    native_id: Mapped[str] = mapped_column(String(255), nullable=False)
    document_type: Mapped[str] = mapped_column(String(30), nullable=False)
    title: Mapped[str | None] = mapped_column(String(1000))
    language: Mapped[str | None] = mapped_column(String(20))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    canonical_url: Mapped[str | None] = mapped_column(Text)
    raw_object_uri: Mapped[str] = mapped_column(Text, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    ai_relevance_score: Mapped[float | None] = mapped_column(Float)
    # Additive: legacy metadata-only rows remain valid and are not fabricated/backfilled.
    logical_id: Mapped[uuid.UUID | None] = mapped_column(UUIDType, index=True)
    version: Mapped[int | None] = mapped_column(Integer)
    source_record_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("source_records.id", ondelete="RESTRICT"), index=True
    )
    summary: Mapped[str | None] = mapped_column(Text)
    body_text: Mapped[str | None] = mapped_column(Text)
    body_kind: Mapped[str | None] = mapped_column(String(20))
    document_metadata: Mapped[dict | None] = mapped_column("document_metadata", JSONBType)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class OutboxEvent(Base):
    __tablename__ = "outbox_events"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(30), nullable=False)
    entity_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False, index=True)
    entity_version: Mapped[int] = mapped_column(Integer, nullable=False)
    changed_fields: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    evidence_ids: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    payload: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(10), default="1.0", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    publish_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class AIRelevanceAssessment(Base):
    """Versioned, evidence-backed AI relevance decision for one source record."""

    __tablename__ = "ai_relevance_assessments"
    __table_args__ = (
        UniqueConstraint(
            "source_record_id",
            "rule_version",
            "decision_method",
            name="uq_relevance_record_rule_method",
        ),
        CheckConstraint(
            "scope_status IN ('include', 'review', 'exclude')",
            name="ck_relevance_scope_status",
        ),
        CheckConstraint(
            "primary_label IN ('AI-core', 'AI-Apply', 'AI-supply', 'non-AI', 'unknown')",
            name="ck_relevance_primary_label",
        ),
        CheckConstraint(
            "candidate_label IN ('AI-core', 'AI-Apply', 'AI-supply', 'non-AI', 'unknown')",
            name="ck_relevance_candidate_label",
        ),
        CheckConstraint(
            "relevance_confidence >= 0 AND relevance_confidence <= 1",
            name="ck_relevance_confidence",
        ),
        CheckConstraint(
            "classification_confidence >= 0 AND classification_confidence <= 1",
            name="ck_classification_confidence",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_record_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType,
        ForeignKey("source_records.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    scope_status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    primary_label: Mapped[str] = mapped_column(String(20), nullable=False)
    candidate_label: Mapped[str] = mapped_column(String(20), nullable=False)
    candidate_reasons: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    matched_product_ids: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    mechanism_tags: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    defect_component: Mapped[str | None] = mapped_column(String(255))
    affected_ai_products: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    relevance_confidence: Mapped[float] = mapped_column(Float, nullable=False)
    classification_confidence: Mapped[float] = mapped_column(Float, nullable=False)
    decision_method: Mapped[str] = mapped_column(String(30), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(50), nullable=False)
    review_status: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    evidence_refs: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EventReceipt(Base):
    """One durable acknowledgement per registered consumer and event."""

    __tablename__ = "event_receipts"
    __table_args__ = (UniqueConstraint("consumer", "event_id", name="uq_event_receipt_consumer_event"),)

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    consumer: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    event_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("outbox_events.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    acknowledged_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
