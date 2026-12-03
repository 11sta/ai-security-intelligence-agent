"""Read-only, provenance-preserving APIs consumed by B and C."""

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import exists, or_, select
from sqlalchemy.orm import Session, aliased

from app.api.dependencies import SessionDep
from app.api.visibility import fixture_entity_ids, fixture_source_ids
from app.config import get_settings
from app.contracts.events import OutboxEventPayload
from app.models import (
    AffectedProduct,
    AIRelevanceAssessment,
    Document,
    FieldAssertion,
    Identifier,
    IngestRun,
    OutboxEvent,
    RiskMetric,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)

router = APIRouter(prefix="/api/v1", tags=["intelligence"])
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0)]


class VulnerabilitySummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    canonical_cve: str | None
    title: str | None
    summary: str | None
    ai_relevant: bool
    ai_category: str | None
    status: str
    entity_version: int
    first_seen_at: datetime
    last_updated_at: datetime


def _page(rows: list, limit: int, offset: int) -> dict:
    return {
        "items": rows[:limit],
        "limit": limit,
        "offset": offset,
        "has_more": len(rows) > limit,
    }


def _get_vulnerability(
    session: Session, entity_id: UUID, include_test_data: bool = False
) -> Vulnerability:
    query = select(Vulnerability).where(Vulnerability.id == entity_id)
    if not include_test_data:
        query = query.where(Vulnerability.id.not_in(fixture_entity_ids()))
    entity = session.scalar(query)
    if entity is None:
        raise HTTPException(status_code=404, detail="vulnerability not found")
    return entity


def _get_record(session: Session, record_id: UUID, include_test_data: bool) -> SourceRecord:
    query = select(SourceRecord).where(SourceRecord.id == record_id)
    if not include_test_data:
        query = query.where(SourceRecord.source_id.not_in(fixture_source_ids()))
    record = session.scalar(query)
    if record is None:
        raise HTTPException(status_code=404, detail="evidence not found")
    return record


def _fields(row, names: tuple[str, ...]) -> dict:
    return {name: getattr(row, name) for name in names}


def event_payload(event: OutboxEvent) -> OutboxEventPayload:
    return OutboxEventPayload(
        event_id=event.id,
        schema_version=event.schema_version,
        event_type=event.event_type,
        entity_type=event.entity_type,
        entity_id=event.entity_id,
        entity_version=event.entity_version,
        changed_fields=tuple(event.changed_fields),
        evidence_ids=tuple(event.evidence_ids),
        payload=event.payload,
        created_at=event.created_at,
    )


def _record_ids(session: Session, entity_id: UUID) -> set[UUID]:
    ids: set[UUID] = set()
    for model in (Identifier, FieldAssertion, RiskMetric, AffectedProduct, AIRelevanceAssessment):
        ids.update(
            value
            for value in session.scalars(
                select(model.source_record_id).where(model.vulnerability_id == entity_id)
            )
            if value is not None
        )
    # Identity updates may carry their only relational evidence in the Outbox.
    evidence_lists: list[list] = list(
        session.scalars(
            select(OutboxEvent.evidence_ids).where(
                OutboxEvent.entity_type == "vulnerability", OutboxEvent.entity_id == entity_id
            )
        )
    )
    for evidence in evidence_lists:
        ids.update(UUID(str(value)) for value in evidence)
    return ids


def _evidence(record: SourceRecord, source: Source) -> dict:
    return {
        **_fields(
            record,
            (
                "id",
                "native_id",
                "canonical_url",
                "source_published_at",
                "source_modified_at",
                "first_seen_at",
                "content_type",
                "content_hash",
                "raw_object_uri",
                "schema_version",
                "parser_version",
                "status",
            ),
        ),
        "source_code": source.code,
        "evidence_role": source.config.get("evidence_role"),
        "evidence_independence": source.config.get("evidence_independence"),
    }


@router.get("/vulnerabilities")
def list_vulnerabilities(
    session: SessionDep,
    limit: Limit = 50,
    offset: Offset = 0,
    identifier: Annotated[str | None, Query(max_length=255)] = None,
    ai_relevant: bool | None = None,
    include_test_data: bool = False,
) -> dict:
    query = select(Vulnerability)
    if not include_test_data:
        query = query.where(Vulnerability.id.not_in(fixture_entity_ids()))
    if identifier is not None:
        query = query.where(
            Vulnerability.id.in_(
                select(Identifier.vulnerability_id).where(
                    Identifier.identifier_value == identifier.strip().upper()
                )
            )
        )
    if ai_relevant is not None:
        query = query.where(Vulnerability.ai_relevant.is_(ai_relevant))
    rows = session.scalars(
        query.order_by(Vulnerability.first_seen_at, Vulnerability.id)
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return _page([VulnerabilitySummary.model_validate(row) for row in rows], limit, offset)


@router.get("/vulnerabilities/{entity_id}")
def get_vulnerability(
    entity_id: UUID, session: SessionDep, include_test_data: bool = False
) -> dict:
    entity = _get_vulnerability(session, entity_id, include_test_data)
    identifiers = session.scalars(
        select(Identifier).where(Identifier.vulnerability_id == entity_id)
    ).all()
    record_ids = _record_ids(session, entity_id)
    records = session.scalars(select(SourceRecord).where(SourceRecord.id.in_(record_ids))).all()
    # Current structured metrics/products are selected by source/native identity,
    # keeping historical snapshots available via evidence and history endpoints.
    latest: dict[tuple[UUID, str], SourceRecord] = {}
    for record in records:
        key = (record.source_id, record.native_id)
        old = latest.get(key)
        stamp = (record.source_modified_at or record.first_seen_at).replace(tzinfo=None)
        if old is None or stamp > (old.source_modified_at or old.first_seen_at).replace(
            tzinfo=None
        ):
            latest[key] = record
    current_ids = {record.id for record in latest.values()}
    metrics = session.scalars(
        select(RiskMetric).where(
            RiskMetric.vulnerability_id == entity_id,
            RiskMetric.source_record_id.in_(current_ids),
        )
    ).all()
    products = session.scalars(
        select(AffectedProduct).where(
            AffectedProduct.vulnerability_id == entity_id,
            AffectedProduct.source_record_id.in_(current_ids),
        )
    ).all()
    assertions = session.scalars(
        select(FieldAssertion).where(
            FieldAssertion.vulnerability_id == entity_id,
            FieldAssertion.is_current.is_(True),
        )
    ).all()
    assessments = session.scalars(
        select(AIRelevanceAssessment)
        .where(
            AIRelevanceAssessment.vulnerability_id == entity_id,
            AIRelevanceAssessment.source_record_id.in_(current_ids),
        )
        .order_by(AIRelevanceAssessment.created_at, AIRelevanceAssessment.id)
    ).all()
    return {
        **VulnerabilitySummary.model_validate(entity).model_dump(),
        "identifiers": [
            _fields(
                row,
                (
                    "identifier_type",
                    "identifier_value",
                    "relation_type",
                    "source_record_id",
                    "confidence",
                ),
            )
            for row in identifiers
        ],
        "ai": {
            "relevant": True if entity.ai_relevant else None,
            "category": entity.ai_category,
            "assessments": [
                _fields(
                    row,
                    (
                        "id",
                        "source_record_id",
                        "scope_status",
                        "primary_label",
                        "candidate_label",
                        "candidate_reasons",
                        "mechanism_tags",
                        "review_status",
                        "rule_version",
                        "relevance_confidence",
                    ),
                )
                for row in assessments
            ],
        },
        "affected": [
            _fields(
                row,
                (
                    "vendor",
                    "product",
                    "ecosystem",
                    "package_name",
                    "purl",
                    "cpe",
                    "version_scheme",
                    "version_start",
                    "version_start_type",
                    "version_end",
                    "version_end_type",
                    "fixed_version",
                    "status",
                    "source_record_id",
                ),
            )
            for row in products
        ],
        "metrics": [
            _fields(
                row,
                (
                    "metric_type",
                    "metric_version",
                    "score",
                    "percentile",
                    "vector",
                    "effective_date",
                    "source",
                    "source_record_id",
                ),
            )
            for row in metrics
        ],
        "claims": [
            _fields(
                row,
                (
                    "field_name",
                    "value_json",
                    "source_name",
                    "source_record_id",
                    "extraction_method",
                    "confidence",
                    "evidence_pointer",
                ),
            )
            for row in assertions
        ],
        "evidence_ids": sorted(record_ids, key=str),
        "kev": {"listed": True if any(m.metric_type == "KEV" for m in metrics) else None},
        "epss": next((m.score for m in metrics if m.metric_type == "EPSS"), None),
    }


@router.get("/vulnerabilities/{entity_id}/evidence")
def list_evidence(
    entity_id: UUID,
    session: SessionDep,
    limit: Limit = 50,
    offset: Offset = 0,
    include_test_data: bool = False,
) -> dict:
    _get_vulnerability(session, entity_id, include_test_data)
    rows = session.execute(
        select(SourceRecord, Source)
        .join(Source, Source.id == SourceRecord.source_id)
        .where(SourceRecord.id.in_(_record_ids(session, entity_id)))
        .order_by(SourceRecord.first_seen_at, SourceRecord.id)
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return _page([_evidence(record, source) for record, source in rows], limit, offset)


@router.get("/vulnerabilities/{entity_id}/history")
def list_history(
    entity_id: UUID,
    session: SessionDep,
    limit: Limit = 50,
    offset: Offset = 0,
    include_test_data: bool = False,
) -> dict:
    _get_vulnerability(session, entity_id, include_test_data)
    rows = session.scalars(
        select(OutboxEvent)
        .where(OutboxEvent.entity_type == "vulnerability", OutboxEvent.entity_id == entity_id)
        .order_by(OutboxEvent.created_at, OutboxEvent.id)
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return _page([event_payload(row) for row in rows], limit, offset)


@router.get("/sources")
def list_sources(session: SessionDep, include_test_data: bool = False) -> dict:
    query = select(Source)
    if not include_test_data:
        query = query.where(Source.id.not_in(fixture_source_ids()))
    rows = session.scalars(query.order_by(Source.priority.desc(), Source.code)).all()
    return {
        "items": [
            {
                **_fields(row, ("id", "code", "name", "category", "adapter", "enabled")),
                "evidence_role": row.config.get("evidence_role"),
                "implementation_status": row.config.get("implementation_status"),
                "verification_status": row.config.get("verification_status"),
            }
            for row in rows
        ]
    }


@router.get("/evidence/{record_id}")
def get_evidence(record_id: UUID, session: SessionDep, include_test_data: bool = False) -> dict:
    record = _get_record(session, record_id, include_test_data)
    source = session.get(Source, record.source_id)
    if source is None:
        raise HTTPException(status_code=404, detail="evidence source not found")
    return _evidence(record, source)


@router.get("/evidence/{record_id}/raw", response_class=FileResponse)
def download_evidence(
    record_id: UUID, session: SessionDep, include_test_data: bool = False
) -> FileResponse:
    record = _get_record(session, record_id, include_test_data)
    root = Path(get_settings().raw_store_root).resolve()
    path = Path(record.raw_object_uri).resolve()
    if not path.is_relative_to(root):
        raise HTTPException(status_code=409, detail="evidence path outside raw store")
    if not path.is_file():
        raise HTTPException(status_code=404, detail="raw evidence unavailable")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != record.content_hash:
        raise HTTPException(status_code=409, detail="raw evidence checksum mismatch")
    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=f"{record.id}.bin",
        headers={"X-Content-Type-Options": "nosniff", "X-Content-SHA256": digest},
    )


@router.get("/sources/health")
def source_health(session: SessionDep, include_test_data: bool = False) -> dict:
    items = []
    now = datetime.now(UTC)
    query = select(Source)
    if not include_test_data:
        query = query.where(Source.id.not_in(fixture_source_ids()))
    for source in session.scalars(query.order_by(Source.code)):
        checkpoints = session.scalars(
            select(SourceCheckpoint).where(SourceCheckpoint.source_id == source.id)
        ).all()
        last_run = session.scalar(
            select(IngestRun)
            .where(IngestRun.source_id == source.id)
            .order_by(IngestRun.started_at.desc(), IngestRun.id.desc())
            .limit(1)
        )
        checked = max((c.last_checked_at for c in checkpoints if c.last_checked_at), default=None)
        failures = max((c.consecutive_failures for c in checkpoints), default=0)
        lag = (now - checked.replace(tzinfo=UTC)).total_seconds() if checked else None
        interval = source.config.get("interval_seconds", 0)
        status = (
            "disabled"
            if not source.enabled
            else (
                "degraded"
                if failures or (last_run and last_run.status == "failed")
                else "never_checked"
                if checked is None
                else "stale"
                if interval and lag is not None and lag > interval * 2
                else "healthy"
            )
        )
        items.append(
            {
                "source_code": source.code,
                "status": status,
                "last_checked_at": checked,
                "check_age_seconds": lag,
                "consecutive_failures": failures,
                "last_run_status": last_run.status if last_run else None,
                "records_quarantined": last_run.records_quarantined if last_run else 0,
                "last_error_type": last_run.error_type if last_run else None,
            }
        )
    return {"items": items}


@router.get("/documents")
def list_documents(
    session: SessionDep, limit: Limit = 50, offset: Offset = 0, include_test_data: bool = False
) -> dict:
    query = select(Document)
    if not include_test_data:
        query = query.where(Document.source_id.not_in(fixture_source_ids()))
    rows = session.scalars(
        query.order_by(Document.created_at, Document.id).offset(offset).limit(limit + 1)
    ).all()
    return _page(
        [
            _fields(
                row,
                (
                    "id",
                    "document_type",
                    "title",
                    "language",
                    "published_at",
                    "canonical_url",
                    "raw_object_uri",
                    "content_hash",
                    "ai_relevance_score",
                ),
            )
            for row in rows
        ],
        limit,
        offset,
    )


def _document_content(row: Document, record: SourceRecord | None) -> dict:
    metadata = row.document_metadata or {}
    return {
        **_fields(
            row,
            (
                "id",
                "logical_id",
                "version",
                "source_id",
                "native_id",
                "title",
                "summary",
                "body_text",
                "body_kind",
                "language",
                "published_at",
                "updated_at",
                "canonical_url",
                "content_hash",
                "source_record_id",
            ),
        ),
        "doc_type": row.document_type,
        "body_sha256": metadata.get("body_sha256"),
        "raw_sha256": record.content_hash if record else None,
        "raw_object_uri": row.raw_object_uri,
        "parser_version": record.parser_version if record else None,
        "metadata": metadata,
    }


@router.get("/documents/content")
def list_document_content(
    session: SessionDep,
    limit: Limit = 50,
    offset: Offset = 0,
    relevance: Literal["include", "review", "all"] = "include",
    include_test_data: bool = False,
) -> dict:
    newer = aliased(Document)
    query = (
        select(Document, SourceRecord)
        .outerjoin(SourceRecord, Document.source_record_id == SourceRecord.id)
        .where(
            Document.body_text.is_not(None),
            Document.logical_id.is_not(None),
            ~exists().where(
                newer.logical_id == Document.logical_id, newer.version > Document.version
            ),
        )
    )
    if not include_test_data:
        query = query.where(Document.source_id.not_in(fixture_source_ids()))
    if relevance != "all":
        query = query.where(
            Document.document_metadata["relevance"]["decision"].as_string() == relevance
        )
    rows = session.execute(
        query.order_by(Document.logical_id).offset(offset).limit(limit + 1)
    ).all()
    return _page([_document_content(row, record) for row, record in rows], limit, offset)


@router.get("/documents/{document_id}/content")
def get_document_content(
    document_id: UUID,
    session: SessionDep,
    version: Annotated[int | None, Query(ge=1)] = None,
    include_test_data: bool = False,
) -> dict:
    query = select(Document).where(
        or_(Document.logical_id == document_id, Document.id == document_id)
    )
    if not include_test_data:
        query = query.where(Document.source_id.not_in(fixture_source_ids()))
    if version is not None:
        query = query.where(Document.version == version)
    row = session.scalar(query.order_by(Document.version.desc().nullslast()).limit(1))
    if row is None:
        raise HTTPException(status_code=404, detail="document not found")
    record = session.get(SourceRecord, row.source_record_id) if row.source_record_id else None
    return _document_content(row, record)
