"""Audited supplemental retention for SSVC omitted by completed CNA v5 parses."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from pipeline.contracts import FactModel
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.persistence.models import (
    AffectedProduct,
    FieldAssertion,
    Identifier,
    OutboxEvent,
    RiskMetric,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.persistence.write_gate import acquire_write_gate
from pipeline.quarantine_execution import parser_fingerprint

AUDIT_KEY = "cna_ssvc_reprocessing"
EVENT_TYPE = "cna.ssvc.retained"
POLICY = "a-cna-ssvc-retention-reprocess-v1"
ORIGINAL_PARSER = "cve5-v4"


def _json(value: Any) -> str:
    def default(item: Any) -> str:
        if isinstance(item, datetime):
            normalized = item.replace(tzinfo=UTC) if item.tzinfo is None else item.astimezone(UTC)
            return normalized.isoformat()
        if isinstance(item, (UUID, date)):
            return str(item)
        raise TypeError("unsupported supplemental snapshot value")

    return json.dumps(value, default=default, sort_keys=True, ensure_ascii=False, allow_nan=False)


def digest(value: Any) -> str:
    return hashlib.sha256(_json(value).encode()).hexdigest()


def _rows(values: list[Any]) -> list[dict[str, Any]]:
    return [{column.name: getattr(row, column.key) for column in row.__table__.columns} for row in values]


def _target_identity(session: Session, *, include_test_data: bool) -> str:
    bind = session.get_bind()
    url = bind.url if isinstance(bind, Engine) else bind.engine.url
    if session.get_bind().dialect.name == "sqlite" and include_test_data:
        return digest([url.drivername, url.host, url.port, url.database, url.username])
    from pipeline.collect import validate_session, validate_target

    validate_target(str(url.render_as_string(hide_password=False)), url.database or "", url.username or "")
    validate_session(session, database=url.database or "", role=url.username or "")
    return digest([url.drivername, url.host, url.port, url.database, url.username])


class CnaSsvcReprocessingPermit(FactModel):
    request: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    action: Literal["supplement_cna_ssvc_metrics"]
    record_id: UUID
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    operator: str = Field(min_length=1, max_length=80)
    approved: bool = Field(default=False, strict=True)
    maintenance_confirmed: bool = Field(default=False, strict=True)
    issued_at: AwareDatetime
    expires_at: AwareDatetime


def _metric_tuple(
    metric_type: str,
    metric_version: str | None,
    score: float | None,
    percentile: float | None,
    vector: str | None,
    effective_date: datetime | None,
    source: str,
) -> tuple[Any, ...]:
    when = effective_date
    if when is not None:
        when = when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)
    return metric_type, metric_version, score, percentile, vector, when, source


def _metric_rows(session: Session, record_id: UUID) -> list[RiskMetric]:
    return list(
        session.scalars(
            select(RiskMetric).where(RiskMetric.source_record_id == record_id).order_by(RiskMetric.id)
        )
    )


def _load(
    session: Session,
    record_id: UUID,
    raw_store: RawEvidenceStore,
    *,
    include_test_data: bool,
) -> tuple[SourceRecord, Source, bytes, Vulnerability, list[dict[str, Any]], list[RiskMetric]]:
    record = session.get(SourceRecord, record_id)
    source = session.get(Source, record.source_id) if record else None
    if (
        record is None
        or source is None
        or not record.processed
        or record.status != "processed"
        or record.parser_version != ORIGINAL_PARSER
        or source.adapter not in {"cve_git", "cve_api_v5"}
    ):
        raise ValueError("completed legacy cve5-v4 CNA source record required")
    if not include_test_data and (
        source.category == "test_fixture" or (source.config or {}).get("test_data")
    ):
        raise PermissionError("fixture reprocessing requires explicit opt-in")
    path = Path(record.raw_object_uri)
    if path.is_symlink() or not path.resolve().is_relative_to(raw_store.root.resolve()):
        raise ValueError("CNA raw outside approved root")
    size = path.stat().st_size
    if size > 6_000_000:
        raise ValueError("CNA raw budget exceeded")
    raw = raw_store.get(RawObjectRef(str(path), record.content_hash, size, record.content_type))
    parsed = parse_cve_bytes(raw, source_record_id=record.id)
    identity = parsed.identifiers[0].identifier_value if parsed.identifiers else None
    if identity != record.native_id:
        raise ValueError("CNA identity differs from source record")
    ssvc = [
        {
            "metric_type": metric.metric_type,
            "metric_version": metric.metric_version,
            "score": metric.score,
            "percentile": metric.percentile,
            "vector": metric.vector,
            "effective_date": metric.effective_date,
            "source": metric.source,
        }
        for metric in parsed.metrics
        if metric.metric_type == "SSVC"
    ]
    if not ssvc or len(ssvc) > 100:
        raise ValueError("one to 100 retained CISA SSVC declarations required")
    entity = session.scalar(select(Vulnerability).where(Vulnerability.canonical_cve == identity))
    if entity is None or entity.status != "active":
        raise ValueError("active existing A CVE entity required; no identity creation")
    associated = any(
        session.scalar(
            select(model.id)
            .where(model.vulnerability_id == entity.id, model.source_record_id == record.id)
            .limit(1)
        )
        is not None
        for model in (Identifier, FieldAssertion, RiskMetric, AffectedProduct)
    )
    if not associated:
        raise ValueError("CNA source record is not associated with its existing A entity")
    metrics = _metric_rows(session, record.id)
    # Reviewed v4 processing attributes CVSS to the original CNA provider. Older
    # unreviewed v4 records used the neutral parser's fallback source instead.
    # Select the reviewed projection only after verifying its raw-bound receipt,
    # facts and event; never adopt whichever variant happens to fit the database.
    from pipeline.persistence.field_review import (
        REVIEW_FIELD,
        require_review_receipt,
        reviewed_item,
    )

    base_item = parsed
    has_review_receipt = (
        session.scalar(
            select(FieldAssertion.id).where(
                FieldAssertion.source_record_id == record.id,
                FieldAssertion.field_name == REVIEW_FIELD,
            )
        )
        is not None
    )
    has_review_event = any(
        str(record.id) in event.evidence_ids and "field_review" in event.payload
        for event in session.scalars(
            select(OutboxEvent).where(
                OutboxEvent.entity_id == entity.id,
                OutboxEvent.entity_type == "vulnerability",
            )
        )
    )
    if has_review_receipt or has_review_event:
        require_review_receipt(session, record, raw, format="cna", require_ready=False)
        base_item, _ = reviewed_item(session, raw, record, format="cna")
    expected_base = Counter(
        _metric_tuple(
            metric.metric_type,
            metric.metric_version,
            metric.score,
            metric.percentile,
            metric.vector,
            metric.effective_date or base_item.modified_at,
            metric.source,
        )
        for metric in base_item.metrics
        if metric.metric_type != "SSVC"
    )
    actual_base = Counter(
        _metric_tuple(
            row.metric_type,
            row.metric_version,
            row.score,
            row.percentile,
            row.vector,
            row.effective_date,
            row.source,
        )
        for row in metrics
        if row.metric_type != "SSVC"
    )
    if actual_base != expected_base or any(row.vulnerability_id != entity.id for row in metrics):
        raise ValueError("existing CNA metrics differ from original v4 raw facts")
    return record, source, raw, entity, ssvc, metrics


def _audit_events(session: Session, record: SourceRecord) -> list[OutboxEvent]:
    return [
        row
        for row in session.scalars(
            select(OutboxEvent)
            .join(Vulnerability, Vulnerability.id == OutboxEvent.entity_id)
            .where(
                Vulnerability.canonical_cve == record.native_id,
                OutboxEvent.event_type == EVENT_TYPE,
            )
            .order_by(OutboxEvent.id)
        )
        if row.entity_type == "vulnerability"
        and record.id is not None
        and row.evidence_ids == [str(record.id)]
        and AUDIT_KEY in row.payload
    ]


def _baseline_state(session: Session, record: SourceRecord, source: Source, entity: Vulnerability) -> str:
    record_fields = [row for row in _rows([record])]
    metrics = [row for row in _metric_rows(session, record.id) if row.metric_type != "SSVC"]
    events = [
        event
        for event in session.scalars(
            select(OutboxEvent).where(OutboxEvent.entity_id == entity.id).order_by(OutboxEvent.id)
        )
        if str(record.id) in event.evidence_ids and event.event_type != EVENT_TYPE
    ]
    checkpoints = list(
        session.scalars(
            select(SourceCheckpoint)
            .where(SourceCheckpoint.source_id == record.source_id)
            .order_by(SourceCheckpoint.id)
        )
    )
    identifiers = list(
        session.scalars(
            select(Identifier).where(Identifier.source_record_id == record.id).order_by(Identifier.id)
        )
    )
    assertions = list(
        session.scalars(
            select(FieldAssertion)
            .where(FieldAssertion.source_record_id == record.id)
            .order_by(FieldAssertion.id)
        )
    )
    products = list(
        session.scalars(
            select(AffectedProduct)
            .where(AffectedProduct.source_record_id == record.id)
            .order_by(AffectedProduct.id)
        )
    )
    return digest(
        {
            "record": record_fields,
            "source": {
                "id": source.id,
                "code": source.code,
                "adapter": source.adapter,
                "category": source.category,
                "enabled": source.enabled,
            },
            "entity": _rows([entity]),
            "base_metrics": _rows(metrics),
            "events": _rows(events),
            "checkpoints": _rows(checkpoints),
            "identifiers": _rows(identifiers),
            "assertions": _rows(assertions),
            "products": _rows(products),
        }
    )


def _ssvc_digest(metrics: list[dict[str, Any]]) -> str:
    return digest(metrics)


def verify_cna_ssvc_reprocessing(
    session: Session, record: SourceRecord, raw_store: RawEvidenceStore
) -> dict[str, Any]:
    loaded, source, raw, entity, expected, metrics = _load(
        session, record.id, raw_store, include_test_data=True
    )
    actual_rows = [row for row in metrics if row.metric_type == "SSVC"]
    expected_counter = Counter(
        _metric_tuple(
            row["metric_type"],
            row["metric_version"],
            row["score"],
            row["percentile"],
            row["vector"],
            row["effective_date"],
            row["source"],
        )
        for row in expected
    )
    actual_counter = Counter(
        _metric_tuple(
            row.metric_type,
            row.metric_version,
            row.score,
            row.percentile,
            row.vector,
            row.effective_date,
            row.source,
        )
        for row in actual_rows
    )
    if (
        len(actual_rows) != len(expected)
        or actual_counter != expected_counter
        or any(row.vulnerability_id != entity.id for row in actual_rows)
    ):
        raise PermissionError("persisted CNA SSVC metrics differ from retained raw")
    events = _audit_events(session, loaded)
    if len(events) != 1:
        raise PermissionError("exactly one CNA SSVC supplemental audit event required")
    event = events[0]
    meta = event.payload[AUDIT_KEY]
    if (
        event.entity_id != entity.id
        or event.entity_version != entity.entity_version
        or event.changed_fields != ["risk_metrics.SSVC"]
        or event.evidence_ids != [str(loaded.id)]
        or event.payload.get("canonical_cve") != loaded.native_id
        or event.payload.get("metrics_sha256") != _ssvc_digest(expected)
        or meta.get("schema_version") != POLICY
        or meta.get("raw_sha256") != loaded.content_hash
        or meta.get("original_parser") != ORIGINAL_PARSER
        or meta.get("retention_parser") != "cve5-v5"
        or meta.get("source_changed") is not False
        or meta.get("source_code") != source.code
        or meta.get("source_id") != str(source.id)
        or meta.get("source_adapter") != source.adapter
        or meta.get("human_quality") is not None
        or set(meta)
        != {
            "schema_version",
            "request",
            "record_id",
            "raw_sha256",
            "original_parser",
            "retention_parser",
            "plan_sha256",
            "permit_sha256",
            "target_sha256",
            "operator",
            "source_changed",
            "source_code",
            "source_id",
            "source_adapter",
            "entity_version",
            "original_state_sha256",
            "human_quality",
            "metrics_sha256",
        }
        or meta.get("record_id") != str(loaded.id)
        or meta.get("entity_version") != entity.entity_version
        or not isinstance(meta.get("original_state_sha256"), str)
        or len(meta.get("original_state_sha256", "")) != 64
        or any(char not in "0123456789abcdef" for char in meta.get("original_state_sha256", ""))
        or not isinstance(meta.get("request"), str)
        or not isinstance(meta.get("operator"), str)
        or not meta.get("operator", "").strip()
    ):
        raise PermissionError("CNA SSVC supplemental audit differs from raw or entity")
    if _baseline_state(session, loaded, source, entity) != meta["original_state_sha256"]:
        raise PermissionError("original CNA facts or cursor changed after SSVC supplement")
    return {
        "state": "VERIFIED",
        "record_id": str(loaded.id),
        "raw_sha256": loaded.content_hash,
        "source_code": source.code,
        "cve_id": loaded.native_id,
        "metric_count": len(expected),
        "metrics_sha256": _ssvc_digest(expected),
        "request": meta["request"],
        "plan_sha256": meta["plan_sha256"],
        "permit_sha256": meta["permit_sha256"],
    }


def prepare_cna_ssvc_reprocessing(
    session: Session,
    *,
    record_id: UUID,
    raw_store: RawEvidenceStore,
    include_test_data: bool = False,
) -> dict[str, Any]:
    if session.new or session.dirty or session.deleted or session.info.get(POLICY):
        raise ValueError("clean session required")
    target = _target_identity(session, include_test_data=include_test_data)
    record, source, raw, entity, metrics, existing = _load(
        session, record_id, raw_store, include_test_data=include_test_data
    )
    audits = _audit_events(session, record)
    existing_ssvc = [row for row in existing if row.metric_type == "SSVC"]
    if audits or existing_ssvc:
        if not audits or not existing_ssvc:
            raise PermissionError("unreceipted partial CNA SSVC supplement requires investigation")
        receipt = verify_cna_ssvc_reprocessing(session, record, raw_store)
        return {
            "schema_version": POLICY,
            "state": "ALREADY_REPROCESSED",
            "record_id": str(record.id),
            "target_sha256": target,
            "raw_sha256": record.content_hash,
            "receipt": receipt,
            "database_written": False,
        }
    checkpoints = list(
        session.scalars(select(SourceCheckpoint).where(SourceCheckpoint.source_id == record.source_id))
    )
    if not checkpoints:
        raise ValueError("source checkpoint required for cursor preservation proof")
    return {
        "schema_version": POLICY,
        "record_id": str(record.id),
        "target_sha256": target,
        "raw_sha256": record.content_hash,
        "source_code": source.code,
        "source_id": str(source.id),
        "source_adapter": source.adapter,
        "cve_id": record.native_id,
        "original_parser": ORIGINAL_PARSER,
        "retention_parser": "cve5-v5",
        "parser_sha256": parser_fingerprint(),
        "original_state_sha256": _baseline_state(session, record, source, entity),
        "metrics_count": len(metrics),
        "metrics_sha256": _ssvc_digest(metrics),
        "human_quality": None,
        "database_written": False,
    }


def apply_cna_ssvc_reprocessing(
    session: Session,
    *,
    plan: dict[str, Any],
    permit: CnaSsvcReprocessingPermit,
    raw_store: RawEvidenceStore,
    write_local: bool = False,
    include_test_data: bool = False,
) -> dict[str, Any]:
    permit = CnaSsvcReprocessingPermit.model_validate(permit.model_dump())
    now = datetime.now(UTC)
    if (
        not write_local
        or not permit.approved
        or not permit.maintenance_confirmed
        or not 0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
        or not permit.issued_at <= now < permit.expires_at
    ):
        raise PermissionError("explicit current short-lived maintenance permit required")
    if session.new or session.dirty or session.deleted or session.info.get(POLICY):
        raise ValueError("clean session required")
    if digest(plan) != permit.plan_sha256 or plan.get("record_id") != str(permit.record_id):
        raise PermissionError("permit does not cover this plan")
    if plan.get("target_sha256") != permit.target_sha256:
        raise PermissionError("permit target differs from plan")
    if _target_identity(session, include_test_data=include_test_data) != permit.target_sha256:
        raise PermissionError("reprocessing target differs")
    if (
        session.get_bind().dialect.name == "postgresql"
        and session.scalar(text("SHOW transaction_isolation")) != "read committed"
    ):
        raise ValueError("fresh READ COMMITTED transaction required")
    acquire_write_gate(session)
    session.expire_all()
    record = session.scalar(
        select(SourceRecord).where(SourceRecord.id == permit.record_id).with_for_update(nowait=True)
    )
    if record is None:
        raise ValueError("selected source record disappeared")
    existing_events = _audit_events(session, record)
    if existing_events:
        receipt = verify_cna_ssvc_reprocessing(session, record, raw_store)
        if (receipt["request"], receipt["plan_sha256"], receipt["permit_sha256"]) != (
            permit.request,
            permit.plan_sha256,
            digest(permit.model_dump(mode="json")),
        ):
            raise PermissionError("already supplemented by a different request; inspect only")
        return {**receipt, "state": "ALREADY_COMMITTED", "database_written": False}
    prior_requests = [
        event
        for event in session.scalars(select(OutboxEvent).where(OutboxEvent.event_type == EVENT_TYPE))
        if event.payload.get(AUDIT_KEY, {}).get("request") == permit.request
    ]
    if prior_requests:
        raise PermissionError("supplemental request already belongs to another source record")
    record, source, raw, entity, metrics, existing = _load(
        session, permit.record_id, raw_store, include_test_data=include_test_data
    )
    if any(row.metric_type == "SSVC" for row in existing):
        raise PermissionError("unreceipted SSVC facts require investigation")
    fresh = prepare_cna_ssvc_reprocessing(
        session,
        record_id=record.id,
        raw_store=raw_store,
        include_test_data=include_test_data,
    )
    if fresh != plan:
        raise PermissionError("legacy facts, cursor or raw changed; prepare a new plan")
    locked_entity = session.scalar(
        select(Vulnerability)
        .where(Vulnerability.id == entity.id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    )
    if locked_entity is None:
        raise ValueError("selected A CVE entity disappeared")
    entity = locked_entity
    if _baseline_state(session, record, source, entity) != plan["original_state_sha256"]:
        raise PermissionError("legacy state changed while acquiring the entity lock")
    common = {
        "schema_version": POLICY,
        "request": permit.request,
        "record_id": str(record.id),
        "raw_sha256": record.content_hash,
        "original_parser": ORIGINAL_PARSER,
        "retention_parser": "cve5-v5",
        "plan_sha256": permit.plan_sha256,
        "permit_sha256": digest(permit.model_dump(mode="json")),
        "target_sha256": permit.target_sha256,
        "operator": permit.operator,
        "source_changed": False,
        "source_code": source.code,
        "source_id": str(source.id),
        "source_adapter": source.adapter,
        "entity_version": entity.entity_version,
        "original_state_sha256": plan["original_state_sha256"],
        "human_quality": None,
        "metrics_sha256": _ssvc_digest(metrics),
    }
    with session.begin_nested():
        for metric in metrics:
            session.add(
                RiskMetric(
                    vulnerability_id=entity.id,
                    metric_type=metric["metric_type"],
                    metric_version=metric["metric_version"],
                    score=metric["score"],
                    percentile=metric["percentile"],
                    vector=metric["vector"],
                    effective_date=metric["effective_date"],
                    source=metric["source"],
                    source_record_id=record.id,
                )
            )
        session.add(
            OutboxEvent(
                event_type=EVENT_TYPE,
                entity_type="vulnerability",
                entity_id=entity.id,
                entity_version=entity.entity_version,
                changed_fields=["risk_metrics.SSVC"],
                evidence_ids=[str(record.id)],
                payload={
                    "canonical_cve": record.native_id,
                    "metrics_sha256": _ssvc_digest(metrics),
                    AUDIT_KEY: common,
                },
                schema_version="1.0",
            )
        )
        session.flush()
        receipt = verify_cna_ssvc_reprocessing(session, record, raw_store)
        if _baseline_state(session, record, source, entity) != plan["original_state_sha256"]:
            raise RuntimeError("legacy facts, source record or cursor changed during supplement")
        if datetime.now(UTC) >= permit.expires_at:
            raise PermissionError("permit expired before completion")
    session.info[POLICY] = permit.request
    return {
        **receipt,
        "state": "PENDING_COMMIT",
        "database_written": None,
        "metrics_count": len(metrics),
        "human_quality": None,
    }
