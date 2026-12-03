"""Read-only plans for legacy A field backfill; no replay, writes or approval.

The plan retains both the existing database projection and the current machine
projection. A future executor must bind its permit to this entire plan, preserve
the former, and revalidate it under the existing writer gate before any write.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from pipeline.enrich.versions import CNA_VERSION_FIELD, extract_version_declarations
from pipeline.neutral.intel import AffectedProduct as ProductProjection
from pipeline.persistence.field_review import REVIEW_FIELD, reviewed_item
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
from pipeline.quarantine_execution import parser_fingerprint

POLICY = "a-legacy-field-reprocessing-plan-v1"
BACKFILL_FIELD = "structured_field_backfill"
BACKFILL_EVENT = "structured.fields.retained"


def canonical(value: Any) -> str:
    def default(item: Any) -> str:
        if isinstance(item, datetime):
            return _utc(item).isoformat()
        if isinstance(item, (UUID, date)):
            return str(item)
        raise TypeError("unsupported field backfill plan value")

    return json.dumps(value, default=default, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _row(value: Any) -> dict[str, Any]:
    return {c.name: getattr(value, c.key) for c in value.__table__.columns}


def plan_digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def _target(session: Session, *, include_test_data: bool) -> str:
    bind = session.get_bind()
    url = bind.url if isinstance(bind, Engine) else bind.engine.url
    if not (bind.dialect.name == "sqlite" and include_test_data):
        from pipeline.collect import validate_session, validate_target

        validate_target(url.render_as_string(hide_password=False), url.database or "", url.username or "")
        validate_session(session, database=url.database or "", role=url.username or "")
    return plan_digest([url.drivername, url.host, url.port, url.database, url.username])


def prepare_field_reprocessing(
    session: Session,
    *,
    record_id: UUID,
    raw_store: RawEvidenceStore,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """Inspect one completed legacy record in a caller-owned read-only snapshot.

    This does not adopt the review, reset processed, update an entity or move a
    cursor. REVIEW, old/ambiguous versions and withdrawals remain explicit plan
    states, never checked delivery authorization. Fixture access is opt-in.
    """
    if session.new or session.dirty or session.deleted:
        raise ValueError("clean session required")
    target = _target(session, include_test_data=include_test_data)
    record = session.get(SourceRecord, record_id)
    source = session.get(Source, record.source_id) if record else None
    formats: dict[str, tuple[str, Literal["cna", "nvd"]]] = {
        "cve_git": ("cve5-v1", "cna"),
        "cve_api_v5": ("cve5-v1", "cna"),
        "nvd_api_v2": ("nvd-v1", "nvd"),
    }
    if record is None or source is None or source.adapter not in formats:
        raise ValueError("existing CNA/NVD legacy source record required")
    original_parser, format = formats[source.adapter]
    if not record.processed or record.status != "processed" or record.parser_version != original_parser:
        raise ValueError("completed supported legacy parser required")
    if not include_test_data and (
        source.category == "test_fixture" or (source.config or {}).get("test_data")
    ):
        raise PermissionError("fixture field backfill requires explicit opt-in")
    path = Path(record.raw_object_uri)
    # Validate the root before stat or reading arbitrary database-supplied paths.
    if path.is_symlink() or not path.resolve().is_relative_to(raw_store.root.resolve()):
        raise ValueError("legacy raw outside approved root")
    size = path.stat().st_size
    if size > 6_000_000:
        raise ValueError("legacy raw budget exceeded")
    raw = raw_store.get(RawObjectRef(str(path), record.content_hash, size, record.content_type))
    entity = session.scalar(select(Vulnerability).where(Vulnerability.canonical_cve == record.native_id))
    if entity is None:
        raise ValueError("existing A CVE entity required; no identity creation")
    facts: dict[str, list[dict[str, Any]]] = {}
    for model in (Identifier, FieldAssertion, RiskMetric, AffectedProduct):
        rows: list[Any] = list(
            session.scalars(
                select(model).where(model.source_record_id == record.id).order_by(model.id).limit(10001)
            )
        )
        if len(rows) > 10000:
            raise ValueError("legacy fact budget exceeded; no truncated plan")
        if any(r.vulnerability_id != entity.id for r in rows):
            raise ValueError("legacy facts associated with a different entity")
        facts[model.__tablename__] = [
            _row(r) for r in rows if not isinstance(r, FieldAssertion) or r.field_name != BACKFILL_FIELD
        ]
    if not any(facts.values()):
        raise ValueError("source record is not associated with its existing entity")
    if any(r["field_name"] == REVIEW_FIELD for r in facts[FieldAssertion.__tablename__]):
        raise ValueError("legacy record already has a review; inspect its receipt separately")
    siblings = list(
        session.scalars(
            select(SourceRecord)
            .where(SourceRecord.source_id == source.id, SourceRecord.native_id == record.native_id)
            .order_by(SourceRecord.id)
            .limit(201)
        )
    )
    if len(siblings) > 200:
        raise ValueError("source version budget exceeded; no truncated plan")
    if len(siblings) > 1 and any(r.source_modified_at is None for r in siblings):
        disposition = "UNORDERABLE_SOURCE_VERSION"
    else:
        times = [_utc(r.source_modified_at) if r.source_modified_at else None for r in siblings]
        latest = max((t for t in times if t is not None), default=None)
        when = _utc(record.source_modified_at) if record.source_modified_at else None
        disposition = (
            "OLDER_SOURCE_VERSION"
            if when != latest
            else "SAME_VERSION_CONFLICT"
            if times.count(latest) > 1
            else "SELECTED_SOURCE_HEAD"
        )
    checkpoints = list(
        session.scalars(
            select(SourceCheckpoint)
            .where(SourceCheckpoint.source_id == source.id)
            .order_by(SourceCheckpoint.id)
        )
    )
    if not checkpoints:
        raise ValueError("source checkpoint required for preservation proof")
    # No existing event is edited or interpreted as a newly performed review.
    events = list(
        session.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.entity_type == "vulnerability", OutboxEvent.entity_id == entity.id)
            .where(OutboxEvent.event_type != BACKFILL_EVENT)
            .order_by(OutboxEvent.id)
            .limit(10001)
        )
    )
    if len(events) > 10000:
        raise ValueError("entity event budget exceeded; no truncated plan")
    item, review = reviewed_item(session, raw, record, format=format)
    if item.identifiers[0].identifier_value != record.native_id:
        raise ValueError("raw CVE identity differs from source record")
    declarations = (
        extract_version_declarations(json.loads(raw)["containers"]["cna"].get("affected", []))
        if format == "cna" and review is not None
        else []
    )
    original = {
        "record": _row(record),
        "source": _row(source),
        "entity": _row(entity),
        "facts": facts,
        "source_versions": [_row(r) for r in siblings],
        "checkpoints": [_row(r) for r in checkpoints],
        "events": [_row(r) for r in events],
    }
    desired: dict[str, Any] = {
        "products": [p.model_dump(mode="json") for p in item.products],
        "metrics": [m.model_dump(mode="json") for m in item.metrics],
        "cwes": list(item.cwes),
        "version_declarations": declarations,
        "references": [r.model_dump(mode="json") for r in item.references],
    }
    current_cvss = Counter(
        (m["metric_version"], m["score"], m["vector"], m["source"])
        for m in facts[RiskMetric.__tablename__]
        if m["metric_type"] == "CVSS"
    )
    desired_cvss = Counter(
        (m.metric_version, m.score, m.vector, m.source) for m in item.metrics if m.metric_type == "CVSS"
    )
    assertions = facts[FieldAssertion.__tablename__]
    product_fields = tuple(ProductProjection.model_fields)

    # Compare full values, rather than equating equal row counts with coverage.
    def values(items: list[dict[str, Any]]) -> Counter[str]:
        return Counter(canonical(value) for value in items)

    metric_fields = (
        "metric_type",
        "metric_version",
        "score",
        "percentile",
        "vector",
        "effective_date",
        "source",
    )
    differences = {
        "cvss": current_cvss != desired_cvss,
        "cwes": Counter(r["value_json"].get("cwe") for r in assertions if r["field_name"] == "cwe")
        != Counter(item.cwes),
        "version_declarations": values(
            [r["value_json"] for r in assertions if r["field_name"] == CNA_VERSION_FIELD]
        )
        != values(declarations),
        "products": values([{k: r[k] for k in product_fields} for r in facts[AffectedProduct.__tablename__]])
        != values(desired["products"]),
        "ssvc": values(
            [
                {k: r[k] for k in metric_fields}
                for r in facts[RiskMetric.__tablename__]
                if r["metric_type"] == "SSVC"
            ]
        )
        != values([m.model_dump() for m in item.metrics if m.metric_type == "SSVC"]),
    }
    # Normalize timestamps/UUIDs now, so saved JSON and in-memory plan hash agree.
    return json.loads(
        canonical(
            {
                "schema_version": POLICY,
                "record_id": str(record.id),
                "target_sha256": target,
                "raw_sha256": record.content_hash,
                "source_code": source.code,
                "cve_id": record.native_id,
                "original_parser": original_parser,
                "parser_sha256": parser_fingerprint(),
                "source_version_disposition": disposition,
                "state": "WITHDRAWAL_SEPARATE"
                if review is None
                else "ENTITY_NOT_ACTIVE"
                if entity.status != "active"
                else disposition
                if disposition != "SELECTED_SOURCE_HEAD"
                else "MACHINE_REVIEW_REQUIRED"
                if review.handoff_state == "REVIEW"
                else "READY_FOR_CONTROLLED_BACKFILL",
                "review": review.model_dump(mode="json") if review else None,
                **(
                    {"projection_review": review.projection_review}
                    if review is not None and review.projection_review["state"] == "REVIEW"
                    else {}
                ),
                "original_state": original,
                "original_state_sha256": plan_digest(original),
                "desired_projection": desired,
                "desired_projection_sha256": plan_digest(desired),
                "cvss_projection_changed": current_cvss != desired_cvss,
                "projection_differences": differences,
                "database_written": False,
                "human_quality": None,
                "checked_delivery_authorized": False,
            }
        )
    )
