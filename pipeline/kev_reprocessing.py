"""Explicit supplemental KEV retention; never rewrite a completed processing history."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from pipeline.contracts import FactModel
from pipeline.parsers.kev import KevCatalog, KevEntry
from pipeline.persistence.kev_fields import (
    KEV_ENTRY_FIELD,
    KEV_FIELDS_PARSER,
    entry_claims,
    persist_entry_claims,
    require_kev_fields,
    verified_catalog,
)
from pipeline.persistence.models import (
    FieldAssertion,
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

AUDIT_KEY = "kev_field_reprocessing"
POLICY = "a-kev-retention-reprocess-v1"


def _json(value: Any) -> str:
    def default(item: Any) -> str:
        if isinstance(item, datetime):
            return (item.replace(tzinfo=UTC) if item.tzinfo is None else item.astimezone(UTC)).isoformat()
        if isinstance(item, (UUID, date)):
            return str(item)
        raise TypeError("unsupported reprocessing snapshot value")

    return json.dumps(value, default=default, sort_keys=True, ensure_ascii=False, allow_nan=False)


def digest(value: Any) -> str:
    return hashlib.sha256(_json(value).encode()).hexdigest()


class KevReprocessingPermit(FactModel):
    request: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    action: Literal["supplement_legacy_kev_fields"]
    record_id: UUID
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    operator: str = Field(min_length=1, max_length=80)
    approved: bool = Field(default=False, strict=True)
    maintenance_confirmed: bool = Field(default=False, strict=True)
    issued_at: AwareDatetime
    expires_at: AwareDatetime


def target_identity(session: Session, *, include_test_data: bool = False) -> str:
    bind = session.get_bind()
    url = bind.url if isinstance(bind, Engine) else bind.engine.url
    if session.get_bind().dialect.name == "sqlite" and include_test_data:
        return digest([url.drivername, url.host, url.port, url.database, url.username])
    from pipeline.collect import validate_session, validate_target

    validate_target(str(url.render_as_string(hide_password=False)), url.database or "", url.username or "")
    validate_session(session, database=url.database or "", role=url.username or "")
    return digest([url.drivername, url.host, url.port, url.database, url.username])


def _kev_payload(entry: KevEntry) -> dict[str, Any]:
    return {
        "kev": True,
        "date_added": entry.date_added.isoformat() if entry.date_added else None,
        "due_date": entry.due_date.isoformat() if entry.due_date else None,
        "required_action": entry.required_action,
        "known_ransomware_campaign_use": "Known"
        if entry.known_ransomware is True
        else "Unknown"
        if entry.known_ransomware is False
        else None,
        "source": "CISA_KEV",
    }


def _load(
    session: Session, record_id: UUID, raw_store: RawEvidenceStore, *, include_test_data: bool
) -> tuple[SourceRecord, KevCatalog, bytes, list[Vulnerability]]:
    record = session.get(SourceRecord, record_id)
    source = session.get(Source, record.source_id) if record else None
    if (
        record is None
        or source is None
        or not record.processed
        or record.status != "processed"
        or record.parser_version != "kev-v1"
        or source.adapter != "cisa_kev_json"
    ):
        raise ValueError("completed legacy kev-v1 source record required")
    if not include_test_data and (
        source.category == "test_fixture" or (source.config or {}).get("test_data")
    ):
        raise PermissionError("fixture reprocessing requires explicit opt-in")
    path = Path(record.raw_object_uri)
    if path.is_symlink() or not path.resolve().is_relative_to(raw_store.root.resolve()):
        raise ValueError("raw outside approved root")
    size = path.stat().st_size
    if size > 6_000_000:
        raise ValueError("KEV raw budget exceeded")
    raw = raw_store.get(RawObjectRef(str(path), record.content_hash, size, record.content_type))
    catalog = verified_catalog(raw)
    if not catalog.entries or len(catalog.entries) > 10_000:
        raise ValueError("one nonempty bounded legacy catalog required")
    identities = [entry.cve_id for entry in catalog.entries]
    entities = list(
        session.scalars(
            select(Vulnerability)
            .where(Vulnerability.canonical_cve.in_(identities))
            .order_by(Vulnerability.id)
        )
    )
    if len(entities) != len(identities):
        raise ValueError("legacy entity associations incomplete; no new identity creation")
    metrics = list(session.scalars(select(RiskMetric).where(RiskMetric.source_record_id == record.id)))
    if {m.vulnerability_id for m in metrics if m.metric_type == "KEV"} != {v.id for v in entities}:
        raise ValueError("legacy KEV metric associations incomplete")
    entry_dates = {e.cve_id: e.date_added for e in catalog.entries}
    dates = {}
    for entity in entities:
        if entity.canonical_cve is None:
            raise ValueError("legacy entity CVE missing")
        dates[entity.id] = entry_dates[entity.canonical_cve]
    if len(metrics) != len(entities) or any(
        m.metric_type != "KEV"
        or m.source != "CISA_KEV"
        or m.score is not None
        or (m.effective_date.date() if isinstance(m.effective_date, datetime) else m.effective_date)
        != dates[m.vulnerability_id]
        for m in metrics
    ):
        raise ValueError("legacy KEV metrics inconsistent with raw")
    original_events = [
        e
        for e in session.scalars(
            select(OutboxEvent).where(
                OutboxEvent.entity_id.in_([v.id for v in entities]),
                OutboxEvent.event_type.in_(("kev.added", "kev.updated")),
            )
        )
        if str(record.id) in e.evidence_ids and AUDIT_KEY not in e.payload
    ]
    expected = {e.cve_id: _kev_payload(e) for e in catalog.entries}
    if (
        len(original_events) != len(entities)
        or {e.payload.get("canonical_cve"): e.payload.get("kev") for e in original_events} != expected
    ):
        raise ValueError("legacy KEV events incomplete or inconsistent with raw")
    return record, catalog, raw, entities


def _rows(values: Any) -> list[dict[str, Any]]:
    return [{c.name: getattr(row, c.key) for c in row.__table__.columns} for row in values]


def _original_state(session: Session, record: SourceRecord, entities: list[Vulnerability]) -> str:
    metrics = list(
        session.scalars(
            select(RiskMetric).where(RiskMetric.source_record_id == record.id).order_by(RiskMetric.id)
        )
    )
    events = [
        e
        for e in session.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.entity_id.in_([v.id for v in entities]))
            .order_by(OutboxEvent.id)
        )
        if str(record.id) in e.evidence_ids and AUDIT_KEY not in e.payload
    ]
    checkpoints = list(
        session.scalars(
            select(SourceCheckpoint)
            .where(SourceCheckpoint.source_id == record.source_id)
            .order_by(SourceCheckpoint.id)
        )
    )
    return digest(
        {
            "record": _rows([record]),
            "entities": _rows(entities),
            "metrics": _rows(metrics),
            "events": _rows(events),
            "checkpoints": _rows(checkpoints),
        }
    )


def _audits(session: Session, record_id: UUID) -> list[OutboxEvent]:
    return list(
        session.scalars(
            select(OutboxEvent)
            .where(
                OutboxEvent.event_type == "kev.updated",
                OutboxEvent.payload[AUDIT_KEY]["record_id"].as_string() == str(record_id),
            )
            .order_by(OutboxEvent.id)
        )
    )


def has_kev_reprocessing(session: Session, record_id: UUID) -> bool:
    return (
        bool(_audits(session, record_id))
        or session.scalar(
            select(FieldAssertion.id)
            .where(
                FieldAssertion.source_record_id == record_id,
                FieldAssertion.source_name == "cisa_kev",
                FieldAssertion.field_name.in_((KEV_ENTRY_FIELD, "cwe")),
            )
            .limit(1)
        )
        is not None
    )


def verify_kev_reprocessing(session: Session, record: SourceRecord, raw: bytes) -> dict[str, Any]:
    require_kev_fields(session, record, raw)
    claims = list(
        session.scalars(
            select(FieldAssertion).where(
                FieldAssertion.source_record_id == record.id,
                FieldAssertion.source_name == "cisa_kev",
                FieldAssertion.field_name.in_((KEV_ENTRY_FIELD, "cwe")),
            )
        )
    )
    if any(c.is_current or c.extraction_method != "parser" for c in claims):
        raise PermissionError("KEV supplement must remain snapshot-only parser evidence")
    catalog = verified_catalog(raw)
    events = _audits(session, record.id)
    if not catalog.entries or len(events) != len(catalog.entries):
        raise PermissionError("incomplete KEV reprocessing audit")
    by_id = {entry.cve_id: (index, entry) for index, entry in enumerate(catalog.entries)}
    common = None
    seen = set()
    for event in events:
        meta = event.payload[AUDIT_KEY]
        identity = event.payload.get("canonical_cve")
        entity = session.get(Vulnerability, event.entity_id)
        if identity not in by_id or identity in seen or entity is None or entity.canonical_cve != identity:
            raise PermissionError("KEV audit identity differs")
        index, entry = by_id[identity]
        if (
            meta.get("schema_version") != POLICY
            or meta.get("raw_sha256") != record.content_hash
            or meta.get("original_parser") != "kev-v1"
            or meta.get("retention_parser") != KEV_FIELDS_PARSER
            or meta.get("claims_sha256") != digest(entry_claims(catalog, entry, index))
            or event.evidence_ids != [str(record.id)]
            or event.entity_type != "vulnerability"
            or event.payload.get("kev") != _kev_payload(entry)
            or not 1 <= event.entity_version <= entity.entity_version
            or meta.get("source_changed") is not False
            or meta.get("human_quality") is not None
            or not isinstance(meta.get("operator"), str)
            or not meta["operator"].strip()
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
                "human_quality",
                "claims_sha256",
            }
            or event.changed_fields != [KEV_ENTRY_FIELD, "cwe"]
        ):
            raise PermissionError("KEV reprocessing audit differs from raw")
        shared = {k: v for k, v in meta.items() if k != "claims_sha256"}
        if common is not None and common != shared:
            raise PermissionError("mixed KEV reprocessing attempts")
        common = shared
        seen.add(identity)
    assert common is not None
    return {
        "state": "VERIFIED",
        "audit_count": len(events),
        "audit_set_sha256": digest(
            [
                {k: v for k, v in row.items() if k not in {"published_at", "publish_attempts"}}
                for row in _rows(events)
            ]
        ),
        "request": common["request"],
        "plan_sha256": common["plan_sha256"],
        "permit_sha256": common["permit_sha256"],
    }


def prepare_kev_reprocessing(
    session: Session, *, record_id: UUID, raw_store: RawEvidenceStore, include_test_data: bool = False
) -> dict[str, Any]:
    if session.new or session.dirty or session.deleted or session.info.get(POLICY):
        raise ValueError("clean session required")
    target = target_identity(session, include_test_data=include_test_data)
    record, catalog, raw, entities = _load(session, record_id, raw_store, include_test_data=include_test_data)
    if has_kev_reprocessing(session, record_id):
        verify_kev_reprocessing(session, record, raw)
    elif session.scalar(
        select(FieldAssertion.id)
        .where(
            FieldAssertion.source_record_id == record_id,
            FieldAssertion.source_name == "cisa_kev",
            FieldAssertion.field_name.in_((KEV_ENTRY_FIELD, "cwe")),
        )
        .limit(1)
    ):
        raise PermissionError("unreceipted KEV claims require investigation")
    return {
        "schema_version": POLICY,
        "record_id": str(record_id),
        "target_sha256": target,
        "raw_sha256": record.content_hash,
        "original_parser": record.parser_version,
        "retention_parser": KEV_FIELDS_PARSER,
        "parser_sha256": parser_fingerprint(),
        "original_state_sha256": _original_state(session, record, entities),
        "entry_count": len(catalog.entries),
        "claim_count": sum(len(entry_claims(catalog, e, i)) for i, e in enumerate(catalog.entries)),
        "human_quality": None,
        "database_written": False,
    }


def apply_kev_reprocessing(
    session: Session,
    *,
    plan: dict[str, Any],
    permit: KevReprocessingPermit,
    raw_store: RawEvidenceStore,
    write_local: bool = False,
    include_test_data: bool = False,
) -> dict[str, Any]:
    permit = KevReprocessingPermit.model_validate(permit.model_dump())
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
    if (
        digest(plan) != permit.plan_sha256
        or plan.get("record_id") != str(permit.record_id)
        or plan.get("target_sha256") != permit.target_sha256
    ):
        raise PermissionError("permit does not cover this plan")
    if target_identity(session, include_test_data=include_test_data) != permit.target_sha256:
        raise PermissionError("reprocessing target differs")
    if (
        session.get_bind().dialect.name == "postgresql"
        and session.scalar(text("SHOW transaction_isolation")) != "read committed"
    ):
        raise ValueError("fresh READ COMMITTED transaction required")
    acquire_write_gate(session)
    session.expire_all()
    session.scalar(
        select(SourceRecord).where(SourceRecord.id == permit.record_id).with_for_update(nowait=True)
    )
    record, catalog, raw, entities = _load(
        session, permit.record_id, raw_store, include_test_data=include_test_data
    )
    prior_request = list(
        session.scalars(
            select(OutboxEvent).where(
                OutboxEvent.event_type == "kev.updated",
                OutboxEvent.payload[AUDIT_KEY]["request"].as_string() == permit.request,
            )
        )
    )
    if any(e.payload[AUDIT_KEY].get("record_id") != str(record.id) for e in prior_request):
        raise PermissionError("reprocessing request already belongs to another record")
    if has_kev_reprocessing(session, record.id):
        receipt = verify_kev_reprocessing(session, record, raw)
        if (receipt["request"], receipt["plan_sha256"], receipt["permit_sha256"]) != (
            permit.request,
            permit.plan_sha256,
            digest(permit.model_dump(mode="json")),
        ):
            raise PermissionError("already reprocessed by a different request; inspect only")
        return {**receipt, "state": "ALREADY_COMMITTED", "database_written": False}
    fresh = prepare_kev_reprocessing(
        session, record_id=record.id, raw_store=raw_store, include_test_data=include_test_data
    )
    if fresh != plan:
        raise PermissionError("legacy state or parser changed; prepare a new plan")
    # Keep lock order stable; no entity version or source cursor update is needed.
    list(
        session.scalars(
            select(Vulnerability)
            .where(Vulnerability.id.in_([e.id for e in entities]))
            .order_by(Vulnerability.id)
            .with_for_update(nowait=True)
        )
    )
    mapping = {entity.canonical_cve: entity for entity in entities}
    common = {
        "schema_version": POLICY,
        "request": permit.request,
        "record_id": str(record.id),
        "raw_sha256": record.content_hash,
        "original_parser": "kev-v1",
        "retention_parser": KEV_FIELDS_PARSER,
        "plan_sha256": permit.plan_sha256,
        "permit_sha256": digest(permit.model_dump(mode="json")),
        "target_sha256": permit.target_sha256,
        "operator": permit.operator,
        "source_changed": False,
        "human_quality": None,
    }
    with session.begin_nested():
        for index, entry in enumerate(catalog.entries):
            entity = mapping[entry.cve_id]
            persist_entry_claims(session, record, entity, catalog, entry, index)
            session.add(
                OutboxEvent(
                    event_type="kev.updated",
                    entity_type="vulnerability",
                    entity_id=entity.id,
                    entity_version=entity.entity_version,
                    changed_fields=[KEV_ENTRY_FIELD, "cwe"],
                    evidence_ids=[str(record.id)],
                    payload={
                        "canonical_cve": entry.cve_id,
                        "kev": _kev_payload(entry),
                        AUDIT_KEY: {**common, "claims_sha256": digest(entry_claims(catalog, entry, index))},
                    },
                    schema_version="1.0",
                )
            )
        session.flush()
        receipt = verify_kev_reprocessing(session, record, raw)
        if _original_state(session, record, entities) != plan["original_state_sha256"]:
            raise RuntimeError("legacy facts or cursor changed during supplemental processing")
        if datetime.now(UTC) >= permit.expires_at:
            raise PermissionError("permit expired before completion")
    session.info[POLICY] = permit.request
    return {
        **receipt,
        "state": "PENDING_COMMIT",
        "database_written": None,
        "entry_count": len(catalog.entries),
        "claim_count": plan["claim_count"],
        "human_quality": None,
    }
