"""Explicit local discovery of retained CVE bytes; no collection or checkpoints.

Business writes use the existing reviewed parser/upsert/outbox transaction. The
caller commits. first_seen_at is today's local discovery, never a reconstructed
historical capture. Original acquisition remains explicitly unverified.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field
from sqlalchemy import or_, select, text
from sqlalchemy.orm import Session

from pipeline.collect import checked_source_fact
from pipeline.contracts import FactModel
from pipeline.kev_reprocessing import digest, target_identity
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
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
from pipeline.persistence.nvd_parser_adapter import NvdSourceParser
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.persistence.write_gate import acquire_write_gate

POLICY = "a-retained-intake-v1"
AUDIT = "source_record.retained"


class RetainedInput(FactModel):
    source_code: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    raw_uri: str = Field(min_length=1, max_length=4096)
    raw_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class RetainedPermit(FactModel):
    request: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    action: Literal["process_locally_discovered_raw"]
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    operator: str = Field(min_length=1, max_length=80)
    approved: bool = Field(default=False, strict=True)
    maintenance_confirmed: bool = Field(default=False, strict=True)
    issued_at: AwareDatetime
    expires_at: AwareDatetime


def _raw(item: RetainedInput, store: RawEvidenceStore) -> bytes:
    path = Path(item.raw_uri)
    if path.is_symlink() or not path.resolve().is_relative_to(store.root.resolve()):
        raise ValueError("retained input must stay inside the approved raw store")
    size = path.stat().st_size
    if not 0 < size <= 4_000_000:
        raise ValueError("retained single-record budget exceeded")
    return store.get(RawObjectRef(item.raw_uri, item.raw_sha256, size, "application/json"))


def _checkpoints(session: Session, source_id: UUID) -> str:
    rows = list(
        session.scalars(
            select(SourceCheckpoint)
            .where(SourceCheckpoint.source_id == source_id)
            .order_by(SourceCheckpoint.id)
        )
    )
    return digest([{c.name: getattr(r, c.key) for c in r.__table__.columns} for r in rows])


def prepare_retained_intake(
    session: Session,
    *,
    item: RetainedInput,
    raw_store: RawEvidenceStore,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """A read-only plan; registration and quality approval are separate steps."""
    item = RetainedInput.model_validate(item.model_dump())
    if session.new or session.dirty or session.deleted:
        raise ValueError("clean session required")
    target = target_identity(session, include_test_data=include_test_data)
    source = session.scalar(select(Source).where(Source.code == item.source_code))
    if source is None or source.adapter not in {"cve_git", "cve_api_v5", "nvd_api_v2"}:
        raise ValueError("registered structured CVE source required")
    config = source.config or {}
    fixture = source.category == "test_fixture" or bool(config.get("test_data"))
    if fixture and not include_test_data:
        raise PermissionError("fixture requires explicit opt-in")
    if not fixture:
        checked_source_fact(session, source.code)
    if (
        not source.enabled
        or config.get("implementation_status") != "ready"
        or config.get("verification_status") != "sample_validated"
    ):
        raise PermissionError("source requires enabled + ready + sample_validated")
    content = _raw(item, raw_store)
    payload = json.loads(content)
    format = "nvd" if source.adapter == "nvd_api_v2" else "cna"
    if not isinstance(payload, dict) or not isinstance(
        payload.get("cve" if format == "nvd" else "cveMetadata"), dict
    ):
        raise ValueError("single structured CVE object required")
    identity = (
        payload.get("cve", {}).get("id") if format == "nvd" else payload.get("cveMetadata", {}).get("cveId")
    )
    if identity != item.cve_id:
        raise ValueError("raw CVE identity differs from selected input")
    existing = session.scalar(
        select(SourceRecord).where(
            SourceRecord.source_id == source.id,
            SourceRecord.native_id == item.cve_id,
            SourceRecord.content_hash == item.raw_sha256,
        )
    )
    entities = list(
        session.scalars(select(Vulnerability).where(Vulnerability.canonical_cve == item.cve_id).limit(2))
    )
    if len(entities) > 1:
        raise PermissionError("ambiguous CVE identity")
    return {
        "policy": POLICY,
        "target_sha256": target,
        "input": item.model_dump(mode="json"),
        "source_id": str(source.id),
        "source_adapter": source.adapter,
        "source_config_sha256": digest(config),
        "format": format,
        "state": "EXISTING_RECORD_INSPECT_ONLY" if existing else "READY_FOR_LOCAL_DISCOVERY",
        "existing_record_id": str(existing.id) if existing else None,
        "entity_sha256": digest([{c.name: getattr(r, c.key) for c in r.__table__.columns} for r in entities]),
        "checkpoint_sha256": _checkpoints(session, source.id),
        "implementation_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "historical_capture_time": None,
        "acquisition_provenance": "UNVERIFIED_RETAINED_RAW",
        "database_written": False,
        "checked_delivery_authorized": False,
    }


def apply_retained_intake(
    session: Session,
    *,
    plan: dict[str, Any],
    permit: RetainedPermit,
    raw_store: RawEvidenceStore,
    write_local: bool = False,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """One savepoint, no commit; unknown/parser failures roll back all this work.

    Global writer gate precedes existing entity NOWAIT, then parser locks. The
    maintenance window also excludes writers which do not cooperate with that
    gate. Busy/expired input never loops or advances any cursor.
    """
    permit = RetainedPermit.model_validate(permit.model_dump())
    now = datetime.now(UTC)
    if (
        not write_local
        or not permit.approved
        or not permit.maintenance_confirmed
        or not 0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
        or not permit.issued_at <= now < permit.expires_at
        or digest(plan) != permit.plan_sha256
        or plan.get("target_sha256") != permit.target_sha256
        or plan.get("policy") != POLICY
    ):
        raise PermissionError("exact current local discovery permit required")
    if session.new or session.dirty or session.deleted:
        raise ValueError("clean session required")
    if target_identity(session, include_test_data=include_test_data) != permit.target_sha256:
        raise PermissionError("target differs")
    if (
        session.get_bind().dialect.name == "postgresql"
        and session.scalar(text("SHOW transaction_isolation")) != "read committed"
    ):
        raise ValueError("READ COMMITTED required")
    acquire_write_gate(session)
    item = RetainedInput.model_validate(plan["input"])
    content = _raw(item, raw_store)
    previous = list(
        session.scalars(
            select(OutboxEvent)
            .where(
                OutboxEvent.event_type == AUDIT,
                OutboxEvent.payload["request"].as_string() == permit.request,
            )
            .limit(2)
        )
    )
    if previous:
        event = previous[0]
        record = session.get(SourceRecord, event.entity_id)
        if (
            len(previous) != 1
            or event.payload.get("plan_sha256") != permit.plan_sha256
            or event.payload.get("permit_sha256") != digest(permit.model_dump(mode="json"))
            or record is None
            or not record.processed
            or record.content_hash != item.raw_sha256
            or record.native_id != item.cve_id
            or str(record.source_id) != plan["source_id"]
            or record.raw_object_uri != item.raw_uri
        ):
            raise PermissionError("existing discovery receipt differs; inspect only")
        verified = verify_retained_intake(
            session, plan=plan, permit=permit, raw_store=raw_store, include_test_data=include_test_data
        )
        return {**verified, "state": "ALREADY_RETAINED", "database_written": False}
    session.scalar(
        select(Vulnerability).where(Vulnerability.canonical_cve == item.cve_id).with_for_update(nowait=True)
    )
    fresh = prepare_retained_intake(
        session, item=item, raw_store=raw_store, include_test_data=include_test_data
    )
    if fresh != plan or plan["state"] != "READY_FOR_LOCAL_DISCOVERY":
        raise PermissionError("raw, source or existing state changed; prepare again")
    with session.begin_nested():
        record = SourceRecord(
            source_id=UUID(plan["source_id"]),
            native_id=item.cve_id,
            canonical_url=Path(item.raw_uri).resolve().as_uri(),
            raw_object_uri=item.raw_uri,
            content_hash=item.raw_sha256,
            content_type="application/json",
            first_seen_at=now,
            last_seen_at=now,
            status="stored",
            processed=False,
        )
        session.add(record)
        session.flush()
        parser = NvdSourceParser() if plan["format"] == "nvd" else CVE5SourceParser()
        parser.parse_and_upsert(session, content, record)
        record.processed = True
        record.status = "processed"
        session.flush()
        result_sha256 = _result_digest(session, record)
        session.add(
            OutboxEvent(
                event_type=AUDIT,
                entity_type="source_record",
                entity_id=record.id,
                entity_version=1,
                evidence_ids=[str(record.id)],
                changed_fields=["retained_raw_discovery"],
                schema_version="1.0",
                payload={
                    "policy": POLICY,
                    "request": permit.request,
                    "plan_sha256": permit.plan_sha256,
                    "permit_sha256": digest(permit.model_dump(mode="json")),
                    "raw_sha256": item.raw_sha256,
                    "discovered_at": now.isoformat(),
                    "historical_capture_time": None,
                    "acquisition_provenance": "UNVERIFIED_RETAINED_RAW",
                    "operator": permit.operator,
                    "human_quality": None,
                    "result_sha256": result_sha256,
                    "plan": plan,
                    "permit": permit.model_dump(mode="json"),
                },
            )
        )
        session.flush()
        if _checkpoints(session, record.source_id) != plan["checkpoint_sha256"]:
            raise RuntimeError("offline discovery changed a source checkpoint")
        if datetime.now(UTC) >= permit.expires_at:
            raise PermissionError("permit expired before completion")
    return {"state": "PENDING_COMMIT", "record_id": str(record.id), "database_written": None}


def _result_digest(session: Session, record: SourceRecord) -> str:
    """Bind per-record facts, review and events, excluding mutable publish flags.

    Current flags may legitimately change when a later source version arrives.
    Neither those flags nor later entity versions change retained source facts.
    """

    def rows(values: list[Any], omit: set[str]) -> list[dict[str, Any]]:
        return [
            {c.name: getattr(r, c.key) for c in r.__table__.columns if c.name not in omit} for r in values
        ]

    facts: dict[str, Any] = {"record": rows([record], {"last_seen_at"})}
    for model in (AffectedProduct, FieldAssertion, Identifier, RiskMetric):
        selected = list(
            session.scalars(
                select(model).where(model.source_record_id == record.id).order_by(model.id).limit(10001)
            )
        )
        if len(selected) > 10000:
            raise ValueError("per-record fact budget exceeded")
        facts[model.__tablename__] = rows(selected, {"is_current"})
    events = list(
        session.scalars(
            select(OutboxEvent)
            .where(
                OutboxEvent.event_type != AUDIT,
                or_(
                    OutboxEvent.evidence_ids == [str(record.id)],
                    OutboxEvent.payload["source_record_id"].as_string() == str(record.id),
                ),
            )
            .order_by(OutboxEvent.id)
            .limit(10001)
        )
    )
    if len(events) > 10000:
        raise ValueError("per-record event budget exceeded")
    facts["events"] = rows(events, {"published_at", "publish_attempts"})
    return digest(facts)


def verify_retained_intake(
    session: Session,
    *,
    plan: dict[str, Any],
    permit: RetainedPermit,
    raw_store: RawEvidenceStore,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """Read-only recovery over exact committed facts; never retry an absent write."""
    permit = RetainedPermit.model_validate(permit.model_dump())
    if (
        digest(plan) != permit.plan_sha256
        or plan.get("policy") != POLICY
        or plan.get("target_sha256") != permit.target_sha256
        or target_identity(session, include_test_data=include_test_data) != permit.target_sha256
        or not permit.approved
        or not permit.maintenance_confirmed
        or not 0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
    ):
        raise PermissionError("retained plan, target or permit differs")
    item = RetainedInput.model_validate(plan["input"])
    _raw(item, raw_store)
    events = list(
        session.scalars(
            select(OutboxEvent)
            .where(
                OutboxEvent.event_type == AUDIT, OutboxEvent.payload["request"].as_string() == permit.request
            )
            .limit(2)
        )
    )
    if len(events) != 1:
        raise PermissionError("exactly one committed discovery audit required; do not rewrite")
    event = events[0]
    record = session.get(SourceRecord, event.entity_id)
    if record is None or record.first_seen_at is None:
        raise PermissionError("discovery record missing")
    discovered = record.first_seen_at
    if discovered.tzinfo is None:
        discovered = discovered.replace(tzinfo=UTC)
    else:
        discovered = discovered.astimezone(UTC)
    source = session.get(Source, record.source_id)
    expected = {
        "policy": POLICY,
        "request": permit.request,
        "plan_sha256": permit.plan_sha256,
        "permit_sha256": digest(permit.model_dump(mode="json")),
        "raw_sha256": item.raw_sha256,
        "discovered_at": discovered.isoformat(),
        "historical_capture_time": None,
        "acquisition_provenance": "UNVERIFIED_RETAINED_RAW",
        "operator": permit.operator,
        "human_quality": None,
        "result_sha256": _result_digest(session, record),
        "plan": plan,
        "permit": permit.model_dump(mode="json"),
    }
    if (
        event.payload != expected
        or event.entity_type != "source_record"
        or event.entity_version != 1
        or event.evidence_ids != [str(record.id)]
        or event.changed_fields != ["retained_raw_discovery"]
        or not record.processed
        or record.status != "processed"
        or record.content_hash != item.raw_sha256
        or record.native_id != item.cve_id
        or str(record.source_id) != plan["source_id"]
        or source is None
        or source.code != item.source_code
        or record.raw_object_uri != item.raw_uri
        or record.canonical_url != Path(item.raw_uri).resolve().as_uri()
        or not permit.issued_at <= discovered < permit.expires_at
    ):
        raise PermissionError("committed discovery facts, provenance or audit differs")
    return {
        "state": "VERIFIED",
        "record_id": str(record.id),
        "audit_id": str(event.id),
        "plan_sha256": permit.plan_sha256,
        "result_sha256": expected["result_sha256"],
        "historical_capture_time": None,
        "acquisition_provenance": "UNVERIFIED_RETAINED_RAW",
        "database_written": False,
        "checked_delivery_authorized": False,
    }


def retained_discovery_for_delivery(
    session: Session, record: SourceRecord, raw_store: RawEvidenceStore
) -> dict[str, Any] | None:
    """Either marker requires the complete discovery audit; missing half rejects."""
    events = list(
        session.scalars(
            select(OutboxEvent)
            .where(
                OutboxEvent.event_type == AUDIT,
                or_(OutboxEvent.entity_id == record.id, OutboxEvent.evidence_ids == [str(record.id)]),
            )
            .limit(2)
        )
    )
    if not events and not (record.canonical_url or "").startswith("file:"):
        return None
    if len(events) != 1:
        raise PermissionError("exactly one retained discovery audit required")
    event = events[0]
    plan = event.payload["plan"]
    permit = RetainedPermit.model_validate(event.payload["permit"])
    receipt = verify_retained_intake(session, plan=plan, permit=permit, raw_store=raw_store)
    return {
        **receipt,
        "policy": POLICY,
        "plan": plan,
        "permit": permit.model_dump(mode="json"),
        "discovered_at": event.payload["discovered_at"],
        "raw_sha256": record.content_hash,
        "timestamp_semantics": "LOCAL_DISCOVERY_NOT_ORIGINAL_CAPTURE",
        "upstream_authenticity_verified": False,
    }
