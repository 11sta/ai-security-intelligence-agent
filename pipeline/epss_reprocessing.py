"""Explicit retained-snapshot scope admission; never alters automatic collection scope."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from pipeline.contracts import FactModel
from pipeline.enrich.epss import MAX_EPSS_BYTES, PARSER_VERSION, parse_epss
from pipeline.kev_reprocessing import digest, target_identity
from pipeline.persistence.epss import _scope, _upsert_validated_snapshot
from pipeline.persistence.models import OutboxEvent, Source, SourceRecord, Vulnerability
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.persistence.write_gate import acquire_write_gate

POLICY = "a-epss-retained-scope-v1"
AUDIT = "source_record.epss_scope"


class EpssScopePermit(FactModel):
    request: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    action: Literal["supplement_retained_epss_scope"]
    record_id: UUID
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    operator: str = Field(min_length=1, max_length=80)
    approved: bool = Field(default=False, strict=True)
    maintenance_confirmed: bool = Field(default=False, strict=True)
    issued_at: AwareDatetime
    expires_at: AwareDatetime


def _load(
    session: Session, record_id: UUID, raw_store: RawEvidenceStore, include_test_data: bool
) -> tuple[SourceRecord, Source, bytes]:
    record = session.get(SourceRecord, record_id)
    source = session.get(Source, record.source_id) if record else None
    if (
        record is None
        or source is None
        or source.code != "first_epss"
        or source.adapter != "epss_csv"
        or not source.enabled
        or source.config.get("implementation_status") != "ready"
        or source.config.get("verification_status") != "sample_validated"
        or not record.processed
        or record.status != "processed"
        or record.parser_version != PARSER_VERSION
    ):
        raise ValueError("admitted processed FIRST EPSS snapshot required")
    if not include_test_data and (source.category == "test_fixture" or source.config.get("test_data")):
        raise PermissionError("fixture requires isolated opt-in")
    path = Path(record.raw_object_uri)
    if path.is_symlink() or not path.resolve().is_relative_to(raw_store.root.resolve()):
        raise ValueError("EPSS raw outside approved root")
    size = path.stat().st_size
    if not 0 < size <= MAX_EPSS_BYTES:
        raise ValueError("EPSS raw budget exceeded")
    content = raw_store.get(RawObjectRef(str(path), record.content_hash, size, record.content_type))
    return record, source, content


def prepare_epss_scope(
    session: Session,
    *,
    record_id: UUID,
    cve_ids: tuple[str, ...],
    raw_store: RawEvidenceStore,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """Read-only plan; missing CSV rows remain explicit unknowns, never zero."""
    if session.new or session.dirty or session.deleted:
        raise ValueError("clean session required")
    _scope(frozenset(cve_ids))
    if cve_ids != tuple(sorted(set(cve_ids))):
        raise ValueError("sorted unique EPSS scope required")
    target = target_identity(session, include_test_data=include_test_data)
    record, source, content = _load(session, record_id, raw_store, include_test_data)
    entities = list(session.scalars(select(Vulnerability).where(Vulnerability.canonical_cve.in_(cve_ids))))
    if len(entities) != len(cve_ids) or any(v.status != "active" for v in entities):
        raise ValueError("EPSS scope requires existing active CVEs")
    facts = parse_epss(content, include_ids=frozenset(cve_ids))
    return {
        "schema_version": POLICY,
        "target_sha256": target,
        "record_id": str(record_id),
        "raw_sha256": record.content_hash,
        "source_config_sha256": digest(source.config),
        "cve_ids": list(cve_ids),
        "entity_ids": {v.canonical_cve: str(v.id) for v in entities},
        "facts_sha256": digest([f.model_dump(mode="json") for f in facts]),
        "missing_cve_ids": sorted(set(cve_ids) - {f.cve_id for f in facts}),
        "database_written": False,
    }


def apply_epss_scope(
    session: Session,
    *,
    plan: dict[str, Any],
    permit: EpssScopePermit,
    raw_store: RawEvidenceStore,
    write_local: bool = False,
    include_test_data: bool = False,
) -> dict[str, int]:
    """Gate → snapshot → sorted CVEs; configuration is read-only under maintenance."""
    now = datetime.now(UTC)
    if (
        not write_local
        or not permit.approved
        or not permit.maintenance_confirmed
        or not 0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
        or not permit.issued_at <= now < permit.expires_at
        or not permit.operator.strip()
        or digest(plan) != permit.plan_sha256
        or plan.get("target_sha256") != permit.target_sha256
        or plan.get("record_id") != str(permit.record_id)
    ):
        raise PermissionError("exact current EPSS scope maintenance permit required")
    if session.new or session.dirty or session.deleted:
        raise ValueError("clean session required")
    if (
        session.get_bind().dialect.name == "postgresql"
        and session.scalar(text("SHOW transaction_isolation")) != "read committed"
    ):
        raise ValueError("READ COMMITTED required")
    acquire_write_gate(session)
    with session.begin_nested():
        session.expire_all()
        record = session.get(SourceRecord, permit.record_id)
        if record is None:
            raise ValueError("snapshot missing")
        session.scalar(select(SourceRecord).where(SourceRecord.id == record.id).with_for_update(nowait=True))
        current = prepare_epss_scope(
            session,
            record_id=permit.record_id,
            cve_ids=tuple(plan["cve_ids"]),
            raw_store=raw_store,
            include_test_data=include_test_data,
        )
        if current != plan:
            raise PermissionError("EPSS scope plan changed")
        audits = list(
            session.scalars(
                select(OutboxEvent)
                .where(
                    OutboxEvent.event_type == AUDIT,
                    OutboxEvent.payload["request"].as_string() == permit.request,
                )
                .limit(2)
            )
        )
        if audits and (len(audits) != 1 or audits[0].payload.get("plan_sha256") != permit.plan_sha256):
            raise PermissionError("EPSS request already bound to another plan")
        record, source, content = _load(session, permit.record_id, raw_store, include_test_data)
        facts = parse_epss(content, include_ids=frozenset(plan["cve_ids"]))
        counts = _upsert_validated_snapshot(session, facts, record, source, frozenset(plan["cve_ids"]))
        if not audits:
            session.add(
                OutboxEvent(
                    event_type=AUDIT,
                    entity_type="source_record",
                    entity_id=record.id,
                    entity_version=1,
                    changed_fields=["epss_scope"],
                    evidence_ids=[str(record.id)],
                    schema_version="1.0",
                    payload={
                        "policy": POLICY,
                        "request": permit.request,
                        "plan_sha256": permit.plan_sha256,
                        "permit_sha256": digest(permit.model_dump(mode="json")),
                        "operator": permit.operator,
                        "plan": plan,
                        "counts": counts,
                        "source_config_changed": False,
                    },
                )
            )
        session.flush()
    return counts
