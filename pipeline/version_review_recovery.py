"""Exact-plan retained CNA review recovery; no processing/cursor/quality approval."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import AwareDatetime, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from pipeline.contracts import FactModel
from pipeline.enrich.version_review import VERSION_REVIEW_PARSER
from pipeline.field_reprocessing import canonical
from pipeline.kev_reprocessing import digest, target_identity
from pipeline.persistence.models import OutboxEvent, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.version_review import _event_id, retain_version_review, version_review_for_record
from pipeline.persistence.write_gate import acquire_write_gate
from pipeline.quarantine_execution import parser_fingerprint
from pipeline.retained_intake import RetainedInput, _raw, prepare_retained_intake

POLICY = "a-version-review-recovery-v1"
AUDIT = "source_record.version_review_recovered"


class VersionReviewPermit(FactModel):
    request: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    action: Literal["retain_cna_version_review"]
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    operator: str = Field(min_length=1, max_length=80)
    approved: bool = Field(default=False, strict=True)
    maintenance_confirmed: bool = Field(default=False, strict=True)
    issued_at: AwareDatetime
    expires_at: AwareDatetime


def _state(record: SourceRecord) -> dict[str, Any]:
    return json.loads(canonical({c.name: getattr(record, c.key) for c in record.__table__.columns}))


def _candidate(base: dict[str, Any], item: RetainedInput, observed: datetime) -> SourceRecord:
    return SourceRecord(
        id=uuid5(
            NAMESPACE_URL,
            f"{POLICY}:{base['target_sha256']}:{base['source_id']}:{item.cve_id}:{item.raw_sha256}",
        ),
        source_id=UUID(base["source_id"]),
        native_id=item.cve_id,
        content_hash=item.raw_sha256,
        raw_object_uri=item.raw_uri,
        content_type="application/json",
        first_seen_at=observed,
        last_seen_at=observed,
        processed=False,
        status="review_required",
        parser_version=VERSION_REVIEW_PARSER,
    )


def prepare_version_review_recovery(
    session: Session,
    *,
    item: RetainedInput,
    raw_store: RawEvidenceStore,
    include_test_data: bool = False,
) -> dict[str, Any]:
    base = prepare_retained_intake(
        session, item=item, raw_store=raw_store, include_test_data=include_test_data
    )
    if base["format"] != "cna":
        raise ValueError("CNA-only version review recovery")
    existing = (
        session.get(SourceRecord, UUID(base["existing_record_id"])) if base["existing_record_id"] else None
    )
    if existing is not None and (
        existing.raw_object_uri != item.raw_uri
        or (existing.status, existing.processed)
        not in {("stored", False), ("review_required", False), ("quarantined", True)}
    ):
        raise PermissionError("only matching retained, review or legacy quarantine records eligible")
    observed = datetime.now(UTC)
    record = existing or _candidate(base, item, observed)
    review = version_review_for_record(session, record, _raw(item, raw_store))
    return {
        "policy": POLICY,
        "target_sha256": base["target_sha256"],
        "input": item.model_dump(mode="json"),
        "discovery": base,
        "record_id": str(record.id),
        "record_before": _state(existing) if existing else None,
        "record_after": _state(record),
        "local_observed_at": observed.isoformat(),
        "review": review.model_dump(mode="json"),
        "parser_sha256": parser_fingerprint(),
        "state": "READY_FOR_CONTROLLED_REVIEW_RETENTION",
        "database_written": False,
        "historical_capture_time": None,
        "checked_delivery_authorized": False,
    }


def _permit(plan: dict[str, Any], permit: VersionReviewPermit, *, current: bool) -> VersionReviewPermit:
    permit = VersionReviewPermit.model_validate(permit.model_dump())
    if (
        plan.get("policy") != POLICY
        or plan.get("state") != "READY_FOR_CONTROLLED_REVIEW_RETENTION"
        or not permit.approved
        or not permit.maintenance_confirmed
        or not 0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
        or permit.plan_sha256 != digest(plan)
        or permit.target_sha256 != plan.get("target_sha256")
        or (current and not permit.issued_at <= datetime.now(UTC) < permit.expires_at)
    ):
        raise PermissionError("exact version review maintenance permit required")
    return permit


def _check_plan(
    session: Session,
    plan: dict[str, Any],
    raw_store: RawEvidenceStore,
    *,
    include_test_data: bool,
    committed: bool,
) -> tuple[SourceRecord, bytes]:
    item = RetainedInput.model_validate(plan["input"])
    base = prepare_retained_intake(
        session, item=item, raw_store=raw_store, include_test_data=include_test_data
    )
    record = session.get(SourceRecord, UUID(plan["record_id"]))
    if committed and plan["record_before"] is None:
        if base["existing_record_id"] != plan["record_id"]:
            raise PermissionError("recovered record identity differs")
        base["existing_record_id"] = None
        base["state"] = "READY_FOR_LOCAL_DISCOVERY"
    if base != plan["discovery"] or parser_fingerprint() != plan["parser_sha256"]:
        raise PermissionError("source, target, facts, cursors or implementation changed")
    if record is None:
        if committed or plan["record_before"] is not None:
            raise PermissionError("expected source record missing")
        record = _candidate(base, item, datetime.fromisoformat(plan["local_observed_at"]))
    elif not committed and plan["record_before"] is None:
        raise PermissionError("record appeared after preparation")
    if _state(record) != plan["record_after"]:
        raise PermissionError("source record state drifted")
    raw = _raw(item, raw_store)
    if version_review_for_record(session, record, raw).model_dump(mode="json") != plan["review"]:
        raise PermissionError("version review differs from original raw")
    return record, raw


def _audit_id(permit: VersionReviewPermit) -> UUID:
    return uuid5(NAMESPACE_URL, f"{POLICY}:{permit.target_sha256}:{permit.request}")


def verify_version_review_recovery(
    session: Session,
    *,
    plan: dict[str, Any],
    permit: VersionReviewPermit,
    raw_store: RawEvidenceStore,
    include_test_data: bool = False,
) -> dict[str, Any]:
    permit = _permit(plan, permit, current=False)
    record, _ = _check_plan(session, plan, raw_store, include_test_data=include_test_data, committed=True)
    snapshot = session.get(OutboxEvent, _event_id(record))
    audit = session.get(OutboxEvent, _audit_id(permit))
    if snapshot is None or audit is None:
        raise PermissionError("review snapshot and recovery audit required")
    expected_snapshot = {
        "source_record_id": str(record.id),
        "raw_sha256": record.content_hash,
        "review": plan["review"],
        "processing_complete": False,
        "delivery_allowed": False,
    }
    if (
        snapshot.event_type != "source_record.version_review_required"
        or snapshot.entity_type != "source_record"
        or snapshot.entity_id != record.id
        or snapshot.entity_version != 1
        or snapshot.evidence_ids != [str(record.id)]
        or snapshot.changed_fields != ["version_review"]
        or snapshot.payload != expected_snapshot
        or audit.event_type != AUDIT
        or audit.entity_type != "source_record"
        or audit.entity_id != record.id
        or audit.entity_version != 1
        or audit.evidence_ids != [str(record.id)]
        or audit.changed_fields != ["version_review_recovery"]
        or set(audit.payload) != {"plan", "permit", "executed_at"}
        or audit.payload["plan"] != plan
        or audit.payload["permit"] != permit.model_dump(mode="json")
        or not permit.issued_at <= datetime.fromisoformat(audit.payload["executed_at"]) < permit.expires_at
    ):
        raise PermissionError("recovery receipt or review snapshot differs")
    return {
        "record_id": str(record.id),
        "snapshot_event_id": str(snapshot.id),
        "audit_id": str(audit.id),
        "request": permit.request,
        "plan_sha256": permit.plan_sha256,
        "permit_sha256": digest(permit.model_dump(mode="json")),
        "delivery_allowed": False,
    }


def apply_version_review_recovery(
    session: Session,
    *,
    plan: dict[str, Any],
    permit: VersionReviewPermit,
    raw_store: RawEvidenceStore,
    write_local: bool = False,
    include_test_data: bool = False,
) -> dict[str, Any]:
    permit = _permit(plan, permit, current=True)
    if not write_local or session.new or session.dirty or session.deleted:
        raise PermissionError("explicit write and clean session required")
    if (
        session.get_bind().dialect.name == "postgresql"
        and session.scalar(text("SHOW transaction_isolation")) != "read committed"
    ):
        raise ValueError("READ COMMITTED required")
    if target_identity(session, include_test_data=include_test_data) != permit.target_sha256:
        raise PermissionError("target differs")
    acquire_write_gate(session)
    session.expire_all()
    if session.get(OutboxEvent, _audit_id(permit)) is not None:
        receipt = verify_version_review_recovery(
            session, plan=plan, permit=permit, raw_store=raw_store, include_test_data=include_test_data
        )
        return {**receipt, "state": "ALREADY_RETAINED", "database_written": False}
    session.scalar(
        select(SourceRecord).where(SourceRecord.id == UUID(plan["record_id"])).with_for_update(nowait=True)
    )
    record, raw = _check_plan(session, plan, raw_store, include_test_data=include_test_data, committed=False)
    with session.begin_nested():
        if plan["record_before"] is None:
            session.add(record)
            session.flush()
        retain_version_review(
            session,
            record=record,
            raw=raw,
            review=version_review_for_record(session, record, raw),
            allow_legacy_quarantine=True,
        )
        session.add(
            OutboxEvent(
                id=_audit_id(permit),
                event_type=AUDIT,
                entity_type="source_record",
                entity_id=record.id,
                entity_version=1,
                changed_fields=["version_review_recovery"],
                evidence_ids=[str(record.id)],
                payload={
                    "plan": plan,
                    "permit": permit.model_dump(mode="json"),
                    "executed_at": datetime.now(UTC).isoformat(),
                },
            )
        )
        session.flush()
        receipt = verify_version_review_recovery(
            session, plan=plan, permit=permit, raw_store=raw_store, include_test_data=include_test_data
        )
        if datetime.now(UTC) >= permit.expires_at:
            raise PermissionError("permit expired before completion")
    return {**receipt, "state": "PENDING_COMMIT", "database_written": None}
