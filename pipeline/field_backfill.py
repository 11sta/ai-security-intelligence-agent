"""Append-only machine projections over completed A evidence; caller owns commit.

Legacy facts remain untouched. The supplemental projection and audit event are
atomic, and checked delivery revalidates both against raw and current A state.
Lock order is writer gate -> source record NOWAIT -> entity NOWAIT. No cursor,
entity version, parser or processed flag changes; no automatic retry or commit.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field
from sqlalchemy import or_, select, text
from sqlalchemy.orm import Session

from pipeline.contracts import FactModel
from pipeline.enrich.cvss_review import CveFieldReview, review_cve
from pipeline.enrich.versions import extract_version_declarations
from pipeline.field_reprocessing import (
    BACKFILL_EVENT,
    BACKFILL_FIELD,
    POLICY,
    plan_digest,
    prepare_field_reprocessing,
)
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.parsers.nvd import parse_nvd_cve_bytes
from pipeline.persistence.models import FieldAssertion, OutboxEvent, SourceRecord, Vulnerability
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.write_gate import acquire_write_gate
from pipeline.storage import EvidenceStore

if TYPE_CHECKING:
    from pipeline.delivery import DeliveryJob


class FieldBackfillPermit(FactModel):
    request: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    action: Literal["retain_legacy_field_projection"]
    record_id: UUID
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    operator: str = Field(min_length=1, max_length=80)
    approved: bool = Field(default=False, strict=True)
    maintenance_confirmed: bool = Field(default=False, strict=True)
    issued_at: AwareDatetime
    expires_at: AwareDatetime


def _events(session: Session, record_id: UUID) -> list[OutboxEvent]:
    return list(
        session.scalars(
            select(OutboxEvent).where(
                OutboxEvent.event_type == BACKFILL_EVENT,
                or_(
                    OutboxEvent.payload["record_id"].as_string() == str(record_id),
                    OutboxEvent.evidence_ids == [str(record_id)],
                ),
            )
        )
    )


def _snapshots(session: Session, record_id: UUID) -> list[FieldAssertion]:
    return list(
        session.scalars(
            select(FieldAssertion).where(
                FieldAssertion.source_record_id == record_id,
                FieldAssertion.field_name == BACKFILL_FIELD,
            )
        )
    )


def has_field_backfill(session: Session, record_id: UUID) -> bool:
    """Either marker opts in, so deleting half a receipt cannot downgrade it."""
    return bool(_snapshots(session, record_id) or _events(session, record_id))


def _consumption_state_matches(session: Session, old: dict[str, Any], current: dict[str, Any]) -> bool:
    """Revalidate source facts, not a historical freeze of unrelated collection.

    Checkpoints are execution-time preservation evidence, hash-bound in the
    original plan. Their later movement is not a mutation of this source fact.
    Entity presentation may evolve only with a newer processed-source event;
    the projection consumed below is still reconstructed from this record's raw.
    """
    if set(old) != set(current) or any(
        old[key] != current[key] for key in old if key not in {"entity", "events", "checkpoints"}
    ):
        return False
    old_events = {row["id"]: row for row in old["events"]}
    new_events = {row["id"]: row for row in current["events"]}
    if any(new_events.get(key) != value for key, value in old_events.items()):
        return False
    before, after = old["entity"], current["entity"]
    mutable = {"title", "summary", "entity_version", "source_modified_at", "last_updated_at", "updated_at"}
    if set(before) != set(after) or any(before[key] != after[key] for key in before if key not in mutable):
        return False
    if after["entity_version"] < before["entity_version"]:
        return False
    if before != after:
        if after["entity_version"] <= before["entity_version"]:
            return False
        appended = [row for key, row in new_events.items() if key not in old_events]
        versions = {row["entity_version"] for row in appended}
        if after["entity_version"] - before["entity_version"] > 10000 or not all(
            version in versions
            for version in range(before["entity_version"] + 1, after["entity_version"] + 1)
        ):
            return False
        supporting = [
            row
            for key, row in new_events.items()
            if key not in old_events
            and before["entity_version"] < row["entity_version"] <= after["entity_version"]
            and row["event_type"]
            in {"vulnerability.created", "vulnerability.updated", "nvd.added", "nvd.updated"}
        ]
        for event in supporting:
            for identity in event["evidence_ids"]:
                try:
                    record = session.get(SourceRecord, UUID(identity))
                except (ValueError, TypeError):
                    continue
                if (
                    record is not None
                    and record.processed
                    and record.status == "processed"
                    and record.native_id == after["canonical_cve"]
                ):
                    return True
        return False
    return True


def verify_field_backfill(
    session: Session,
    *,
    record_id: UUID,
    raw_store: RawEvidenceStore,
    include_test_data: bool = False,
    require_ready: bool = True,
) -> dict[str, Any]:
    rows, events = _snapshots(session, record_id), _events(session, record_id)
    if len(rows) != 1 or len(events) != 1:
        raise PermissionError("exactly one field backfill snapshot and audit required")
    row, event = rows[0], events[0]
    value = row.value_json
    if set(value) != {"plan", "permit"}:
        raise PermissionError("field backfill snapshot shape differs")
    plan = value["plan"]
    permit = FieldBackfillPermit.model_validate(value["permit"])
    fresh = prepare_field_reprocessing(
        session, record_id=record_id, raw_store=raw_store, include_test_data=include_test_data
    )
    # An unrelated implementation edit does not falsify a prior execution hash.
    # Current raw review, complete projection and original state must still match.
    fresh["parser_sha256"] = plan["parser_sha256"]
    projection_review = fresh.get("projection_review")
    # Validate a committed legacy plan in its original schema, then apply the
    # current readiness gate separately. Never rewrite its hash or audit.
    if projection_review is not None and "projection_review" not in plan:
        fresh.pop("projection_review")
        if (
            fresh["state"] == "MACHINE_REVIEW_REQUIRED"
            and plan["state"] == "READY_FOR_CONTROLLED_BACKFILL"
            and CveFieldReview.model_validate(plan["review"]).quality_state == "STRUCTURED_FIELDS_VALIDATED"
        ):
            fresh["state"] = "READY_FOR_CONTROLLED_BACKFILL"
    # The execution plan remains immutable. Only compare the current source
    # scope after independently validating historical-state integrity/evolution.
    historical_state = plan["original_state"]
    if plan_digest(historical_state) != plan["original_state_sha256"] or not _consumption_state_matches(
        session, historical_state, fresh["original_state"]
    ):
        raise PermissionError("field backfill source facts or historical state differs")
    fresh["original_state"] = historical_state
    fresh["original_state_sha256"] = plan["original_state_sha256"]
    expected_event = {
        "record_id": str(record_id),
        "request": permit.request,
        "plan_sha256": plan_digest(plan),
        "permit_sha256": plan_digest(permit.model_dump(mode="json")),
        "snapshot_sha256": plan_digest(value),
    }
    if (
        fresh != plan
        or plan["schema_version"] != POLICY
        or plan_digest(plan) != permit.plan_sha256
        or plan["record_id"] != str(permit.record_id)
        or plan["target_sha256"] != permit.target_sha256
        or not permit.approved
        or not permit.maintenance_confirmed
        or not 0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
        or row.vulnerability_id != UUID(plan["original_state"]["entity"]["id"])
        or row.source_name != plan["source_code"]
        or row.extraction_method != "machine_backfill_v1"
        or row.evidence_pointer != plan["original_state"]["record"]["raw_object_uri"]
        or row.is_current
        or row.confidence != 0.0
        or event.entity_type != "vulnerability"
        or event.entity_id != row.vulnerability_id
        or event.entity_version != plan["original_state"]["entity"]["entity_version"]
        or event.changed_fields != [BACKFILL_FIELD]
        or event.evidence_ids != [str(record_id)]
        or event.payload != expected_event
    ):
        raise PermissionError("field backfill raw, facts, permit or audit differs")
    if plan["state"] not in {"READY_FOR_CONTROLLED_BACKFILL", "MACHINE_REVIEW_REQUIRED"}:
        raise PermissionError("field backfill no longer has an eligible source head")
    if require_ready and (plan["state"] != "READY_FOR_CONTROLLED_BACKFILL" or projection_review is not None):
        raise PermissionError("field backfill requires machine REVIEW; checked refused")
    return {
        "policy": POLICY,
        "record_id": str(record_id),
        "field_assertion_id": str(row.id),
        "audit_event_id": str(event.id),
        "request": permit.request,
        "plan_sha256": permit.plan_sha256,
        "permit_sha256": expected_event["permit_sha256"],
        "raw_sha256": plan["raw_sha256"],
        "source_code": plan["source_code"],
        "cve_id": plan["cve_id"],
        "review": plan["review"],
        "projection": plan["desired_projection"],
        "original_state_sha256": plan["original_state_sha256"],
        "legacy_facts_preserved": True,
        "human_quality": None,
    }


def apply_field_backfill(
    session: Session,
    *,
    plan: dict[str, Any],
    permit: FieldBackfillPermit,
    raw_store: RawEvidenceStore,
    write_local: bool = False,
    include_test_data: bool = False,
) -> dict[str, Any]:
    permit = FieldBackfillPermit.model_validate(permit.model_dump())
    now = datetime.now(UTC)
    if (
        not write_local
        or not permit.approved
        or not permit.maintenance_confirmed
        or not 0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
        or not permit.issued_at <= now < permit.expires_at
        or permit.plan_sha256 != plan_digest(plan)
        or str(permit.record_id) != plan.get("record_id")
        or permit.target_sha256 != plan.get("target_sha256")
    ):
        raise PermissionError("current exact-plan maintenance permit required")
    if session.new or session.dirty or session.deleted:
        raise ValueError("clean session required")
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
        raise ValueError("source record disappeared")
    if has_field_backfill(session, record.id):
        receipt = verify_field_backfill(
            session,
            record_id=record.id,
            raw_store=raw_store,
            include_test_data=include_test_data,
            require_ready=False,
        )
        if (receipt["request"], receipt["plan_sha256"], receipt["permit_sha256"]) != (
            permit.request,
            permit.plan_sha256,
            plan_digest(permit.model_dump(mode="json")),
        ):
            raise PermissionError("existing backfill belongs to another request; inspect only")
        return {**receipt, "state": "ALREADY_RETAINED", "database_written": False}
    # Request uniqueness is serialized by the same transaction-scoped writer gate.
    if session.scalar(
        select(OutboxEvent.id)
        .where(
            OutboxEvent.event_type == BACKFILL_EVENT,
            OutboxEvent.payload["request"].as_string() == permit.request,
        )
        .limit(1)
    ):
        raise PermissionError("backfill request already belongs to another record")
    entity = session.scalar(
        select(Vulnerability)
        .where(Vulnerability.id == UUID(plan["original_state"]["entity"]["id"]))
        .with_for_update(nowait=True)
    )
    if entity is None:
        raise ValueError("A CVE entity disappeared")
    fresh = prepare_field_reprocessing(
        session, record_id=record.id, raw_store=raw_store, include_test_data=include_test_data
    )
    if fresh != plan:
        raise PermissionError("legacy state, parser or raw changed; prepare a new plan")
    if plan["state"] not in {"READY_FOR_CONTROLLED_BACKFILL", "MACHINE_REVIEW_REQUIRED"}:
        raise PermissionError("only an active unambiguous source head may be supplemented")
    value = {"plan": plan, "permit": permit.model_dump(mode="json")}
    with session.begin_nested():
        session.add(
            FieldAssertion(
                vulnerability_id=entity.id,
                source_record_id=record.id,
                source_name=plan["source_code"],
                field_name=BACKFILL_FIELD,
                value_json=value,
                extraction_method="machine_backfill_v1",
                confidence=0.0,
                evidence_pointer=record.raw_object_uri,
                is_current=False,
            )
        )
        session.add(
            OutboxEvent(
                event_type=BACKFILL_EVENT,
                entity_type="vulnerability",
                entity_id=entity.id,
                entity_version=entity.entity_version,
                changed_fields=[BACKFILL_FIELD],
                evidence_ids=[str(record.id)],
                schema_version="1.0",
                payload={
                    "record_id": str(record.id),
                    "request": permit.request,
                    "plan_sha256": permit.plan_sha256,
                    "permit_sha256": plan_digest(permit.model_dump(mode="json")),
                    "snapshot_sha256": plan_digest(value),
                },
            )
        )
        session.flush()
        receipt = verify_field_backfill(
            session,
            record_id=record.id,
            raw_store=raw_store,
            include_test_data=include_test_data,
            require_ready=False,
        )
        if datetime.now(UTC) >= permit.expires_at:
            raise PermissionError("permit expired before completion")
    return {**receipt, "state": "PENDING_COMMIT", "database_written": None}


def audit_field_backfill(store: EvidenceStore, job: DeliveryJob) -> dict[str, Any] | None:
    """Recheck the complete saved A projection and its adopted facts offline."""
    import json

    versions = [v for v in job.cve_versions if "a_field_backfill" in v]
    if job.a_field_backfill_policy is None:
        if versions:
            raise ValueError("field backfill policy missing")
        return None
    if job.a_field_backfill_policy != POLICY or not versions:
        raise ValueError("field backfill policy requires bound records")
    seen: set[str] = set()
    total = 0
    for version in versions:
        value = version["a_field_backfill"]
        record_id = str(UUID(version["source_record_id"]))
        if record_id in seen or value["record_id"] != record_id or value["policy"] != POLICY:
            raise ValueError("duplicate or unbound field backfill record")
        seen.add(record_id)
        UUID(value["field_assertion_id"])
        UUID(value["audit_event_id"])
        digest = version["raw_sha256"]
        raw = store.read_raw(f"{digest[:2]}/{digest}.bin", digest)
        total += len(raw)
        if total > 16_000_000:
            raise ValueError("field backfill raw budget exceeded")
        review = CveFieldReview.model_validate(value["review"])
        format: Literal["cna", "nvd"] = "cna" if version["authority"] == "CNA" else "nvd"
        if version["authority"] not in {"CNA", "NVD"}:
            raise ValueError("field backfill authority differs")
        matches = [
            a
            for cve in job.batch.cves
            for a in cve.assertions
            if a.evidence.source_id == value["source_code"]
            and a.evidence.raw_sha256 == digest
            and a.fact.cve_id == value["cve_id"]
            and a.fact.authority == version["authority"]
        ]
        if (
            len(matches) != 1
            or review != review_cve(raw, format=format, evidence=review.evidence)
            or review.handoff_state != "STRUCTURED_FIELDS_VALIDATED"
            or review.evidence.raw_sha256 != digest
            or review.evidence.source_id != value["source_code"]
            or review.evidence.captured_at != matches[0].evidence.captured_at
            or review.available_fields != matches[0].fact
            or value["raw_sha256"] != digest
            or value["cve_id"] != version["cve_id"]
            or version["processing_parser"] != ("cve5-v1" if format == "cna" else "nvd-v1")
            or value["legacy_facts_preserved"] is not True
            or value["human_quality"] is not None
        ):
            raise ValueError("field backfill review differs from raw or adopted facts")
        payload = json.loads(raw)
        if format == "cna":
            declarations = extract_version_declarations(payload["containers"]["cna"].get("affected", []))
            payload["containers"]["cna"]["metrics"] = []
            parsed = parse_cve_bytes(json.dumps(payload).encode(), source_record_id=UUID(record_id))
        else:
            declarations = []
            payload["cve"]["metrics"] = {}
            parsed = parse_nvd_cve_bytes(json.dumps(payload).encode(), UUID(record_id))
        metrics = [
            {
                "metric_type": "CVSS",
                "metric_version": m.version,
                "score": m.score,
                "percentile": None,
                "vector": m.vector,
                "effective_date": None,
                "source": m.source,
            }
            for m in review.available_fields.metrics
        ] + [m.model_dump(mode="json") for m in parsed.metrics if m.metric_type != "CVSS"]
        expected = {
            "products": [p.model_dump(mode="json") for p in parsed.products],
            "metrics": metrics,
            "cwes": list(review.available_fields.cwe_ids),
            "version_declarations": declarations,
            "references": [r.model_dump(mode="json") for r in parsed.references],
        }
        if value["projection"] != expected:
            raise ValueError("field backfill complete projection differs from raw")
    return {"policy": POLICY, "records": len(versions), "state": "VERIFIED_AGAINST_RAW"}
