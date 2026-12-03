"""Read-only quarantine evidence and immutable plans; never reparse or unlock."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.monitoring import source_snapshot
from pipeline.persistence.models import Source, SourceCheckpoint, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.storage import EvidenceStore


def inspect_quarantine(
    session: Session,
    *,
    source_code: str,
    record_id: UUID,
    target_sha256: str,
    raw_store: RawEvidenceStore,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """Caller supplies a fresh consistent read transaction and exact target role.

    Recorded parser/schema versions may be unknown after parser rollback. A valid
    raw hash is not proof of parse correctness or permission to replay it.
    """
    if re.fullmatch(r"[0-9a-f]{64}", target_sha256) is None:
        raise ValueError("explicit target fingerprint required")
    monitoring = source_snapshot(session, source_code=source_code, include_test_data=include_test_data)
    source = session.scalar(select(Source).where(Source.code == source_code))
    if source is None:
        raise ValueError("selected source unavailable")
    record = session.scalar(
        select(SourceRecord).where(SourceRecord.id == record_id, SourceRecord.source_id == source.id)
    )
    if record is None:
        raise ValueError("record does not belong to selected source")
    findings = []
    if (
        record.status != "quarantined"
        or not record.processed
        or record.quarantined_at is None
        or not record.processing_error_type
    ):
        findings.append("not_a_complete_quarantine_record")
    if (
        not source.enabled
        or source.config.get("implementation_status") != "ready"
        or source.config.get("verification_status") != "sample_validated"
    ):
        findings.append("source_not_admitted")
    if source.adapter not in {
        "cve_git",
        "nvd_api_v2",
        "cisa_kev_json",
        "arxiv_atom",
        "repository_advisory",
    }:
        findings.append("unsupported_adapter")
    verified = False
    size = None
    try:
        ref = RawObjectRef(record.raw_object_uri, record.content_hash, 0, record.content_type)
        path = raw_store._checked_path(ref)
        actual_size = path.stat().st_size
        if actual_size > 2_000_000:
            findings.append("raw_budget_exceeded")
        else:
            raw_store.get(RawObjectRef(ref.uri, ref.sha256, actual_size, ref.content_type))
            verified = True
            size = actual_size
    except (OSError, ValueError):
        findings.append("raw_integrity_unconfirmed")
    # Bind the entire persisted row without revealing raw paths/URLs/error text.
    persisted = {column.key: getattr(record, column.key) for column in SourceRecord.__table__.columns}
    identity_sha256 = hashlib.sha256(
        json.dumps(persisted, default=str, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    error_sha256 = hashlib.sha256(
        json.dumps([record.processing_error_type, record.processing_error_message]).encode()
    ).hexdigest()
    checkpoints = list(
        session.scalars(
            select(SourceCheckpoint)
            .where(SourceCheckpoint.source_id == source.id)
            .order_by(SourceCheckpoint.cursor_type)
            .limit(21)
            .execution_options(populate_existing=True)
        )
    )
    if len(checkpoints) > 20:
        raise ValueError("checkpoint budget exceeded")
    checkpoint_sha256 = hashlib.sha256(
        json.dumps(
            [
                {column.key: getattr(row, column.key) for column in SourceCheckpoint.__table__.columns}
                for row in checkpoints
            ],
            default=str,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    return {
        "schema_version": "a-quarantine-review/1",
        "source_code": source.code,
        "record_id": str(record.id),
        "target_sha256": target_sha256,
        "checked_at": datetime.now(UTC).isoformat(),
        "state": "REVIEW_CANDIDATE" if not findings else "REFUSED",
        "findings": findings,
        "record_sha256": identity_sha256,
        "raw_sha256": record.content_hash,
        "raw_verified": verified,
        "raw_size": size,
        "error_sha256": error_sha256,
        "historical_parser_version": record.parser_version,
        "historical_schema_version": record.schema_version,
        "historical_parser_version_known": record.parser_version is not None,
        "cursors": monitoring["cursors"],
        "checkpoint_sha256": checkpoint_sha256,
        "test_data": monitoring["test_data"],
        "replay_authorized": False,
        "process_quiescence_verified": False,
        "database_written": False,
        "human_quality": None,
    }


def prepare_quarantine_plan(
    snapshot: dict[str, Any], *, request: str, store: EvidenceStore
) -> dict[str, str]:
    """Preserve review evidence, including refusals; never manufacture a permit."""
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", request) is None:
        raise ValueError("safe request identity required")
    if (
        snapshot.get("schema_version") != "a-quarantine-review/1"
        or snapshot.get("replay_authorized") is not False
    ):
        raise ValueError("review-only snapshot required")
    relative = f"quarantine-review/{request}.snapshot.json"
    path = store.write_json(relative, snapshot)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    plan = f"quarantine-review/{request}.plan.json"
    plan_path = store.write_json(
        plan,
        {
            "schema_version": "a-quarantine-plan/1",
            "request": request,
            "source_code": snapshot["source_code"],
            "record_id": snapshot["record_id"],
            "target_sha256": snapshot["target_sha256"],
            "snapshot": relative,
            "snapshot_sha256": digest,
            "state": "REVIEW_ONLY",
            "replay_authorized": False,
            "required_before_execution": [
                "fresh_record_raw_target_check",
                "fixed_parser_implementation_and_version",
                "operator_maintenance_confirmation",
                "explicit_one_time_replay_permit",
                "transactional_business_outbox_and_attempt_audit",
            ],
        },
    )
    return {
        "snapshot": relative,
        "snapshot_sha256": digest,
        "plan": plan,
        "plan_sha256": hashlib.sha256(plan_path.read_bytes()).hexdigest(),
    }
