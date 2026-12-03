"""One permitted local record replay; no collectors, commits or cursor movement.

Caller supplies a fresh exact-target write Session and owns commit/rollback. A
filesystem claim outlives rollback/crash, so an absent DB audit is UNCONFIRMED,
never permission to automatically retry. Trusted operator/service directory only.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from pipeline.contracts import FactModel
from pipeline.cycle_recovery import MaintenanceConfirmation, _object
from pipeline.parsers.cve5 import CVE5_PARSER_VERSION
from pipeline.persistence.advisory import AdvisorySourceParser
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.documents import ArxivSourceParser
from pipeline.persistence.field_review import NVD_REVIEW_PARSER
from pipeline.persistence.kev_fields import KEV_FIELDS_PARSER
from pipeline.persistence.kev_parser_adapter import KevSourceParser
from pipeline.persistence.models import QuarantineReplayAttempt, Source, SourceRecord
from pipeline.persistence.nvd_parser_adapter import NvdSourceParser
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.persistence.runner import SourceParser
from pipeline.persistence.write_gate import acquire_write_gate
from pipeline.quarantine_review import inspect_quarantine
from pipeline.relevance.registry import load_product_registry
from pipeline.relevance.service import RelevanceService
from pipeline.sources.errors import DataCollectorError
from pipeline.storage import EvidenceStore


class ReplayPermit(FactModel):
    request: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    source_code: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
    record_id: UUID
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    action: Literal["replay_quarantine"]
    approved: bool = Field(default=False, strict=True)
    issued_at: AwareDatetime
    expires_at: AwareDatetime
    plan: str = Field(max_length=200)
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    maintenance: str = Field(max_length=200)
    maintenance_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    parser_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    parser_version: str = Field(min_length=1, max_length=80)
    registry: str | None = Field(default=None, max_length=200)
    registry_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


def parser_fingerprint() -> str:
    """Bind installed pipeline implementation, including transitive A dependencies.

    Third-party runtime versions remain separate release evidence, not implied by
    this implementation hash. No execution or engine creation during imports.
    """
    root = Path(__file__).resolve().parent
    files = {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*.py"))
    }
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def _parser(source: Source, permit: ReplayPermit, store: EvidenceStore) -> tuple[SourceParser, str]:
    if source.adapter == "cisa_kev_json":
        return KevSourceParser(), KEV_FIELDS_PARSER
    if source.adapter == "arxiv_atom":
        return ArxivSourceParser(), "arxiv-atom-v1"
    if source.adapter == "repository_advisory":
        return AdvisorySourceParser(source.code), "repository-advisory-v1"
    if source.adapter in {"cve_git", "nvd_api_v2"}:
        if permit.registry is None or permit.registry_sha256 is None:
            raise ValueError("fixed relevance registry required")
        path = store._path(store.review_root, permit.registry)
        store.read_review(permit.registry, permit.registry_sha256)
        relevance = RelevanceService(load_product_registry(str(path)))
        if hashlib.sha256(path.read_bytes()).hexdigest() != permit.registry_sha256:
            raise ValueError("relevance registry changed")
        if source.adapter == "cve_git":
            return CVE5SourceParser(relevance), CVE5_PARSER_VERSION
        return NvdSourceParser(relevance), NVD_REVIEW_PARSER
    raise ValueError("unsupported replay adapter")


def load_replay_permit(store: EvidenceStore, relative: str, digest: str) -> ReplayPermit:
    return ReplayPermit.model_validate(_object(store, relative, digest))


def replay_quarantine(
    session: Session,
    *,
    permit: ReplayPermit,
    source_code: str,
    record_id: UUID,
    target_sha256: str,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    write_local: bool = False,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """Nonblocking global writer gate → record lock → SAVEPOINT → terminal audit.

    No internal commit; success returned here is PENDING_COMMIT. Unknown parser
    errors roll back business work and retain quarantine, never reclassify it.
    """
    if not write_local or not permit.approved:
        raise PermissionError("explicit replay approval required")
    if session.new or session.dirty or session.deleted:
        raise ValueError("fresh session without pending changes required")
    if (permit.source_code, permit.record_id, permit.target_sha256) != (
        source_code,
        record_id,
        target_sha256,
    ):
        raise ValueError("replay source/record/target differs")
    now = datetime.now(UTC)
    if not (
        0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
        and permit.issued_at <= now < permit.expires_at
    ):
        raise ValueError("expired or invalid replay permit")
    plan = _object(store, permit.plan, permit.plan_sha256)
    saved = _object(store, plan["snapshot"], plan["snapshot_sha256"])
    maintenance = MaintenanceConfirmation.model_validate(
        _object(store, permit.maintenance, permit.maintenance_sha256)
    )
    if (
        plan.get("schema_version") != "a-quarantine-plan/1"
        or plan.get("state") != "REVIEW_ONLY"
        or plan.get("replay_authorized") is not False
        or (plan.get("source_code"), plan.get("record_id"), plan.get("target_sha256"))
        != (source_code, str(record_id), target_sha256)
        or maintenance.source_code != source_code
        or maintenance.target_sha256 != target_sha256
        or not maintenance.all_collectors_stopped
        or not maintenance.all_entrypoints_blocked
    ):
        raise PermissionError("matching review plan and maintenance confirmation required")
    checked = datetime.fromisoformat(saved["checked_at"])
    if checked.tzinfo is None or not (
        maintenance.checked_at <= checked <= permit.issued_at <= now
        and 0 <= (now - maintenance.checked_at).total_seconds() <= 300
        and 0 <= (now - checked).total_seconds() <= 60
    ):
        raise ValueError("fresh post-stop review required")
    acquire_write_gate(session)
    # Caller must not bring an old repeatable-read snapshot to a write action.
    if (
        session.get_bind().dialect.name == "postgresql"
        and session.scalar(text("SHOW transaction_isolation")) != "read committed"
    ):
        raise ValueError("replay requires fresh READ COMMITTED transaction")
    source = session.scalar(
        select(Source).where(Source.code == source_code).execution_options(populate_existing=True)
    )
    if source is None:
        raise ValueError("selected source unavailable")
    record = session.scalar(
        select(SourceRecord)
        .where(SourceRecord.id == record_id, SourceRecord.source_id == source.id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    )
    if record is None:
        raise ValueError("selected record unavailable")
    fresh = inspect_quarantine(
        session,
        source_code=source_code,
        record_id=record_id,
        target_sha256=target_sha256,
        raw_store=raw_store,
        include_test_data=include_test_data,
    )

    def persisted_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
        # Age values change with wall time, not DB state. Bind every persisted
        # checkpoint column (including timestamps) instead of relaxing changes.
        if not isinstance(snapshot.get("checkpoint_sha256"), str):
            raise TypeError("checkpoint-bound review required; prepare a new plan")
        return {key: value for key, value in snapshot.items() if key not in {"checked_at", "cursors"}}

    if fresh["state"] != "REVIEW_CANDIDATE" or persisted_snapshot(fresh) != persisted_snapshot(saved):
        raise ValueError("complete unchanged quarantine snapshot required")
    if permit.parser_sha256 != parser_fingerprint():
        raise ValueError("fixed parser implementation differs")
    parser, version = _parser(source, permit, store)
    if version != permit.parser_version:
        raise ValueError("fixed parser version differs")
    if session.get(QuarantineReplayAttempt, permit.request) is not None:
        raise ValueError("replay permit already used")
    ref = RawObjectRef(record.raw_object_uri, record.content_hash, fresh["raw_size"], record.content_type)
    content = raw_store.get(ref)
    permit_hash = hashlib.sha256(permit.model_dump_json().encode()).hexdigest()
    operation = f"quarantine-replay/{permit.request}"
    # Permanent claim is written BEFORE any business changes. Partial/crash
    # claims forbid automatic retry; an operator must resolve them explicitly.
    store.write_json(
        operation + ".claim.json",
        {"state": "UNCONFIRMED", "permit_sha256": permit_hash, "snapshot": fresh},
    )
    outcome = "succeeded"
    error_type = None
    try:
        with session.begin_nested():
            parser.parse_and_upsert(session, content, record)
            if record.parser_version != version or datetime.now(UTC) >= permit.expires_at:
                raise RuntimeError("parser version or replay window changed")
            record.status = "processed"
            record.processed = True
            # Historical quarantine reason/time remain; never erase old evidence.
    except DataCollectorError as exc:
        outcome = "parse_failed"
        error_type = type(exc).__name__[:100]
    except Exception as exc:  # noqa: BLE001 - rollback and audit unknown failures, not quarantine
        outcome = "unknown_failed"
        error_type = type(exc).__name__[:100]
    attempt = QuarantineReplayAttempt(
        request=permit.request,
        source_id=source.id,
        source_record_id=record_id,
        target_sha256=target_sha256,
        permit_sha256=permit_hash,
        plan_sha256=permit.plan_sha256,
        raw_sha256=record.content_hash,
        parser_sha256=permit.parser_sha256,
        parser_version=version,
        operator=maintenance.operator,
        old_snapshot=fresh,
        outcome=outcome,
        error_type=error_type,
        finished_at=datetime.now(UTC),
    )
    session.add(attempt)
    session.flush()
    return {
        "state": "PENDING_COMMIT",
        "request": permit.request,
        "outcome": outcome,
        "cursor_changed": False,
        "human_quality": None,
    }
