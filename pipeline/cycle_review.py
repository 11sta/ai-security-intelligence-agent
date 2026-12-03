"""Read-only cycle evidence reconciliation and review-only recovery plans.

No missing receipt is proof of rollback. No plan authorizes lease removal,
collection replay, C delivery, cursor changes or human data-quality approval.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.cycle import _load_cycle_record_map, _read_record_references
from pipeline.persistence.models import IngestRun, Source, SourceCheckpoint
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.storage import EvidenceStore


def _read(store: EvidenceStore, relative: str) -> tuple[dict[str, Any] | None, str | None]:
    path = store._path(store.review_root, relative)
    try:
        with path.open("rb") as stream:
            content = stream.read(2_000_001)
    except FileNotFoundError:
        return None, None
    if len(content) > 2_000_000:
        raise ValueError("cycle journal exceeds budget")

    def unique_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate cycle journal key")
            result[key] = value
        return result

    value = json.loads(content, object_pairs_hook=unique_pairs)
    if not isinstance(value, dict):
        raise TypeError("cycle journal must be an object")
    return value, hashlib.sha256(content).hexdigest()


def inspect_cycle(
    session: Session,
    *,
    source_code: str,
    batch: str,
    target_sha256: str,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """Caller validates Session target/role and consistent snapshot; no commits.

    A terminal match verifies persisted run/cursor/reference evidence, not the
    correctness of enrichment, process quiescence or C delivery/indexing.
    """
    if session.new or session.dirty or session.deleted:
        raise ValueError("clean read-only snapshot Session required")
    if (
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", source_code) is None
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", batch) is None
        or re.fullmatch(r"[0-9a-f]{64}", target_sha256) is None
    ):
        raise ValueError("safe source/batch and explicit target fingerprint required")
    source = session.scalar(select(Source).where(Source.code == source_code))
    if source is None:
        raise ValueError("registered source required")
    if (
        (source.config or {}).get("test_data") or source_code.startswith("mvp_fixture")
    ) and not include_test_data:
        raise PermissionError("fixture inspection requires isolated-test opt-in")
    prefix = f"cycles/{batch}"
    lease_id = hashlib.sha256(f"{target_sha256}:{source_code}".encode()).hexdigest()
    files: dict[str, str | None] = {}
    journals: dict[str, dict[str, Any] | None] = {}
    for key, relative in {
        "started": prefix + ".started.json",
        "completed": prefix + ".completed.json",
        "lease": f"leases/{lease_id}.processing.json",
        "paused": prefix + ".scheduler-paused.json",
    }.items():
        journals[key], files[key] = _read(store, relative)
    findings: list[str] = []
    started, completed, lease = journals["started"], journals["completed"], journals["lease"]
    if not started:
        findings.append("START_RECEIPT_MISSING")
    elif started.get("source_code") != source_code or started.get("target_sha256") != target_sha256:
        raise ValueError("started receipt source/target differs")
    if lease and lease.get("batch") != batch:
        findings.append("LEASE_OWNED_BY_ANOTHER_BATCH")
    paused = journals["paused"]
    if paused and paused.get("source_code") != source_code:
        raise ValueError("pause receipt source differs")
    active = session.scalars(
        select(IngestRun.id)
        .where(IngestRun.source_id == source.id, IngestRun.status.in_(("queued", "running")))
        .limit(21)
    ).all()
    state = "UNCONFIRMED"
    checkpoint_rows = session.scalars(
        select(SourceCheckpoint).where(SourceCheckpoint.source_id == source.id).limit(21)
    ).all()
    if len(checkpoint_rows) > 20:
        raise ValueError("checkpoint snapshot exceeds budget")
    checkpoints = [
        {
            "cursor_type": c.cursor_type,
            "observed": c.observed_cursor,
            "committed": c.committed_cursor,
            "version": c.version,
        }
        for c in checkpoint_rows
    ]
    if not completed:
        findings.append("COMPLETION_MISSING_NO_RUN_ID_BINDING")
    else:
        result = completed.get("result")
        if (
            completed.get("source_code") != source_code
            or completed.get("batch") != batch
            or completed.get("target_sha256") != target_sha256
            or completed.get("outcome") != "A_TRANSACTION_COMMITTED"
            or not isinstance(result, dict)
            or result.get("source_code") != source_code
        ):
            raise ValueError("completion identity/state differs")
        run = session.get(IngestRun, UUID(result["run_id"]), populate_existing=True)
        if (
            run is None
            or run.source_id != source.id
            or run.finished_at is None
            or run.status != result.get("status")
            or run.status not in {"completed", "failed"}
            or any(
                getattr(run, name) != result.get(name)
                for name in (
                    "records_fetched",
                    "records_new",
                    "records_duplicate",
                    "records_quarantined",
                    "records_failed",
                )
            )
        ):
            findings.append("RUN_STATE_DIFFERS")
        if len(checkpoints) != 1 or (
            checkpoints[0]["observed"] != completed.get("observed_cursor")
            or checkpoints[0]["committed"] != completed.get("committed_cursor")
        ):
            findings.append("CURSOR_STATE_CHANGED_OR_AMBIGUOUS")
        rows = _read_record_references(store, completed)
        record_map = _load_cycle_record_map(session, rows)
        seen: set[UUID] = set()
        total = 0
        for row in rows:
            if not isinstance(row, dict):
                raise TypeError("record reference object required")
            record_id = UUID(row["id"])
            if record_id in seen:
                raise ValueError("duplicate record reference")
            seen.add(record_id)
            record = record_map.get(record_id)
            if (
                record is None
                or record.source_id != source.id
                or record.content_hash != row.get("sha256")
                or record.status != row.get("status")
                or record.processed is not row.get("processed")
            ):
                findings.append("RECORD_STATE_DIFFERS")
                continue
            ref = RawObjectRef(record.raw_object_uri, record.content_hash, 0, record.content_type)
            try:
                path = raw_store._checked_path(ref)
                size = path.stat().st_size
                total += size
                if size > 6_000_000 or total > 16_000_000:
                    findings.append("RAW_BUDGET_UNVERIFIED")
                    break
                raw_store.get(RawObjectRef(ref.uri, ref.sha256, size, ref.content_type))
            except (OSError, ValueError):
                findings.append("RAW_INTEGRITY_UNVERIFIED")
        if completed.get("references_complete") is not True:
            findings.append("REFERENCE_SET_INCOMPLETE")
        state = "CONFLICT" if findings else "TERMINAL_" + str(result["status"]).upper()
    if active:
        findings.append("VISIBLE_ACTIVE_RUNS_OPERATOR_CHECK_REQUIRED")
    return {
        "source_code": source_code,
        "batch": batch,
        "target_sha256": target_sha256,
        "checked_at": datetime.now(UTC).isoformat(),
        "state": state,
        "findings": sorted(set(findings)),
        "journal_sha256": files,
        "lease_present": lease is not None,
        "checkpoints": checkpoints,
        "visible_active_runs": [str(value) for value in active[:20]],
        "active_runs_truncated": len(active) > 20,
        "process_quiescence_verified": False,
        "database_written": False,
        "lease_released": False,
        "replay_requested": False,
        "human_quality": None,
        "c_indexing_verified": False,
    }


def prepare_recovery_plan(snapshot: dict[str, Any], *, request: str, store: EvidenceStore) -> dict[str, str]:
    """Immutable snapshot + explicit review-only plan, not a write/replay permit."""
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", request) is None:
        raise ValueError("safe unique recovery request required")
    relative = f"cycle-recovery/{request}.inspection.json"
    path = store.write_json(relative, snapshot)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    plan_relative = f"cycle-recovery/{request}.plan.json"
    plan_path = store.write_json(
        plan_relative,
        {
            "inspection": relative,
            "inspection_sha256": digest,
            "source_code": snapshot["source_code"],
            "batch": snapshot["batch"],
            "target_sha256": snapshot["target_sha256"],
            "state": "REVIEW_ONLY",
            "next_action": "HOLD_UNCONFIRMED"
            if snapshot["state"] in {"UNCONFIRMED", "CONFLICT"}
            else "OPERATOR_VERIFY_QUIESCENCE_AND_FRESH_STATE",
            "required_conditions": [
                "independent_process_quiescence",
                "fresh_exact_target_snapshot",
                "separate_explicit_operation_authorization",
            ],
            "lease_release_authorized": False,
            "replay_authorized": False,
            "cursor_change_authorized": False,
            "human_quality": None,
        },
    )
    return {
        "inspection": relative,
        "inspection_sha256": digest,
        "plan": plan_relative,
        "plan_sha256": hashlib.sha256(plan_path.read_bytes()).hexdigest(),
    }
