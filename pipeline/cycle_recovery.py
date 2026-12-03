"""Operator-attested maintenance-window lease release; never starts collection.

All collection entrypoints must stay stopped throughout the operation. Filesystem
claims serialize recovery operators, NOT running collectors. A missing completion
or an interrupted release remains unresolved; no automatic cleanup/retry.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import AwareDatetime, Field
from sqlalchemy.orm import Session

from pipeline.contracts import FactModel
from pipeline.cycle_review import _read, inspect_cycle
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


class MaintenanceConfirmation(FactModel):
    source_code: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    operator: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    checked_at: AwareDatetime
    all_collectors_stopped: bool = Field(default=False, strict=True)
    all_entrypoints_blocked: bool = Field(default=False, strict=True)


class RecoveryPermit(FactModel):
    """Trusted operator input; parsing this object does not establish consent."""

    request: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    source_code: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
    batch: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    action: Literal["release_lease"]
    approved: bool = Field(default=False, strict=True)
    issued_at: AwareDatetime
    expires_at: AwareDatetime
    plan: str = Field(max_length=200)
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    maintenance: str = Field(max_length=200)
    maintenance_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def _object(store: EvidenceStore, relative: str, digest: str) -> dict[str, Any]:
    value, actual = _read(store, relative)
    if value is None or actual != digest:
        raise ValueError("recovery evidence hash differs")
    return value


def load_permit(store: EvidenceStore, relative: str, digest: str) -> RecoveryPermit:
    """Explicit operator-owned evidence only; no permit creation or inference."""
    return RecoveryPermit.model_validate(_object(store, relative, digest))


def release_cycle_lease(
    session: Session,
    *,
    permit: RecoveryPermit,
    source_code: str,
    batch: str,
    target_sha256: str,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    release_local: bool = False,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """Caller validates exact Session/role and supplies fresh read-only transaction.

    A claim persists even after failure and forbids automatic retry of this lease.
    Same-filesystem rename preserves lease bytes; it is not online fencing. An
    absent completion receipt is never permission to unlock/replay a source.
    """
    now = datetime.now(UTC)
    if not release_local or not permit.approved:
        raise PermissionError("explicit operator lease-release approval required")
    if (permit.source_code, permit.batch, permit.target_sha256) != (
        source_code,
        batch,
        target_sha256,
    ):
        raise ValueError("recovery permit source/batch/target differs")
    if not (
        0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
        and permit.issued_at <= now < permit.expires_at
    ):
        raise ValueError("expired or invalid maintenance permit")
    plan = _object(store, permit.plan, permit.plan_sha256)
    saved = _object(store, plan["inspection"], plan["inspection_sha256"])
    confirmation = MaintenanceConfirmation.model_validate(
        _object(store, permit.maintenance, permit.maintenance_sha256)
    )
    if (
        plan.get("state") != "REVIEW_ONLY"
        or any(plan.get(key) != getattr(permit, key) for key in ("source_code", "batch", "target_sha256"))
        or confirmation.source_code != source_code
        or confirmation.target_sha256 != target_sha256
        or not confirmation.all_collectors_stopped
        or not confirmation.all_entrypoints_blocked
    ):
        raise PermissionError("matching operator maintenance confirmation required")
    checked = datetime.fromisoformat(saved["checked_at"])
    if checked.tzinfo is None or not (
        confirmation.checked_at <= checked <= permit.issued_at <= now
        and 0 <= (now - confirmation.checked_at).total_seconds() <= 300
        and 0 <= (now - checked).total_seconds() <= 60
    ):
        raise ValueError("fresh post-stop inspection required")
    fresh = inspect_cycle(
        session,
        source_code=source_code,
        batch=batch,
        target_sha256=target_sha256,
        raw_store=raw_store,
        store=store,
        include_test_data=include_test_data,
    )
    if (
        fresh["state"] not in {"TERMINAL_FAILED", "TERMINAL_COMPLETED"}
        or fresh["findings"]
        or fresh["visible_active_runs"]
        or fresh["active_runs_truncated"]
        or not fresh["lease_present"]
        or {k: v for k, v in fresh.items() if k != "checked_at"}
        != {k: v for k, v in saved.items() if k != "checked_at"}
    ):
        raise ValueError("complete unchanged terminal snapshot required; hold unknown/conflict")
    lease_id = hashlib.sha256(f"{target_sha256}:{source_code}".encode()).hexdigest()
    relative = f"leases/{lease_id}.processing.json"
    lease, digest = _read(store, relative)
    if lease != {"batch": batch} or digest != fresh["journal_sha256"]["lease"]:
        raise ValueError("exact owned lease required")
    operation = f"cycle-recovery/{permit.request}"
    backup_relative = operation + ".lease.json"
    backup = store._path(store.review_root, backup_relative)
    if backup.exists():
        raise FileExistsError("recovery lease backup already exists")
    # Claim this exact lease once across requests/processes. Never auto-remove.
    claim_id = hashlib.sha256(f"{lease_id}:{digest}".encode()).hexdigest()
    claim = f"cycle-recovery/claims/{claim_id}.json"
    store.write_json(operation + ".claim.json", {"lease_sha256": digest, "target_sha256": target_sha256})
    store.write_json(claim, {"request": permit.request, "lease_sha256": digest})
    store.write_json(
        operation + ".started.json",
        {
            "state": "UNCONFIRMED",
            "permit": permit.model_dump(mode="json"),
            "operator": confirmation.operator,
            "fresh_snapshot": fresh,
            "lease_backup": backup_relative,
            "lease_sha256": digest,
            "database_written": False,
            "replay_requested": False,
        },
    )
    # Recheck immediately before rename. Producers must remain stopped; this
    # check/rename pair is NOT a compare-and-swap against online collectors.
    if _read(store, relative) != (lease, digest) or datetime.now(UTC) >= permit.expires_at:
        raise ValueError("lease or maintenance window changed; retain claim")
    original = store._path(store.review_root, relative)
    original.rename(backup)
    if hashlib.sha256(backup.read_bytes()).hexdigest() != digest:
        raise ValueError("moved lease differs; result unconfirmed")
    result = {
        "state": "LEASE_RELEASED",
        "request": permit.request,
        "source_code": source_code,
        "batch": batch,
        "target_sha256": target_sha256,
        "lease_backup": backup_relative,
        "lease_sha256": digest,
        "released_at": datetime.now(UTC).isoformat(),
        "database_written": False,
        "replay_requested": False,
        "cursor_changed": False,
        "human_quality": None,
    }
    receipt = store.write_json(operation + ".completed.json", result)
    return {**result, "receipt": receipt.relative_to(store.review_root).as_posix()}
