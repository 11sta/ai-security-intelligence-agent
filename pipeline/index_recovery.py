"""Explicit maintenance-window failed-index recovery; caller owns the transaction."""

from __future__ import annotations

import json
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field, model_validator
from sqlalchemy import text

from pipeline.contracts import FactModel
from pipeline.handover import fingerprint
from pipeline.provenance_correction import _document, _source, _visible
from pipeline.storage import EvidenceStore

_HISTORY = "a_failed_index_recoveries"


class FailedDocument(FactModel):
    external_id: str = Field(min_length=1, max_length=512)
    document_id: str = Field(min_length=1, max_length=64)
    before_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    after_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    previous_error: str | None


class IndexRecoveryPlan(FactModel):
    recovery_id: UUID
    prepared_at: AwareDatetime
    database_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    history_present: bool = Field(strict=True)
    documents: tuple[FailedDocument, ...] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def scope(self) -> IndexRecoveryPlan:
        keys = tuple(row.external_id for row in self.documents)
        if keys != tuple(sorted(set(keys))) or len({r.document_id for r in self.documents}) != len(keys):
            raise ValueError("sorted unique failed-document scope required")
        if len(self.model_dump_json().encode()) > 1_000_000:
            raise ValueError("recovery plan exceeds budget")
        return self


class IndexRecoveryPermit(FactModel):
    approved: bool = Field(default=False, strict=True)
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    database_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    checked_at: AwareDatetime
    operator: str = Field(min_length=1, max_length=200)
    all_indexers_stopped: bool = Field(default=False, strict=True)
    indexing_entrypoints_blocked: bool = Field(default=False, strict=True)
    all_writers_stopped: bool = Field(default=False, strict=True)


def recovery_digest(plan: IndexRecoveryPlan) -> str:
    return fingerprint(plan.model_dump(mode="json"))


def pending_row(row: dict[str, Any]) -> dict[str, Any]:
    if row.get("index_status") != "failed":
        raise ValueError("only explicitly failed documents can be recovered")
    result = deepcopy(row)
    result["index_status"] = "pending"
    return result


def _history(source: dict[str, Any]) -> dict[str, Any]:
    cursor = source.get("cursor")
    history = cursor.get(_HISTORY, {}) if isinstance(cursor, dict) else None
    if not isinstance(history, dict) or len(history) > 100:
        raise ValueError("invalid or exhausted index recovery audit history")
    return history


async def _target(session: Any, expected: str) -> None:
    from pipeline.ingest import database_fingerprint

    bind = session.get_bind()
    if bind.echo or database_fingerprint(bind.url) != expected:
        raise PermissionError("recovery Session target differs or SQL echo is enabled")
    if session.new or session.dirty or session.deleted:
        raise PermissionError("clean caller Session required for recovery")
    await _visible(session)
    elevated = (
        await session.execute(
            text(
                "SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls "
                "FROM pg_roles WHERE rolname=current_user"
            )
        )
    ).scalar_one()
    if elevated:
        raise PermissionError("restricted recovery role required")


async def prepare_index_recovery(
    session: Any,
    *,
    store: EvidenceStore,
    source_id: str,
    external_ids: tuple[str, ...],
    database_fingerprint: str,
) -> tuple[IndexRecoveryPlan, str, str]:
    """Read only; explicit IDs, no scan, approval, engine or transaction commit."""
    if not external_ids or len(external_ids) > 200 or len(set(external_ids)) != len(external_ids):
        raise ValueError("explicit unique bounded recovery IDs required")
    await _target(session, database_fingerprint)
    source = await _source(session, source_id)
    if len(_history(source)) >= 100:
        raise ValueError("recovery history budget exhausted")
    rows = []
    for external in sorted(external_ids):
        row = await _document(session, source_id, external, lock=False)
        rows.append(
            FailedDocument(
                external_id=external,
                document_id=row["id"],
                before_sha256=fingerprint(row),
                after_sha256=fingerprint(pending_row(row)),
                previous_error=row.get("index_error"),
            )
        )
    plan = IndexRecoveryPlan(
        recovery_id=uuid4(),
        prepared_at=datetime.now(UTC),
        database_fingerprint=database_fingerprint,
        source_id=source_id,
        source_sha256=fingerprint(source),
        history_present=_HISTORY in source["cursor"],
        documents=tuple(rows),
    )
    digest = recovery_digest(plan)
    relative = f"index-recovery/{digest}.json"
    store.write_new(
        relative,
        json.dumps(
            plan.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode(),
    )
    return plan, relative, digest


async def apply_index_recovery(
    session: Any,
    *,
    plan: IndexRecoveryPlan,
    permit: IndexRecoveryPermit,
) -> dict[str, Any]:
    """Caller must propagate failure or rollback; savepoint prevents partial recovery.

    Quiescence is an operator attestation, not discovery or a lock on C/Qdrant.
    Hold the verified window through commit; resume indexing only afterwards.
    """
    plan = IndexRecoveryPlan.model_validate_json(plan.model_dump_json())
    permit = IndexRecoveryPermit.model_validate_json(permit.model_dump_json())
    now = datetime.now(UTC)
    if (
        not permit.approved
        or not permit.all_indexers_stopped
        or not permit.indexing_entrypoints_blocked
        or not permit.all_writers_stopped
        or not permit.operator.strip()
        or permit.plan_sha256 != recovery_digest(plan)
        or permit.database_fingerprint != plan.database_fingerprint
        or not plan.prepared_at <= permit.checked_at <= now
        or (now - permit.checked_at).total_seconds() > 300
    ):
        raise PermissionError("exact approval and fresh complete maintenance confirmation required")
    await _target(session, permit.database_fingerprint)
    async with session.begin_nested():
        await session.execute(text("SET LOCAL lock_timeout='2s'"))
        await session.execute(text("SET LOCAL statement_timeout='15s'"))
        if not (await session.execute(text("SELECT pg_try_advisory_xact_lock(1095780695,1)"))).scalar_one():
            raise RuntimeError("index recovery busy; no automatic retry")
        await session.execute(
            text("SELECT id FROM public.sources WHERE id=:id FOR UPDATE"), {"id": plan.source_id}
        )
        source = await _source(session, plan.source_id)
        history = deepcopy(_history(source))
        key = str(plan.recovery_id)
        record = {"plan_sha256": permit.plan_sha256, "plan": plan.model_dump(mode="json")}
        replay = key in history
        restored = deepcopy(source)
        if replay:
            if not isinstance(history[key], dict) or history[key].get("record") != record:
                raise PermissionError("recovery audit differs from approved plan")
            del restored["cursor"][_HISTORY][key]
            if not restored["cursor"][_HISTORY] and not plan.history_present:
                del restored["cursor"][_HISTORY]
        if fingerprint(restored) != plan.source_sha256 or (not replay and len(history) >= 100):
            raise ValueError("stale recovery source state")
        for item in plan.documents:
            row = await _document(session, plan.source_id, item.external_id, lock=True)
            if row["id"] != item.document_id or fingerprint(row) != (
                item.after_sha256 if replay else item.before_sha256
            ):
                raise ValueError("stale recovery document state")
            if replay:
                continue
            if (
                fingerprint(pending_row(row)) != item.after_sha256
                or row.get("index_error") != item.previous_error
            ):
                raise PermissionError("recovery may only change failed to pending")
            await session.execute(
                text("UPDATE public.documents SET index_status='pending' WHERE id=:id"),
                {"id": item.document_id},
            )
            if (
                fingerprint(await _document(session, plan.source_id, item.external_id, lock=False))
                != item.after_sha256
            ):
                raise ValueError("unexpected recovery document mutation")
        if not replay:
            history[key] = {"record": record, "maintenance": permit.model_dump(mode="json")}
            cursor = deepcopy(source["cursor"])
            cursor[_HISTORY] = history
            if len(json.dumps(cursor, allow_nan=False).encode()) > 8_000_000:
                raise ValueError("index recovery audit budget exceeded")
            await session.execute(
                text("UPDATE public.sources SET cursor=CAST(:cursor AS jsonb) WHERE id=:id"),
                {"cursor": json.dumps(cursor, allow_nan=False), "id": plan.source_id},
            )
            after = await _source(session, plan.source_id)
            expected = deepcopy(source)
            expected["cursor"] = cursor
            if after != expected:
                raise ValueError("unexpected recovery source mutation")
    return {
        "plan_sha256": permit.plan_sha256,
        "requeued": 0 if replay else len(plan.documents),
        "unchanged": len(plan.documents) if replay else 0,
        "indexing_verified": False,
        "human_quality": None,
    }
