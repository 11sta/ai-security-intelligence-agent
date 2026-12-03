"""Explicit field-provenance-only plans; no engine, commit, DDL or C imports."""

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
from pipeline.storage import EvidenceStore

_HISTORY = "a_document_provenance_corrections"
_FIELD = "field_provenance"


class ProvenanceChange(FactModel):
    external_id: str = Field(min_length=1, max_length=512)
    document_id: str = Field(min_length=1, max_length=64)
    before_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    after_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    old_present: bool = Field(strict=True)
    old_provenance: Any
    new_provenance: dict[str, Any]


class ProvenanceCorrectionPlan(FactModel):
    correction_id: UUID
    prepared_at: AwareDatetime
    database_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    history_present: bool = Field(strict=True)
    job_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    batch_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    changes: tuple[ProvenanceChange, ...] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def bounded_scope(self) -> ProvenanceCorrectionPlan:
        keys = tuple(change.external_id for change in self.changes)
        if keys != tuple(sorted(set(keys))):
            raise ValueError("sorted unique provenance correction scope required")
        if len({change.document_id for change in self.changes}) != len(keys):
            raise ValueError("duplicate correction document identity")
        if len(self.model_dump_json().encode()) > 1_000_000:
            raise ValueError("provenance correction plan exceeds budget")
        return self


def plan_digest(plan: ProvenanceCorrectionPlan) -> str:
    return fingerprint(plan.model_dump(mode="json"))


def _json(value: Any) -> Any:
    return json.loads(json.dumps(value, default=_date, allow_nan=False))


def _date(value: Any) -> str:
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.astimezone(UTC).isoformat()
    raise ValueError("unsupported snapshot value")


def _history(row: dict[str, Any]) -> dict[str, Any]:
    cursor = row.get("cursor")
    if not isinstance(cursor, dict):
        raise ValueError("explicit source delivery state required")
    history = cursor.get(_HISTORY, {})
    if not isinstance(history, dict) or len(history) > 100:
        raise ValueError("invalid or exhausted provenance audit history")
    return history


def corrected_row(row: dict[str, Any], projection: dict[str, Any]) -> dict[str, Any]:
    """Permit exactly one metadata subtree, not an arbitrary document patch."""
    current = deepcopy(row)
    metadata = current.get("meta")
    proposed = _json(projection)
    replacement = proposed.get("meta", {}).get(_FIELD)
    if not isinstance(metadata, dict) or not isinstance(replacement, dict):
        raise ValueError("existing metadata and explicit new provenance required")
    if replacement.get("schema_version") != "object-scoped-v2":
        raise ValueError("versioned scoped provenance required")
    old_rest = {key: value for key, value in metadata.items() if key != _FIELD}
    new_rest = {key: value for key, value in proposed["meta"].items() if key != _FIELD}
    if old_rest != new_rest:
        raise PermissionError("only meta.field_provenance may change")
    for field, value in proposed.items():
        if field not in {"id", "meta"} and current.get(field) != value:
            raise PermissionError("provenance correction cannot change document fields")
    if metadata.get(_FIELD) == replacement and _FIELD in metadata:
        raise ValueError("provenance is already identical; use ordinary replay")
    current["meta"][_FIELD] = deepcopy(replacement)
    return current


async def _visible(session: Any) -> None:
    restricted = (
        await session.execute(
            text(
                "SELECT bool_or(relrowsecurity) FROM pg_class "
                "WHERE oid IN ('public.sources'::regclass,'public.documents'::regclass)"
            )
        )
    ).scalar_one()
    if restricted:
        raise PermissionError("provenance correction requires visible source/document state without RLS")
    await session.execute(text("SET LOCAL TIME ZONE 'UTC'"))


async def _source(session: Any, identity: str) -> dict[str, Any]:
    row = (
        await session.execute(text("SELECT to_jsonb(s) FROM public.sources s WHERE id=:id"), {"id": identity})
    ).scalar_one_or_none()
    if not isinstance(row, dict):
        raise ValueError("existing delivery source required")
    return row


async def _document(session: Any, source: str, external: str, *, lock: bool) -> dict[str, Any]:
    sql = "SELECT to_jsonb(d) FROM public.documents d WHERE source_id=:source AND external_id=:external"
    if lock:
        sql += " FOR UPDATE"
    row = (await session.execute(text(sql), {"source": source, "external": external})).scalar_one_or_none()
    if not isinstance(row, dict):
        raise ValueError("existing correction document required")
    return row


async def prepare_provenance_correction(
    session: Any,
    *,
    store: EvidenceStore,
    relative: str,
    job_sha256: str,
    database_fingerprint: str,
) -> tuple[ProvenanceCorrectionPlan, str, str]:
    """Read-only caller-owned Session; save a plan, never approve or write C."""
    from pipeline.delivery import DeliveryJob, _verify_quality
    from pipeline.ingest import batch_digest, prepare_delivery

    if relative != f"deliveries/{job_sha256}.job.json":
        raise ValueError("exact quality Job path required")
    job = DeliveryJob.model_validate_json(store.read_review(relative, job_sha256))
    _verify_quality(store, job, required=True)
    projections = prepare_delivery(job.batch)["documents"]
    if not projections or job.batch.kev_check is not None:
        raise ValueError("explicit documents without KEV check writes required")
    await _visible(session)
    source = await _source(session, job.batch.source.id)
    history = _history(source)
    if len(history) >= 100:
        raise ValueError("provenance correction history budget exceeded")
    changes = []
    for projection in sorted(projections, key=lambda value: value["external_id"]):
        row = await _document(session, job.batch.source.id, projection["external_id"], lock=False)
        after = corrected_row(row, projection)
        changes.append(
            ProvenanceChange(
                external_id=row["external_id"],
                document_id=row["id"],
                before_sha256=fingerprint(row),
                after_sha256=fingerprint(after),
                old_present=_FIELD in row["meta"],
                old_provenance=row["meta"].get(_FIELD),
                new_provenance=after["meta"][_FIELD],
            )
        )
    plan = ProvenanceCorrectionPlan(
        correction_id=uuid4(),
        prepared_at=datetime.now(UTC),
        database_fingerprint=database_fingerprint,
        source_id=job.batch.source.id,
        source_sha256=fingerprint(source),
        history_present=_HISTORY in source["cursor"],
        job_sha256=job_sha256,
        batch_sha256=batch_digest(job.batch),
        changes=tuple(changes),
    )
    digest = plan_digest(plan)
    relative = f"provenance/{digest}.json"
    store.write_new(
        relative,
        json.dumps(
            plan.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode(),
    )
    return plan, relative, digest


async def apply_provenance_correction(
    session: Any,
    *,
    source: Any,
    plan: ProvenanceCorrectionPlan,
    expected_sha256: str,
    database_fingerprint: str,
    batch_sha256: str,
    projections: list[dict[str, Any]],
) -> dict[str, int]:
    """Original gate/source lock already held; sorted document locks, no commit."""
    if (
        plan_digest(plan) != expected_sha256
        or plan.database_fingerprint != database_fingerprint
        or plan.batch_sha256 != batch_sha256
        or plan.source_id != source.id
    ):
        raise PermissionError("provenance plan/target/batch approval differs")
    if tuple(sorted(row["external_id"] for row in projections)) != tuple(c.external_id for c in plan.changes):
        raise ValueError("correction plan does not cover the exact document batch")
    await _visible(session)
    original = await _source(session, source.id)
    history = deepcopy(_history(original))
    key = str(plan.correction_id)
    record = {"plan_sha256": expected_sha256, "plan": plan.model_dump(mode="json")}
    replay = key in history
    if replay:
        if history[key] != record:
            raise PermissionError("provenance audit conflicts with approved plan")
        del history[key]
        restored = deepcopy(original)
        if history or plan.history_present:
            restored["cursor"][_HISTORY] = history
        else:
            restored["cursor"].pop(_HISTORY, None)
        if fingerprint(restored) != plan.source_sha256:
            raise ValueError("source changed after correction; explicit new preparation required")
    elif fingerprint(original) != plan.source_sha256 or len(history) >= 100:
        raise ValueError("stale source snapshot or exhausted audit history")
    by_external = {row["external_id"]: row for row in projections}
    for change in plan.changes:
        current = await _document(session, source.id, change.external_id, lock=True)
        if current["id"] != change.document_id:
            raise ValueError("correction identity changed")
        if replay:
            if fingerprint(current) != change.after_sha256:
                raise ValueError("document changed after applied correction")
            continue
        if fingerprint(current) != change.before_sha256:
            raise ValueError("stale correction document snapshot")
        after = corrected_row(current, by_external[change.external_id])
        if (
            fingerprint(after) != change.after_sha256
            or after["meta"][_FIELD] != change.new_provenance
            or (_FIELD in current["meta"]) != change.old_present
            or current["meta"].get(_FIELD) != change.old_provenance
        ):
            raise PermissionError("correction changes differ from explicit plan")
        await session.execute(
            text("UPDATE public.documents SET meta=CAST(:meta AS jsonb) WHERE id=:id"),
            {"meta": json.dumps(after["meta"], allow_nan=False), "id": change.document_id},
        )
        if (
            fingerprint(await _document(session, source.id, change.external_id, lock=False))
            != change.after_sha256
        ):
            raise ValueError("unexpected document changes during correction")
    if not replay:
        history[key] = record
        cursor = deepcopy(original["cursor"])
        cursor[_HISTORY] = history
        if len(json.dumps(cursor, allow_nan=False).encode()) > 8_000_000:
            raise ValueError("delivery audit cursor budget exceeded")
        source.cursor = cursor
        await session.flush()
        written = await _source(session, source.id)
        written["cursor"] = deepcopy(original["cursor"])
        if fingerprint(written) != plan.source_sha256:
            raise ValueError("unexpected source changes during correction")
    return {"updated": 0 if replay else len(plan.changes), "unchanged": len(plan.changes) if replay else 0}
