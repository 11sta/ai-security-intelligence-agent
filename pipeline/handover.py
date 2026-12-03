"""Explicit whole-ledger handover inside the original delivery transaction.

Preparation is read-only with a caller-supplied Session. No C imports, engine,
DDL, implicit approval, history reconstruction, or internal commit.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field, model_validator
from sqlalchemy import text

from pipeline.contracts import FactModel
from pipeline.enrich.increment import CveVersionState, state_resolution


class HandoverPlan(FactModel):
    handover_id: UUID
    prepared_at: AwareDatetime
    database_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    previous_source: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    destination_source: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    identities: tuple[str, ...] = Field(min_length=1, max_length=500)
    snapshot_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def valid_scope(self) -> HandoverPlan:
        if self.previous_source == self.destination_source:
            raise ValueError("same logical source needs no identity handover")
        if tuple(sorted(set(self.identities))) != self.identities or any(
            re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", identity) is None for identity in self.identities
        ):
            raise ValueError("sorted unique bounded CVE scope required")
        return self


def fingerprint(value: Any) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(data) > 8_000_000:
        raise ValueError("handover snapshot budget exceeded")
    return hashlib.sha256(data).hexdigest()


async def _snapshot(
    session: Any, *, old: str, new: str, identities: tuple[str, ...], lock: bool
) -> dict[str, Any]:
    restricted = (
        await session.execute(
            text(
                "SELECT bool_or(relrowsecurity) FROM pg_class "
                "WHERE oid IN ('public.sources'::regclass,'public.cves'::regclass)"
            )
        )
    ).scalar_one()
    if restricted:
        raise PermissionError("handover requires visible source and CVE ledgers without RLS")
    await session.execute(text("SET LOCAL TIME ZONE 'UTC'"))
    sources_sql = (
        "SELECT to_jsonb(s) FROM public.sources s WHERE id=ANY(CAST(:ids AS text[])) ORDER BY id FOR UPDATE"
        if lock
        else "SELECT to_jsonb(s) FROM public.sources s WHERE id=ANY(CAST(:ids AS text[])) ORDER BY id"
    )
    cves_sql = (
        "SELECT to_jsonb(c) FROM public.cves c "
        "WHERE cve_id=ANY(CAST(:ids AS text[])) ORDER BY cve_id FOR UPDATE"
        if lock
        else "SELECT to_jsonb(c) FROM public.cves c WHERE cve_id=ANY(CAST(:ids AS text[])) ORDER BY cve_id"
    )
    sources = (
        (
            await session.execute(
                text(sources_sql),
                {"ids": sorted((old, new))},
            )
        )
        .scalars()
        .all()
    )
    cves = (
        (
            await session.execute(
                text(cves_sql),
                {"ids": list(identities)},
            )
        )
        .scalars()
        .all()
    )
    foreign = (
        await session.execute(
            text(
                "SELECT id FROM public.sources WHERE id<>:old AND id<>:new "
                "AND (cursor->'a_cve_delivery_versions') ?| CAST(:ids AS text[]) LIMIT 1"
            ),
            {"old": old, "new": new, "ids": list(identities)},
        )
    ).scalar_one_or_none()
    if foreign is not None:
        raise ValueError("third channel claims handover scope")
    return {"sources": list(sources), "cves": list(cves)}


def _verify(snapshot: dict[str, Any], *, old: str, new: str, ids: tuple[str, ...]) -> None:
    sources = {row["id"]: row for row in snapshot["sources"]}
    if old not in sources or new not in sources:
        raise ValueError("both explicitly registered source identities required")
    cursor = sources[old]["cursor"] or {}
    ledger = cursor.get("a_cve_delivery_versions", {})
    if set(ledger) != set(ids):
        raise ValueError("complete existing online CVE ledger required; no history adoption")
    destination = sources[new]["cursor"] or {}
    if any(
        destination.get(key)
        for key in (
            "a_cve_delivery_versions",
            "a_kev_check_heads",
            "a_kev_check_receipts",
            "a_cve_derivation_corrections",
            "a_cve_retired",
        )
    ):
        raise ValueError("destination already has CVE history or retirement")
    rows = {row["cve_id"]: row for row in snapshot["cves"]}
    if set(rows) != set(ids):
        raise ValueError("handover dossiers missing")
    heads = cursor.get("a_kev_check_heads", {})
    if set(heads) - set(ids):
        raise ValueError("check heads outside whole ledger scope")
    for identity in ids:
        state = CveVersionState.model_validate(ledger[identity])
        resolved = state_resolution(state)
        if resolved.cve_id != identity:
            raise ValueError("ledger identity mismatch")
        for key, value in resolved.c_projection.items():
            if key == "enrichment_steps":
                if any(rows[identity][key].get(k) != v for k, v in value.items()):
                    raise ValueError("C enrichment steps differ from accepted history")
                continue
            actual = rows[identity].get(key)
            if isinstance(value, datetime) and isinstance(actual, str):
                actual = datetime.fromisoformat(actual)
            if key == "cvss_score" and value is not None and actual is not None:
                actual, value = Decimal(str(actual)), Decimal(str(value))
            if actual != value:
                raise ValueError("current C projection differs from accepted history")
        stamp = rows[identity].get("kev_checked_at")
        head = heads.get(identity)
        if (stamp is None) != (head is None):
            raise ValueError("check time lacks corresponding accepted head")
        if head is not None:
            checked = datetime.fromisoformat(head["checked_at"])
            if checked.tzinfo is None or checked != datetime.fromisoformat(stamp):
                raise ValueError("check timestamp differs from accepted head")
            if head["member"] != rows[identity]["kev_listed"] or head["check_id"] not in cursor.get(
                "a_kev_check_receipts", {}
            ):
                raise ValueError("check head lacks matching member and receipt journal")
            kev = resolved.kev
            if kev is None or (
                head["catalog_version"] != kev.kev_catalog_version
                or datetime.fromisoformat(head["catalog_released_at"]) != kev.kev_released_at
                or not any(
                    a.fact == kev and a.evidence.raw_sha256 == head["raw_sha256"] for a in resolved.assertions
                )
            ):
                raise ValueError("accepted check head differs from retained upstream evidence")


async def prepare_handover(
    session: Any,
    *,
    database_fingerprint: str,
    previous_source: str,
    destination_source: str,
    identities: tuple[str, ...],
) -> HandoverPlan:
    """Caller must use an explicit read-only repeatable-read target transaction."""
    settings = (
        await session.execute(
            text("SELECT current_setting('transaction_read_only'),current_setting('transaction_isolation')")
        )
    ).one()
    if tuple(settings) != ("on", "repeatable read"):
        raise PermissionError("read-only repeatable-read preparation required")
    plan = HandoverPlan(
        handover_id=uuid4(),
        prepared_at=datetime.now(UTC),
        database_fingerprint=database_fingerprint,
        previous_source=previous_source,
        destination_source=destination_source,
        identities=identities,
        snapshot_sha256="0" * 64,
    )
    snapshot = await _snapshot(
        session, old=previous_source, new=destination_source, identities=plan.identities, lock=False
    )
    _verify(snapshot, old=previous_source, new=destination_source, ids=plan.identities)
    return plan.model_copy(update={"snapshot_sha256": fingerprint(snapshot)})


async def apply_handover(
    session: Any,
    *,
    plan: HandoverPlan,
    expected_sha256: str,
    target_fingerprint: str,
    destination_source: str,
    identities: tuple[str, ...],
) -> None:
    """Caller holds original gate and validated write permit; no internal commit."""
    plan = HandoverPlan.model_validate_json(plan.model_dump_json())
    digest = fingerprint(plan.model_dump(mode="json"))
    age = (datetime.now(UTC) - plan.prepared_at).total_seconds()
    if digest != expected_sha256 or not 0 <= age <= 300:
        raise PermissionError("handover approval differs or snapshot expired")
    if (
        plan.database_fingerprint != target_fingerprint
        or plan.destination_source != destination_source
        or plan.identities != tuple(sorted(identities))
    ):
        raise PermissionError("handover target or approved scope differs")
    snapshot = await _snapshot(
        session,
        old=plan.previous_source,
        new=plan.destination_source,
        identities=plan.identities,
        lock=True,
    )
    sources = {row["id"]: row for row in snapshot["sources"]}
    if plan.previous_source not in sources or plan.destination_source not in sources:
        raise ValueError("handover source disappeared")
    old = dict(sources[plan.previous_source]["cursor"] or {})
    new = dict(sources[plan.destination_source]["cursor"] or {})
    key = str(plan.handover_id)
    history = dict(old.get("a_cve_handover_history", {}))
    accepted = history.get(key)
    if accepted is not None:
        if accepted.get("plan_sha256") != digest or new.get("a_cve_handover_history", {}).get(key) != {
            "plan_sha256": digest,
            "from_source": plan.previous_source,
        }:
            raise ValueError("handover replay differs from accepted history")
        if any(old.get("a_cve_retired", {}).get(i, {}).get("handover_id") != key for i in plan.identities):
            raise ValueError("handover retirement history differs")
        return
    if fingerprint(snapshot) != plan.snapshot_sha256:
        raise ValueError("handover snapshot changed; prepare again")
    _verify(snapshot, old=plan.previous_source, new=plan.destination_source, ids=plan.identities)
    if len(history) >= 100 or len(new.get("a_cve_handover_history", {})) >= 100:
        raise ValueError("handover history budget exceeded")
    transferred: dict[str, Any] = {}
    for field in (
        "a_cve_delivery_versions",
        "a_kev_check_heads",
        "a_kev_check_receipts",
        "a_cve_derivation_corrections",
    ):
        if field in old:
            transferred[field] = old[field]
            new[field] = old.pop(field)
    history[key] = {
        "plan_sha256": digest,
        "plan": plan.model_dump(mode="json"),
        "previous_ledger": transferred,
        "applied_at": datetime.now(UTC).isoformat(),
    }
    old["a_cve_handover_history"] = history
    retired = dict(old.get("a_cve_retired", {}))
    retired.update({i: {"to_source": plan.destination_source, "handover_id": key} for i in plan.identities})
    old["a_cve_retired"] = retired
    incoming_history = dict(new.get("a_cve_handover_history", {}))
    incoming_history[key] = {"plan_sha256": digest, "from_source": plan.previous_source}
    new["a_cve_handover_history"] = incoming_history
    for identity, cursor in ((plan.previous_source, old), (plan.destination_source, new)):
        fingerprint(cursor)  # Enforce the original cursor byte budget before either write.
        await session.execute(
            text("UPDATE public.sources SET cursor=CAST(:cursor AS jsonb) WHERE id=:id"),
            {"id": identity, "cursor": json.dumps(cursor)},
        )
