"""Receipt application inside the existing C delivery transaction and lock order."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text

from pipeline.enrich.increment import CveVersionState, state_resolution
from pipeline.enrich.kev_check import KevCheckReceipt


async def require_kev_check_column(session: Any) -> None:
    row = (
        await session.execute(
            text(
                "SELECT data_type,is_nullable,column_default FROM information_schema.columns "
                "WHERE table_schema='public' AND table_name='cves' AND column_name='kev_checked_at'"
            )
        )
    ).one_or_none()
    if row is None or tuple(row) != ("timestamp with time zone", "YES", None):
        raise ValueError("approved nullable/no-default C kev_checked_at column required")


async def apply_kev_check(
    session: Any,
    *,
    receipt: KevCheckReceipt,
    cursor: dict[str, Any],
    cve_states: dict[str, Any],
) -> set[str]:
    """No engine, DDL, commit, or network; caller holds gate/source/CVE locks.

    A new check of the same catalog advances time. Replaying the same check does
    not. Older catalogs do not refresh time. Unknown existing timestamp history
    requires controlled adoption, rather than guessing a prior accepted receipt.
    """
    receipt = KevCheckReceipt.model_validate_json(receipt.model_dump_json())
    payload = receipt.model_dump(mode="json")
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    journal = dict(cursor.get("a_kev_check_receipts", {}))
    heads = dict(cursor.get("a_kev_check_heads", {}))
    check_id = str(receipt.check_id)
    prior_digest = journal.get(check_id)
    if prior_digest is not None and prior_digest != digest:
        raise ValueError("check ID reused with different receipt content")
    rows = (
        await session.execute(
            text(
                "SELECT cve_id,kev_listed,kev_checked_at FROM public.cves "
                "WHERE cve_id=ANY(CAST(:ids AS text[])) ORDER BY cve_id FOR UPDATE"
            ),
            {"ids": sorted(receipt.members)},
        )
    ).all()
    if len(rows) != len(receipt.members):
        raise ValueError("check receipt references missing C dossiers")
    updated: set[str] = set()
    for identity, listed, stamp in rows:
        state = CveVersionState.model_validate(cve_states[identity])
        resolved = state_resolution(state)
        kev = resolved.kev
        if kev is None:
            raise ValueError("accepted KEV source assertion required")
        matching = any(
            a.fact.authority == "KEV" and a.fact == kev and a.evidence.raw_sha256 == receipt.raw_sha256
            for a in resolved.assertions
        )
        if (
            not matching
            or kev.kev_catalog_version != receipt.catalog_version
            or kev.kev_released_at != receipt.catalog_released_at
        ):
            continue  # A retained newer source head makes this catalog stale.
        if listed != receipt.members[identity] or kev.kev_listed != listed:
            raise ValueError("receipt member differs from accepted C fact")
        head = heads.get(identity)
        if head is None and stamp is not None:
            raise ValueError("existing check timestamp lacks accepted receipt history")
        if head is not None:
            accepted = datetime.fromisoformat(head["checked_at"])
            if stamp is None or stamp.astimezone(UTC) != accepted.astimezone(UTC):
                raise ValueError("stored check timestamp differs from accepted receipt")
            if prior_digest is not None or receipt.checked_at < accepted:
                continue
            if receipt.checked_at == accepted:
                raise ValueError("different check IDs have an ambiguous completion time")
        await session.execute(
            text("UPDATE public.cves SET kev_checked_at=:checked WHERE cve_id=:identity"),
            {"checked": receipt.checked_at, "identity": identity},
        )
        heads[identity] = {
            "check_id": check_id,
            "checked_at": receipt.checked_at.isoformat(),
            "raw_sha256": receipt.raw_sha256,
            "catalog_version": receipt.catalog_version,
            "catalog_released_at": receipt.catalog_released_at.isoformat(),
            "member": listed,
        }
        updated.add(identity)
    if updated:
        if len(journal) >= 1000 and check_id not in journal:
            raise ValueError("check receipt journal budget exceeded; archive explicitly")
        journal[check_id] = digest
        cursor["a_kev_check_receipts"] = journal
        cursor["a_kev_check_heads"] = heads
    return updated
