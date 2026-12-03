"""Read-only assessment against accepted A source heads and C inventory."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select

from app.config import settings
from pipeline.enrich.asset_match import AssetAssessment, AssetIdentity, IdentityMapping, assess_asset
from pipeline.enrich.increment import CveVersionState, state_resolution
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from shared.db import session_scope
from shared.models import Asset, CveRecord, Source


async def get_asset_assessment(cve_id: str, asset_id: str) -> AssetAssessment | None:
    async with session_scope() as session:
        cve = await session.get(CveRecord, cve_id)
        asset = await session.get(Asset, asset_id)
        if cve is None or asset is None:
            return None
        current_facts = {
            "vendors": list(cve.vendors or []),
            "products": list(cve.products or []),
            "affected_versions": list(cve.affected_versions or []),
        }
        identity = AssetIdentity(
            id=asset.id, vendor=asset.vendor, product=asset.product, version=asset.version
        )
        heads: Sequence[Any] = (
            (
                await session.execute(
                    select(Source.cursor["a_cve_delivery_versions"][cve_id])
                    .where(Source.cursor["a_cve_delivery_versions"].has_key(cve_id))
                    .limit(101)
                )
            )
            .scalars()
            .all()
        )
    assertions: list[FactAssertion] = []
    reason: str | None = "excessive_source_heads" if len(heads) > 100 else None
    if reason is None:
        for head in heads:
            try:
                state = CveVersionState.model_validate(head)
                resolved = state_resolution(state)
                if state.cve_id != cve_id or state.c_projection != resolved.c_projection:
                    reason = "invalid_source_projection"
                    break
                assertions.extend(state.assertions)
            except (ValidationError, ValueError, TypeError):
                reason = "invalid_source_state"
                break
    if reason:
        return AssetAssessment(asset_id=asset_id, cve_id=cve_id, status="unknown", reason=reason)
    if assertions:
        try:
            projection = resolve_cve(tuple(assertions)).c_projection
            if any(projection[key] != value for key, value in current_facts.items() if key in projection):
                return AssetAssessment(
                    asset_id=asset_id,
                    cve_id=cve_id,
                    status="unknown",
                    reason="source_current_record_mismatch",
                )
        except (ValueError, TypeError):
            return AssetAssessment(
                asset_id=asset_id, cve_id=cve_id, status="unknown", reason="conflicting_source_heads"
            )
    try:
        raw = json.loads(settings.asset_identity_mappings_json)
        if not isinstance(raw, list) or len(raw) > 100:
            raise ValueError("bounded mapping list required")
        mappings = tuple(IdentityMapping.model_validate(item) for item in raw)
    except (ValueError, TypeError):
        return AssetAssessment(
            asset_id=asset_id, cve_id=cve_id, status="unknown", reason="invalid_identity_mapping_config"
        )
    return assess_asset(identity, cve_id, tuple(assertions), identity_mappings=mappings)
