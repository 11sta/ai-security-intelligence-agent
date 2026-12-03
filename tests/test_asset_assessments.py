"""Read/API integration with synthetic source heads; no real DB or LLM calls."""

from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI

from app.api import intel
from app.repo import asset_assessments as repo
from app.schemas import PageMeta
from app.tools import search_tools
from pipeline.enrich.asset_match import AssetAssessment, AssetIdentity, IdentityMapping, assess_asset
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.increment import CveVersionState
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from tests.unit.test_asset_match import CVE, evidence, payload


def head():
    raw = payload()
    assertion = FactAssertion(fact=parse_cna(raw), evidence=evidence(raw))
    resolved = resolve_cve((assertion,))
    return CveVersionState(cve_id=CVE, assertions=(assertion,), c_projection=resolved.c_projection)


@pytest.mark.parametrize("kind", ["valid", "missing", "bad_head", "stale", "bad_config", "missing_asset"])
async def test_read_repository_preserves_uncertainty_and_never_writes(monkeypatch, kind):
    state = head()
    cve = SimpleNamespace(
        **{key: state.c_projection.get(key, []) for key in ("vendors", "products", "affected_versions")}
    )
    if kind == "stale":
        cve.affected_versions = ["different stored fact"]
    asset = SimpleNamespace(id="inventory-1", vendor="example", product="package", version="1.2.0")
    heads = [] if kind == "missing" else [{}] if kind == "bad_head" else [state.model_dump(mode="json")]
    result = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: heads))
    session = SimpleNamespace(
        get=AsyncMock(side_effect=[cve, None if kind == "missing_asset" else asset]),
        execute=AsyncMock(return_value=result),
    )

    @asynccontextmanager
    async def scope():
        yield session

    monkeypatch.setattr(repo, "session_scope", scope)
    monkeypatch.setattr(repo.settings, "asset_identity_mappings_json", "{}" if kind == "bad_config" else "[]")
    actual = await repo.get_asset_assessment(CVE, "inventory-1")
    if kind == "missing_asset":
        assert actual is None and not session.execute.called
    else:
        assert actual is not None
        assert actual.status == ("affected_candidate" if kind == "valid" else "unknown")
        assert len(actual.evidence) == (1 if kind == "valid" else 0)


def test_identity_mapping_requires_explicit_operator_basis_and_is_preserved():
    state = head()
    asset = AssetIdentity(id="x", vendor="example-org", product="package", version="1.2.0")
    assert assess_asset(asset, CVE, state.assertions).status == "unknown"
    mapping = IdentityMapping(
        asset_vendor="example-org",
        asset_product="package",
        source_vendor="example",
        source_product="package",
        basis="synthetic operator confirmation for this test only",
    )
    result = assess_asset(asset, CVE, state.assertions, identity_mappings=(mapping,))
    assert result.status == "affected_candidate" and result.identity_mapping == mapping
    scoped = mapping.model_copy(update={"asset_id": "another-asset"})
    assert assess_asset(asset, CVE, state.assertions, identity_mappings=(scoped,)).status == "unknown"
    assert (
        assess_asset(asset, CVE, state.assertions, identity_mappings=(mapping, mapping)).status == "unknown"
    )


async def test_new_get_route_preserves_shape_missing_and_input_validation(monkeypatch):
    app = FastAPI()
    app.include_router(intel.router)
    assessment = AssetAssessment(
        asset_id="x", cve_id=CVE, status="unknown", reason="no_cna_version_declarations"
    )
    handler = AsyncMock(return_value=assessment)
    monkeypatch.setattr(intel, "get_asset_assessment", handler)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(f"/api/cves/{CVE}/assets/x/assessment")
        assert response.status_code == 200 and response.json()["status"] == "unknown"
        handler.return_value = None
        assert (await client.get(f"/api/cves/{CVE}/assets/missing/assessment")).status_code == 404
        before = handler.await_count
        assert (await client.get("/api/cves/not-a-cve/assets/x/assessment")).status_code == 422
        assert handler.await_count == before


async def test_recent_chain_tool_consumes_paginated_repository(monkeypatch):
    row = SimpleNamespace(model_dump=lambda: {"id": "synthetic-chain"})
    handler = AsyncMock(return_value=([row], PageMeta(page=1, page_size=5, total=1, has_next=False)))
    monkeypatch.setattr(search_tools, "list_attack_chains", handler)
    result = await search_tools.recent_attack_chains(cve_id=CVE, limit=5)
    handler.assert_awaited_once_with(cve_id=CVE, page=1, page_size=5)
    assert result["items"] == [{"id": "synthetic-chain"}]
