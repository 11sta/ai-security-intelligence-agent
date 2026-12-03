"""Explicit offline acceptance keeps approved fields, including opaque evidence."""

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from pipeline.adoption import (
    AdoptionPlan,
    apply_adoption,
    business_fingerprint,
    prepare_adoption,
    prepare_indexed_adoption,
    verify_business_preserved,
    verify_projection,
)
from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact
from pipeline.enrich.increment import advance_cve
from pipeline.enrich.kev_check import KevCheckReceipt
from pipeline.enrich.resolver import FactAssertion, ResolvedCve, resolve_cve
from pipeline.handover import fingerprint


def rows():
    return {
        "sources": [{"id": "source", "cursor": {"offline_dataset": {"unknown": None}}}],
        "documents": [{"id": "doc", "summary": None, "meta": {"source": None}}],
        "cves": [
            {
                "cve_id": "CVE-2026-12345",
                "kev_listed": False,
                "kev_checked_at": "2026-01-02T08:00:00+08:00",
            }
        ],
        "cve_documents": [],
    }


def test_timezone_same_instant_but_unknown_and_evidence_changes_are_not_equal():
    original = rows()
    equivalent = rows()
    equivalent["cves"][0]["kev_checked_at"] = "2026-01-02T00:00:00Z"
    assert business_fingerprint(original) == business_fingerprint(equivalent)
    for table, field, value in [
        ("documents", "summary", ""),
        ("cves", "kev_listed", None),
        ("documents", "meta", {}),
    ]:
        changed = rows()
        changed[table][0][field] = value
        assert business_fingerprint(original) != business_fingerprint(changed)
    accepted = rows()
    accepted["sources"][0]["cursor"]["a_approved_dataset_adoptions"] = {"receipt": "example"}
    assert business_fingerprint(accepted, accepted_source="source") == business_fingerprint(
        original
    )
    accepted["sources"][0]["cursor"]["offline_dataset"]["unknown"] = False
    assert business_fingerprint(accepted, accepted_source="source") != business_fingerprint(
        original
    )


def test_ingestion_timestamp_same_instant_without_normalizing_opaque_evidence():
    original = rows()
    original["documents"][0]["ingested_at"] = "2026-10-14T09:10:12.616080+08:00"
    equivalent = rows()
    equivalent["documents"][0]["ingested_at"] = "2026-10-14T01:10:12.616080Z"
    assert business_fingerprint(original) == business_fingerprint(equivalent)
    equivalent["documents"][0]["ingested_at"] = "2026-10-14T01:10:12.616081Z"
    assert business_fingerprint(original) != business_fingerprint(equivalent)
    equivalent["documents"][0]["ingested_at"] = None
    assert business_fingerprint(original) != business_fingerprint(equivalent)
    equivalent["documents"][0]["ingested_at"] = "2026-10-14T01:10:12.616080"
    with pytest.raises(ValueError, match="known timezone"):
        business_fingerprint(equivalent)
    for snapshot in (original, equivalent):
        snapshot["documents"][0]["ingested_at"] = "2026-10-14T01:10:12.616080Z"
    original["documents"][0]["meta"] = {"ingested_at": "2026-10-14T09:10:12+08:00"}
    equivalent["documents"][0]["meta"] = {"ingested_at": "2026-10-14T01:10:12Z"}
    assert business_fingerprint(original) != business_fingerprint(equivalent)


def test_saved_job_projection_dates_use_typed_assertions_not_JSON_spelling():
    fact = CveFact(
        cve_id="CVE-2026-12345",
        authority="CNA",
        title="Title",
        modified_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    evidence = Evidence(
        source_id="cna",
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 1, 2, tzinfo=UTC),
        parser_version="test",
        locator="https://fixture.invalid/raw",
    )
    resolved = resolve_cve((FactAssertion(fact=fact, evidence=evidence),))
    saved = ResolvedCve.model_validate_json(resolved.model_dump_json())
    assert isinstance(saved.c_projection["modified_at"], str)
    state = advance_cve(None, saved)
    current = {**saved.c_projection, "modified_at": "2026-01-01T08:00:00+08:00"}
    verify_projection(current, state=state)
    for update in ({"modified_at": "2026-01-02T00:00:00Z"}, {"title": "Changed"}):
        with pytest.raises(ValueError, match="differs"):
            verify_projection(current | update, state=state)


@pytest.mark.asyncio
async def test_preparation_refuses_non_read_only_session():
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(one=lambda: ("off", "read committed")))
    )
    with pytest.raises(PermissionError):
        await prepare_adoption(
            session,
            database_fingerprint="a" * 64,
            source_id="source",
            identities=("CVE-2026-12345",),
            approved_package_sha256="b" * 64,
            approved_rows=rows(),
        )
    assert session.execute.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["expired", "future", "hash", "target", "scope"])
async def test_bad_acceptance_plan_refused_before_queries(mode):
    plan = AdoptionPlan(
        adoption_id=uuid4(),
        prepared_at=datetime.now(UTC),
        database_fingerprint="a" * 64,
        source_id="source",
        identities=("CVE-2026-12345",),
        approved_package_sha256="b" * 64,
        business_snapshot_sha256=business_fingerprint(rows()),
    )
    if mode in {"expired", "future"}:
        plan = plan.model_copy(
            update={
                "prepared_at": datetime.now(UTC)
                + timedelta(seconds=1 if mode == "future" else -301)
            }
        )
    receipt = KevCheckReceipt(
        check_id=uuid4(),
        started_at=datetime(2026, 1, 2, tzinfo=UTC),
        checked_at=datetime(2026, 1, 2, tzinfo=UTC),
        raw_sha256="c" * 64,
        catalog_version="v1",
        catalog_released_at=datetime(2026, 1, 1, tzinfo=UTC),
        catalog_count=1,
        members={"CVE-2026-12345": False},
    )
    session = SimpleNamespace(execute=AsyncMock())
    with pytest.raises(PermissionError):
        await apply_adoption(
            session,
            plan=plan,
            expected_sha256="0" * 64
            if mode == "hash"
            else fingerprint(plan.model_dump(mode="json")),
            target_fingerprint="0" * 64 if mode == "target" else "a" * 64,
            source_id="other" if mode == "scope" else "source",
            records=(),
            receipt=receipt,
        )
    session.execute.assert_not_awaited()


def indexed_rows():
    result = rows()
    result["documents"][0].update(
        index_status="pending",
        chunk_count=0,
        indexed_at=None,
        index_error=None,
        body_text="Approved body",
        content_hash="a" * 64,
        revision=1,
        ingested_at="2026-01-02T00:00:00Z",
    )
    return result


def preparation_session():
    return SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(one=lambda: ("on", "repeatable read")))
    )


async def prepare_indexed(session, baseline, **kwargs):
    return await prepare_indexed_adoption(
        session,
        database_fingerprint="a" * 64,
        source_id="source",
        identities=("CVE-2026-12345",),
        approved_package_sha256="b" * 64,
        approved_rows=baseline,
        **kwargs,
    )


@pytest.mark.asyncio
async def test_indexed_preparation_is_explicit_and_legacy_strictness_is_unchanged(monkeypatch):
    baseline = indexed_rows()
    current = deepcopy(baseline)
    current["documents"][0].update(
        index_status="indexed",
        chunk_count=3,
        indexed_at="2026-01-03T00:00:00Z",
        index_error="retained diagnostic",
    )
    monkeypatch.setattr("pipeline.adoption._read", AsyncMock(return_value=current))
    session = preparation_session()
    for confirmation in (False, None, 1, "true"):
        with pytest.raises(PermissionError, match="quiescence"):
            await prepare_indexed(session, baseline, indexer_quiescent=confirmation)
    session.execute.assert_not_awaited()
    with pytest.raises(ValueError, match="differs from approved"):
        await prepare_adoption(
            session,
            database_fingerprint="a" * 64,
            source_id="source",
            identities=("CVE-2026-12345",),
            approved_package_sha256="b" * 64,
            approved_rows=baseline,
        )
    before = deepcopy(baseline)
    plan = await prepare_indexed(session, baseline, indexer_quiescent=True)
    assert baseline == before
    assert plan.business_snapshot_sha256 == business_fingerprint(baseline)
    assert plan.execution_snapshot_sha256 == business_fingerprint(current)
    assert plan.approved_facts_sha256 is not None
    assert plan.execution_snapshot_sha256 != plan.business_snapshot_sha256
    saved = AdoptionPlan.model_validate_json(plan.model_dump_json())
    assert saved == plan
    assert "approved_facts_sha256" in saved.model_dump()
    await verify_business_preserved(session, plan=saved)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "table,field,value",
    [
        ("documents", "summary", ""),
        ("documents", "body_text", "Changed"),
        ("documents", "content_hash", "f" * 64),
        ("documents", "revision", 2),
        ("documents", "ingested_at", "2026-01-02T00:00:00.000001Z"),
        ("documents", "meta", {}),
        ("documents", "id", "other"),
        ("sources", "cursor", {}),
        ("cves", "kev_listed", None),
        ("cves", "kev_checked_at", "2026-01-03T00:00:00Z"),
    ],
)
async def test_indexed_preparation_never_masks_approved_fact_changes(
    monkeypatch, table, field, value
):
    baseline = indexed_rows()
    current = deepcopy(baseline)
    current[table][0][field] = value
    monkeypatch.setattr("pipeline.adoption._read", AsyncMock(return_value=current))
    with pytest.raises(ValueError, match="facts differ"):
        await prepare_indexed(preparation_session(), baseline, indexer_quiescent=True)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "table,extra",
    [
        ("documents", False),
        ("documents", True),
        ("cves", False),
        ("sources", True),
        ("cve_documents", True),
    ],
)
async def test_indexed_preparation_refuses_missing_or_extra_rows(monkeypatch, table, extra):
    baseline = indexed_rows()
    current = deepcopy(baseline)
    if extra:
        current[table].append(
            {"cve_id": "CVE-2026-12345", "document_id": "other", "relation": "mention"}
            if table == "cve_documents"
            else {**current[table][0], "id": "other"}
        )
    else:
        current[table].clear()
    monkeypatch.setattr("pipeline.adoption._read", AsyncMock(return_value=current))
    with pytest.raises(ValueError, match="facts differ"):
        await prepare_indexed(preparation_session(), baseline, indexer_quiescent=True)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,value",
    [
        ("index_status", []),
        ("index_status", "unknown"),
        ("chunk_count", True),
        ("chunk_count", -1),
        ("chunk_count", 2147483648),
        ("index_error", {}),
        ("indexed_at", "2026-01-03T00:00:00"),
    ],
)
async def test_indexed_preparation_rejects_invalid_C_state(monkeypatch, field, value):
    baseline = indexed_rows()
    current = deepcopy(baseline)
    current["documents"][0][field] = value
    monkeypatch.setattr("pipeline.adoption._read", AsyncMock(return_value=current))
    with pytest.raises(ValueError):
        await prepare_indexed(preparation_session(), baseline, indexer_quiescent=True)


@pytest.mark.asyncio
async def test_indexed_preparation_requires_columns_and_captures_before_await(monkeypatch):
    baseline = indexed_rows()
    current = deepcopy(baseline)
    current["documents"][0].pop("index_error")
    read = AsyncMock(return_value=current)
    monkeypatch.setattr("pipeline.adoption._read", read)
    with pytest.raises(ValueError, match="complete C index"):
        await prepare_indexed(preparation_session(), baseline, indexer_quiescent=True)
    current = deepcopy(baseline)
    original = deepcopy(baseline)
    read.return_value = current
    session = preparation_session()

    async def modify_caller_input(*args):
        baseline["documents"][0]["body_text"] = "Changed while waiting"
        return SimpleNamespace(one=lambda: ("on", "repeatable read"))

    session.execute.side_effect = modify_caller_input
    plan = await prepare_indexed(session, baseline, indexer_quiescent=True)
    assert plan.business_snapshot_sha256 == business_fingerprint(original)
    assert plan.business_snapshot_sha256 != business_fingerprint(baseline)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,value",
    [
        ("index_status", "failed"),
        ("chunk_count", 8),
        ("indexed_at", "2026-01-04T00:00:00Z"),
        ("index_error", "new"),
        ("body_text", "new"),
        ("revision", 2),
    ],
)
async def test_prepared_full_snapshot_does_not_ignore_later_changes(monkeypatch, field, value):
    baseline = indexed_rows()
    current = deepcopy(baseline)
    current["documents"][0].update(
        index_status="indexed", chunk_count=3, indexed_at="2026-01-03T00:00:00Z"
    )
    monkeypatch.setattr("pipeline.adoption._read", AsyncMock(return_value=current))
    session = preparation_session()
    plan = await prepare_indexed(session, baseline, indexer_quiescent=True)
    await verify_business_preserved(session, plan=plan)
    current["documents"][0][field] = value
    with pytest.raises(ValueError, match="altered an approved"):
        await verify_business_preserved(session, plan=plan)
    execution_session = SimpleNamespace(execute=AsyncMock())
    receipt = KevCheckReceipt(
        check_id=uuid4(),
        started_at=datetime(2026, 1, 2, tzinfo=UTC),
        checked_at=datetime(2026, 1, 2, tzinfo=UTC),
        raw_sha256="c" * 64,
        catalog_version="v1",
        catalog_released_at=datetime(2026, 1, 1, tzinfo=UTC),
        catalog_count=1,
        members={"CVE-2026-12345": False},
    )
    with pytest.raises(ValueError, match="changed before acceptance"):
        await apply_adoption(
            execution_session,
            plan=plan,
            expected_sha256=fingerprint(plan.model_dump(mode="json")),
            target_fingerprint="a" * 64,
            source_id="source",
            records=(SimpleNamespace(cve_id="CVE-2026-12345"),),
            receipt=receipt,
        )
    assert execution_session.execute.await_count == 2  # Locks only; no UPDATE.


def test_legacy_plan_bytes_and_paired_indexed_fingerprints():
    legacy = {
        "adoption_id": uuid4(),
        "prepared_at": datetime.now(UTC),
        "database_fingerprint": "a" * 64,
        "source_id": "source",
        "identities": ("CVE-2026-12345",),
        "approved_package_sha256": "b" * 64,
        "business_snapshot_sha256": "c" * 64,
    }
    plan = AdoptionPlan(**legacy)
    assert set(plan.model_dump()) == set(legacy)
    assert AdoptionPlan.model_validate_json(plan.model_dump_json()) == plan
    for field in ("execution_snapshot_sha256", "approved_facts_sha256"):
        with pytest.raises(ValueError, match="both fact and execution"):
            AdoptionPlan(**legacy, **{field: "d" * 64})
        copied = plan.model_copy(update={field: "d" * 64})
        with pytest.raises(ValueError, match="both fact and execution"):
            AdoptionPlan.model_validate_json(copied.model_dump_json())
