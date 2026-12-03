"""Late structured cycles keep their acquisition identity and primary delivery channel."""

import hashlib
import json

import pytest

from pipeline.cycle import run_checked_cycle
from pipeline.delivery import DeliveryJob, recompute_quality_report
from pipeline.enrich.selection import SelectionBinding, read_selection
from pipeline.ingest import SourceFact
from tests.unit.test_cve_related_selection import setup as setup
from tests.unit.test_persistent_quality import session as session


@pytest.mark.asyncio
@pytest.mark.parametrize("missing_primary", [False, True])
@pytest.mark.parametrize("contextual_cpe", [False, True])
async def test_late_nvd_cycle_prepares_or_retains_review(
    session, setup, monkeypatch, missing_primary, contextual_cpe
):
    options, cna, nvd, source, _, _ = setup
    if missing_primary:
        cna.processed = False
        session.commit()
    store = options["store"]
    receipt = {
        "target_sha256": "a" * 64,
        "source_code": source.code,
        "outcome": "A_TRANSACTION_COMMITTED",
        "result": {"status": "completed"},
        "references_complete": True,
        "records": [
            {"id": str(nvd.id), "sha256": nvd.content_hash, "status": "processed", "processed": True}
        ],
    }
    path = store.write_json("cycles/late-nvd.completed.json", receipt)
    sha = hashlib.sha256(path.read_bytes()).hexdigest()

    async def completed(_session, **kwargs):
        assert kwargs["source_code"] == source.code
        return receipt, "cycles/late-nvd.completed.json", sha

    monkeypatch.setattr("pipeline.cycle.run_cycle", completed)
    result = await run_checked_cycle(
        session,
        source_code=source.code,
        batch="late-nvd",
        target_sha256="a" * 64,
        source=SourceFact(
            id=source.code,
            name=source.name,
            kind="api",
            category="cve",
            base_url="https://fixture.invalid/nvd",
        ),
        delivery_source=options["source"],
        contextual_cvss=True,
        contextual_cpe=contextual_cpe,
        raw_store=options["raw_store"],
        repo_root=".",
        store=store,
    )
    assert result["cycle_receipt_sha256"] == sha
    assert json.loads(store.read_review(result["cycle_receipt"], sha)) == receipt
    if missing_primary:
        assert result["state"] == "CHECKED_PREPARATION_FAILED"
        report = read_selection(store, SelectionBinding(report_sha256=result["selection_report_sha256"]))
        assert report["state"] == "REVIEW"
        assert not list(store.review_root.glob("deliveries/*.job.json"))
    else:
        assert result["state"] == "CHECKED_JOB_READY"
        ref = result["checked_job"]
        job = DeliveryJob.model_validate_json(store.read_review(ref["path"], ref["sha256"]))
        assert job.batch.source.id == "cve_project"
        assert {a.fact.authority for a in job.batch.cves[0].assertions} == {"CNA", "NVD"}
        assert all(a.cvss_context is not None for a in job.batch.cves[0].assertions)
        assert all((a.cpe_context is not None) == contextual_cpe for a in job.batch.cves[0].assertions)
        assert recompute_quality_report(store, job)["state"] == "AUTOMATED_READY"


@pytest.mark.asyncio
async def test_non_cna_channel_rejected_before_collection(session, setup, monkeypatch):
    options, _, _, source, _, _ = setup

    async def never(*args, **kwargs):
        pytest.fail("bad channel must be rejected before ingestion")

    monkeypatch.setattr("pipeline.cycle.run_cycle", never)
    nvd = SourceFact(
        id=source.code, name=source.name, kind="api", category="cve", base_url="https://fixture.invalid/nvd"
    )
    with pytest.raises(ValueError, match="primary CNA"):
        await run_checked_cycle(
            session,
            source_code=source.code,
            batch="invalid",
            target_sha256="a" * 64,
            source=nvd,
            delivery_source=nvd,
            raw_store=options["raw_store"],
            store=options["store"],
            repo_root=".",
        )
