import hashlib
import json
from pathlib import Path

import pytest

from pipeline.collect import main
from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob, QualityReviewRequired, save_checked_job
from pipeline.persistence.epss import EpssSourceParser
from pipeline.persistence.models import Source, SourceRecord
from pipeline.sources.legacy.factory import SourcePipeline
from pipeline.sources.legacy.nvd_api import NvdApiFetcher
from pipeline.sources.legacy.nvd_dependency import NvdDependencyCollector
from pipeline.supplement import prepare_committed_nvd_supplement, run_supplement_cycle
from tests.unit.test_cve_related_selection import setup as setup
from tests.unit.test_persistent_quality import session as session

ID = "CVE-2026-12345"


def admitted(session, setup):
    options, cna, nvd, source, *_ = setup
    primary = session.get(Source, cna.source_id)
    primary.config = {"endpoint": "https://github.com/CVEProject/cvelistV5.git"}
    source.config = {"endpoint": "https://services.nvd.nist.gov/rest/json/cves/2.0"}
    session.commit()
    url = session.get_bind().engine.url
    target = hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()
    return options, target


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", [False, True])
async def test_scoped_nvd_current_selection_and_missing_are_accounted(
    session, tmp_path, setup, monkeypatch, missing
):
    options, target = admitted(session, setup)
    collector = NvdDependencyCollector((ID,), store=options["store"], min_interval_seconds=0)
    record = setup[2]
    collector._bodies[ID] = Path(record.raw_object_uri).read_bytes()
    collector.dispositions = {ID: {"state": "NOT_FOUND_AT_CAPTURE" if missing else "CAPTURED"}}

    async def completed(*args, **kwargs):
        return (
            {"result": {"status": "completed"}, "references_complete": True},
            "cycles/fixture.json",
            "a" * 64,
        )

    monkeypatch.setattr("pipeline.supplement.run_cycle", completed)
    result = await run_supplement_cycle(
        session,
        source_code="nvd",
        cve_ids=(ID,),
        batch="scoped",
        target_sha256=target,
        raw_store=options["raw_store"],
        repo_root=".",
        store=options["store"],
        live=True,
        write_local=True,
        contextual_cvss=True,
        components=SourcePipeline(collector, NvdApiFetcher(collector), None),
    )
    ref = result["checked_delivery_set"]
    report = json.loads(options["store"].read_review(ref["path"], ref["sha256"]))
    assert len(report["records"]) == 1
    assert report["records"][0]["state"] == ("NOT_FOUND_AT_CAPTURE" if missing else "CHECKED_JOB_READY")


@pytest.mark.asyncio
@pytest.mark.parametrize("present", [False, True])
async def test_epss_processed_snapshot_drives_delivery_with_null_for_absence(
    session, tmp_path, setup, monkeypatch, present
):
    options, target = admitted(session, setup)
    code = "first_epss"
    source = Source(
        code=code,
        name="FIRST EPSS",
        category="vulnerability",
        adapter="epss_csv",
        config={
            "endpoint": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
            "epss_cve_ids": [ID],
            "implementation_status": "ready",
            "verification_status": "sample_validated",
        },
        enabled=True,
    )
    session.add(source)
    session.flush()
    identity = ID if present else "CVE-2026-99999"
    content = f"#model_version:synthetic-v1,score_date:2026-02-01\ncve,epss,percentile\n{identity},0.25,0.8\n".encode()
    raw = options["raw_store"].put(
        source_code=code, native_id="daily-snapshot", content=content, content_type="text/csv"
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="daily-snapshot",
        raw_object_uri=raw.uri,
        content_hash=raw.sha256,
        content_type="text/csv",
        canonical_url=source.config["endpoint"],
    )
    session.add(record)
    session.flush()
    EpssSourceParser(frozenset({ID})).parse_and_upsert(session, content, record)
    record.processed = True
    record.status = "processed"
    session.commit()

    async def completed(*args, **kwargs):
        return (
            {
                "result": {"status": "completed"},
                "references_complete": True,
                "committed_cursor": "sha256:" + raw.sha256,
            },
            "cycles/epss.json",
            "a" * 64,
        )

    monkeypatch.setattr("pipeline.supplement.run_cycle", completed)
    result = await run_supplement_cycle(
        session,
        source_code=code,
        cve_ids=(ID,),
        batch="epss",
        target_sha256=target,
        raw_store=options["raw_store"],
        repo_root=".",
        store=options["store"],
        live=True,
        write_local=True,
        contextual_cvss=True,
    )
    ref = result["checked_delivery_set"]
    report = json.loads(options["store"].read_review(ref["path"], ref["sha256"]))
    row = report["records"][0]
    assert row["capture_presence"] == ("PRESENT" if present else "NOT_IN_SNAPSHOT")
    assert row["state"] == "CHECKED_JOB_READY"
    job = DeliveryJob.model_validate_json(options["store"].read_review(row["job_path"], row["job_sha256"]))
    assert (job.batch.cves[0].epss is not None) == present


@pytest.mark.parametrize("flags", [[], ["--live"], ["--write-local"]])
def test_cli_scoped_mode_requires_both_explicit_consents(flags, monkeypatch):
    monkeypatch.delenv("A_PIPELINE_DATABASE_URL", raising=False)
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "--source",
                "nvd",
                "--prepare-checked",
                "--delivery-cna-source",
                "cve_project",
                "--supplement-cve",
                ID,
                *flags,
            ]
        )
    assert exc.value.code == 2


def test_quality_review_preserves_permission_compatibility_and_report(session, tmp_path, setup, monkeypatch):
    options, _ = admitted(session, setup)
    ref = prepare_cves(session, **options)
    job = DeliveryJob.model_validate_json(options["store"].read_review(*ref)).model_copy(
        update={"quality_gate": None}
    )
    monkeypatch.setattr(
        "pipeline.delivery._quality_report",
        lambda *args: {"state": "REVIEW", "issues": [{"code": "SYNTHETIC_REVIEW"}]},
    )
    with pytest.raises(QualityReviewRequired) as exc:
        save_checked_job(options["store"], job)
    assert isinstance(exc.value, PermissionError) and exc.value.state == "REVIEW"
    report = json.loads(
        options["store"].read_review(
            f"quality/{exc.value.report_sha256[:2]}/{exc.value.report_sha256}.json", exc.value.report_sha256
        )
    )
    assert report["state"] == "REVIEW"


@pytest.mark.asyncio
async def test_expected_quality_review_is_per_identity_not_unknown_failure(
    session, tmp_path, setup, monkeypatch
):
    options, target = admitted(session, setup)
    coll = NvdDependencyCollector((ID,), store=options["store"])
    coll._bodies[ID] = Path(setup[2].raw_object_uri).read_bytes()
    coll.dispositions = {ID: {"state": "CAPTURED"}}

    async def completed(*args, **kwargs):
        return (
            {"result": {"status": "completed"}, "references_complete": True},
            "cycles/existing.json",
            "b" * 64,
        )

    def review(*args, **kwargs):
        raise QualityReviewRequired("f" * 64, "REVIEW")

    monkeypatch.setattr("pipeline.supplement.run_cycle", completed)
    monkeypatch.setattr("pipeline.supplement.prepare_cves", review)
    result = await run_supplement_cycle(
        session,
        source_code="nvd",
        cve_ids=(ID,),
        batch="review",
        target_sha256=target,
        raw_store=options["raw_store"],
        repo_root=".",
        store=options["store"],
        live=True,
        write_local=True,
        components=SourcePipeline(coll, NvdApiFetcher(coll), None),
    )
    assert result["state"] == "CHECKED_PREPARATION_INCOMPLETE" and result["dispositions"] == {"REVIEW": 1}
    ref = result["checked_delivery_set"]
    report = json.loads(options["store"].read_review(ref["path"], ref["sha256"]))
    assert report["records"][0]["quality_report_sha256"] == "f" * 64
    assert not list(options["store"].review_root.glob("supplements/*.failed.json"))


@pytest.mark.parametrize("wrong_target", [False, True])
def test_readonly_recovery_uses_exact_committed_receipt_without_collection(
    session, tmp_path, setup, monkeypatch, wrong_target
):
    options, target = admitted(session, setup)
    record = setup[2]
    receipt = {
        "target_sha256": target,
        "source_code": "nvd",
        "outcome": "A_TRANSACTION_COMMITTED",
        "result": {"status": "completed"},
        "references_complete": True,
        "records": [
            {"id": str(record.id), "sha256": record.content_hash, "processed": True, "status": "processed"}
        ],
    }
    path = options["store"].write_json("cycles/committed.json", receipt)
    sha = hashlib.sha256(path.read_bytes()).hexdigest()

    def forbidden(*args, **kwargs):
        pytest.fail("read-only recovery must not collect")

    monkeypatch.setattr("pipeline.sources.legacy.nvd_dependency.capture", forbidden)
    kwargs = dict(
        session=session,
        relative="cycles/committed.json",
        receipt_sha256=sha,
        cve_ids=(ID,),
        target_sha256="e" * 64 if wrong_target else target,
        raw_store=options["raw_store"],
        store=options["store"],
        contextual_cvss=True,
    )
    if wrong_target:
        with pytest.raises(ValueError):
            prepare_committed_nvd_supplement(**kwargs)
    else:
        result = prepare_committed_nvd_supplement(**kwargs)
        assert result["recovery_from_committed_receipt"] and result["database_written"] is False
        assert result["dispositions"] == {"CHECKED_JOB_READY": 1}
        assert prepare_committed_nvd_supplement(**kwargs) == result
        ref = result["checked_delivery_set"]
        manifest = options["store"]._path(options["store"].review_root, ref["path"])
        manifest.write_bytes(b'{"damaged":"retained, never overwritten"}')
        with pytest.raises(ValueError, match="review hash mismatch"):
            prepare_committed_nvd_supplement(**kwargs)
        assert manifest.read_bytes() == b'{"damaged":"retained, never overwritten"}'
