"""Explicit applicability policy follows the original KEV waiting request."""

import hashlib
import json

import pytest

from pipeline.collect import main
from pipeline.cve_delivery import prepare_cves
from pipeline.cycle import prepare_cycle_delivery, run_checked_cycle
from pipeline.delivery import DeliveryJob, recompute_quality_report
from pipeline.ingest import SourceFact
from pipeline.kev_cycle import prepare_kev_cycle
from pipeline.kev_wakeup import KevWakeupError, wake_waiting_kev
from tests.unit.test_cve_related_selection import setup as setup
from tests.unit.test_cycle_delivery_set import _cycle_fixture
from tests.unit.test_kev_cycle import options_for
from tests.unit.test_persistent_quality import session as session


def contextual_wait(session, tmp_path, setup):
    record, options = options_for(session, tmp_path, setup)
    cna = setup[1]
    cna.processed = False
    session.commit()
    options.update(target_sha256="a" * 64, contextual_cpe=True)
    path, sha = prepare_kev_cycle(**options)
    manifest = json.loads(options["store"].read_review(path, sha))
    assert manifest["preparation_options"]["contextual_cpe"] is True
    cna.processed = True
    session.commit()
    wake = dict(
        session=session,
        record_ids=(cna.id,),
        source=options["source"],
        target_sha256="a" * 64,
        cycle_receipt_sha256="b" * 64,
        raw_store=options["raw_store"],
        store=options["store"],
    )
    return cna, record, options, wake


def test_explicit_kev_policy_preserves_default_manifest_and_jobs(session, tmp_path, setup):
    _, options = options_for(session, tmp_path, setup, missing=True)
    options["target_sha256"] = "a" * 64
    old = prepare_kev_cycle(**options)
    original = options["store"].read_review(*old)
    assert "contextual_cpe" not in json.loads(original)["preparation_options"]
    new = prepare_kev_cycle(**options, contextual_cpe=True)
    assert new != old and prepare_kev_cycle(**options, contextual_cpe=True) == new
    assert prepare_kev_cycle(**options, contextual_cpe=False) == old
    assert options["store"].read_review(*old) == original
    manifest = json.loads(options["store"].read_review(*new))
    assert manifest["counts"] == {"CHECKED_JOB_READY": 1, "WAITING_FOR_CNA": 1}
    ready = next(r for r in manifest["records"] if r["state"] == "CHECKED_JOB_READY")
    job = DeliveryJob.model_validate_json(
        options["store"].read_review(ready["job_path"], ready["job_sha256"])
    )
    assert all(
        a.cpe_context is not None for a in job.batch.cves[0].assertions if a.fact.authority in {"CNA", "NVD"}
    )
    assert job.batch.cves[0].c_projection["cpe_matches"] == []
    assert recompute_quality_report(options["store"], job)["state"] == "AUTOMATED_READY"


def test_late_wakeup_inherits_policy_and_reuses_policy_bound_marker(session, tmp_path, setup):
    _, _, options, wake = contextual_wait(session, tmp_path, setup)
    ref = wake_waiting_kev(**wake)
    row = json.loads(options["store"].read_review(ref["path"], ref["sha256"]))["records"][0]
    assert row["state"] == "CHECKED_JOB_READY"
    marker = next(options["store"].review_root.glob("kev-prepared/*.json"))
    assert json.loads(marker.read_bytes())["cpe_policy"] == "cpe-applicability-v1"
    repeated = wake_waiting_kev(**wake)
    again = json.loads(options["store"].read_review(repeated["path"], repeated["sha256"]))["records"][0]
    assert again["state"] == "ALREADY_PREPARED" and again["job_sha256"] == row["job_sha256"]


@pytest.mark.parametrize("tamper", ["missing_policy_tag", "legacy_job"])
def test_contextual_marker_cannot_be_replayed_with_legacy_policy(session, tmp_path, setup, tamper):
    cna, kev, options, wake = contextual_wait(session, tmp_path, setup)
    wake_waiting_kev(**wake)
    marker = next(options["store"].review_root.glob("kev-prepared/*.json"))
    value = json.loads(marker.read_bytes())
    if tamper == "missing_policy_tag":
        value.pop("cpe_policy")
    else:
        path, sha = prepare_cves(
            session,
            source=options["source"],
            source_record_ids=(cna.id,),
            raw_store=options["raw_store"],
            store=options["store"],
            kev_record_id=kev.id,
            require_quality=True,
            include_related_evidence=True,
            contextual_cvss=True,
        )
        value.update(job_path=path, job_sha256=sha)
    marker.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(KevWakeupError) as error:
        wake_waiting_kev(**wake)
    assert isinstance(error.value.__cause__, ValueError)
    assert options["store"].read_review(error.value.report["path"], error.value.report["sha256"])


def test_nonboolean_manifest_policy_is_rejected_after_hash_verification(session, tmp_path, setup):
    _, _, options, wake = contextual_wait(session, tmp_path, setup)
    store = options["store"]
    pointer_path = next(store.review_root.glob("kev-waiting/*/*.json"))
    pointer = json.loads(pointer_path.read_bytes())
    manifest = json.loads(store.read_review(pointer["manifest_path"], pointer["manifest_sha256"]))
    manifest["preparation_options"]["contextual_cpe"] = "false"
    payload = json.dumps(manifest).encode()
    sha = hashlib.sha256(payload).hexdigest()
    path = f"kev-triggers/{sha}.json"
    store.write_new(path, payload)
    pointer.update(manifest_path=path, manifest_sha256=sha)
    data = json.dumps(pointer).encode()
    store.write_new(
        f"kev-waiting/{manifest['records'][0]['cve_id']}/{hashlib.sha256(data).hexdigest()}.json", data
    )
    with pytest.raises(KevWakeupError) as error:
        wake_waiting_kev(**wake)
    assert str(error.value.__cause__) == "waiting CPE policy flag must be boolean"


def test_concurrent_existing_marker_must_match_cpe_policy(session, tmp_path, setup, monkeypatch):
    cna, kev, options, wake = contextual_wait(session, tmp_path, setup)
    store = options["store"]
    old_path, old_sha = prepare_cves(
        session,
        source=options["source"],
        source_record_ids=(cna.id,),
        raw_store=options["raw_store"],
        store=store,
        kev_record_id=kev.id,
        require_quality=True,
        include_related_evidence=True,
        contextual_cvss=True,
    )
    write = store.write_json

    def rival(relative, payload):
        if relative.startswith("kev-prepared/"):
            write(relative, {**payload, "job_path": old_path, "job_sha256": old_sha})
            raise FileExistsError("synthetic competing marker")
        return write(relative, payload)

    monkeypatch.setattr(store, "write_json", rival)
    with pytest.raises(KevWakeupError) as error:
        wake_waiting_kev(**wake)
    assert str(error.value.__cause__) == "KEV prepared Job CPE policy differs from waiting manifest"


@pytest.mark.asyncio
async def test_nvd_cpe_policy_without_primary_channel_stops_before_collection(
    session, tmp_path, setup, monkeypatch
):
    options = setup[0]

    async def never(*args, **kwargs):
        pytest.fail("invalid CPE channel reached ingestion")

    monkeypatch.setattr("pipeline.cycle.run_cycle", never)
    with pytest.raises(ValueError, match="primary CNA"):
        await run_checked_cycle(
            session,
            source_code="nvd",
            batch="bad-cpe-channel",
            target_sha256="a" * 64,
            source=SourceFact(
                id="nvd", name="NVD", kind="api", category="cve", base_url="https://fixture.invalid/nvd"
            ),
            raw_store=options["raw_store"],
            store=options["store"],
            repo_root=str(tmp_path),
            contextual_cpe=True,
        )


def test_large_cycle_passes_policy_to_every_cohort(tmp_path, monkeypatch):
    import pipeline.cycle as cycle

    engine, session, _, options, _ = _cycle_fixture(tmp_path, monkeypatch)
    original = cycle.prepare_cves
    seen = []

    def child(*args, **kwargs):
        seen.append(kwargs["contextual_cpe"])
        return original(*args, **kwargs)

    monkeypatch.setattr(cycle, "prepare_cves", child)
    try:
        prepare_cycle_delivery(session, **options, contextual_cpe=True)
        assert seen == [True, True]
    finally:
        session.close()
        engine.dispose()


@pytest.mark.parametrize(
    "flags",
    [
        ["--cpe-applicability"],
        ["--cpe-applicability", "--source", "nvd", "--prepare-checked"],
        ["--cpe-applicability", "--source", "cisa_kev", "--prepare-checked"],
        ["--cpe-applicability", "--source", "arxiv_cs_ai", "--prepare-checked"],
        ["--cpe-applicability", "--source", "cve_project", "--prepare-checked", "--live"],
    ],
)
def test_cli_policy_requires_checked_scope_and_original_write_opt_in(monkeypatch, flags):
    monkeypatch.setattr("pipeline.collect.create_engine", lambda *a, **k: pytest.fail("DB opened"))
    with pytest.raises(SystemExit) as error:
        main(flags)
    assert error.value.code == 2
