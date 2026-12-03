"""Checked delivery guards, with no C imports or business database."""

import asyncio
import hashlib
import json

import pytest

import pipeline.delivery as delivery
from pipeline.delivery import DeliveryJob, deliver_checked_job, deliver_job, save_checked_job, save_job
from pipeline.ingest import WritePermit, batch_digest
from pipeline.storage import EvidenceStore
from tests.unit.test_pipeline_quality import cna_batch


def permit(job, *, approved=True):
    return WritePermit(
        approved=approved, approved_batch_sha256=batch_digest(job.batch), database_fingerprint="a" * 64
    )


def load_job(store, relative, digest):
    return DeliveryJob.model_validate_json(store.read_review(relative, digest))


def install_writer(monkeypatch):
    calls = []

    async def writer(batch, *, permit):
        calls.append((batch, permit))
        return {"cve_inserted": 1}

    monkeypatch.setattr(delivery, "c_write_batch", writer)
    return calls


def test_unbound_legacy_bytes_and_hash_are_exactly_preserved(tmp_path):
    store = EvidenceStore(tmp_path)
    job = DeliveryJob(batch=cna_batch(store), document_versions=())
    legacy = json.dumps(
        {"batch": job.batch.model_dump(mode="json"), "document_versions": [], "human_quality": None},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode()
    relative, digest = save_job(store, job)
    assert store.read_review(relative, digest) == legacy
    assert digest == hashlib.sha256(legacy).hexdigest()
    assert "quality_gate" not in job.model_dump(mode="json")


def test_checked_job_binds_full_payload_and_retains_immutable_report(tmp_path):
    store = EvidenceStore(tmp_path)
    job = DeliveryJob(batch=cna_batch(store), document_versions=(), cve_versions=({"version": 1},))
    _, legacy_sha = save_job(store, job)
    relative, digest = save_checked_job(store, job)
    checked = load_job(store, relative, digest)
    assert checked.quality_gate.payload_sha256 == legacy_sha
    assert batch_digest(checked.batch) == batch_digest(job.batch)
    assert digest != legacy_sha
    assert checked.human_quality is None
    assert save_checked_job(store, job) == (relative, digest)
    with pytest.raises(ValueError, match="unbound"):
        save_checked_job(store, checked)


@pytest.mark.parametrize("field", ["score", "percentile"])
def test_unchecked_boolean_is_refused_before_serialization(tmp_path, field):
    from datetime import date

    from pipeline.enrich.epss import EpssFact

    store = EvidenceStore(tmp_path)
    batch = cna_batch(store)
    record = batch.cves[0]
    fact = EpssFact(
        cve_id=record.cve_id,
        score=0.5,
        percentile=0.5,
        score_date=date(2026, 1, 1),
        model_version="synthetic",
    )
    copied = record.model_copy(
        update={"epss": fact.model_copy(update={field: True}), "epss_evidence": record.assertions[0].evidence}
    )
    job = DeliveryJob(batch=batch.model_copy(update={"cves": (copied,)}), document_versions=())
    with pytest.raises(TypeError, match="boolean"):
        save_checked_job(store, job)
    assert not list(store.review_root.glob("deliveries/*.job.json"))


@pytest.mark.parametrize("state", ["REVIEW", "REJECT"])
def test_unfit_batch_retains_report_but_no_deliverable_job(tmp_path, state):
    store = EvidenceStore(tmp_path)
    batch = cna_batch(store)
    row = batch.cves[0].assertions[0]
    if state == "REVIEW":
        row = row.model_copy(
            update={"evidence": row.evidence.model_copy(update={"parser_version": "unsupported"})}
        )
        from pipeline.enrich.resolver import resolve_cve

        batch = batch.model_copy(update={"cves": (resolve_cve((row,)),)})
    else:
        digest = row.evidence.raw_sha256
        (store.raw_root / digest[:2] / (digest + ".bin")).write_bytes(b"synthetic corrupt raw")
    with pytest.raises(PermissionError, match="no deliverable"):
        save_checked_job(store, DeliveryJob(batch=batch, document_versions=()))
    assert not list(store.review_root.glob("deliveries/*.job.json"))
    reports = list(store.review_root.glob("quality/*/*.json"))
    assert len(reports) == 1
    assert json.loads(reports[0].read_bytes())["state"] == state


@pytest.mark.asyncio
@pytest.mark.parametrize("entry", [deliver_checked_job, deliver_job])
async def test_checked_delivery_keeps_permit_and_adds_only_new_receipt_fields(tmp_path, monkeypatch, entry):
    store = EvidenceStore(tmp_path)
    original = DeliveryJob(batch=cna_batch(store), document_versions=())
    relative, digest = save_checked_job(store, original)
    calls = install_writer(monkeypatch)
    result = await entry(
        store, relative=relative, job_sha256=digest, permit=permit(original), attempt="checked"
    )
    assert len(calls) == 1 and calls[0][1].approved
    assert result["quality_gate"] == load_job(store, relative, digest).quality_gate.model_dump(mode="json")
    assert result["human_quality"] is None
    assert not list(store.review_root.glob("deliveries/*.lease.json"))


@pytest.mark.asyncio
async def test_quality_does_not_grant_write_permission(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    job = DeliveryJob(batch=cna_batch(store), document_versions=())
    relative, digest = save_checked_job(store, job)
    calls = install_writer(monkeypatch)
    with pytest.raises(PermissionError, match="permit"):
        await deliver_checked_job(
            store, relative=relative, job_sha256=digest, permit=permit(job, approved=False), attempt="denied"
        )
    assert not calls and not list(store.review_root.glob("deliveries/*.started.json"))


@pytest.mark.asyncio
async def test_new_entry_refuses_stripped_binding_legacy_entry_stays_compatible(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    job = DeliveryJob(batch=cna_batch(store), document_versions=())
    relative, digest = save_job(store, job)
    calls = install_writer(monkeypatch)
    with pytest.raises(PermissionError, match="legacy downgrade"):
        await deliver_checked_job(
            store, relative=relative, job_sha256=digest, permit=permit(job), attempt="strip"
        )
    assert not calls
    result = await deliver_job(
        store, relative=relative, job_sha256=digest, permit=permit(job), attempt="legacy"
    )
    assert len(calls) == 1 and "quality_gate" not in result


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["raw", "report", "forged_report", "manifest", "batch", "policy"])
async def test_tampering_is_refused_before_any_writer_call(tmp_path, monkeypatch, fault):
    store = EvidenceStore(tmp_path)
    job = DeliveryJob(batch=cna_batch(store), document_versions=())
    relative, digest = save_checked_job(store, job)
    checked = load_job(store, relative, digest)
    if fault == "raw":
        sha = job.batch.cves[0].assertions[0].evidence.raw_sha256
        (store.raw_root / sha[:2] / (sha + ".bin")).write_bytes(b"synthetic corruption")
    elif fault == "report":
        sha = checked.quality_gate.report_sha256
        (store.review_root / "quality" / sha[:2] / (sha + ".json")).write_bytes(b"{}")
    else:
        if fault == "forged_report":
            from pipeline.quality import retain_report

            sha = checked.quality_gate.report_sha256
            original = json.loads(store.read_review(f"quality/{sha[:2]}/{sha}.json", sha))
            original["objects"] = []
            _, forged_sha = retain_report(store, original)
            checked = checked.model_copy(
                update={"quality_gate": checked.quality_gate.model_copy(update={"report_sha256": forged_sha})}
            )
        elif fault == "manifest":
            checked = checked.model_copy(update={"document_versions": ({"unapproved_version": 2},)})
        elif fault == "policy":
            checked = checked.model_copy(
                update={"quality_gate": checked.quality_gate.model_copy(update={"policy": "unknown"})}
            )
        else:
            checked = checked.model_copy(
                update={
                    "batch": checked.batch.model_copy(
                        update={
                            "source": checked.batch.source.model_copy(
                                update={"name": "unapproved source name"}
                            )
                        }
                    )
                }
            )
        encoded = checked.model_dump_json(exclude={"cve_versions"}).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        relative = f"deliveries/{digest}.job.json"
        store.write_new(relative, encoded)
    calls = install_writer(monkeypatch)
    with pytest.raises((ValueError, PermissionError)):
        await deliver_checked_job(
            store, relative=relative, job_sha256=digest, permit=permit(checked), attempt="tampered"
        )
    assert not calls and not list(store.review_root.glob("deliveries/*.started.json"))


@pytest.mark.asyncio
async def test_raw_is_rechecked_after_attempt_journal_before_writer(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    job = DeliveryJob(batch=cna_batch(store), document_versions=())
    relative, digest = save_checked_job(store, job)
    sha = job.batch.cves[0].assertions[0].evidence.raw_sha256
    original_write = store.write_json

    def write(path, payload):
        result = original_write(path, payload)
        if path.endswith(".started.json"):
            (store.raw_root / sha[:2] / (sha + ".bin")).write_bytes(b"synthetic late corruption")
        return result

    monkeypatch.setattr(store, "write_json", write)
    calls = install_writer(monkeypatch)
    with pytest.raises(PermissionError, match="quality"):
        await deliver_checked_job(
            store, relative=relative, job_sha256=digest, permit=permit(job), attempt="late"
        )
    assert not calls and not list(store.review_root.glob("deliveries/*.lease.json"))
    assert list(store.review_root.glob("deliveries/*.started.json"))
    assert not list(store.review_root.glob("deliveries/*.completed.json"))


@pytest.mark.asyncio
async def test_checked_job_retains_exclusive_lease_and_explicit_recovery(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    job = DeliveryJob(batch=cna_batch(store), document_versions=())
    relative, digest = save_checked_job(store, job)
    entered, release = asyncio.Event(), asyncio.Event()

    async def writer(batch, *, permit):
        entered.set()
        await release.wait()
        return {"cve_inserted": 1}

    monkeypatch.setattr(delivery, "c_write_batch", writer)
    task = asyncio.create_task(
        deliver_checked_job(store, relative=relative, job_sha256=digest, permit=permit(job), attempt="first")
    )
    try:
        await asyncio.wait_for(entered.wait(), timeout=5)
        with pytest.raises(FileExistsError):
            await deliver_checked_job(
                store, relative=relative, job_sha256=digest, permit=permit(job), attempt="second"
            )
    finally:
        release.set()
        await asyncio.wait_for(task, timeout=5)
    with pytest.raises(PermissionError, match="prior attempt"):
        await deliver_checked_job(
            store, relative=relative, job_sha256=digest, permit=permit(job), attempt="again"
        )
    await deliver_checked_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=permit(job),
        attempt="replay",
        recover_uncertain=True,
    )
