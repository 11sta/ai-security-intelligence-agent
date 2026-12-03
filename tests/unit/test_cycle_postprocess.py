"""Explicit post-cycle CNA dependency resolution; synthetic and isolated."""

import hashlib
import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from pipeline.cycle import run_cycle
from pipeline.delivery import DeliveryJob
from pipeline.persistence.advisory import AdvisorySourceParser
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.models import Document, Source, SourceCheckpoint
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.text_document import TextDocumentParser
from pipeline.postprocess import prepare_cycle_quality
from pipeline.sources.errors import ConfigCollectorError, TransientCollectorError
from pipeline.sources.http import Capture
from pipeline.sources.legacy.advisory import AdvisoryCollector, AdvisoryFetcher
from pipeline.sources.legacy.cna_api import CNA_CODE, CNA_ENDPOINT, CnaApiCollector, CnaApiFetcher
from pipeline.sources.legacy.factory import SourcePipeline
from pipeline.sources.legacy.text_document import TextDocumentCollector, TextDocumentFetcher
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore
from tests.fixtures.feed_capture import rss
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_pipeline_quality import IDENTITY, cna_payload

CHECKPOINT_CODE = "checkpoint_ai_research"
TARGET = "a" * 64


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_second", [False, True])
async def test_complete_vendor_window_partitions_dependencies_without_truncation(
    session, tmp_path, monkeypatch, fail_second
):
    code = "vllm_vendor"
    source = Source(
        code=code,
        name="Synthetic vendor",
        category="advisory",
        adapter="repository_advisory",
        enabled=True,
        config={
            "endpoint": SOURCES[code].endpoint.url,
            "implementation_status": "ready",
            "verification_status": "sample_validated",
        },
    )
    session.add(source)
    add_cna_source(session)
    session.flush()
    store = EvidenceStore(tmp_path / "review")
    raw_store = RawEvidenceStore(tmp_path / "raw")
    identities = tuple(f"CVE-2026-{value:05}" for value in range(10000, 10011))
    payload = [
        {
            "ghsa_id": f"GHSA-2222-3333-{tail}",
            "state": "published",
            "html_url": f"https://github.com/vllm-project/vllm/security/advisories/GHSA-2222-3333-{tail}",
            "summary": "Synthetic advisory",
            "description": f"Synthetic vendor statement for {identity}",
            "cve_id": identity,
            "published_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }
        for identity, tail in zip(
            identities,
            ("2222", "2223", "2224", "2225", "2226", "2227", "2228", "2229", "2232", "2233", "2234"),
            strict=True,
        )
    ]
    raw = json.dumps(payload).encode()
    captured = Capture(raw, hashlib.sha256(raw).hexdigest(), datetime.now(UTC), "application/json")
    collector = AdvisoryCollector(code, transport=lambda _: captured)
    cycle, relative, digest = await run_cycle(
        session,
        source_code=code,
        batch="vendor-cycle",
        target_sha256=TARGET,
        raw_store=raw_store,
        repo_root=str(tmp_path),
        store=store,
        live=True,
        write_local=True,
        components=SourcePipeline(collector, AdvisoryFetcher(collector), AdvisorySourceParser(code)),
    )
    assert cycle["result"]["status"] == "completed"
    scopes = []

    def dependencies(source, *, cve_ids, **kwargs):
        assert source.code == CNA_CODE
        scopes.append(cve_ids)

        def transport(endpoint):
            identity = endpoint.url.rsplit("/", 1)[-1]
            content = cna_payload()
            content["cveMetadata"]["cveId"] = identity
            body = json.dumps(content).encode()
            return Capture(
                body,
                hashlib.sha256(body).hexdigest(),
                datetime.now(UTC),
                "application/json",
                status=503 if fail_second and len(scopes) == 2 else 200,
            )

        dependency = CnaApiCollector(cve_ids, store=store, transport=transport)
        return SourcePipeline(dependency, CnaApiFetcher(dependency), CVE5SourceParser())

    monkeypatch.setattr("pipeline.postprocess.build_pipeline", dependencies)
    result = await prepare_cycle_quality(
        session,
        store=store,
        raw_store=raw_store,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="vendor-quality",
        cna_source_code=CNA_CODE,
        live=True,
        write_local=True,
    )
    assert scopes == [identities[:10], identities[10:]]
    report = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    assert len(report["dependency"]["chunks"]) == 2
    assert len(tuple(session.scalars(select(Document)))) == 11
    if fail_second:
        assert result["state"] == "AWAITING_EVIDENCE"
        assert not list(store.review_root.glob("deliveries/*.job.json"))
        assert report["missing_cves"] == list(identities)
    else:
        assert result["state"] == "QUALITY_JOB_READY"
        job = DeliveryJob.model_validate_json(store.read_review(report["job"], report["job_sha256"]))
        assert len(job.batch.documents) == 11 and len(job.batch.cves) == 11
        assert job.batch.source.id == code and job.batch.source.category == "advisory"
        assert all(row.evidence.source_id == code for row in job.batch.documents)
        assert all(row.assertions[0].evidence.source_id == CNA_CODE for row in job.batch.cves)


def add_checkpoint_source(session):
    config = {
        "endpoint": SOURCES[CHECKPOINT_CODE].endpoint.url,
        "implementation_status": "ready",
        "verification_status": "sample_validated",
    }
    source = Source(
        code=CHECKPOINT_CODE,
        name="Synthetic Check Point",
        category="blog",
        adapter="registered_document",
        enabled=True,
        config=config,
    )
    session.add(source)
    return source


def add_cna_source(session, *, enabled=True, verification="sample_validated"):
    source = Source(
        code=CNA_CODE,
        name="Synthetic CNA",
        category="cve",
        adapter="cve_api_v5",
        enabled=enabled,
        config={
            "endpoint": CNA_ENDPOINT,
            "implementation_status": "ready",
            "verification_status": verification,
        },
    )
    session.add(source)
    return source


def checkpoint_components(*, include_cve=True):
    content = rss(CHECKPOINT_CODE)
    if not include_cve:
        content = content.replace(b"mentions CVE-2026-12345", b"contains no identifier")
    response = Capture(
        content,
        hashlib.sha256(content).hexdigest(),
        datetime.now(UTC),
        "application/rss+xml",
        link='<https://research.checkpoint.com/category/ai-research/>; rel="canonical"',
    )
    collector = TextDocumentCollector(CHECKPOINT_CODE, transport=lambda _: response)
    return SourcePipeline(collector, TextDocumentFetcher(collector), TextDocumentParser(CHECKPOINT_CODE))


def cna_components(store, *, status=200, valid=True):
    payload = json.dumps(cna_payload()).encode()
    if not valid:
        payload = b'{"dataVersion":"99"}'
    response = Capture(
        payload,
        hashlib.sha256(payload).hexdigest(),
        datetime.now(UTC),
        "application/json",
        status=status,
    )
    collector = CnaApiCollector((IDENTITY,), store=store, transport=lambda _: response)
    return SourcePipeline(collector, CnaApiFetcher(collector), CVE5SourceParser())


def test_cna_scope_is_explicit_sorted_unique_and_bounded():
    from pipeline.sources.legacy.cna_api import checked_identities

    assert checked_identities(("CVE-2026-12345",)) == ("CVE-2026-12345",)
    for identities in ((), ("CVE-2026-12345", "CVE-2026-12345"), ("../CVE-2026-12345",)):
        with pytest.raises(ConfigCollectorError):
            checked_identities(identities)
    with pytest.raises(ConfigCollectorError):
        checked_identities(tuple(f"CVE-2026-{value:05}" for value in range(11)))


@pytest.mark.asyncio
async def test_cna_bad_identity_is_retained_but_never_yields_a_cursor(tmp_path):
    payload = json.dumps(cna_payload()).encode()
    response = Capture(payload, hashlib.sha256(payload).hexdigest(), datetime.now(UTC), "application/json")
    collector = CnaApiCollector(
        ("CVE-2026-12346",), store=EvidenceStore(tmp_path), transport=lambda _: response
    )
    with pytest.raises(TransientCollectorError):
        await collector.collect(None)
    assert not collector.responses
    receipts = list((EvidenceStore(tmp_path).review_root / "cna-captures").rglob("*.receipt.json"))
    assert len(receipts) == 1
    saved = json.loads(receipts[0].read_text())
    assert saved["raw_sha256"] == hashlib.sha256(payload).hexdigest()
    assert saved["complete"] is True


async def run_article(session, tmp_path, *, include_cve=True):
    source = add_checkpoint_source(session)
    if include_cve:
        add_cna_source(session)
    session.flush()
    store = EvidenceStore(tmp_path / "review")
    raw_store = RawEvidenceStore(tmp_path / "raw")
    receipt, relative, digest = await run_cycle(
        session,
        source_code=source.code,
        batch="checkpoint-cycle",
        target_sha256=TARGET,
        raw_store=raw_store,
        repo_root=str(tmp_path),
        store=store,
        live=True,
        write_local=True,
        components=checkpoint_components(include_cve=include_cve),
    )
    assert receipt["result"]["status"] == "completed"
    return store, raw_store, relative, digest


@pytest.mark.asyncio
async def test_cycle_discovers_cve_fetches_official_cna_and_prepares_checked_job(session, tmp_path):
    store, raw, relative, digest = await run_article(session, tmp_path)
    result = await prepare_cycle_quality(
        session,
        store=store,
        raw_store=raw,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="checkpoint-quality",
        cna_source_code=CNA_CODE,
        live=True,
        write_local=True,
        cna_components=cna_components(store),
    )

    assert result["state"] == "QUALITY_JOB_READY"
    receipt = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    assert receipt["state"] == "QUALITY_JOB_READY"
    job = DeliveryJob.model_validate_json(store.read_review(receipt["job"], receipt["job_sha256"]))
    assert job.quality_gate is not None and job.human_quality is None
    assert len(job.batch.documents) == 1
    assert job.batch.documents[0].cve_ids == (IDENTITY,)
    assert [row.cve_id for row in job.batch.cves] == [IDENTITY]
    assert job.batch.cves[0].assertions[0].evidence.source_id == CNA_CODE
    assert len(job.document_versions) == 1 and len(job.cve_versions) == 1
    from pipeline.ssvc_retention import SSVC_RETENTION_POLICY, audit_ssvc_retention

    assert job.a_retention_policy == SSVC_RETENTION_POLICY
    assert "a_ssvc_retention" in job.cve_versions[0]
    assert audit_ssvc_retention(store, job) is not None
    article = session.scalar(select(Document))
    assert article is not None
    assert article.document_metadata["cve_ids"] == [IDENTITY]
    cna = session.scalar(select(Source).where(Source.code == CNA_CODE))
    checkpoint = session.scalar(select(SourceCheckpoint).where(SourceCheckpoint.source_id == cna.id))
    assert checkpoint is not None and checkpoint.committed_cursor is not None


@pytest.mark.asyncio
async def test_unadmitted_cna_keeps_article_facts_and_does_not_create_job(session, tmp_path):
    store, raw, relative, digest = await run_article(session, tmp_path)
    cna = session.scalar(select(Source).where(Source.code == CNA_CODE))
    cna.enabled = False
    session.commit()

    result = await prepare_cycle_quality(
        session,
        store=store,
        raw_store=raw,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="checkpoint-awaiting-cna",
        cna_source_code=CNA_CODE,
        live=True,
        write_local=True,
    )

    assert result["state"] == "AWAITING_EVIDENCE"
    report = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    assert report["missing_cves"] == [IDENTITY]
    assert report["reason"] == "CNA_SOURCE_NOT_ADMITTED"
    article = session.scalar(select(Document))
    assert article is not None and article.document_metadata["cve_ids"] == [IDENTITY]
    assert not list(store.review_root.glob("deliveries/*.job.json"))
    assert session.scalar(select(SourceCheckpoint).where(SourceCheckpoint.source_id == cna.id)) is None


@pytest.mark.asyncio
async def test_official_cna_failure_preserves_article_and_does_not_prepare_job(session, tmp_path):
    store, raw, relative, digest = await run_article(session, tmp_path)
    result = await prepare_cycle_quality(
        session,
        store=store,
        raw_store=raw,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="checkpoint-cna-unavailable",
        cna_source_code=CNA_CODE,
        live=True,
        write_local=True,
        cna_components=cna_components(store, status=503),
    )

    assert result["state"] == "AWAITING_EVIDENCE"
    report = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    assert report["reason"] == "CNA_CYCLE_NOT_COMPLETED"
    assert report["missing_cves"] == [IDENTITY]
    article = session.scalar(select(Document))
    assert article is not None and article.document_metadata["cve_ids"] == [IDENTITY]
    assert not list(store.review_root.glob("deliveries/*.job.json"))
    checkpoint = session.scalar(
        select(SourceCheckpoint).where(
            SourceCheckpoint.source_id == session.scalar(select(Source).where(Source.code == CNA_CODE)).id
        )
    )
    assert checkpoint is not None and checkpoint.committed_cursor is None


@pytest.mark.asyncio
async def test_cycle_without_cve_mentions_prepares_document_job_without_cna_call(session, tmp_path):
    store, raw, relative, digest = await run_article(session, tmp_path, include_cve=False)
    result = await prepare_cycle_quality(
        session,
        store=store,
        raw_store=raw,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="checkpoint-no-cve",
        cna_source_code=CNA_CODE,
        live=True,
        write_local=True,
    )
    assert result["state"] == "QUALITY_JOB_READY"
    receipt = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    job = DeliveryJob.model_validate_json(store.read_review(receipt["job"], receipt["job_sha256"]))
    assert len(job.batch.documents) == 1 and not job.batch.cves
    assert not list(store.review_root.glob("postprocess/checkpoint-no-cve-cna*"))


@pytest.mark.asyncio
async def test_invalid_or_incomplete_cna_capture_never_advances_cursor(session, tmp_path):
    store, raw, relative, digest = await run_article(session, tmp_path)
    result = await prepare_cycle_quality(
        session,
        store=store,
        raw_store=raw,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="checkpoint-cna-invalid",
        cna_source_code=CNA_CODE,
        live=True,
        write_local=True,
        cna_components=cna_components(store, valid=False),
    )
    assert result["state"] == "AWAITING_EVIDENCE"
    checkpoint = session.scalar(select(SourceCheckpoint).join(Source).where(Source.code == CNA_CODE))
    assert checkpoint is not None and checkpoint.committed_cursor is None
    assert not list(store.review_root.glob("deliveries/*.job.json"))


@pytest.mark.asyncio
@pytest.mark.parametrize("check_at", [False, True])
async def test_explicit_kev_selection_reaches_checked_job_and_receipt(session, tmp_path, check_at):
    from tests.unit.test_kev_field_retention import persist

    store, raw, relative, digest = await run_article(session, tmp_path)
    kev, _ = persist(session, tmp_path, raw_store=raw)
    session.commit()
    result = await prepare_cycle_quality(
        session,
        store=store,
        raw_store=raw,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="explicit-kev",
        cna_source_code=CNA_CODE,
        live=True,
        write_local=True,
        cna_components=cna_components(store),
        kev_record_id=kev.id,
        check_kev_at=check_at,
    )
    assert result["state"] == "QUALITY_JOB_READY"
    report = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    assert report["kev_selection"]["record_id"] == str(kev.id)
    assert report["kev_selection"]["raw_sha256"] == kev.content_hash
    job = DeliveryJob.model_validate_json(store.read_review(report["job"], report["job_sha256"]))
    assert job.quality_gate is not None
    assert next(v for v in job.cve_versions if v["authority"] == "KEV")["source_record_id"] == str(kev.id)
    assert (job.batch.kev_check is not None) is check_at


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["unprocessed", "fixture", "missing_claim", "check_without_record"])
async def test_invalid_kev_selection_refuses_before_cna_collection(session, tmp_path, monkeypatch, change):
    from pipeline.persistence.models import FieldAssertion, SourceRecord
    from tests.unit.test_kev_field_retention import persist

    store, raw, relative, digest = await run_article(session, tmp_path)
    kev, _ = persist(session, tmp_path, raw_store=raw)
    if change == "unprocessed":
        kev.processed = False
    elif change == "fixture":
        session.get(Source, kev.source_id).config = {"test_data": True}
    elif change == "missing_claim":
        session.delete(
            session.scalar(select(FieldAssertion).where(FieldAssertion.source_record_id == kev.id))
        )
    session.commit()
    monkeypatch.setattr(
        "pipeline.postprocess.run_cycle", lambda *_a, **_k: pytest.fail("unexpected collection")
    )
    with pytest.raises((ValueError, PermissionError)):
        await prepare_cycle_quality(
            session,
            store=store,
            raw_store=raw,
            repo_root=str(tmp_path),
            relative=relative,
            receipt_sha256=digest,
            target_sha256=TARGET,
            request="invalid-kev",
            cna_source_code=CNA_CODE,
            live=True,
            write_local=True,
            kev_record_id=None if change == "check_without_record" else kev.id,
            check_kev_at=True,
        )
    assert not list(store.review_root.glob("deliveries/*.job.json"))
    assert (
        session.scalar(
            select(SourceRecord).where(
                SourceRecord.source_id == session.scalar(select(Source.id).where(Source.code == CNA_CODE))
            )
        )
        is None
    )


@pytest.mark.asyncio
async def test_selected_kev_without_cve_scope_is_explicitly_awaiting_evidence(session, tmp_path):
    from tests.unit.test_kev_field_retention import persist

    store, raw, relative, digest = await run_article(session, tmp_path, include_cve=False)
    kev, _ = persist(session, tmp_path, raw_store=raw)
    session.commit()
    result = await prepare_cycle_quality(
        session,
        store=store,
        raw_store=raw,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="kev-no-scope",
        cna_source_code=CNA_CODE,
        live=True,
        write_local=True,
        kev_record_id=kev.id,
    )
    assert result["state"] == "AWAITING_EVIDENCE"
    report = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    assert report["reason"] == "KEV_REQUIRES_STRUCTURED_CVE_SCOPE"
    assert not list(store.review_root.glob("deliveries/*.job.json"))


@pytest.mark.asyncio
async def test_kev_evidence_drift_during_cna_collection_refuses_job(session, tmp_path, monkeypatch):
    from pipeline.postprocess import run_cycle as original
    from tests.unit.test_kev_field_retention import persist

    store, raw, relative, digest = await run_article(session, tmp_path)
    kev, _ = persist(session, tmp_path, raw_store=raw)
    session.commit()

    async def changed(*args, **kwargs):
        result = await original(*args, **kwargs)
        kev.canonical_url = "https://fixture.invalid/changed"
        session.commit()
        return result

    monkeypatch.setattr("pipeline.postprocess.run_cycle", changed)
    with pytest.raises(PermissionError, match="changed during postprocessing"):
        await prepare_cycle_quality(
            session,
            store=store,
            raw_store=raw,
            repo_root=str(tmp_path),
            relative=relative,
            receipt_sha256=digest,
            target_sha256=TARGET,
            request="kev-drift",
            cna_source_code=CNA_CODE,
            live=True,
            write_local=True,
            cna_components=cna_components(store),
            kev_record_id=kev.id,
        )
    assert not list(store.review_root.glob("deliveries/*.job.json"))


def test_collect_cli_preflights_and_forwards_explicit_kev(session, tmp_path, monkeypatch, capsys):
    from pipeline.collect import main
    from tests.unit.test_kev_field_retention import persist

    raw = RawEvidenceStore(tmp_path / "data/raw")
    kev, _ = persist(session, tmp_path, raw_store=raw)
    session.commit()
    selected = kev.id
    engine = session.get_bind()
    session.rollback()  # CLI owns/disposes its connection; release fixture read transaction.
    calls = []

    async def collected(*args, **kwargs):
        calls.append("collect")
        return ({"result": {"status": "completed", "run_id": "synthetic"}}, "cycles/fake.json", "a" * 64)

    async def prepared(*args, **kwargs):
        calls.append(kwargs)
        assert kwargs["kev_record_id"] == selected and kwargs["check_kev_at"] is True
        return {"state": "NO_NEW_DATA"}

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "A_PIPELINE_DATABASE_URL", "postgresql+psycopg://synthetic:synthetic@127.0.0.1:1/synthetic"
    )
    monkeypatch.setattr("pipeline.collect.create_engine", lambda *_a, **_k: engine)
    monkeypatch.setattr("pipeline.collect.validate_target", lambda *_a, **_k: None)
    monkeypatch.setattr("pipeline.collect.validate_session", lambda *_a, **_k: None)
    monkeypatch.setattr("pipeline.collect.run_cycle", collected)
    monkeypatch.setattr("pipeline.postprocess.prepare_cycle_quality", prepared)
    assert (
        main(
            [
                "--source",
                CHECKPOINT_CODE,
                "--database",
                "synthetic",
                "--role",
                "synthetic",
                "--raw-root",
                "data/raw",
                "--repo-root",
                "data/repos",
                "--live",
                "--write-local",
                "--batch",
                "synthetic-kev-cli",
                "--quality-cna-source",
                CNA_CODE,
                "--quality-kev-record-id",
                str(selected),
                "--quality-kev-check-at",
            ]
        )
        == 0
    )
    assert calls[0] == "collect" and len(calls) == 2
    assert json.loads(capsys.readouterr().out)["quality"]["state"] == "NO_NEW_DATA"
