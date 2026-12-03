"""Synthetic NVIDIA -> original A -> CNA/Resolver -> checked Job; no network."""

import hashlib
import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select

from pipeline.cycle import run_cycle
from pipeline.delivery import DeliveryJob
from pipeline.persistence.models import Document, OutboxEvent, Source, SourceCheckpoint
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.postprocess import prepare_cycle_quality
from pipeline.sources.errors import ConfigCollectorError, TransientCollectorError
from pipeline.sources.http import Capture
from pipeline.sources.legacy.factory import build_pipeline
from pipeline.sources.legacy.nvidia_md import NVIDIA_REPO, NvidiaMdCollector, NvidiaMdFetcher
from pipeline.storage import EvidenceStore
from tests.unit.test_cycle_postprocess import TARGET, add_cna_source, cna_components
from tests.unit.test_nvidia_md import _aff, _bulletin, _cve
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_pipeline_quality import cna_payload


class Workspace:
    commit = "1" * 40
    paths = ["2026/5875/5875.md", "2026/5875/5875.md.sha256"]

    async def ensure_cloned(self):
        pass

    async def fetch(self, **kwargs):
        pass

    async def is_reachable(self, value):
        return True

    async def upstream_head_sha(self):
        return self.commit

    async def list_tree(self, commit):
        assert commit == self.commit
        return self.paths


def body():
    return _bulletin(
        cve_rows=[_cve("CVE-2026-12345", "7.5", "HIGH", 862)],
        affected_rows=[_aff("CVE-2026-12345", "Triton", "0.0-26.03", "26.04")],
    )


def components(session, tmp_path, store):
    source = Source(
        code="nvidia_psirt",
        name="NVIDIA synthetic acceptance",
        category="advisory",
        adapter="nvidia_md",
        enabled=True,
        config={
            "endpoint": NVIDIA_REPO,
            "bulletins": ["2026/5875"],
            "implementation_status": "ready",
            "verification_status": "sample_validated",
        },
    )
    session.add(source)
    session.flush()
    result = build_pipeline(source, repo_root=str(tmp_path / "repos"), evidence_store=store)
    result.collector.workspace = Workspace()
    content = body()

    def transport(endpoint):
        assert endpoint.url.startswith("https://raw.githubusercontent.com/NVIDIA/product-security/")
        payload = (
            hashlib.sha256(content).hexdigest().encode() if endpoint.url.endswith(".sha256") else content
        )
        return Capture(payload, hashlib.sha256(payload).hexdigest(), datetime.now(UTC), "text/plain")

    result.collector.transport = transport
    return source, result


@pytest.mark.parametrize(
    "repository",
    [
        NVIDIA_REPO + ".evil",
        "http://github.com/NVIDIA/product-security.git",
        "https://evil.invalid/NVIDIA/product-security.git",
    ],
)
def test_exact_publisher_required(repository, tmp_path):
    with pytest.raises(ConfigCollectorError):
        NvidiaMdCollector(repository, str(tmp_path), bulletins=("2026/5875",))


@pytest.mark.parametrize(
    "scope", [(), ("../5875",), ("2026/5875", "2026/5875"), tuple(f"2026/{v:04}" for v in range(11))]
)
def test_scope_is_explicit_and_never_truncated(scope, tmp_path):
    with pytest.raises(ConfigCollectorError):
        NvidiaMdCollector(NVIDIA_REPO, str(tmp_path), bulletins=scope)


@pytest.mark.asyncio
@pytest.mark.parametrize("cna_fix", [False, True])
async def test_nvidia_cycle_to_structured_checked_job_and_repeat(session, tmp_path, monkeypatch, cna_fix):
    store = EvidenceStore(tmp_path / "review")
    raw = RawEvidenceStore(tmp_path / "raw")
    source, pipeline = components(session, tmp_path, store)
    add_cna_source(session)
    session.flush()
    receipt, relative, digest = await run_cycle(
        session,
        source_code=source.code,
        batch="nvidia-first",
        target_sha256=TARGET,
        raw_store=raw,
        repo_root=str(tmp_path),
        store=store,
        live=True,
        write_local=True,
        components=pipeline,
    )
    assert receipt["result"]["status"] == "completed"
    payload = cna_payload()
    if not cna_fix:
        # The generic CNA fixture declares another package's fix. Exercise the
        # missing-repair case separately, retaining conflict refusal below.
        payload["containers"]["cna"]["descriptions"][0]["value"] = "Synthetic CNA description."
    monkeypatch.setattr("tests.unit.test_cycle_postprocess.cna_payload", lambda: payload)
    pending = prepare_cycle_quality(
        session,
        store=store,
        raw_store=raw,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="nvidia-quality",
        cna_source_code="cve_project",
        live=True,
        write_local=True,
        cna_components=cna_components(store),
    )
    if cna_fix:
        with pytest.raises(PermissionError, match="quality requires review"):
            await pending
        reports = list(store.review_root.glob("quality/*/*.json"))
        assert reports and any(
            "PUBLISHER_CONFLICT_RETAINED_NOT_UNIFIED" in path.read_text() for path in reports
        )
        assert not list(store.review_root.glob("deliveries/*.job.json"))
        return
    result = await pending
    assert result["state"] == "QUALITY_JOB_READY"
    report = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    job = DeliveryJob.model_validate_json(store.read_review(report["job"], report["job_sha256"]))
    assert job.quality_gate is not None and job.batch.source.id == "nvidia_psirt"
    assert job.batch.documents[0].external_id == "nvidia-2026-5875"
    assert job.batch.documents[0].published_at is None
    assert job.batch.documents[0].metadata["published_date"] == "2026-09-08"
    assert job.batch.cves[0].cve_id == "CVE-2026-12345"
    assert job.batch.cves[0].assertions[0].evidence.source_id == "cve_project"
    repair = job.batch.cves[0].assertions[1]
    assert repair.fact.authority == "NVIDIA"
    assert repair.evidence.source_id == "nvidia_psirt"
    assert job.batch.cves[0].c_projection["fixed_versions"] == ["Triton [Linux; affected: 0.0-26.03]: 26.04"]
    assert job.batch.cves[0].c_projection["patch_available"] is True
    assert job.batch.documents[0].evidence.source_id == "nvidia_psirt"
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 2
    replay, _, _ = await run_cycle(
        session,
        source_code=source.code,
        batch="nvidia-repeat",
        target_sha256=TARGET,
        raw_store=raw,
        repo_root=str(tmp_path),
        store=store,
        live=True,
        write_local=True,
        components=pipeline,
    )
    assert replay["result"]["successful_noop"]
    assert len(tuple(session.scalars(select(Document)))) == 1


@pytest.mark.asyncio
async def test_checksum_failure_keeps_previous_cursor_and_evidence(session, tmp_path):
    store = EvidenceStore(tmp_path / "review")
    source, pipeline = components(session, tmp_path, store)
    collector = pipeline.collector
    first = await collector.collect(None)
    collector.workspace.commit = "2" * 40
    original = collector.transport

    def broken(endpoint):
        response = original(endpoint)
        if endpoint.url.endswith(".sha256"):
            payload = b"0" * 64
            return Capture(payload, hashlib.sha256(payload).hexdigest(), datetime.now(UTC), "text/plain")
        return response

    collector.transport = broken
    with pytest.raises(TransientCollectorError):
        await collector.collect(first.candidate_checkpoint.value)
    assert len(list((store.review_root / "nvidia-captures").glob("*.receipt.json"))) == 4
    changed = json.loads(first.candidate_checkpoint.value)
    changed["scope_sha256"] = "0" * 64
    with pytest.raises(ConfigCollectorError):
        await collector.collect(json.dumps(changed))
    assert session.scalar(select(SourceCheckpoint)) is None


@pytest.mark.asyncio
async def test_fetcher_rejects_changed_locator(session, tmp_path):
    store = EvidenceStore(tmp_path / "review")
    _, pipeline = components(session, tmp_path, store)
    batch = await pipeline.collector.collect(None)
    item = batch.items[0].model_copy(update={"source_locator": "https://evil.invalid/raw"})
    with pytest.raises(TransientCollectorError):
        await NvidiaMdFetcher(pipeline.collector).fetch(item)
