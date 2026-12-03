"""Cycle receipts observe the real runner; all inputs are isolated synthetic data."""

import json

import pytest
from sqlalchemy import func, select

from pipeline.cycle import prepare_cycle_delivery, run_cycle
from pipeline.ingest import SourceFact
from pipeline.persistence.models import IngestRun, Source, SourceCheckpoint, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.sources.collection import BaseCollector, CollectionBatch, CollectorCheckpoint
from pipeline.sources.errors import DataCollectorError
from pipeline.sources.legacy.factory import SourcePipeline
from pipeline.storage import EvidenceStore
from tests.integration.test_kev_catalog import _catalog, _entry
from tests.integration.test_pipeline_execution import components


@pytest.fixture
def cycle_source(session):
    source = Source(
        code="cisa_kev",
        name="Synthetic cycle",
        category="test_fixture",
        adapter="cisa_kev_json",
        enabled=True,
        config={
            "test_data": True,
            "implementation_status": "ready",
            "verification_status": "sample_validated",
        },
    )
    session.add(source)
    session.commit()
    return source


async def cycle(session, tmp_path, selected, batch="one", raw=None):
    return await run_cycle(
        session,
        source_code="cisa_kev",
        batch=batch,
        target_sha256="a" * 64,
        raw_store=raw or RawEvidenceStore(tmp_path / "raw"),
        repo_root=str(tmp_path),
        store=EvidenceStore(tmp_path),
        live=True,
        write_local=True,
        components=selected,
        include_test_data=True,
    )


async def test_receipt_binds_raw_committed_cursor_and_duplicates(session, tmp_path, cycle_source):
    selected = components(_catalog([_entry("CVE-2024-1708")]))
    receipt, path, digest = await cycle(session, tmp_path, selected)
    store = EvidenceStore(tmp_path)
    assert json.loads(store.read_review(path, digest)) == receipt
    assert receipt["outcome"] == "A_TRANSACTION_COMMITTED"
    assert receipt["references_complete"] and receipt["human_quality"] is None
    assert receipt["observed_cursor"] == receipt["committed_cursor"]
    record = session.scalar(select(SourceRecord))
    assert receipt["records"] == [
        {
            "id": str(record.id),
            "sha256": record.content_hash,
            "status": "processed",
            "processed": True,
        }
    ]
    second, _, _ = await cycle(session, tmp_path, selected, "two")
    assert second["result"]["status"] == "completed"
    assert second["result"]["records_new"] == 0
    assert not list((store.review_root / "leases").glob("*"))
    before = session.scalar(select(func.count()).select_from(IngestRun))
    with pytest.raises(FileExistsError):
        await cycle(session, tmp_path, selected)
    assert session.scalar(select(func.count()).select_from(IngestRun)) == before
    assert not list((store.review_root / "leases").glob("*"))


async def test_empty_success_records_actual_advanced_cursor(session, tmp_path, cycle_source):
    class Empty(BaseCollector):
        source_code = "cisa_kev"
        cursor_type = "modified_window"

        async def collect(self, committed_cursor, *, etag=None):
            return CollectionBatch(
                candidate_checkpoint=CollectorCheckpoint(
                    cursor_type=self.cursor_type, value="2026-10-11T00:00:00Z"
                )
            )

    selected = components(_catalog([]))
    receipt, _, _ = await cycle(
        session, tmp_path, SourcePipeline(Empty(), selected.fetcher, selected.parser)
    )
    assert receipt["result"]["successful_noop"] and receipt["records"] == []
    assert receipt["committed_cursor"] == "2026-10-11T00:00:00Z"
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == receipt["committed_cursor"]


@pytest.mark.parametrize("deterministic", [True, False])
async def test_quarantine_vs_unknown_failure_and_pause(
    session, tmp_path, cycle_source, deterministic
):
    class Parser:
        def parse_and_upsert(self, *args):
            if deterministic:
                raise DataCollectorError("synthetic bad data")
            raise RuntimeError("synthetic transient")

    selected = components(_catalog([]), Parser())
    receipt, _, _ = await cycle(session, tmp_path, selected)
    assert receipt["result"]["status"] == ("completed" if deterministic else "failed")
    assert receipt["records"][0]["status"] == ("quarantined" if deterministic else "stored")
    assert bool(receipt["committed_cursor"]) == deterministic
    assert "error_message" not in receipt["result"]
    if not deterministic:
        with pytest.raises(FileExistsError):
            await cycle(session, tmp_path, selected, "another")


async def test_raw_failure_is_not_processed_or_complete(session, tmp_path, cycle_source):
    class Broken(RawEvidenceStore):
        def put(self, **kwargs):
            raise OSError("synthetic raw failure")

    receipt, _, _ = await cycle(session, tmp_path, components(_catalog([])), raw=Broken(tmp_path))
    assert receipt["result"]["status"] == "failed"
    assert receipt["records"] == [] and not receipt["references_complete"]
    assert receipt["committed_cursor"] is None


async def test_lost_completion_keeps_uncertain_attempt_after_pg_commit(
    session, tmp_path, cycle_source, monkeypatch
):
    original = EvidenceStore.write_json

    def broken(self, relative, payload):
        if relative.endswith(".completed.json"):
            raise OSError("synthetic journal failure")
        return original(self, relative, payload)

    monkeypatch.setattr(EvidenceStore, "write_json", broken)
    with pytest.raises(OSError):
        await cycle(session, tmp_path, components(_catalog([])))
    store = EvidenceStore(tmp_path)
    assert session.scalar(select(SourceRecord)).processed
    assert session.scalar(select(SourceCheckpoint)).committed_cursor
    assert list((store.review_root / "leases").glob("*"))
    assert not (store.review_root / "cycles/one.completed.json").exists()


@pytest.mark.parametrize("change", ["failed", "target", "incomplete", "corrupt"])
async def test_invalid_receipt_cannot_generate_delivery(session, tmp_path, cycle_source, change):
    receipt, relative, digest = await cycle(session, tmp_path, components(_catalog([])))
    store = EvidenceStore(tmp_path)
    if change == "failed":
        receipt["result"]["status"] = "failed"
    elif change == "target":
        receipt["target_sha256"] = "b" * 64
    elif change == "incomplete":
        receipt["references_complete"] = False
    if change != "corrupt":
        import hashlib

        relative = "cycles/altered.completed.json"
        path = store.write_json(relative, receipt)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    else:
        digest = "b" * 64
    with pytest.raises(ValueError):
        prepare_cycle_delivery(
            session,
            relative=relative,
            receipt_sha256=digest,
            target_sha256="a" * 64,
            source=SourceFact(
                id="cisa_kev",
                name="Synthetic",
                kind="api",
                category="cve",
                base_url="https://fixture.invalid/kev",
            ),
            raw_store=RawEvidenceStore(tmp_path),
            store=store,
        )


async def test_successful_paper_cycle_prepares_existing_delivery_job(session, tmp_path):
    from pipeline.delivery import DeliveryJob
    from pipeline.persistence.documents import ArxivSourceParser
    from pipeline.sources.legacy.arxiv import ArxivCollector, ArxivFetcher
    from tests.fixtures.arxiv_fixture import atom_feed

    source = Source(
        code="arxiv_ai_security",
        name="Synthetic paper cycle",
        category="paper",
        adapter="arxiv_atom",
        enabled=True,
        config={"implementation_status": "ready", "verification_status": "sample_validated"},
    )
    session.add(source)
    session.commit()
    collector = ArxivCollector(
        "https://export.arxiv.org/api/query",
        query="fixture",
        source_code=source.code,
        transport=lambda _: atom_feed(),
    )
    raw = RawEvidenceStore(tmp_path / "raw")
    store = EvidenceStore(tmp_path)
    _, relative, digest = await run_cycle(
        session,
        source_code=source.code,
        batch="paper",
        target_sha256="a" * 64,
        raw_store=raw,
        repo_root=str(tmp_path),
        store=store,
        components=SourcePipeline(collector, ArxivFetcher(collector), ArxivSourceParser()),
        live=True,
        write_local=True,
    )
    job_path, job_hash = prepare_cycle_delivery(
        session,
        relative=relative,
        receipt_sha256=digest,
        target_sha256="a" * 64,
        source=SourceFact(
            id=source.code,
            name=source.name,
            kind="api",
            category="paper",
            base_url="https://export.arxiv.org/api/query",
        ),
        raw_store=raw,
        store=store,
    )
    job = DeliveryJob.model_validate_json(store.read_review(job_path, job_hash))
    assert len(job.batch.documents) == 1 and job.human_quality is None
    assert job.quality_gate is not None
    assert job.batch.documents[0].evidence.parser_version == "arxiv-atom-v1"
    assert job.document_versions[0]["source_record_id"]
