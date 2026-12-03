"""PDF evidence/page integrity, bounded extraction and existing durable A/Job."""

import asyncio
import hashlib
import subprocess
from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from pipeline.contracts import Evidence
from pipeline.delivery import DeliveryJob, prepare_documents
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.persistence.base import Base
from pipeline.persistence.models import Document, OutboxEvent, Source, SourceCheckpoint, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.runner import IngestionRunner
from pipeline.quality import audit_batch
from pipeline.sources.http import Capture
from pipeline.sources.legacy.factory import build_pipeline
from pipeline.sources.standard_pdf import PDF_PARSER, PDF_SOURCE, PDF_URL, _extract, parse_standard_pdf
from pipeline.storage import EvidenceStore
from tests.fixtures.pdf_capture import pdf_bytes


@pytest.fixture(autouse=True)
def extraction_cache():
    _extract.cache_clear()
    yield
    _extract.cache_clear()


def evidence(content):
    return Evidence(
        source_id=PDF_SOURCE,
        raw_sha256=hashlib.sha256(content).hexdigest(),
        captured_at=datetime.now(UTC),
        parser_version=PDF_PARSER,
        locator=PDF_URL,
    )


def source_fact():
    return SourceFact(id=PDF_SOURCE, name="NIST synthetic", kind="api", category="standard", base_url=PDF_URL)


def test_pdf_pages_keep_raw_identity_and_unknowns_with_conservative_scope():
    content = pdf_bytes(("NIST.AI.100-2e2025 synthetic cover", "Synthetic mitigation", ""))
    facts = parse_standard_pdf(content, evidence=evidence(content))
    assert len(facts) == 2 and [row.metadata["pdf_page"] for row in facts] == [1, 2]
    assert all(row.doc_type == "standard" and row.body_kind == "excerpt" for row in facts)
    assert all(row.metadata["pages_without_text"] == [3] for row in facts)
    assert all(row.summary is None and row.published_at is None and row.modified_at is None for row in facts)
    assert facts[1].url == PDF_URL + "#page=2"
    assert facts[1].evidence.raw_sha256 == hashlib.sha256(content).hexdigest()
    assert _extract.cache_info().misses == 1
    parse_standard_pdf(content, evidence=evidence(content))
    assert _extract.cache_info().hits == 1


def test_pdf_subprocess_protocol_preserves_unicode_independent_of_windows_console():
    content = pdf_bytes(("NIST.AI.100-2e2025",), title="Synthetic \U0001f4c4 standard \u03b2 \u4e2d")
    facts = parse_standard_pdf(content, evidence=evidence(content))
    assert facts[0].title.startswith("Synthetic \U0001f4c4 standard \u03b2 \u4e2d")


@pytest.mark.parametrize("case", ["encrypted", "empty", "wrong-standard", "too-many-pages", "bad-eof"])
def test_pdf_rejected_without_silently_dropping_bad_pages(case):
    pages = ("NIST.AI.100-2e2025",)
    if case == "empty":
        pages = ("",)
    elif case == "wrong-standard":
        pages = ("Different publisher document",)
    elif case == "too-many-pages":
        pages *= 201
    content = pdf_bytes(pages, encrypted=case == "encrypted")
    if case == "bad-eof":
        content = content[:-9]
    with pytest.raises(ValueError):
        parse_standard_pdf(content, evidence=evidence(content))


def test_evidence_identity_and_hash_are_not_trusted_copies():
    content = pdf_bytes(("NIST.AI.100-2e2025",))
    ref = evidence(content)
    for replacement in (
        {"raw_sha256": "0" * 64},
        {"source_id": "other"},
        {"locator": "https://fixture.invalid/raw"},
    ):
        with pytest.raises(ValueError):
            parse_standard_pdf(content, evidence=ref.model_copy(update=replacement))


def test_pdf_worker_timeout_fails_without_partial_documents(monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("synthetic", 20)

    monkeypatch.setattr("pipeline.sources.standard_pdf.subprocess.run", timeout)
    content = pdf_bytes(("NIST.AI.100-2e2025",))
    with pytest.raises(ValueError, match="timed out"):
        parse_standard_pdf(content, evidence=evidence(content))


def test_quality_rechecks_pdf_page_locators_and_cve_mentions(tmp_path):
    store = EvidenceStore(tmp_path)
    content = pdf_bytes(("NIST.AI.100-2e2025", "Reference CVE-2026-12345"))
    store.put_raw(content)
    facts = parse_standard_pdf(content, evidence=evidence(content))
    assert (
        audit_batch(store, DeliveryBatch(source=source_fact(), documents=(facts[0],)))["state"]
        == "AUTOMATED_READY"
    )
    forged = facts[0].model_copy(update={"metadata": {**facts[0].metadata, "pdf_page": 99}})
    assert audit_batch(store, DeliveryBatch(source=source_fact(), documents=(forged,)))["state"] == "REJECT"
    assert audit_batch(store, DeliveryBatch(source=source_fact(), documents=facts))["state"] == "REVIEW"


def test_pdf_existing_runner_versions_checked_job_and_failure_cursor(tmp_path):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    raw = RawEvidenceStore(tmp_path / "raw")
    store = EvidenceStore(tmp_path / "job")
    first = pdf_bytes(("NIST.AI.100-2e2025 first", "Synthetic controls"))
    try:
        with Session(engine) as session:
            source = Source(
                code=PDF_SOURCE,
                name="NIST synthetic",
                category="standard",
                adapter="registered_document",
                config={"endpoint": PDF_URL},
            )
            session.add(source)
            session.commit()
            components = build_pipeline(source, repo_root=str(tmp_path / "repo"))

            async def run(content):
                response = Capture(
                    content,
                    hashlib.sha256(content).hexdigest(),
                    datetime.now(UTC),
                    "application/pdf",
                    charset="binary",
                )
                components.collector.transport = lambda _: response
                return await IngestionRunner(session, raw, parser=components.parser).run_source(
                    source.code, components.collector, components.fetcher
                )

            assert asyncio.run(run(first)).status == "completed"
            documents = tuple(session.scalars(select(Document).order_by(Document.native_id)))
            assert len(documents) == 2 and all(row.published_at is None for row in documents)
            relative, digest = prepare_documents(
                session,
                source=source_fact(),
                document_ids=tuple(row.id for row in documents),
                raw_store=raw,
                store=store,
                require_quality=True,
            )
            job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
            assert job.quality_gate is not None and len(job.batch.documents) == 2
            assert all(row.doc_type == "standard" and row.published_at is None for row in job.batch.documents)
            session.rollback()
            assert asyncio.run(run(first)).successful_noop
            assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 2
            session.rollback()
            changed = pdf_bytes(("NIST.AI.100-2e2025 updated", "Synthetic controls"))
            assert asyncio.run(run(changed)).status == "completed"
            cp = session.scalar(select(SourceCheckpoint).where(SourceCheckpoint.source_id == source.id))
            committed = cp.committed_cursor
            assert session.scalar(select(func.count()).select_from(Document)) == 3
            assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 3
            session.rollback()
            failed = asyncio.run(run(b"%PDF-1.4\ncorrupt\n%%EOF"))
            assert failed.status == "failed" and failed.records_quarantined == 0
            session.refresh(cp)
            assert cp.committed_cursor == committed
            retained = session.scalar(select(SourceRecord).where(SourceRecord.processed.is_(False)))
            assert retained is not None and retained.status == "stored"
    finally:
        engine.dispose()
