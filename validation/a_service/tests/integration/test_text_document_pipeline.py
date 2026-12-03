"""Synthetic registered text source bridge; no network, real DB or labels."""

import hashlib
from datetime import UTC, datetime

import pytest
from sqlalchemy import event, func, select

from pipeline.delivery import DeliveryJob, prepare_documents
from pipeline.ingest import SourceFact
from pipeline.neutral.documents import ObservedDocument, ParsedDocument
from pipeline.persistence.documents import upsert_document
from pipeline.persistence.execution import execute_source
from pipeline.persistence.models import (
    Document,
    OutboxEvent,
    Source,
    SourceCheckpoint,
    SourceRecord,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.text_document import TextDocumentParser
from pipeline.sources.http import Capture
from pipeline.sources.legacy.factory import SourcePipeline, UnsupportedAdapterError, build_pipeline
from pipeline.sources.legacy.text_document import TextDocumentCollector, TextDocumentFetcher
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore
from scripts.audit_database import check_document_evidence
from tests.fixtures.feed_capture import rss
from tests.fixtures.policy_capture import policy_html

CODES = ("hf_community", "hf_blog", "cac_genai_2023")


def payload(code, version=1, empty=False):
    return (
        policy_html(version=version)
        if code == "cac_genai_2023"
        else rss(code, version=version, empty=empty)
    )


def setup_source(session, code):
    row = Source(
        code=code,
        name="Synthetic text",
        category="test_fixture",
        adapter="registered_document",
        enabled=True,
        config={
            "endpoint": SOURCES[code].endpoint.url,
            "test_data": True,
            "implementation_status": "ready",
            "verification_status": "sample_validated",
        },
    )
    session.add(row)
    session.commit()
    return row


def components(code, content, **kwargs):
    response = Capture(
        content,
        hashlib.sha256(content).hexdigest(),
        datetime.now(UTC),
        "text/html" if code == "cac_genai_2023" else "application/rss+xml",
        **kwargs,
    )
    collector = TextDocumentCollector(code, transport=lambda _: response)
    return SourcePipeline(collector, TextDocumentFetcher(collector), TextDocumentParser(code))


async def run(session, tmp_path, code, content, **kwargs):
    return await execute_source(
        session,
        code,
        raw_store=RawEvidenceStore(tmp_path),
        repo_root=str(tmp_path),
        live=True,
        write_local=True,
        include_test_data=True,
        components=components(code, content, **kwargs),
    )


@pytest.mark.parametrize("code", CODES)
async def test_registered_text_versions_unknown_dates_and_noop(session, tmp_path, code):
    setup_source(session, code)
    assert (await run(session, tmp_path, code, payload(code))).status == "completed"
    first = session.scalar(select(Document))
    assert first.updated_at is None and first.body_kind == (
        "full_text" if code == "cac_genai_2023" else "excerpt"
    )
    assert (first.published_at is None) == (code == "cac_genai_2023")
    assert first.document_metadata["relevance"]["decision"] == "review"
    assert (await run(session, tmp_path, code, payload(code))).records_fetched == 0
    assert (await run(session, tmp_path, code, payload(code, 2))).status == "completed"
    assert [
        row.version for row in session.scalars(select(Document).order_by(Document.version))
    ] == [1, 2]
    assert (await run(session, tmp_path, code, payload(code))).status == "completed"
    assert session.scalar(select(func.count()).select_from(Document)) == 2
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 2
    assert all(row.processed for row in session.scalars(select(SourceRecord)))
    checkpoint = session.scalar(select(SourceCheckpoint))
    assert checkpoint.observed_cursor == checkpoint.committed_cursor


@pytest.mark.parametrize("code", CODES[:2])
async def test_missing_dates_and_empty_snapshot_do_not_withdraw(session, tmp_path, code):
    setup_source(session, code)
    content = payload(code).replace(b"<pubDate>Thu, 01 Jan 2026 00:00:00 GMT</pubDate>", b"")
    assert (await run(session, tmp_path, code, content)).status == "completed"
    doc = session.scalar(select(Document))
    assert doc.published_at is None and doc.updated_at is None
    assert (await run(session, tmp_path, code, payload(code, empty=True))).status == "completed"
    assert session.scalar(select(func.count()).select_from(Document)) == 1
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 1
    assert (
        session.scalar(select(SourceCheckpoint)).committed_cursor
        == "sha256:" + hashlib.sha256(payload(code, empty=True)).hexdigest()
    )


@pytest.mark.parametrize("code", CODES)
async def test_bad_whole_snapshot_retains_raw_without_quarantine_or_cursor(session, tmp_path, code):
    setup_source(session, code)
    assert (await run(session, tmp_path, code, payload(code))).status == "completed"
    cursor = session.scalar(select(SourceCheckpoint)).committed_cursor
    malformed = (
        payload(code, 2).replace(b"</rss>", b"")
        if code != "cac_genai_2023"
        else payload(code, 2).replace(b"id=BodyLabel", b"id=WrongBody")
    )
    result = await run(session, tmp_path, code, malformed)
    assert result.status == "failed" and result.records_quarantined == 0
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == cursor
    assert session.scalar(select(func.count()).select_from(Document)) == 1
    failed = session.scalar(select(SourceRecord).where(SourceRecord.processed.is_(False)))
    assert failed.status == "stored" and failed.parser_version is None
    assert RawEvidenceStore(tmp_path).root.is_dir()


@pytest.mark.parametrize(
    "fault",
    [
        {"status": 503},
        {"complete": False},
        {"error_type": "TimeoutError"},
        {"link": '<https://evil.invalid>; rel="next"'},
        {"charset": "gbk"},
    ],
)
async def test_transport_refuses_even_when_digest_would_be_noop(session, tmp_path, fault):
    code = "hf_blog"
    setup_source(session, code)
    content = payload(code)
    assert (await run(session, tmp_path, code, content)).status == "completed"
    old = session.scalar(select(SourceCheckpoint)).committed_cursor
    assert (await run(session, tmp_path, code, content, **fault)).status == "failed"
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == old


async def test_default_fixture_and_factory_scope_fail_closed(session, tmp_path):
    row = setup_source(session, "hf_blog")
    with pytest.raises(PermissionError):
        await execute_source(
            session,
            row.code,
            raw_store=RawEvidenceStore(tmp_path),
            repo_root=str(tmp_path),
            live=True,
            write_local=True,
        )
    chosen = build_pipeline(row, repo_root=str(tmp_path))
    assert isinstance(chosen.parser, TextDocumentParser)
    row.config = {**row.config, "endpoint": "https://evil.invalid"}
    with pytest.raises(UnsupportedAdapterError):
        build_pipeline(row, repo_root=str(tmp_path))


async def test_outbox_fault_rolls_back_all_text_versions(session, tmp_path):
    code = "hf_blog"
    setup_source(session, code)

    def fail(*args):
        raise RuntimeError("synthetic event failure")

    event.listen(OutboxEvent, "after_insert", fail)
    try:
        result = await run(session, tmp_path, code, payload(code))
    finally:
        event.remove(OutboxEvent, "after_insert", fail)
    assert result.status == "failed" and result.records_quarantined == 0
    assert session.scalar(select(func.count()).select_from(Document)) == 0
    assert not session.scalar(select(SourceRecord)).processed
    assert session.scalar(select(SourceCheckpoint)).committed_cursor is None


def test_old_contract_stays_strict_and_observation_is_additive():
    values = {
        "native_id": "sample",
        "document_type": "blog",
        "title": "sample",
        "body_text": "body",
        "body_kind": "excerpt",
        "canonical_url": "https://example.org/body",
    }
    observed = ObservedDocument(**values)
    assert observed.published_at is None and observed.modified_at is None
    with pytest.raises(ValueError):
        ParsedDocument(**values)


async def test_excerpt_audit_is_scoped_and_known_version_not_overwritten(session, tmp_path):
    code = "hf_blog"
    setup_source(session, code)
    assert (await run(session, tmp_path, code, payload(code))).status == "completed"
    assert check_document_evidence(session.get_bind()).count == 0
    doc = session.scalar(select(Document))
    record = session.get(SourceRecord, doc.source_record_id)
    doc.document_type = "paper"
    session.commit()
    assert check_document_evidence(session.get_bind()).count == 1
    doc.document_type = "blog"
    doc.updated_at = datetime(2026, 1, 2, tzinfo=UTC)
    session.commit()
    before = session.scalar(select(func.count()).select_from(Document))
    item = ObservedDocument(
        native_id=doc.native_id,
        document_type="blog",
        title=doc.title,
        body_text="Changed body without date",
        body_kind="excerpt",
        canonical_url=doc.canonical_url,
    )
    with pytest.raises(ValueError, match="unknown modification"):
        upsert_document(session, item, record)
    assert session.scalar(select(func.count()).select_from(Document)) == before


async def test_isolated_export_preserves_unknown_dates_excerpt_and_fixture_guard(session, tmp_path):
    # All data lives in the independent test DB. Unflagged copy below exercises
    # only offline preparation; no C write permit/index/database is involved.
    code = "hf_blog"
    row = setup_source(session, code)
    content = payload(code).replace(b"<pubDate>Thu, 01 Jan 2026 00:00:00 GMT</pubDate>", b"")
    assert (await run(session, tmp_path, code, content)).status == "completed"
    doc = session.scalar(select(Document))
    source = SourceFact(
        id=code,
        name="Synthetic isolated export",
        kind="rss",
        category="blog",
        base_url=SOURCES[code].endpoint.url,
    )
    options = {
        "source": source,
        "document_ids": (doc.id,),
        "raw_store": RawEvidenceStore(tmp_path),
        "store": EvidenceStore(tmp_path),
    }
    with pytest.raises(PermissionError):
        prepare_documents(session, **options)
    row.category = "blog"
    row.config = {**row.config, "test_data": False}
    session.commit()
    relative, digest = prepare_documents(session, **options)
    job = DeliveryJob.model_validate_json(options["store"].read_review(relative, digest))
    fact = job.batch.documents[0]
    assert fact.body_kind == "excerpt" and fact.published_at is None and fact.modified_at is None
    assert fact.author == "Synthetic Author" and job.human_quality is None
