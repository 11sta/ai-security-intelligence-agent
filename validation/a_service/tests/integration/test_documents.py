from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import func, select

from app.api.intelligence import get_document_content, list_document_content, list_documents
from app.api.visibility import public_event_condition
from app.collectors.arxiv import ArxivCollector, ArxivFetcher
from app.ingestion.documents import ArxivSourceParser, upsert_document
from app.ingestion.runner import IngestionRunner
from app.models import Document, OutboxEvent, Source, SourceCheckpoint, SourceRecord
from app.parsers.arxiv import parse_arxiv_feed
from app.storage.raw_store import RawEvidenceStore
from scripts.audit_database import check_document_evidence
from tests.fixtures.arxiv_fixture import atom_feed


def source(session, code="arxiv_ai_security", category="academic"):
    row = Source(code=code, name=code, category=category, adapter="arxiv_atom", enabled=False)
    session.add(row)
    session.commit()
    return row


async def run(session, tmp_path, content, code="arxiv_ai_security"):
    collector = ArxivCollector(
        "https://export.arxiv.org/api/query", query="fixture", transport=lambda _: content
    )
    return await IngestionRunner(
        session, RawEvidenceStore(tmp_path), ArxivSourceParser()
    ).run_source(code, collector, ArxivFetcher(collector))


async def test_document_versions_raw_outbox_noop_and_old_arrival(session, tmp_path):
    source(session)
    assert (await run(session, tmp_path, atom_feed())).status == "completed"
    first = session.scalar(select(Document))
    first_id, logical_id, raw_uri = first.id, first.logical_id, first.raw_object_uri
    assert first.version == 1 and first.source_record_id is not None
    assert (await run(session, tmp_path, atom_feed())).records_duplicate == 0  # collector no-op
    assert (
        await run(
            session,
            tmp_path,
            atom_feed(
                abstract="New prompt injection against LLMs.",
                modified="2026-10-02T00:00:00Z",
                article_version=2,
            ),
        )
    ).status == "completed"
    rows = session.scalars(select(Document).order_by(Document.version)).all()
    assert [r.version for r in rows] == [1, 2] and rows[0].raw_object_uri == raw_uri
    assert rows[0].id == first_id and rows[1].logical_id == logical_id
    await run(session, tmp_path, atom_feed(title="Old late title", modified="2026-02-01T00:00:00Z"))
    assert session.scalar(select(func.count()).select_from(Document)) == 2
    events = session.scalars(select(OutboxEvent).order_by(OutboxEvent.entity_version)).all()
    assert [e.event_type for e in events] == ["document.created", "document.updated"]
    assert [e.entity_version for e in events] == [1, 2] and all(
        e.entity_id == logical_id for e in events
    )
    detail = get_document_content(logical_id, session)
    assert detail["version"] == 2 and detail["body_kind"] == "abstract"
    assert detail["raw_sha256"] != detail["body_sha256"]
    assert get_document_content(logical_id, session, version=1)["id"] == first_id
    assert list_document_content(session)["items"] == []  # text candidates aren't confirmed AI
    assert list_document_content(session, relevance="review")["items"][0]["version"] == 2
    assert len(list_documents(session)["items"]) == 2  # old metadata endpoint preserves history


async def test_partial_feed_retains_raw_unprocessed_and_cursor(session, tmp_path):
    source(session)
    result = await run(session, tmp_path, atom_feed(total=2))
    assert result.status == "failed" and result.records_quarantined == 0
    record = session.scalar(select(SourceRecord))
    assert record is not None and not record.processed and record.status == "stored"
    assert session.scalar(select(SourceCheckpoint)).committed_cursor is None
    assert session.scalar(select(func.count()).select_from(Document)) == 0
    assert list(tmp_path.rglob("*.json"))  # exact raw is retained even for truncated results


async def test_corrupt_raw_collision_cannot_commit_cursor_or_emit_document(session, tmp_path):
    source(session)
    store = RawEvidenceStore(tmp_path)
    ref = store.put(
        source_code="arxiv_ai_security",
        native_id="search-snapshot",
        content=atom_feed(),
        content_type="application/atom+xml",
    )
    Path(ref.uri).write_bytes(b"synthetic corruption, retain for diagnosis")
    result = await run(session, tmp_path, atom_feed())
    assert result.status == "failed" and result.records_failed == 1
    assert result.records_quarantined == 0
    assert session.scalar(select(SourceCheckpoint)).committed_cursor is None
    for model in (SourceRecord, Document, OutboxEvent):
        assert session.scalar(select(func.count()).select_from(model)) == 0
    assert Path(ref.uri).read_bytes() == b"synthetic corruption, retain for diagnosis"


async def test_fixture_versions_events_hidden_and_review_explicit(session, tmp_path):
    source(session, "mvp_fixture_documents", "test_fixture")
    await run(session, tmp_path, atom_feed(), code="mvp_fixture_documents")
    doc = session.scalar(select(Document))
    assert list_document_content(session)["items"] == []
    assert list_document_content(session, relevance="review", include_test_data=True)["items"]
    assert session.scalars(select(OutboxEvent).where(public_event_condition())).all() == []
    source(session)
    await run(session, tmp_path, atom_feed(title="Unclassified", abstract="Needs review"))
    assert list_document_content(session)["items"] == []
    assert list_document_content(session, relevance="review")["items"]
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as error:
        get_document_content(doc.logical_id, session)
    assert error.value.status_code == 404


def test_document_event_rolls_back_and_legacy_is_not_fabricated(session):
    owner = source(session)
    legacy = Document(
        source_id=owner.id,
        native_id="legacy",
        document_type="paper",
        raw_object_uri="retained",
        content_hash="b" * 64,
    )
    record = SourceRecord(
        id=uuid4(),
        source_id=owner.id,
        native_id="snapshot",
        content_hash="a" * 64,
        raw_object_uri="original",
        content_type="application/atom+xml",
    )
    session.add_all([legacy, record])
    session.commit()
    record_id = record.id
    upsert_document(session, parse_arxiv_feed(atom_feed())[0], record)
    session.rollback()
    assert session.scalar(select(func.count()).select_from(Document)) == 1
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0
    assert session.get(SourceRecord, record_id) is not None
    content = get_document_content(legacy.id, session)
    assert content["body_text"] is None and content["source_record_id"] is None


def test_metadata_order_does_not_create_spurious_version(session):
    owner = source(session)
    record = SourceRecord(
        source_id=owner.id,
        native_id="snapshot",
        content_hash="a" * 64,
        raw_object_uri="original",
        content_type="application/atom+xml",
    )
    session.add(record)
    session.flush()
    item = parse_arxiv_feed(atom_feed())[0].model_copy(update={"metadata": {"b": 2, "a": 1}})
    first = upsert_document(session, item, record)
    again = upsert_document(session, item.model_copy(update={"metadata": {"a": 1, "b": 2}}), record)
    assert again.id == first.id


def test_document_audit_preserves_legacy_and_detects_incomplete_evidence(session):
    owner = source(session, "mvp_fixture_audit", "test_fixture")
    record = SourceRecord(
        source_id=owner.id,
        native_id="snapshot",
        content_hash="a" * 64,
        raw_object_uri="fixture",
        content_type="application/atom+xml",
        processed=False,
    )
    session.add_all(
        [
            record,
            Document(
                source_id=owner.id,
                native_id="legacy",
                document_type="paper",
                raw_object_uri="retained",
                content_hash="b" * 64,
            ),
        ]
    )
    session.flush()
    upsert_document(session, parse_arxiv_feed(atom_feed())[0], record)
    session.commit()
    assert check_document_evidence(session.get_bind()).count == 1
    record.processed = True
    session.commit()
    assert check_document_evidence(session.get_bind()).count == 0
    doc = session.scalar(select(Document).where(Document.logical_id.is_not(None)))
    doc.raw_object_uri = "wrong"
    session.commit()
    assert check_document_evidence(session.get_bind()).count == 1


async def test_unknown_parser_failure_rolls_back_document_event_and_can_replay(session, tmp_path):
    source(session)

    class PartialFailure:
        def parse_and_upsert(self, session, content, record):
            ArxivSourceParser().parse_and_upsert(session, content, record)
            session.flush()
            raise RuntimeError("synthetic transient failure after write")

    collector = ArxivCollector(
        "https://export.arxiv.org/api/query", query="fixture", transport=lambda _: atom_feed()
    )
    result = await IngestionRunner(
        session, RawEvidenceStore(tmp_path), PartialFailure()
    ).run_source("arxiv_ai_security", collector, ArxivFetcher(collector))
    assert result.status == "failed" and result.records_quarantined == 0
    assert session.scalar(select(func.count()).select_from(Document)) == 0
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0
    record = session.scalar(select(SourceRecord))
    assert not record.processed and record.parser_version is None
    assert session.scalar(select(SourceCheckpoint)).committed_cursor is None
    # Explicit replay with repaired parser; test scenario, not a production retry.
    assert (await run(session, tmp_path, atom_feed())).status == "completed"
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 1
    assert session.scalar(select(func.count()).select_from(Document)) == 1
