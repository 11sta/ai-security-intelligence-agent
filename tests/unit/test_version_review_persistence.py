"""Synthetic runner review snapshots; no business database or external source."""

import pytest
from sqlalchemy import func, select

from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.models import OutboxEvent, SourceCheckpoint, SourceRecord, Vulnerability
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.runner import IngestionRunner
from pipeline.persistence.version_review import (
    VERSION_REVIEW_EVENT,
    retain_version_review,
    version_review_for_record,
)
from tests.unit.test_cna_version_review import encoded, payload
from tests.unit.test_field_review_chain import Capture, Fetch, source
from tests.unit.test_persistent_quality import session as session


def count(db, model):
    return db.scalar(select(func.count()).select_from(model))


@pytest.mark.asyncio
async def test_runner_retains_review_without_processing_cursor_or_business_facts(session, tmp_path):
    src = source(session, "cna")
    raw = encoded(payload())
    store = RawEvidenceStore(tmp_path / "raw")
    runner = IngestionRunner(session, store, CVE5SourceParser())
    for cursor in ("one", "two"):
        result = await runner.run_source(src.code, Capture(src.code, cursor), Fetch(raw))
        assert result.status == "failed" and result.records_failed == 1
        assert result.records_quarantined == 0
        record = session.scalar(select(SourceRecord))
        assert record.status == "review_required" and record.processed is False
        assert count(session, Vulnerability) == 0 and count(session, OutboxEvent) == 1
        checkpoint = session.scalar(select(SourceCheckpoint))
        assert checkpoint.committed_cursor is None and checkpoint.observed_cursor == cursor
        event = session.scalar(select(OutboxEvent))
        assert event.event_type == VERSION_REVIEW_EVENT and event.entity_type == "source_record"
        assert event.entity_id == record.id and event.evidence_ids == [str(record.id)]
        saved = event.payload["review"]
        assert saved["available_fields"]["cwe_ids"] == ["CWE-79"]
        assert saved["version_reviews"][1]["declaration"]["lessThan"] == "2.0\n3.0"
        assert saved["version_reviews"][1]["pointer"] == "/containers/cna/affected/0/versions/1"
        assert event.payload["delivery_allowed"] is False
        assert event.payload["processing_complete"] is False
    # A separately observed valid version can process; the old review remains.
    corrected = payload()
    corrected["containers"]["cna"]["affected"][0]["versions"].pop()
    outcome = await runner.run_source(src.code, Capture(src.code, "three"), Fetch(encoded(corrected)))
    assert outcome.status == "completed" and count(session, Vulnerability) == 1
    assert count(session, SourceRecord) == 2
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == "three"
    old = session.scalar(select(SourceRecord).where(SourceRecord.status == "review_required"))
    assert old.processed is False


@pytest.mark.asyncio
async def test_snapshot_failure_rolls_back_audit_and_does_not_quarantine(session, tmp_path, monkeypatch):
    import pipeline.persistence.runner as module

    src = source(session, "cna")
    original = module.retain_version_review

    def fail_after_append(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("synthetic storage failure")

    monkeypatch.setattr(module, "retain_version_review", fail_after_append)
    runner = IngestionRunner(session, RawEvidenceStore(tmp_path / "raw"), CVE5SourceParser())
    result = await runner.run_source(src.code, Capture(src.code), Fetch(encoded(payload())))
    assert result.status == "failed" and result.records_failed == 1
    record = session.scalar(select(SourceRecord))
    assert record.status == "stored" and record.processed is False
    assert count(session, OutboxEvent) == count(session, Vulnerability) == 0
    assert session.scalar(select(SourceCheckpoint)).committed_cursor is None


@pytest.mark.asyncio
async def test_tampered_existing_snapshot_is_rejected_not_overwritten(session, tmp_path):
    src = source(session, "cna")
    raw = encoded(payload())
    runner = IngestionRunner(session, RawEvidenceStore(tmp_path / "raw"), CVE5SourceParser())
    await runner.run_source(src.code, Capture(src.code), Fetch(raw))
    record = session.scalar(select(SourceRecord))
    event = session.scalar(select(OutboxEvent))
    event.payload = {**event.payload, "delivery_allowed": True}
    session.commit()
    with pytest.raises(ValueError, match="differs from evidence"):
        retain_version_review(
            session, record=record, raw=raw, review=version_review_for_record(session, record, raw)
        )
    assert event.payload["delivery_allowed"] is True
    assert count(session, OutboxEvent) == 1
    session.rollback()


@pytest.mark.asyncio
async def test_other_invalid_schema_uses_existing_quarantine_not_review(session, tmp_path):
    src = source(session, "cna")
    data = payload()
    data["containers"]["cna"]["metrics"] = "bad"
    result = await IngestionRunner(
        session, RawEvidenceStore(tmp_path / "raw"), CVE5SourceParser()
    ).run_source(src.code, Capture(src.code), Fetch(encoded(data)))
    assert result.records_quarantined == 1 and count(session, OutboxEvent) == 0
    assert session.scalar(select(SourceRecord)).status == "quarantined"
