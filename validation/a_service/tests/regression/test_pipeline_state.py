"""Direct pipeline entry: partial failure retains raw and cannot commit the cursor."""

from pathlib import Path

from sqlalchemy import func, select

from app.ingestion.runner import IngestionRunner as LegacyRunner
from pipeline.persistence.checkpoint import commit_processing, get_checkpoint
from pipeline.persistence.models import OutboxEvent, Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.runner import IngestionRunner
from tests.fixtures.fake_collector import FakeCollector, FakeFetcher, make_item


class PartialParser:
    def __init__(self, *, fail):
        self.fail = fail

    def parse_and_upsert(self, session, content, record):
        session.add(
            OutboxEvent(
                event_type="synthetic.port-check",
                entity_type="synthetic",
                entity_id=record.id,
                entity_version=1,
                evidence_ids=[str(record.id)],
            )
        )
        session.flush()
        if self.fail:
            raise RuntimeError("synthetic transient failure after event flush")


async def test_direct_pipeline_recovery_and_legacy_replay_use_the_same_processed_state(
    session, tmp_path
):
    source = Source(code="fake", name="Synthetic state port", category="test", adapter="fake")
    session.add(source)
    session.commit()
    collector = FakeCollector([make_item("synthetic-state-port")])
    store = RawEvidenceStore(tmp_path)
    result = await IngestionRunner(session, store, PartialParser(fail=True)).run_source(
        source.code, collector, FakeFetcher()
    )
    assert result.status == "failed" and result.records_failed == 1
    checkpoint = get_checkpoint(session, source, collector.cursor_type)
    assert checkpoint.observed_cursor == "1" and checkpoint.committed_cursor is None
    record = session.scalar(select(SourceRecord).where(SourceRecord.source_id == source.id))
    assert not record.processed and record.status == "stored"
    assert Path(record.raw_object_uri).is_file()
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0

    # Explicit recovery of a synthetic test fault, not production auto-retry.
    result = await IngestionRunner(session, store, PartialParser(fail=False)).run_source(
        source.code, collector, FakeFetcher()
    )
    session.refresh(record)
    assert result.status == "completed" and record.processed and record.status == "processed"
    assert checkpoint.observed_cursor == checkpoint.committed_cursor == "1"
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 1
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 1

    commit_processing(session, checkpoint, committed_cursor="0")
    session.commit()
    replay = await LegacyRunner(session, store, PartialParser(fail=False)).run_source(
        source.code, collector, FakeFetcher()
    )
    assert replay.status == "completed" and replay.records_duplicate == 1
    assert checkpoint.committed_cursor == "1"
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 1
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 1
