"""State-machine invariant tests for the ingestion runner (the ``regression`` layer).

These are the invariants the whole pipeline depends on. They are grouped here — rather
than scattered across feature tests — so a regression in *ordering* is caught by one
named suite:

    I1  a mid-batch failure must NOT advance the committed cursor
    I2  replaying an already-committed batch must not duplicate business data
    I3  raw evidence must survive a parser failure
    I4  an unchanged upstream must still advance ``last_checked_at`` but not
        ``last_change_at``
    I5  a window source must advance its cursor on an empty (but successful) window
        (covered in ``tests/integration/test_nvd_api.py``)
    I6  an out-of-order (older) version must not overwrite a newer one — NOT YET
        IMPLEMENTED, tracked as a strict xfail so implementing it flips the suite red
    I7  a per-item failure must not leave a partial outbox event, and the item must be
        re-processed on the next run
    I8  a crashed run must leave the cursor behind and a later run must recover

All tests run against in-memory SQLite plus fakes: no network, no git.
"""

from __future__ import annotations

import pathlib
import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.collectors.base import BaseCollector
from app.collectors.errors import DataCollectorError
from app.ingestion import checkpoint as checkpoint_api
from app.ingestion.checkpoint import get_checkpoint
from app.ingestion.runner import IngestionRunner
from app.models import OutboxEvent, Source, SourceRecord, Vulnerability
from app.storage.raw_store import RawEvidenceStore
from tests.fixtures.fake_collector import FakeCollector, FakeFetcher, make_item


def _make_source(session: Session, code: str = "fake") -> Source:
    source = Source(code=code, name=code, category="test", adapter="fake")
    session.add(source)
    session.commit()
    session.refresh(source)
    return source


def _count_records(session: Session, source_id) -> int:
    return session.scalar(
        select(func.count()).select_from(SourceRecord).where(SourceRecord.source_id == source_id)
    )


def _run(session: Session, collector: BaseCollector, raw_root: str, fetcher=None):
    return IngestionRunner(session, RawEvidenceStore(raw_root)).run_source(
        collector.source_code, collector, fetcher or FakeFetcher()
    )


def _complete_immediate(coroutine):
    """Drive fake-only coroutines that never perform real asynchronous I/O."""
    try:
        coroutine.send(None)
    except StopIteration as completed:
        return completed.value
    raise AssertionError("fake ingestion unexpectedly yielded asynchronous work")


# -- I1 / I2 -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_first_run_commits_cursor(session: Session, tmp_path) -> None:
    source = _make_source(session)
    collector = FakeCollector([make_item("A"), make_item("B"), make_item("C")])

    result = await _run(session, collector, str(tmp_path))

    assert result.status == "completed"
    assert result.records_new == 3
    assert result.records_failed == 0
    assert result.committed_cursor == "3"

    checkpoint = get_checkpoint(session, source, "fake_cursor")
    assert checkpoint.committed_cursor == "3"
    assert checkpoint.observed_cursor == "3"


@pytest.mark.asyncio
async def test_incremental_run_only_processes_new_items(session: Session, tmp_path) -> None:
    source = _make_source(session)
    collector = FakeCollector([make_item("A"), make_item("B"), make_item("C")])

    await _run(session, collector, str(tmp_path))

    # Second run with the same committed cursor returns a no-op.
    result2 = await _run(session, collector, str(tmp_path))
    assert result2.successful_noop is True
    assert result2.records_new == 0

    # No duplicate records were created.
    count = _count_records(session, source.id)
    assert count == 3


@pytest.mark.asyncio
async def test_duplicate_replay_does_not_create_extra_records(session: Session, tmp_path) -> None:
    source = _make_source(session)
    collector = FakeCollector([make_item("A"), make_item("B")])

    await _run(session, collector, str(tmp_path))

    # Force a re-run from scratch (cursor=None) to simulate replay of the same batch.
    checkpoint = get_checkpoint(session, source, "fake_cursor")
    checkpoint_api.commit_processing(session, checkpoint, committed_cursor="0")
    session.commit()

    result = await _run(session, collector, str(tmp_path))

    assert result.status == "completed"
    # Content is identical, so every item is detected as duplicate.
    assert result.records_duplicate == 2
    assert result.records_new == 0

    count = _count_records(session, source.id)
    assert count == 2


@pytest.mark.asyncio
async def test_crash_does_not_advance_committed_cursor(session: Session, tmp_path) -> None:
    source = _make_source(session)
    # B fails during processing: A is persisted first, B raises, C is never reached.
    collector = FakeCollector([make_item("A"), make_item("B"), make_item("C")])
    fetcher = FakeFetcher(fail_on_item="B")

    result = await _run(session, collector, str(tmp_path), fetcher)

    assert result.status == "failed"

    checkpoint = get_checkpoint(session, source, "fake_cursor")
    # The committed cursor must NOT have advanced past the failing item.
    assert checkpoint.committed_cursor is None
    # A and C were persisted; only B (the failing item) is missing, and it will be
    # retried on the next run because the cursor did not move.
    records = session.scalars(select(SourceRecord).where(SourceRecord.source_id == source.id)).all()
    assert {r.native_id for r in records} == {"A", "C"}


@pytest.mark.asyncio
async def test_after_crash_failing_item_is_retried(session: Session, tmp_path) -> None:
    source = _make_source(session)
    collector = FakeCollector([make_item("A"), make_item("B"), make_item("C")])

    await _run(session, collector, str(tmp_path), FakeFetcher(fail_on_item="B"))  # fails on B

    # Now nothing fails; the next run must re-process B and C (A is a duplicate).
    result = await _run(session, collector, str(tmp_path))

    assert result.status == "completed"
    records = session.scalars(select(SourceRecord).where(SourceRecord.source_id == source.id)).all()
    assert {r.native_id for r in records} == {"A", "B", "C"}

    checkpoint = get_checkpoint(session, source, "fake_cursor")
    assert checkpoint.committed_cursor == "3"


# -- I3 ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_raw_evidence_survives_a_parser_failure(session: Session, tmp_path) -> None:
    class _BrokenParser:
        def parse_and_upsert(self, session, content, source_record):
            raise RuntimeError("parser exploded")

    source = _make_source(session)
    collector = FakeCollector([make_item("A"), make_item("B")])
    runner = IngestionRunner(session, RawEvidenceStore(str(tmp_path)), parser=_BrokenParser())

    result = await runner.run_source("fake", collector, FakeFetcher())

    assert result.status == "failed"
    assert result.records_failed == 2
    # The cursor must not move, and the raw bytes for BOTH items must still be on disk
    # — they are exactly the records an operator needs to debug or replay.
    assert get_checkpoint(session, source, "fake_cursor").committed_cursor is None
    raw_files = sorted(p.name for p in pathlib.Path(tmp_path).rglob("*.json"))
    assert len(raw_files) == 2


# -- I4 ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_noop_run_advances_last_checked_but_not_last_change(
    session: Session, tmp_path
) -> None:
    source = _make_source(session)
    collector = FakeCollector([make_item("A")])

    await _run(session, collector, str(tmp_path))
    checkpoint = get_checkpoint(session, source, "fake_cursor")
    first_checked = checkpoint.last_checked_at
    first_change = checkpoint.last_change_at
    assert first_change is not None  # the first run did change something

    await _run(session, collector, str(tmp_path))  # no-op: nothing new upstream
    session.refresh(checkpoint)

    assert checkpoint.last_checked_at is not None
    assert checkpoint.last_checked_at >= first_checked
    # A no-op is not a change: freshness of the check moves, the change time does not.
    assert checkpoint.last_change_at == first_change
    assert checkpoint.consecutive_failures == 0


# -- I6 (version guard) -------------------------------------------------------


def test_older_version_must_not_overwrite_newer() -> None:
    """I6: a late-arriving older version must not overwrite a newer one.

    The guard compares ``source_modified_at`` on the incoming record against the
    one that last won the identity fields; a strictly older record is kept as
    historical evidence but does not change the current fact or emit an update.
    """
    from datetime import datetime

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.contracts.intel import IdentifierInput, ParsedIntelItem
    from app.db import Base
    from app.ingestion.upsert import upsert_cve

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = factory()
    try:
        source = Source(code="cve_project", name="CVE", category="vuln", adapter="cve_git")
        session.add(source)
        session.commit()

        def _record(content_hash: str) -> SourceRecord:
            record = SourceRecord(
                source_id=source.id,
                native_id="CVE-2026-0001",
                content_type="application/json",
                content_hash=content_hash,
                raw_object_uri=f"raw/{content_hash}",
                status="stored",
            )
            session.add(record)
            session.commit()
            return record

        def _parsed(title: str, modified: str) -> ParsedIntelItem:
            return ParsedIntelItem(
                identifiers=(
                    IdentifierInput(identifier_type="CVE", identifier_value="CVE-2026-0001"),
                ),
                title=title,
                source_record_id=uuid.uuid4(),
                modified_at=datetime.fromisoformat(modified),
            )

        # The newer version arrives first, then an older one.
        upsert_cve(session, _parsed("NEW title", "2026-05-01T00:00:00+00:00"), _record("h-new"))
        upsert_cve(session, _parsed("OLD title", "2026-01-01T00:00:00+00:00"), _record("h-old"))
        session.commit()

        vuln = session.scalar(select(Vulnerability))
        assert vuln.title == "NEW title"  # the older record must not win
        # source_modified_at is stored UTC-normalised (naive on SQLite); compare as naive UTC.
        assert vuln.source_modified_at == datetime.fromisoformat(
            "2026-05-01T00:00:00+00:00"
        ).replace(tzinfo=None)
    finally:
        session.close()
        engine.dispose()


# -- I7 ----------------------------------------------------------------------

_EVENT = "vulnerability.created"


class _EventParser:
    """Emits an outbox event per item, but explodes on item B before touching the session."""

    def parse_and_upsert(self, session, content, source_record) -> None:
        if b'"B"' in content:
            raise RuntimeError("boom before the event is written")
        session.add(
            OutboxEvent(
                event_type=_EVENT,
                entity_type="vulnerability",
                entity_id=uuid.uuid4(),
                entity_version=1,
                changed_fields=["title"],
                evidence_ids=[str(source_record.id)],
                payload={"native_id": source_record.native_id},
                schema_version="1.0",
            )
        )


class _PartialWriteThenFailParser:
    """Writes an event before failing to verify the per-item SAVEPOINT boundary."""

    def parse_and_upsert(self, session, content, source_record) -> None:
        session.add(
            OutboxEvent(
                event_type=_EVENT,
                entity_type="vulnerability",
                entity_id=uuid.uuid4(),
                entity_version=1,
                changed_fields=["title"],
                evidence_ids=[str(source_record.id)],
                payload={"native_id": source_record.native_id},
                schema_version="1.0",
            )
        )
        session.flush()
        raise RuntimeError("failed after a partial database write")


class _MalformedRecordParser:
    def parse_and_upsert(self, session, content, source_record) -> None:
        if b'"B"' in content:
            raise DataCollectorError("unsupported record shape")


class _FlakyEventParser:
    """Fails on item B exactly once, then behaves like ``_EventParser``.

    This models a *transient* parser failure — the realistic I7 scenario where a
    retry must recover the item's event. A permanent failure would keep the item
    unprocessable forever (and correctly keep the cursor from advancing).
    """

    def __init__(self) -> None:
        self._failed_b = False

    def parse_and_upsert(self, session, content, source_record) -> None:
        if b'"B"' in content and not self._failed_b:
            self._failed_b = True
            raise RuntimeError("boom before the event is written")
        session.add(
            OutboxEvent(
                event_type=_EVENT,
                entity_type="vulnerability",
                entity_id=uuid.uuid4(),
                entity_version=1,
                changed_fields=["title"],
                evidence_ids=[str(source_record.id)],
                payload={"native_id": source_record.native_id},
                schema_version="1.0",
            )
        )


@pytest.mark.asyncio
async def test_failed_item_leaves_no_partial_event(session: Session, tmp_path) -> None:
    """I7, first half: a failing item leaves the run recoverable and no stray event."""
    source = _make_source(session)
    collector = FakeCollector([make_item("A"), make_item("B"), make_item("C")])
    runner = IngestionRunner(session, RawEvidenceStore(str(tmp_path)), parser=_EventParser())

    result = await runner.run_source("fake", collector, FakeFetcher())

    assert result.status == "failed"
    assert result.records_failed == 1
    # A and C emitted an event; B did not, and no event references B's source record.
    events = list(session.scalars(select(OutboxEvent)).all())
    assert len(events) == 2
    b_record = session.scalar(
        select(SourceRecord).where(
            SourceRecord.source_id == source.id, SourceRecord.native_id == "B"
        )
    )
    assert b_record is not None  # raw + source_record survived (I3)
    assert all(str(b_record.id) not in event.evidence_ids for event in events)
    # Cursor stayed put so B will be retried.
    assert get_checkpoint(session, source, "fake_cursor").committed_cursor is None


@pytest.mark.asyncio
async def test_parser_partial_writes_are_rolled_back_to_item_savepoint(
    session: Session, tmp_path
) -> None:
    source = _make_source(session)
    collector = FakeCollector([make_item("A")])
    runner = IngestionRunner(
        session,
        RawEvidenceStore(str(tmp_path)),
        parser=_PartialWriteThenFailParser(),
    )

    result = await runner.run_source("fake", collector, FakeFetcher())

    assert result.status == "failed"
    assert result.records_failed == 1
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0
    record = session.scalar(
        select(SourceRecord).where(
            SourceRecord.source_id == source.id,
            SourceRecord.native_id == "A",
        )
    )
    assert record is not None
    assert record.processed is False
    assert record.status == "stored"
    assert get_checkpoint(session, source, "fake_cursor").committed_cursor is None


def test_malformed_record_is_quarantined_without_pinning_cursor(session: Session, tmp_path) -> None:
    source = _make_source(session)
    collector = FakeCollector([make_item("A"), make_item("B"), make_item("C")])
    runner = IngestionRunner(
        session, RawEvidenceStore(str(tmp_path)), parser=_MalformedRecordParser()
    )

    result = _complete_immediate(runner.run_source("fake", collector, FakeFetcher()))

    assert result.status == "completed"
    assert result.records_quarantined == 1
    assert result.records_failed == 0
    assert get_checkpoint(session, source, "fake_cursor").committed_cursor == "3"
    quarantined = session.scalar(select(SourceRecord).where(SourceRecord.native_id == "B"))
    assert quarantined.status == "quarantined"
    assert quarantined.processed is True
    assert quarantined.processing_error_type == "DataCollectorError"
    assert quarantined.raw_object_uri


@pytest.mark.asyncio
async def test_failed_item_recovers_its_event_on_retry(session: Session, tmp_path) -> None:
    """I7, second half: the failed item's event must be recovered on the next run.

    The fix is the per-record ``processed`` marker: the failing item's content is
    stored but left unprocessed, so on retry the duplicate short-circuit no longer
    skips it — the parser runs again and the event is emitted.
    """
    source = _make_source(session)
    collector = FakeCollector([make_item("A"), make_item("B"), make_item("C")])
    runner = IngestionRunner(session, RawEvidenceStore(str(tmp_path)), parser=_FlakyEventParser())

    first = await runner.run_source("fake", collector, FakeFetcher())
    assert first.records_failed == 1

    retry = await runner.run_source("fake", collector, FakeFetcher())

    assert retry.status == "completed"
    assert retry.records_failed == 0
    assert len(list(session.scalars(select(OutboxEvent)).all())) == 3  # B's event now exists
    assert get_checkpoint(session, source, "fake_cursor").committed_cursor == "3"


# -- I8 ----------------------------------------------------------------------


class _FlakyCollector(BaseCollector):
    """Raises on the first invocation, then behaves like FakeCollector."""

    source_code = "fake"
    cursor_type = "fake_cursor"

    def __init__(self, items: list) -> None:
        self._items = items
        self.failures = 0

    async def collect(self, committed_cursor: str | None, *, etag: str | None = None):
        if self.failures == 0:
            self.failures += 1
            raise RuntimeError("worker crashed mid-collect")
        return await FakeCollector(self._items).collect(committed_cursor, etag=etag)


@pytest.mark.asyncio
async def test_crashed_run_is_replayable_and_recovers(session: Session, tmp_path) -> None:
    source = _make_source(session)
    items = [make_item("A"), make_item("B")]

    crashed = await _run(session, _FlakyCollector(items), str(tmp_path))

    assert crashed.status == "failed"
    checkpoint = get_checkpoint(session, source, "fake_cursor")
    assert checkpoint.committed_cursor is None
    assert checkpoint.consecutive_failures == 1
    assert _count_records(session, source.id) == 0

    recovered = await _run(session, FakeCollector(items), str(tmp_path))

    assert recovered.status == "completed"
    session.refresh(checkpoint)
    assert checkpoint.committed_cursor == "2"
    assert checkpoint.consecutive_failures == 0
    assert _count_records(session, source.id) == 2
