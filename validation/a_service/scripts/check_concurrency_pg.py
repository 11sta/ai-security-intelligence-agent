"""One-shot two-transaction ingestion safety checks in a disposable PostgreSQL DB.

No business database rows or raw evidence are changed. Non-blocking contention is
expected, then an explicit post-commit attempt succeeds; never retry in a loop.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from threading import Barrier

from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import Session

# This standalone legacy probe must never import C's installed app by accident.
# Only this disposable subprocess receives the compatibility source path.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.api.events import EventAcknowledgement, acknowledge_events
from app.config import get_settings
from app.contracts.documents import ParsedDocument
from app.contracts.intel import IdentifierInput, ParsedIntelItem
from app.ingestion.documents import upsert_document
from app.ingestion.kev_upsert import upsert_kev_entry
from app.ingestion.nvd_upsert import upsert_nvd_item
from app.ingestion.upsert import upsert_cve
from app.tasks.collect import _mark_job_failed
from pipeline.persistence.base import Base
from pipeline.persistence.models import (
    Document,
    EventReceipt,
    Identifier,
    IngestRun,
    OutboxEvent,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.runner import IngestionRunner
from pipeline.persistence.write_gate import IngestionBusyError, acquire_write_gate
from pipeline.sources.collection import BaseCollector, CollectedItem, CollectionBatch


class NeverCollect(BaseCollector):
    """Self-contained tripwire: busy must fail before touching an upstream."""

    source_code = "nvd"

    @property
    def cursor_type(self) -> str:
        return "fake_cursor"

    async def collect(
        self, committed_cursor: str | None, *, etag: str | None = None
    ) -> CollectionBatch:
        raise AssertionError("busy runner must not call the collector")


class NeverFetch:
    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        raise AssertionError("busy runner must not fetch evidence")


def check_documents(engine, record_id: uuid.UUID) -> None:
    """Real two-transaction document create/update/rollback, using the same gate."""
    first_item = ParsedDocument(
        native_id="isolated-paper",
        document_type="paper",
        title="Synthetic document",
        body_text="Synthetic abstract, not a real paper.",
        body_kind="abstract",
        canonical_url="https://arxiv.org/abs/2601.12345v1",
        published_at=datetime(2026, 1, 1, tzinfo=UTC),
        modified_at=datetime(2026, 10, 1, tzinfo=UTC),
        metadata={"article_version": 1},
    )
    second_item = first_item.model_copy(
        update={
            "body_text": "Synthetic updated abstract.",
            "modified_at": datetime(2026, 10, 2, tzinfo=UTC),
            "metadata": {"article_version": 2},
        }
    )

    def attempt(item: ParsedDocument) -> str:
        with Session(engine) as session:
            session.execute(text("SET LOCAL lock_timeout = '2s'"))
            session.execute(text("SET LOCAL statement_timeout = '4s'"))
            record = session.get(SourceRecord, record_id)
            assert record is not None
            try:
                upsert_document(session, item, record)
                session.commit()
                return "committed"
            except IngestionBusyError:
                session.rollback()
                return "busy"

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(engine) as first:
            record = first.get(SourceRecord, record_id)
            doc = upsert_document(first, first_item, record)
            logical_id = doc.logical_id
            assert executor.submit(attempt, second_item).result(timeout=5) == "busy"
            first.commit()
        # A deliberate new transaction after commit, not an automatic retry loop.
        assert attempt(second_item) == "committed"
        third = second_item.model_copy(update={"title": "Rolled back update"})
        with Session(engine) as first:
            upsert_document(first, third, first.get(SourceRecord, record_id))
            assert executor.submit(attempt, third).result(timeout=5) == "busy"
            first.rollback()
        assert attempt(second_item) == "committed"  # rollback released gate; no-op
        assert attempt(first_item) == "committed"  # late old revision is ignored
    with Session(engine) as session:
        docs = session.scalars(
            select(Document).where(Document.logical_id == logical_id).order_by(Document.version)
        ).all()
        events = session.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.entity_id == logical_id)
            .order_by(OutboxEvent.entity_version)
        ).all()
        assert [d.version for d in docs] == [1, 2]
        assert [e.entity_version for e in events] == [1, 2]
        assert [e.event_type for e in events] == ["document.created", "document.updated"]
        assert docs[1].body_text == second_item.body_text
        assert all(e.evidence_ids == [str(record_id)] for e in events)
    print(
        "PASS document PG: two transactions, busy create/update, rollback, duplicate and old revision"
    )


def main() -> int:
    admin = create_engine(get_settings().database_url, isolation_level="AUTOCOMMIT")
    assert admin.dialect.name == "postgresql", "real PostgreSQL required"
    database = "intel_concurrency_" + uuid.uuid4().hex
    test_engine = None
    created = False
    try:
        with admin.connect() as connection:
            connection.execute(text(f'CREATE DATABASE "{database}"'))
        created = True
        test_engine = create_engine(admin.url.set(database=database), pool_size=4)
        Base.metadata.create_all(test_engine)
        with Session(test_engine) as session:
            records = []
            for code in ("cve_project", "nvd", "cisa_kev"):
                source = Source(code=code, name=code, adapter="fixture", category="test_fixture")
                session.add(source)
                session.flush()
                record = SourceRecord(
                    source_id=source.id,
                    native_id=code,
                    content_hash="a" * 64,
                    raw_object_uri="isolated-test-only",
                    content_type="application/json",
                )
                session.add(record)
                session.flush()
                records.append(record.id)
            session.commit()

        def apply(session: Session, source: str, cve: str) -> None:
            index = ("cve", "nvd", "kev").index(source)
            record = session.get(SourceRecord, records[index])
            assert record is not None
            item = ParsedIntelItem(
                identifiers=(IdentifierInput(identifier_type="CVE", identifier_value=cve),),
                source_record_id=record.id,
                title="isolated fixture",
                summary="fixture",
                modified_at=datetime(2035, 1, 1, tzinfo=UTC),
            )
            if source == "cve":
                upsert_cve(session, item, record)
            elif source == "nvd":
                upsert_nvd_item(session, item, record)
            else:
                upsert_kev_entry(
                    session,
                    cve_id=cve,
                    vendor="fixture",
                    product="fixture",
                    date_added=None,
                    due_date=None,
                    known_ransomware=None,
                    required_action=None,
                    source_record=record,
                )
            session.flush()

        def attempt(source: str, cves: tuple[str, ...]) -> str:
            with Session(test_engine) as session:
                session.execute(text("SET LOCAL lock_timeout = '2s'"))
                session.execute(text("SET LOCAL statement_timeout = '4s'"))
                try:
                    for cve in cves:
                        apply(session, source, cve)
                    session.commit()
                    return "committed"
                except IngestionBusyError:
                    session.rollback()
                    return "busy"

        pairs = [("cve", "nvd"), ("nvd", "kev"), ("kev", "cve")]
        with ThreadPoolExecutor(max_workers=2) as executor:
            # Check the complete busy path against durable cursor/run state, not
            # just an upsert exception. Acquisition precedes any upstream check.
            with Session(test_engine) as session:
                source_id = session.get(SourceRecord, records[1]).source_id
                checkpoint = SourceCheckpoint(
                    source_id=source_id,
                    cursor_type="fake_cursor",
                    observed_cursor="before",
                    committed_cursor="before",
                    consecutive_failures=0,
                )
                run = IngestRun(source_id=source_id, status="queued")
                session.add_all([checkpoint, run])
                session.commit()
                checkpoint_id, run_id = checkpoint.id, run.id

            def busy_run():
                with Session(test_engine) as session:
                    try:
                        asyncio.run(
                            IngestionRunner(session).run_source(
                                "nvd",
                                NeverCollect(),
                                NeverFetch(),
                                ingest_run=session.get(IngestRun, run_id),
                            )
                        )
                    except IngestionBusyError as exc:
                        _mark_job_failed(session, str(run_id), exc)
                        return "busy"
                    raise AssertionError("runner unexpectedly passed the occupied gate")

            with Session(test_engine) as first:
                acquire_write_gate(first)
                assert executor.submit(busy_run).result(timeout=5) == "busy"
                first.rollback()
            with Session(test_engine) as session:
                checkpoint = session.get(SourceCheckpoint, checkpoint_id)
                run = session.get(IngestRun, run_id)
                assert checkpoint.observed_cursor == checkpoint.committed_cursor == "before"
                assert checkpoint.last_checked_at is None
                assert checkpoint.consecutive_failures == 0
                assert run.status == "failed" and run.error_type == "IngestionBusyError"
                assert run.finished_at is not None and run.records_failed == 0

            for index, (winner, other) in enumerate(pairs):
                cve = f"CVE-2035-{10000 + index}"
                with Session(test_engine) as first:
                    apply(first, winner, cve)
                    started = time.monotonic()
                    assert executor.submit(attempt, other, (cve,)).result(timeout=5) == "busy"
                    assert time.monotonic() - started < 3
                    first.commit()
                assert attempt(other, (cve,)) == "committed"
            # Existing entity contention and opposite entity order in one batch.
            ids = ("CVE-2035-10000", "CVE-2035-10001")
            with Session(test_engine) as first:
                for cve in ids:
                    apply(first, "cve", cve)
                assert executor.submit(attempt, "nvd", tuple(reversed(ids))).result(5) == "busy"
                first.commit()
            assert attempt("nvd", tuple(reversed(ids))) == "committed"
            # Rollback releases the gate; no phantom entity or business events.
            with Session(test_engine) as first:
                apply(first, "cve", "CVE-2035-10003")
                first.rollback()

            # Independently exercise the other multi-row write API: concurrent
            # overlapping ACKs in opposite input order must share a lock order.
            with Session(test_engine) as session:
                event_ids = list(session.scalars(select(OutboxEvent.id).limit(2)))
            barrier = Barrier(2)

            def acknowledge(ids: list[uuid.UUID]) -> None:
                with Session(test_engine) as session:
                    session.execute(text("SET LOCAL lock_timeout = '2s'"))
                    session.execute(text("SET LOCAL statement_timeout = '4s'"))
                    barrier.wait(timeout=3)
                    acknowledge_events("b", EventAcknowledgement(event_ids=ids), session, True)

            acknowledgements = [
                executor.submit(acknowledge, event_ids),
                executor.submit(acknowledge, list(reversed(event_ids))),
            ]
            for future in acknowledgements:
                future.result(timeout=5)
            assert attempt("kev", ("CVE-2035-10003",)) == "committed"
            # Gate also protects runner work before any row locks are acquired.
            with Session(test_engine) as first:
                acquire_write_gate(first)
                assert executor.submit(attempt, "kev", (ids[0],)).result(5) == "busy"
                first.rollback()

        with Session(test_engine) as session:
            assert session.scalar(select(func.count()).select_from(EventReceipt)) == 2
            assert session.scalar(select(func.count()).select_from(Vulnerability)) == 4
            assert session.scalar(select(func.count()).select_from(Identifier)) == 4
            events = session.scalars(select(OutboxEvent)).all()
            for entity in session.scalars(select(Vulnerability)):
                versions = sorted(e.entity_version for e in events if e.entity_id == entity.id)
                assert versions == list(range(1, entity.entity_version + 1)), versions

        # Offline capacity baseline only: two explicitly serial source batches,
        # same 100 CVEs, actual PostgreSQL writes/commits. Excludes discovery,
        # HTTP limits, parser/raw I/O and broker scheduling; cannot justify live
        # source enablement on its own. A fixed bound is a test budget, not an SLO.
        cves = tuple(f"CVE-2035-{20000 + index}" for index in range(100))
        timings = {}
        for source in ("cve", "nvd"):
            started = time.monotonic()
            assert attempt(source, cves) == "committed"
            elapsed = time.monotonic() - started
            assert elapsed < 20, "offline capacity sample exceeded its bounded budget"
            timings[source] = round(elapsed, 4)
        with Session(test_engine) as session:
            assert session.scalar(select(func.count()).select_from(Vulnerability)) == 104
            for entity in session.scalars(
                select(Vulnerability).where(Vulnerability.canonical_cve.in_(cves))
            ):
                assert entity.entity_version == 2
        print(
            json.dumps(
                {
                    "capacity_scope": "offline PG upsert only; NOT live cadence acceptance",
                    "sources": 2,
                    "entities": 100,
                    "writes": 200,
                    "serial_batch_seconds": timings,
                    "writes_per_second": round(200 / sum(timings.values()), 2),
                    "serial_busy_count": 0,
                    "live_second_source_enablement": "blocked_pending_live_capacity",
                }
            )
        )
        print(
            "PASS real PG: insert races, same-CVE contention, opposite batch/ACK order, rollback release, busy run/cursor preservation, monotonic versions; no deadlock in tested scenarios"
        )
        check_documents(test_engine, records[0])
        return 0
    finally:
        if test_engine is not None:
            test_engine.dispose()
        if created:
            assert database.startswith("intel_concurrency_") and len(database) == 50
            with admin.connect() as connection:
                connection.execute(text(f'DROP DATABASE "{database}" WITH (FORCE)'))
            print("Removed only the disposable concurrency database created by this run.")
        admin.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
