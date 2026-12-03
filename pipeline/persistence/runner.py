"""Ingestion runner: the single orchestration point shared by all sources.

The runner owns the state machine. A collector only reports *what changed*; this
runner is responsible for the ordering that makes the pipeline recoverable:

    1. load source config + committed cursor
    2. open (or adopt) an ingest_run
    3. collector.collect(committed_cursor) -> CollectionBatch
    4. for each CollectedItem: download + hash + persist raw evidence
    5. write source_record (idempotent by content hash)
    6. parser + entity upsert + outbox
    7. commit processing cursor ONLY after the batch fully succeeds
    8. close ingest_run

Raw persistence happens before any parse, and the checkpoint advances last.
"""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.persistence import checkpoint as checkpoint_api
from pipeline.persistence.models import IngestRun, Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.persistence.version_review import CnaVersionReviewRequired, retain_version_review
from pipeline.persistence.write_gate import acquire_write_gate
from pipeline.sources.collection import BaseCollector, CollectedItem
from pipeline.sources.errors import DataCollectorError

logger = logging.getLogger("app.ingestion.runner")  # Preserve existing log routing.


class RawContentFetcher(Protocol):
    """Downloads raw bytes for a CollectedItem.

    Kept as a protocol so collectors can supply their own fetch logic while the
    runner stays source-agnostic. A Git collector fetches blob bytes; an API
    collector fetches a JSON body; a file collector reads a file.
    """

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        """Return (content_bytes, content_type)."""


class SourceParser(Protocol):
    """Parses raw bytes into a neutral parsed contract, then upserts the entity.

    The callback writes through the supplied session; it must not commit or
    advance checkpoints. Pure source parsing precedes its business writes.
    A parse failure leaves raw evidence retained; the runner owns savepoints.
    """

    def parse_and_upsert(
        self,
        session: Session,
        content: bytes,
        source_record: SourceRecord,
    ) -> None:
        """Parse ``content`` and apply it to the entity model in ``session``."""


@dataclass
class IngestionRunResult:
    source_code: str
    run_id: str
    status: str
    records_fetched: int = 0
    records_new: int = 0
    records_duplicate: int = 0
    records_quarantined: int = 0
    records_failed: int = 0
    error_type: str | None = None
    error_message: str | None = None
    successful_noop: bool = False
    committed_cursor: str | None = None


class IngestionRunner:
    """Orchestrates one source run end-to-end with two-phase checkpointing."""

    def __init__(
        self,
        session: Session,
        raw_store: RawEvidenceStore | None = None,
        parser: SourceParser | None = None,
    ) -> None:
        self.session = session
        self.raw_store = raw_store or RawEvidenceStore()
        self.parser = parser

    async def run_source(
        self,
        source_code: str,
        collector: BaseCollector,
        fetcher: RawContentFetcher,
        ingest_run: IngestRun | None = None,
    ) -> IngestionRunResult:
        source = self.session.scalar(select(Source).where(Source.code == source_code))
        if source is None:
            raise ValueError(f"unknown source: {source_code}")

        # Acquire before checkpoint/run writes as well as entity locks. A second
        # source never waits while holding an inverse-order row lock.
        acquire_write_gate(self.session)
        cursor_type = collector.cursor_type
        checkpoint = checkpoint_api.ensure_checkpoint(self.session, source, cursor_type)

        ingest_run = self._open_run(source, ingest_run)
        self.session.flush()

        result = IngestionRunResult(
            source_code=source_code,
            run_id=str(ingest_run.id),
            status="running",
        )

        try:
            batch = await collector.collect(
                checkpoint.committed_cursor,
                etag=checkpoint.etag,
            )
            result.records_fetched = len(batch.items)

            # Record that the upstream was checked successfully (even on no-op).
            checkpoint_api.record_check_success(
                self.session,
                checkpoint,
                observed_cursor=batch.candidate_checkpoint.value,
                etag=batch.candidate_checkpoint.etag,
                last_modified=batch.candidate_checkpoint.last_modified,
                changed=batch.candidate_checkpoint.changed,
            )
            self.session.flush()

            if batch.successful_noop or not batch.items:
                result.status = "completed"
                result.successful_noop = True
                # A window-based source (``modified_window``) must still advance its
                # committed cursor on a no-op: an empty window is a *successful* scan
                # of [start, end], and leaving the cursor behind would grow the window
                # on every run until it exceeds the upstream range limit (NVD caps at
                # 120 days). Git/etag sources are unaffected: their candidate value
                # equals the committed one on a genuine no-op, so nothing moves.
                candidate = batch.candidate_checkpoint.value
                if candidate and candidate != checkpoint.committed_cursor:
                    checkpoint_api.commit_processing(
                        self.session,
                        checkpoint,
                        committed_cursor=candidate,
                    )
                    result.committed_cursor = candidate
                self._finish_run(ingest_run, result)
                self.session.commit()
                return result

            # Persist every item; raw evidence lands before any downstream parse.
            for item in batch.items:
                source_record: SourceRecord | None = None
                try:
                    content, content_type = await fetcher.fetch(item)
                    raw_ref = self.raw_store.put(
                        source_code=source_code,
                        native_id=item.native_id,
                        content=content,
                        content_type=content_type,
                    )
                    source_record, was_duplicate = self._persist_source_record(source, item, raw_ref)
                    if was_duplicate:
                        # An identical *and already processed* version already exists:
                        # nothing left to do for this item.
                        result.records_duplicate += 1
                        continue
                    if source_record.processed:
                        # Content is already stored AND processed (e.g. a retry after a
                        # commit that succeeded downstream but failed to advance the
                        # cursor): treat as duplicate rather than re-parse.
                        result.records_duplicate += 1
                        continue
                    result.records_new += 1

                    # Parse + upsert happen only after the raw evidence and the
                    # source_record are flushed; a parser failure is a per-item
                    # failure (cursor stays put) but the raw bytes are already safe.
                    # A per-item SAVEPOINT prevents a parser that writes some ORM
                    # rows and then raises from leaking partial business data into
                    # the outer batch transaction. The source_record was flushed
                    # before this savepoint, so raw evidence survives the rollback
                    # and can be replayed; parse/upsert/outbox/processed are atomic.
                    with self.session.begin_nested():
                        if self.parser is not None:
                            self.parser.parse_and_upsert(self.session, content, source_record)
                        source_record.processed = True
                        source_record.status = "processed"
                except CnaVersionReviewRequired as exc:
                    result.records_failed += 1
                    if source_record is None:
                        logger.warning("version review has no source record: %s", item.native_id)
                        continue
                    # The parser savepoint has rolled back. Retain only a
                    # source-scoped audit snapshot, never partial business facts.
                    try:
                        with self.session.begin_nested():
                            retain_version_review(
                                self.session, record=source_record, raw=content, review=exc.review
                            )
                            source_record.status = "review_required"
                            source_record.processed = False
                            source_record.processing_error_type = type(exc).__name__
                            source_record.processing_error_message = str(exc)
                    except Exception:  # noqa: BLE001 - preserve unknown failure, no cursor advance
                        logger.exception("failed retaining version review for %s", item.native_id)
                except DataCollectorError as exc:
                    # A deterministic record-shape failure is safe to quarantine:
                    # raw evidence remains addressable, the reason is queryable,
                    # and this one bad item no longer pins the source checkpoint.
                    if source_record is None:
                        result.records_failed += 1
                        logger.warning("failed item %s before raw persistence: %s", item.native_id, exc)
                        continue
                    source_record.status = "quarantined"
                    source_record.processed = True
                    source_record.processing_error_type = type(exc).__name__
                    source_record.processing_error_message = str(exc)[:4000]
                    source_record.quarantined_at = datetime.now(UTC)
                    result.records_quarantined += 1
                    logger.warning("quarantined item %s: %s", item.native_id, exc)
                except Exception as exc:  # noqa: BLE001 - record and continue
                    result.records_failed += 1
                    logger.warning("failed item %s: %s", item.native_id, exc)

            if result.records_failed > 0:
                # Any failed item means we must NOT advance the committed cursor,
                # otherwise the failing record would be silently dropped on the
                # next run. Already-persisted records stay (at-least-once). A
                # record whose parser failed is stored-but-unprocessed, so the
                # next run re-uses it (the duplicate short-circuit keys on
                # ``processed``, not merely content-hash) and re-runs the parser,
                # recovering its business data and outbox event (I7).
                result.status = "failed"
                result.error_type = "PartialFailure"
                result.error_message = f"{result.records_failed} items failed"
                self._finish_run(ingest_run, result)
                self.session.commit()
                return result

            # The committed cursor advances only now that the whole batch is saved.
            checkpoint_api.commit_processing(
                self.session,
                checkpoint,
                committed_cursor=batch.candidate_checkpoint.value,
            )
            result.committed_cursor = batch.candidate_checkpoint.value
            result.status = "completed"
            self._finish_run(ingest_run, result)
            self.session.commit()
            return result

        except Exception as exc:  # noqa: BLE001
            checkpoint_api.record_check_failure(self.session, checkpoint)
            result.status = "failed"
            result.error_type = type(exc).__name__
            result.error_message = str(exc)
            self._finish_run(ingest_run, result)
            self.session.commit()
            return result

    def _open_run(self, source: Source, ingest_run: IngestRun | None) -> IngestRun:
        """Start a run, adopting the caller's ``queued`` record when one is given.

        The API writes a ``queued`` IngestRun before dispatching so the client has a
        job id to poll. The worker must take that same row over rather than insert a
        second one — otherwise the polled id would sit at ``queued`` forever while the
        real work happened on an invisible row.
        """
        if ingest_run is None:
            run = IngestRun(source_id=source.id, status="running")
            self.session.add(run)
            return run

        if ingest_run.source_id != source.id:
            raise ValueError(f"ingest_run {ingest_run.id} does not belong to source {source.code!r}")
        # Re-running a previously failed job must not inherit stale error state.
        ingest_run.status = "running"
        ingest_run.started_at = datetime.now(UTC)
        ingest_run.finished_at = None
        ingest_run.error_type = None
        ingest_run.error_message = None
        return ingest_run

    @staticmethod
    def _finish_run(ingest_run: IngestRun, result: IngestionRunResult) -> None:
        """Copy the terminal outcome onto the ORM row (single source of truth)."""
        ingest_run.status = result.status
        ingest_run.finished_at = datetime.now(UTC)
        ingest_run.records_fetched = result.records_fetched
        ingest_run.records_new = result.records_new
        ingest_run.records_duplicate = result.records_duplicate
        ingest_run.records_quarantined = result.records_quarantined
        ingest_run.records_failed = result.records_failed
        if result.error_type is not None:
            ingest_run.error_type = result.error_type
        if result.error_message is not None:
            ingest_run.error_message = result.error_message

    def _persist_source_record(
        self,
        source: Source,
        item: CollectedItem,
        raw_ref: RawObjectRef,
    ) -> tuple[SourceRecord, bool]:
        """Write a source_record keyed by content hash.

        Returns ``(record, was_duplicate)``:

        * ``(new_record, False)`` for a brand-new version,
        * ``(existing_record, False)`` for a stored-but-not-yet-processed version
          (a retry of an item whose parser failed mid-batch) — the caller must
          re-run the parser and then mark it processed,
        * ``(existing_record, True)`` for an identical *and already processed*
          version — nothing left to do.

        This is what makes a retry able to recover the business data and outbox
        event for an item that failed *after* its content was stored (I7): the
        duplicate short-circuit now keys on "processed", not merely "stored".
        """
        existing = self.session.scalar(
            select(SourceRecord).where(
                SourceRecord.source_id == source.id,
                SourceRecord.native_id == item.native_id,
                SourceRecord.content_hash == raw_ref.sha256,
            )
        )
        if existing is not None:
            if existing.processed:
                existing.last_seen_at = datetime.now(UTC)
                return existing, True
            # Stored but not processed: reuse this row so the parser can complete it.
            existing.last_seen_at = datetime.now(UTC)
            return existing, False

        record = SourceRecord(
            source_id=source.id,
            native_id=item.native_id,
            canonical_url=item.source_locator,
            source_published_at=item.published_at,
            source_modified_at=item.modified_at,
            content_type=raw_ref.content_type,
            content_hash=raw_ref.sha256,
            raw_object_uri=raw_ref.uri,
            status="stored",
            processed=False,
        )
        self.session.add(record)
        self.session.flush()
        return record, False
