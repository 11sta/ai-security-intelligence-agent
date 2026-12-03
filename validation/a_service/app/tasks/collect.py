"""Celery entry points for source collection.

All real work lives in :func:`execute_collect_job`, which takes an explicit
``Session`` and is therefore unit-testable with no broker, worker or Redis. The
Celery tasks are deliberately thin wrappers that open a session and delegate.

Dispatch is best-effort on purpose: the ``queued`` ``IngestRun`` row is the durable
record, so a broker outage degrades to "job waits in the queue" rather than
"request failed".
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.collectors.factory import build_pipeline
from app.config import get_settings
from app.db import SessionLocal
from app.ingestion.runner import IngestionRunner, IngestionRunResult
from app.models import IngestRun, Source, SourceCheckpoint
from app.storage.raw_store import RawEvidenceStore
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)

DEFAULT_INTERVAL_SECONDS = 900

T = TypeVar("T")


def _as_uuid(value: UUID | str) -> UUID:
    return value if isinstance(value, UUID) else UUID(str(value))


def _run_blocking(coro: Coroutine[Any, Any, T]) -> T:
    """Drive a coroutine from sync code, refusing to nest inside a live loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    coro.close()
    raise RuntimeError("collect jobs must run in a synchronous context, not inside an event loop")


def execute_collect_job(
    session: Session,
    job_id: UUID | str,
    *,
    repo_root: str,
    raw_store_root: str,
    nvd_api_key: str | None = None,
    ai_product_registry_path: str = "configs/ai_products.yaml",
) -> IngestionRunResult:
    """Run one queued collect job to completion.

    Reuses the ``queued`` ``IngestRun`` row created by the API so the job id the
    client polls reflects the real outcome.
    """
    run = session.get(IngestRun, _as_uuid(job_id))
    if run is None:
        raise ValueError(f"unknown ingest run: {job_id}")
    if run.error_type == "StaleQueueExpired":
        raise ValueError("administratively expired job cannot be redelivered; create a new job")
    source = session.get(Source, run.source_id)
    if source is None:
        raise ValueError(f"ingest run {job_id} references a missing source")

    pipeline = build_pipeline(
        source,
        repo_root=repo_root,
        nvd_api_key=nvd_api_key,
        ai_product_registry_path=ai_product_registry_path,
    )
    runner = IngestionRunner(session, RawEvidenceStore(raw_store_root), parser=pipeline.parser)
    return _run_blocking(
        runner.run_source(source.code, pipeline.collector, pipeline.fetcher, ingest_run=run)
    )


def _mark_job_failed(session: Session, job_id: str, exc: Exception) -> None:
    """Put the client-visible IngestRun into a terminal ``failed`` state.

    A failure raised *outside* the runner (unknown adapter, missing source, bad
    config) happens before the runner records anything, so without this the row would
    sit at ``queued`` forever: the client would poll a job that never ends and an
    operator would have no error to look at.
    """
    session.rollback()  # clear any aborted transaction the exception left behind
    run = session.get(IngestRun, _as_uuid(job_id))
    if run is None:
        return
    if run.error_type == "StaleQueueExpired":
        return
    run.status = "failed"
    run.finished_at = datetime.now(UTC)
    run.error_type = type(exc).__name__
    run.error_message = str(exc)
    session.commit()


@celery_app.task(name="app.tasks.collect.run_source_job")
def run_source_job(job_id: str) -> dict:
    """Celery wrapper around :func:`execute_collect_job`."""
    settings = get_settings()
    with SessionLocal() as session:
        try:
            result = execute_collect_job(
                session,
                job_id,
                repo_root=settings.repo_root,
                raw_store_root=settings.raw_store_root,
                nvd_api_key=settings.nvd_api_key,
                ai_product_registry_path=settings.ai_product_registry_path,
            )
        except Exception as exc:
            # Record the failure on the row the client polls, then re-raise: the
            # exception must never be swallowed, and Celery must still flag the task.
            _mark_job_failed(session, job_id, exc)
            raise
    return {
        "job_id": result.run_id,
        "source_code": result.source_code,
        "status": result.status,
        "records_fetched": result.records_fetched,
        "records_new": result.records_new,
        "records_duplicate": result.records_duplicate,
        "records_failed": result.records_failed,
        "error_type": result.error_type,
    }


def enqueue_source_job(job_id: str) -> bool:
    """Hand a queued job to the worker; return False (never raise) on failure."""
    # A dead broker must not fail the request; the queued row is the durable record.
    try:
        # Correlate the durable API job with the broker result so integration
        # checks can await one bounded Redis completion notification.
        run_source_job.apply_async(args=[job_id], task_id=job_id)
    except Exception:
        logger.exception("failed to enqueue collect job %s", job_id)
        return False
    return True


@celery_app.task(name="app.tasks.collect.dispatch_enabled_sources")
def dispatch_enabled_sources() -> dict:
    """Enqueue a collect job for every enabled source whose interval has elapsed."""
    dispatched: list[str] = []
    with SessionLocal() as session:
        sources = list(session.scalars(select(Source).where(Source.enabled.is_(True))))
        for source in sources:
            if not _is_due(session, source):
                continue
            run = IngestRun(source_id=source.id, status="queued")
            session.add(run)
            session.flush()
            job_id = str(run.id)
            # Commit before dispatching: the worker looks the row up in its own
            # session and must be able to see it.
            session.commit()
            if enqueue_source_job(job_id):
                dispatched.append(source.code)
    return {"dispatched": dispatched}


def _is_due(session: Session, source: Source) -> bool:
    """True when the source has never run, or its interval has elapsed."""
    interval = int((source.config or {}).get("interval_seconds") or DEFAULT_INTERVAL_SECONDS)
    last_checked = session.scalar(
        select(func.max(SourceCheckpoint.last_checked_at)).where(
            SourceCheckpoint.source_id == source.id
        )
    )
    if last_checked is None:
        return True
    if last_checked.tzinfo is None:
        last_checked = last_checked.replace(tzinfo=UTC)
    return datetime.now(UTC) - last_checked >= timedelta(seconds=interval)


__all__ = [
    "dispatch_enabled_sources",
    "enqueue_source_job",
    "execute_collect_job",
    "run_source_job",
]
