"""Checkpoint persistence for the two-phase ingestion cursor.

Two cursors must stay strictly separated:

* ``observed_cursor``  — how far upstream has progressed (reported by the collector).
* ``committed_cursor`` — everything up to here is reliably persisted locally.

The runner advances ``committed_cursor`` only after a batch has fully succeeded.
This is what prevents a mid-batch crash from silently dropping unparsed records.
"""

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.persistence.models import Source, SourceCheckpoint


def _now() -> datetime:
    return datetime.now(UTC)


def get_checkpoint(
    session: Session,
    source: Source,
    cursor_type: str,
) -> SourceCheckpoint | None:
    return session.scalar(
        select(SourceCheckpoint).where(
            SourceCheckpoint.source_id == source.id,
            SourceCheckpoint.cursor_type == cursor_type,
        )
    )


def ensure_checkpoint(
    session: Session,
    source: Source,
    cursor_type: str,
) -> SourceCheckpoint:
    checkpoint = get_checkpoint(session, source, cursor_type)
    if checkpoint is None:
        checkpoint = SourceCheckpoint(
            source_id=source.id,
            cursor_type=cursor_type,
            status="active",
            consecutive_failures=0,
            version=1,
        )
        session.add(checkpoint)
        session.flush()
    return checkpoint


def record_check_success(
    session: Session,
    checkpoint: SourceCheckpoint,
    *,
    observed_cursor: str | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
    changed: bool = False,
) -> None:
    """Record that the upstream was checked successfully (which may be a no-op)."""
    checkpoint.last_checked_at = _now()
    checkpoint.last_success_at = _now()
    checkpoint.consecutive_failures = 0
    if observed_cursor is not None:
        checkpoint.observed_cursor = observed_cursor
    if etag is not None:
        checkpoint.etag = etag
    if last_modified is not None:
        checkpoint.last_modified = last_modified
    if changed:
        checkpoint.last_change_at = _now()


def record_check_failure(
    session: Session,
    checkpoint: SourceCheckpoint,
) -> None:
    checkpoint.last_checked_at = _now()
    checkpoint.consecutive_failures = (checkpoint.consecutive_failures or 0) + 1
    if checkpoint.consecutive_failures >= 3:
        checkpoint.status = "degraded"


def commit_processing(
    session: Session,
    checkpoint: SourceCheckpoint,
    *,
    committed_cursor: str,
) -> None:
    """Advance the committed cursor only after a batch has fully persisted."""
    checkpoint.committed_cursor = committed_cursor
    checkpoint.version = (checkpoint.version or 1) + 1
    checkpoint.last_success_at = _now()
