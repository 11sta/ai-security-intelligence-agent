"""Expire explicitly selected abandoned queued jobs without deleting audit history.

Default is dry-run. Apply requires all worker inspection responses, absence from
active/reserved/scheduled work, exact job IDs, queued status, and age >= one day.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select

from app.db import SessionLocal
from app.models import IngestRun
from app.tasks.celery_app import celery_app


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job-id", action="append", required=True, type=UUID)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    inspector = celery_app.control.inspect(timeout=3)
    snapshots = [inspector.active(), inspector.reserved(), inspector.scheduled()]
    if any(not snapshot for snapshot in snapshots):
        raise RuntimeError("worker inspection unavailable; no reconciliation allowed")
    rendered = str(snapshots)
    now = datetime.now(UTC)
    with SessionLocal.begin() as session:
        rows = list(
            session.scalars(
                select(IngestRun).where(IngestRun.id.in_(args.job_id)).with_for_update()
            )
        )
        if {row.id for row in rows} != set(args.job_id):
            raise ValueError("selected jobs not found; no changes")
        for row in rows:
            if str(row.id) in rendered:
                raise ValueError("selected job appears in worker work; no changes")
            if row.status != "queued" or row.finished_at is not None:
                raise ValueError("selected job is not abandoned queued work; no changes")
            started = (
                row.started_at.replace(tzinfo=UTC)
                if row.started_at.tzinfo is None
                else row.started_at
            )
            if now - started < timedelta(days=1):
                raise ValueError("selected job is too recent; no changes")
        for row in rows:
            print(f"{'EXPIRE' if args.apply else 'DRY-RUN'} {row.id} queued since {row.started_at}")
            if args.apply:
                row.status = "failed"
                row.finished_at = now
                row.error_type = "StaleQueueExpired"
                row.error_message = "Administrative expiry of abandoned queue row; not a measured collection failure. Submit a new job for explicit retry."
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
