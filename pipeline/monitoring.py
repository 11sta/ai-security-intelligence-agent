"""Source-scoped read-only diagnostics, not a daemon liveness or quality verdict."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from pipeline.persistence.models import IngestRun, Source, SourceCheckpoint, SourceRecord


def _utc(value: datetime) -> datetime:
    # SQLite drops timezone information; A timestamps are defined as UTC.
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def source_snapshot(
    session: Session,
    *,
    source_code: str,
    include_test_data: bool = False,
    now: datetime | None = None,
) -> dict[str, object]:
    """Use a fresh, caller-owned consistent read transaction; never flush/commit.

    CLI enforces PostgreSQL READ ONLY/REPEATABLE READ. An embedded caller must
    supply equivalent isolation. Counts cover stored records, not upstream data
    never captured. No payloads, URLs, raw paths or exception text are exposed.
    """
    if session.new or session.dirty or session.deleted:
        raise ValueError("monitor requires a session without pending changes")
    if not source_code or len(source_code) > 100:
        raise ValueError("explicit bounded source code required")
    moment = _utc(now or datetime.now(UTC))
    with session.no_autoflush:
        source = session.scalar(select(Source).where(Source.code == source_code))
        if source is None:
            raise ValueError("selected source unavailable")
        # Keep the four predicates identical to A's public query visibility,
        # including SQL JSON boolean conversion; never depend on Python truthiness.
        fixture = (
            session.scalar(
                select(Source.id).where(
                    Source.id == source.id,
                    or_(
                        Source.code == "cve_fixture",
                        Source.code.startswith("mvp_fixture_", autoescape=True),
                        Source.category == "test_fixture",
                        Source.config["test_data"].as_boolean().is_(True),
                    ),
                )
            )
            is not None
        )
        if fixture and not include_test_data:
            raise ValueError("selected source unavailable")
        checkpoints = list(
            session.scalars(
                select(SourceCheckpoint)
                .where(SourceCheckpoint.source_id == source.id)
                .order_by(SourceCheckpoint.cursor_type)
                .limit(21)
            )
        )
        if len(checkpoints) > 20:
            raise ValueError("checkpoint budget exceeded; no partial healthy result")
        latest = session.scalar(
            select(IngestRun)
            .where(IngestRun.source_id == source.id)
            .order_by(IngestRun.started_at.desc(), IngestRun.id.desc())
            .limit(1)
        )
        run_counts = {
            str(status): int(count)
            for status, count in session.execute(
                select(IngestRun.status, func.count())
                .where(IngestRun.source_id == source.id)
                .group_by(IngestRun.status)
            )
        }
        record_counts = {
            (str(status), bool(processed)): int(count)
            for status, processed, count in session.execute(
                select(SourceRecord.status, SourceRecord.processed, func.count())
                .where(SourceRecord.source_id == source.id)
                .group_by(SourceRecord.status, SourceRecord.processed)
            )
        }
        oldest = session.scalar(
            select(func.min(SourceRecord.first_seen_at)).where(
                SourceRecord.source_id == source.id, SourceRecord.processed.is_(False)
            )
        )

    findings: set[str] = set()

    def age(value: datetime | None) -> float | None:
        if value is None:
            return None
        seconds = (moment - _utc(value)).total_seconds()
        if seconds < 0:
            findings.add("future_timestamp")
            return None
        return seconds

    def fingerprint(value: str | None) -> str | None:
        return hashlib.sha256(value.encode()).hexdigest() if value is not None else None

    cursor_rows = []
    for checkpoint in checkpoints:
        cursor_rows.append(
            {
                "cursor_type": checkpoint.cursor_type,
                "version": checkpoint.version,
                "pending": checkpoint.observed_cursor != checkpoint.committed_cursor,
                "observed_sha256": fingerprint(checkpoint.observed_cursor),
                "committed_sha256": fingerprint(checkpoint.committed_cursor),
                "check_age_seconds": age(checkpoint.last_checked_at),
                "success_age_seconds": age(checkpoint.last_success_at),
                "consecutive_failures": checkpoint.consecutive_failures,
            }
        )
        if checkpoint.status != "active":
            findings.add("checkpoint_not_active")
        if checkpoint.consecutive_failures < 0:
            findings.add("invalid_failure_count")
    interval = source.config.get("interval_seconds")
    if type(interval) is not int or interval <= 0:
        interval = None
        findings.add("interval_unknown")
    known_runs = {"queued", "running", "completed", "failed", "busy"}
    if set(run_counts) - known_runs:
        findings.add("unknown_run_status")
    known_records = {"stored", "processed", "quarantined"}
    if {status for status, _ in record_counts} - known_records:
        findings.add("unknown_record_status")
    latest_age = age(latest.started_at) if latest else None
    finished_age = age(latest.finished_at) if latest else None
    if latest and (
        (latest.status in {"completed", "failed"} and latest.finished_at is None)
        or (latest.status in {"running", "queued"} and latest.finished_at is not None)
        or (latest.finished_at is not None and _utc(latest.finished_at) < _utc(latest.started_at))
    ):
        findings.add("inconsistent_run_times")
    pending = sum(count for (_, processed), count in record_counts.items() if not processed)
    quarantine = sum(count for (status, _), count in record_counts.items() if status == "quarantined")
    oldest_age = age(oldest)
    checked = [cp.last_checked_at for cp in checkpoints if cp.last_checked_at is not None]
    check_age = age(max(checked, key=_utc)) if checked else None
    success = [cp.last_success_at for cp in checkpoints if cp.last_success_at is not None]
    success_age = age(max(success, key=_utc)) if success else None
    if not source.enabled:
        health = "disabled"
    elif (
        source.config.get("implementation_status") != "ready"
        or source.config.get("verification_status") != "sample_validated"
    ):
        health = "not_ready"
    elif any(cp.consecutive_failures > 0 for cp in checkpoints) or (
        latest and latest.status in {"failed", "busy"}
    ):
        health = "degraded"
    elif findings - {"interval_unknown"}:
        health = "unknown"
    elif check_age is None:
        health = "never_checked"
    elif interval is None:
        health = "unknown"
    elif check_age > interval * 2 or success_age is None or success_age > interval * 2:
        health = "stale"
    elif pending or any(row["pending"] for row in cursor_rows):
        health = "pending_processing"
    else:
        health = "recent_success"
    return {
        "schema_version": "a-source-monitor/1",
        "source_code": source.code,
        "test_data": fixture,
        "checked_at": moment.isoformat(),
        "health": health,
        "interval_seconds": interval,
        "check_age_seconds": check_age,
        "success_age_seconds": success_age,
        "cursors": cursor_rows,
        "latest_run": (
            {
                "id": str(latest.id),
                "status": latest.status if latest.status in known_runs else "unknown",
                "start_age_seconds": latest_age,
                "finish_age_seconds": finished_age,
            }
            if latest
            else None
        ),
        "runs": {status: run_counts.get(status, 0) for status in sorted(known_runs)},
        "unknown_runs": sum(n for status, n in run_counts.items() if status not in known_runs),
        "records": {
            "total": sum(record_counts.values()),
            "unprocessed": pending,
            "quarantined": quarantine,
            "oldest_unprocessed_age_seconds": oldest_age,
        },
        "findings": sorted(findings),
        "process_liveness_verified": False,
        "continuous_monitoring_verified": False,
        "consumer_backlog": None,
        "consumer_backlog_reason": "outbox_has_no_source_foreign_key",
        "human_quality_verified": False,
    }
