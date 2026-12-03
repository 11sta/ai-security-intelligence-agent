"""Source-specific diagnostic semantics; synthetic data never silently exposed."""

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from pipeline.monitoring import source_snapshot
from pipeline.monitoring_alerts import source_alert_preview
from pipeline.persistence.models import IngestRun, Source, SourceCheckpoint, SourceRecord
from pipeline.sources.collection import BaseCollector, CollectionBatch, CollectorCheckpoint
from pipeline.sources.legacy.factory import SourcePipeline
from tests.integration.test_kev_catalog import _catalog, _entry
from tests.integration.test_pipeline_execution import components
from tests.integration.test_processing_cycles import cycle

NOW = datetime(2026, 10, 11, 8, tzinfo=UTC)


@pytest.fixture
def monitored(session):
    source = Source(
        code="diagnostic",
        name="Synthetic diagnostic",
        category="test_fixture",
        adapter="cisa_kev_json",
        enabled=True,
        config={
            "implementation_status": "ready",
            "verification_status": "sample_validated",
            "interval_seconds": 600,
        },
    )
    session.add(source)
    session.commit()
    return source


def snapshot(session, code="diagnostic"):
    return source_snapshot(session, source_code=code, include_test_data=True, now=NOW)


def checkpoint(session, source, **kwargs):
    item = SourceCheckpoint(
        source_id=source.id,
        cursor_type="window",
        observed_cursor="secret-cursor",
        committed_cursor="secret-cursor",
        last_checked_at=NOW - timedelta(seconds=60),
        last_success_at=NOW - timedelta(seconds=60),
        **kwargs,
    )
    session.add(item)
    session.commit()
    return item


@pytest.mark.parametrize("marker", ["code", "prefix", "category", "config"])
def test_all_fixture_markers_require_opt_in(session, monitored, marker):
    monitored.category = "vulnerability"
    if marker == "code":
        monitored.code = "cve_fixture"
    elif marker == "prefix":
        monitored.code = "mvp_fixture_selected"
    elif marker == "category":
        monitored.category = "test_fixture"
    else:
        monitored.config = {**monitored.config, "test_data": True}
    session.commit()
    with pytest.raises(ValueError, match="unavailable"):
        source_snapshot(session, source_code=monitored.code)
    with pytest.raises(ValueError, match="unavailable"):
        source_alert_preview(session, source_code=monitored.code)
    assert snapshot(session, monitored.code)["test_data"] is True


def test_empty_and_disabled_and_readiness(session, monitored):
    assert snapshot(session)["health"] == "never_checked"
    monitored.enabled = False
    session.commit()
    assert snapshot(session)["health"] == "disabled"
    monitored.enabled = True
    monitored.config = {"implementation_status": "planned"}
    session.commit()
    assert snapshot(session)["health"] == "not_ready"


def test_recent_success_not_liveness_or_quality(session, monitored):
    cp = checkpoint(session, monitored)
    session.add(IngestRun(source_id=monitored.id, status="running", started_at=NOW))
    session.commit()
    result = snapshot(session)
    assert result["health"] == "recent_success"
    assert result["runs"]["running"] == 1
    assert not result["process_liveness_verified"]
    assert not result["continuous_monitoring_verified"]
    assert not result["human_quality_verified"]
    assert result["consumer_backlog"] is None
    assert result["cursors"][0]["observed_sha256"] == result["cursors"][0]["committed_sha256"]
    assert "secret-cursor" not in json.dumps(result)
    assert cp.version == 1 and not session.dirty


@pytest.mark.parametrize("interval", [None, True, "600", 0, -1])
def test_invalid_interval_is_unknown_not_healthy(session, monitored, interval):
    monitored.config = {**monitored.config, "interval_seconds": interval}
    session.commit()
    checkpoint(session, monitored)
    assert snapshot(session)["health"] == "unknown"
    assert "interval_unknown" in snapshot(session)["findings"]


def test_backlog_quarantine_and_other_source_separate(session, monitored):
    cp = checkpoint(session, monitored)
    cp.observed_cursor = "new-secret"
    session.add(Source(code="other", name="other", adapter="other", category="test_fixture"))
    session.commit()
    other = session.scalar(select(Source).where(Source.code == "other"))
    for index, (source, status, processed) in enumerate(
        [(monitored, "stored", False), (monitored, "quarantined", True), (other, "stored", False)]
    ):
        session.add(
            SourceRecord(
                source_id=source.id,
                native_id=str(index),
                content_type="application/json",
                content_hash="a" * 64,
                raw_object_uri="secret-raw-path",
                processing_error_message="secret-error",
                status=status,
                processed=processed,
                first_seen_at=NOW - timedelta(seconds=120),
            )
        )
    session.commit()
    result = snapshot(session)
    assert result["health"] == "pending_processing"
    assert result["records"] == {
        "total": 2,
        "unprocessed": 1,
        "quarantined": 1,
        "oldest_unprocessed_age_seconds": 120.0,
    }
    assert result["cursors"][0]["pending"] is True
    assert "secret" not in json.dumps(result)


def test_failed_task_with_no_visible_backlog_still_degraded(session, monitored):
    checkpoint(session, monitored)
    session.add(
        IngestRun(
            source_id=monitored.id,
            status="failed",
            started_at=NOW,
            finished_at=NOW,
            error_message="do not leak this",
        )
    )
    session.commit()
    result = snapshot(session)
    assert result["health"] == "degraded" and result["records"]["unprocessed"] == 0
    assert "do not leak" not in json.dumps(result)


def test_aware_timezone_and_future_and_staleness(session, monitored):
    cp = checkpoint(session, monitored)
    cp.last_checked_at = NOW.astimezone(timezone(timedelta(hours=8)))
    cp.last_success_at = NOW
    session.commit()
    # SQLite loses offset; test UTC conversion before the driver's serialization.
    cp.last_checked_at = NOW.astimezone(timezone(timedelta(hours=8)))
    session.flush()
    assert snapshot(session)["check_age_seconds"] == 0
    cp.last_checked_at = NOW + timedelta(seconds=1)
    session.commit()
    assert snapshot(session)["health"] == "unknown"
    assert "future_timestamp" in snapshot(session)["findings"]
    cp.last_checked_at = NOW - timedelta(seconds=1201)
    session.commit()
    assert snapshot(session)["health"] == "stale"


def test_unknown_run_and_impossible_times(session, monitored):
    checkpoint(session, monitored)
    run = IngestRun(source_id=monitored.id, status="alien", started_at=NOW)
    session.add(run)
    session.commit()
    result = snapshot(session)
    assert result["health"] == "unknown" and result["unknown_runs"] == 1
    assert "alien" not in json.dumps(result)
    run.status = "completed"
    run.finished_at = NOW - timedelta(seconds=1)
    session.commit()
    assert "inconsistent_run_times" in snapshot(session)["findings"]


@pytest.mark.parametrize("change", ["new", "dirty", "deleted"])
def test_pending_session_refused_without_flush(session, monitored, change):
    if change == "new":
        session.add(Source(code="pending", name="pending", category="test_fixture", adapter="x"))
    elif change == "dirty":
        monitored.name = "pending"
    else:
        session.delete(monitored)
    with pytest.raises(ValueError, match="pending changes"):
        snapshot(session)


def test_checkpoint_budget_refuses_partial_result(session, monitored):
    session.add_all(
        SourceCheckpoint(source_id=monitored.id, cursor_type=str(index)) for index in range(21)
    )
    session.commit()
    with pytest.raises(ValueError, match="budget exceeded"):
        snapshot(session)


async def test_real_runner_empty_success_snapshot(session, tmp_path, monitored):
    class EmptyWindow(BaseCollector):
        source_code = "cisa_kev"
        cursor_type = "modified_window"

        async def collect(self, committed_cursor, *, etag=None):
            return CollectionBatch(
                candidate_checkpoint=CollectorCheckpoint(
                    cursor_type=self.cursor_type, value="2026-10-11T00:00:00Z"
                )
            )

    monitored.code = "cisa_kev"
    session.commit()
    selected = components(_catalog([]))
    receipt, _, _ = await cycle(
        session, tmp_path, SourcePipeline(EmptyWindow(), selected.fetcher, selected.parser)
    )
    result = source_snapshot(session, source_code="cisa_kev", include_test_data=True)
    assert receipt["result"]["status"] == "completed"
    assert receipt["result"]["successful_noop"]
    assert receipt["committed_cursor"] == "2026-10-11T00:00:00Z"
    assert result["health"] == "recent_success"
    assert result["records"]["total"] == 0
    assert not result["cursors"][0]["pending"]
    preview = source_alert_preview(session, source_code="cisa_kev", include_test_data=True)
    assert preview["candidates"] == []
    assert not preview["source_down_verified"] and not preview["notifications_sent"]


async def test_real_runner_processed_snapshot(session, tmp_path, monitored):
    monitored.code = "cisa_kev"
    session.commit()
    await cycle(session, tmp_path, components(_catalog([_entry("CVE-2024-1708")])))
    result = source_snapshot(session, source_code="cisa_kev", include_test_data=True)
    assert result["health"] == "recent_success"
    assert result["records"]["total"] == 1 and result["records"]["unprocessed"] == 0


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("failed", "latest_task_failed"),
        ("busy", "latest_task_busy"),
        ("never", "check_not_observed"),
        ("stale", "recent_success_not_observed"),
        ("pending", "observed_cursor_not_committed"),
        ("stored", "stored_records_pending"),
        ("quarantine", "quarantine_requires_review"),
        ("uncertain", "diagnostic_uncertainty"),
        ("disabled", "source_disabled"),
        ("not_ready", "source_not_admitted"),
    ],
)
def test_alert_candidates_are_review_only(session, monitored, condition, expected):
    cp = checkpoint(session, monitored) if condition != "never" else None
    if condition in {"failed", "busy"}:
        session.add(
            IngestRun(source_id=monitored.id, status=condition, started_at=NOW, finished_at=NOW)
        )
    elif condition == "stale":
        cp.last_checked_at = NOW - timedelta(seconds=1201)
    elif condition == "pending":
        cp.observed_cursor = "secret-different-cursor"
    elif condition in {"stored", "quarantine"}:
        session.add(
            SourceRecord(
                source_id=monitored.id,
                native_id="synthetic",
                content_type="application/json",
                content_hash="a" * 64,
                raw_object_uri="secret-raw-path",
                processing_error_message="secret-exception",
                status="quarantined" if condition == "quarantine" else "stored",
                processed=condition == "quarantine",
                first_seen_at=NOW,
            )
        )
    elif condition == "uncertain":
        cp.last_checked_at = NOW + timedelta(seconds=1)
    elif condition == "disabled":
        monitored.enabled = False
    elif condition == "not_ready":
        monitored.config = {**monitored.config, "verification_status": "candidate"}
    session.commit()
    result = source_alert_preview(
        session, source_code="diagnostic", include_test_data=True, now=NOW
    )
    assert expected in {candidate["code"] for candidate in result["candidates"]}
    assert len(result["candidates"]) <= 8
    assert not result["notifications_sent"] and not result["recovery_requested"]
    assert not result["database_written"] and not result["source_down_verified"]
    assert not session.new and not session.dirty and not session.deleted
    assert "secret" not in json.dumps(result)
    assert "parse_failure_rate" in result["unsupported_metrics"]


def test_alert_condition_keys_stable_and_source_scoped(session, monitored):
    cp = checkpoint(session, monitored)
    cp.observed_cursor = "pending"
    cp.consecutive_failures = 2
    session.commit()
    first = source_alert_preview(session, source_code="diagnostic", include_test_data=True, now=NOW)
    second = source_alert_preview(
        session, source_code="diagnostic", include_test_data=True, now=NOW + timedelta(seconds=1)
    )
    assert first["candidates"] == second["candidates"]
    assert not first["persistent_deduplication"]
    assert "consecutive_check_failures" in {item["code"] for item in first["candidates"]}
    monitored.code = "second-source"
    session.commit()
    other = source_alert_preview(
        session, source_code="second-source", include_test_data=True, now=NOW
    )
    assert {item["condition_key"] for item in first["candidates"]}.isdisjoint(
        item["condition_key"] for item in other["candidates"]
    )
