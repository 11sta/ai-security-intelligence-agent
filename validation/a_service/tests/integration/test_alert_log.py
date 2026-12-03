"""Local alert history from real A diagnostics; synthetic evidence only."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from pipeline.alert_log import query_alert_logs, record_source_alerts, render_alert_logs
from pipeline.persistence.models import IngestRun, Source, SourceCheckpoint
from pipeline.storage import EvidenceStore

NOW = datetime(2026, 10, 11, 8, tzinfo=UTC)


@pytest.fixture
def log_case(session, tmp_path):
    source = Source(
        code="diagnostic",
        name="Synthetic",
        category="test_fixture",
        enabled=True,
        adapter="cisa_kev_json",
        config={
            "implementation_status": "ready",
            "verification_status": "sample_validated",
            "interval_seconds": 600,
        },
    )
    session.add(source)
    session.flush()
    session.add(
        SourceCheckpoint(
            source_id=source.id,
            cursor_type="window",
            observed_cursor="secret-cursor",
            committed_cursor="secret-cursor",
            last_checked_at=NOW,
            last_success_at=NOW,
        )
    )
    session.add(
        IngestRun(
            source_id=source.id,
            status="failed",
            started_at=NOW,
            finished_at=NOW,
            error_type="RuntimeError",
            error_message="private-error-body",
        )
    )
    session.commit()
    return EvidenceStore(tmp_path), source


def write(session, case, request="one", **kwargs):
    return record_source_alerts(
        session,
        store=case[0],
        request=request,
        source_code=case[1].code,
        target_sha256="a" * 64,
        record_local=True,
        include_test_data=True,
        now=NOW,
        **kwargs,
    )


def test_structure_human_reading_filters_and_no_db_change(session, log_case):
    before = session.scalar(select(SourceCheckpoint)).committed_cursor
    result = write(session, log_case)
    assert result["record"]["conditions"][0]["code"] == "latest_task_failed"
    path = log_case[0].review_root / result["log"]
    assert "最近一次采集任务失败" in path.read_text(encoding="utf-8")
    assert "private-error-body" not in path.read_text(encoding="utf-8")
    assert "secret-cursor" not in path.read_text(encoding="utf-8")
    assert query_alert_logs(log_case[0])["items"] == []
    query = query_alert_logs(
        log_case[0],
        include_test_data=True,
        source_code="diagnostic",
        severity="warning",
        since=NOW,
        until=NOW,
        target_sha256="a" * 64,
    )
    assert query["items"][0]["record"] == result["record"]
    assert "最近一次采集任务失败" in render_alert_logs(query)
    assert (
        query_alert_logs(log_case[0], include_test_data=True, target_sha256="b" * 64)["items"] == []
    )
    assert query_alert_logs(log_case[0], include_test_data=True, source_code="other")["items"] == []
    assert (
        query_alert_logs(log_case[0], include_test_data=True, since=NOW + timedelta(seconds=1))[
            "items"
        ]
        == []
    )
    assert not session.new and not session.dirty and not session.deleted
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == before
    assert result["database_written"] is False and result["notifications_sent"] is False


def test_default_no_files_and_fixture_denied(session, log_case):
    for kwargs, error in [({}, PermissionError), ({"record_local": True}, ValueError)]:
        with pytest.raises(error):
            record_source_alerts(
                session,
                store=log_case[0],
                request="one",
                source_code="diagnostic",
                target_sha256="a" * 64,
                **kwargs,
            )
    assert not log_case[0].review_root.exists()


def test_duplicate_keeps_bytes_and_result_limit(session, log_case):
    result = write(session, log_case, "one")
    path = log_case[0].review_root / result["log"]
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        write(session, log_case, "one")
    assert path.read_bytes() == before
    write(session, log_case, "two")
    query = query_alert_logs(log_case[0], include_test_data=True, limit=1)
    assert query["has_more"] and query["items"][0]["record"]["request"] == "two"


def test_successful_empty_check_stored_without_failure_or_down_claim(session, log_case):
    run = session.scalar(select(IngestRun))
    run.status = "completed"
    session.commit()
    result = write(session, log_case)
    assert result["record"]["health"] == "recent_success"
    assert result["record"]["conditions"] == []
    assert result["record"]["records_total"] == 0
    assert "无告警候选" in render_alert_logs(query_alert_logs(log_case[0], include_test_data=True))


@pytest.mark.parametrize("request_id", ["../escape", "CON", "bad:name", "x" * 41])
def test_unsafe_identity_refused(session, log_case, request_id):
    with pytest.raises(ValueError):
        write(session, log_case, request_id)
    assert not log_case[0].review_root.exists()


@pytest.mark.parametrize("damage", ["partial", "digest", "duplicate", "partition", "unknown_field"])
def test_corrupt_history_refused_retained(session, log_case, damage):
    result = write(session, log_case)
    path = log_case[0].review_root / result["log"]
    data = json.loads(path.read_bytes())
    if damage == "partial":
        content = b'{"record":'
    elif damage == "duplicate":
        content = b'{"record":{},"record":{}}'
    else:
        if damage == "digest":
            data["record_sha256"] = "0" * 64
        elif damage == "partition":
            data["record"]["test_data"] = False
        else:
            data["record"]["password"] = "must-not-echo"
        content = json.dumps(data).encode()
    path.write_bytes(content)
    with pytest.raises(ValueError):
        query_alert_logs(log_case[0], include_test_data=True)
    assert path.read_bytes() == content


def test_scan_budget_and_oversize_refuse_partial_results(session, log_case):
    result = write(session, log_case)
    path = log_case[0].review_root / result["log"]
    path.write_bytes(b"x" * 256_001)
    with pytest.raises(ValueError, match="byte budget"):
        query_alert_logs(log_case[0], include_test_data=True)


def test_scan_count_budget_refuses_partial_results(session, log_case, monkeypatch):
    result = write(session, log_case)
    path = log_case[0].review_root / result["log"]
    original = Path.iterdir

    def entries(directory):
        if directory.name == "test":
            return iter([path] * 1001)
        return original(directory)

    monkeypatch.setattr(Path, "iterdir", entries)
    with pytest.raises(ValueError, match="scan budget"):
        query_alert_logs(log_case[0], include_test_data=True)


def test_symlink_log_refused_without_reading(session, log_case, monkeypatch):
    result = write(session, log_case)
    path = log_case[0].review_root / result["log"]
    original = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda selected: selected == path or original(selected))
    with pytest.raises(ValueError, match="escapes root"):
        query_alert_logs(log_case[0], include_test_data=True)


def test_disk_failure_is_failure_without_success_receipt(session, log_case, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("private disk details")

    monkeypatch.setattr(log_case[0], "write_json", fail)
    with pytest.raises(OSError):
        write(session, log_case)
    assert not session.new and not session.dirty and not session.deleted


@pytest.mark.parametrize(
    "kwargs",
    [
        {"limit": 0},
        {"limit": 201},
        {"since": NOW.replace(tzinfo=None)},
        {"since": NOW, "until": NOW - timedelta(seconds=1)},
        {"source_code": "bad\nsource"},
        {"severity": "bad"},
    ],
)
def test_invalid_query_refused(log_case, kwargs):
    with pytest.raises(ValueError):
        query_alert_logs(log_case[0], **kwargs)
