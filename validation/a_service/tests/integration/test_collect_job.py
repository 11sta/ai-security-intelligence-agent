"""End-to-end tests for the production wiring: registry → factory → collect job.

These prove the part that unit tests of the state machine could not: that a *queued*
``IngestRun`` written by the API is actually executed by the worker-side entry point,
and that the client's polled row is the one that reaches a terminal state.

A real local Git fixture repo is used (no network); the DB is in-memory SQLite.
"""

from __future__ import annotations

from contextlib import contextmanager

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.jobs import CollectRequest, submit_collect
from app.collectors.cve_list_v5 import CVEListV5Collector
from app.collectors.factory import UnsupportedAdapterError, build_pipeline
from app.collectors.git_fetcher import GitBlobFetcher
from app.ingestion import checkpoint as checkpoint_api
from app.ingestion.cve5_parser_adapter import CVE5SourceParser
from app.models import IngestRun, Source, Vulnerability
from app.tasks import collect as collect_module
from app.tasks.collect import execute_collect_job
from tests.fixtures.git_fixture import build_fixture_repo


@pytest.fixture()
def repo(tmp_path):
    return build_fixture_repo(tmp_path)


def _source(
    session: Session,
    endpoint: str,
    *,
    adapter: str = "cve_git",
    enabled: bool = True,
    options: dict | None = None,
    config: dict | None = None,
) -> Source:
    source = Source(
        code="cve_project",
        name="CVE List V5",
        category="vulnerability_database",
        adapter=adapter,
        enabled=enabled,
        config=config
        if config is not None
        else {"endpoint": endpoint, "adapter_options": options or {}, "interval_seconds": 900},
    )
    session.add(source)
    session.commit()
    session.refresh(source)
    return source


def _queued_run(session: Session, source: Source) -> IngestRun:
    run = IngestRun(source_id=source.id, status="queued")
    session.add(run)
    session.commit()
    session.refresh(run)
    return run


# -- factory mapping ---------------------------------------------------------


def test_build_pipeline_maps_cve_git(session: Session, repo) -> None:
    repo_dir, _ = repo
    source = _source(
        session, str(repo_dir), options={"bootstrap_mode": "full", "bootstrap_years": 2}
    )

    pipeline = build_pipeline(source, repo_root="data/repos")

    assert isinstance(pipeline.collector, CVEListV5Collector)
    assert isinstance(pipeline.fetcher, GitBlobFetcher)
    assert isinstance(pipeline.parser, CVE5SourceParser)
    assert pipeline.collector.bootstrap_mode == "full"


def test_build_pipeline_defaults_bootstrap_when_unset(session: Session, repo) -> None:
    repo_dir, _ = repo
    source = _source(session, str(repo_dir))

    pipeline = build_pipeline(source, repo_root="data/repos")

    assert pipeline.collector.bootstrap_mode == "recent_years"


def test_build_pipeline_rejects_unknown_adapter(session: Session) -> None:
    # A source that is enabled but has no adapter must fail loudly, not collect nothing.
    source = _source(session, "https://example.invalid/x.git", adapter="not_implemented")

    with pytest.raises(UnsupportedAdapterError, match="no pipeline registered"):
        build_pipeline(source, repo_root="data/repos")


def test_build_pipeline_requires_endpoint(session: Session) -> None:
    source = _source(session, "https://example.invalid/x.git", config={})

    with pytest.raises(UnsupportedAdapterError, match="no endpoint"):
        build_pipeline(source, repo_root="data/repos")


# -- collect job -------------------------------------------------------------


def test_execute_collect_job_runs_queued_job_end_to_end(session: Session, tmp_path, repo) -> None:
    repo_dir, _ = repo
    source = _source(session, str(repo_dir), options={"bootstrap_mode": "full"})
    run = _queued_run(session, source)

    result = execute_collect_job(
        session,
        run.id,
        repo_root=str(tmp_path / "repos"),
        raw_store_root=str(tmp_path / "raw"),
    )

    session.refresh(run)
    assert result.status == "completed"
    # The row the client polls is the one that advanced — no orphaned second run.
    assert run.status == "completed"
    assert run.finished_at is not None
    assert run.records_new >= 1
    assert session.scalar(select(func.count()).select_from(IngestRun)) == 1
    assert session.scalar(select(func.count()).select_from(Vulnerability)) >= 1


def test_execute_collect_job_uses_configured_recent_years_bootstrap(
    session: Session, tmp_path, repo
) -> None:
    repo_dir, _ = repo
    source = _source(session, str(repo_dir))  # no options -> recent_years / 1
    run = _queued_run(session, source)

    result = execute_collect_job(
        session,
        run.id,
        repo_root=str(tmp_path / "repos"),
        raw_store_root=str(tmp_path / "raw"),
    )

    assert result.status == "completed"
    assert result.records_new >= 1


def test_execute_collect_job_rejects_unknown_job(session: Session, tmp_path) -> None:
    from uuid import uuid4

    with pytest.raises(ValueError, match="unknown ingest run"):
        execute_collect_job(
            session,
            uuid4(),
            repo_root=str(tmp_path / "repos"),
            raw_store_root=str(tmp_path / "raw"),
        )


# -- dispatch ----------------------------------------------------------------


class _StubTask:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def apply_async(self, args: list[str], task_id: str) -> None:
        assert task_id == args[0]
        self.calls.append(task_id)


def test_enqueue_source_job_returns_true_and_passes_job_id(monkeypatch) -> None:
    stub = _StubTask()
    monkeypatch.setattr(collect_module, "run_source_job", stub)

    assert collect_module.enqueue_source_job("job-1") is True
    assert stub.calls == ["job-1"]


def test_enqueue_source_job_swallows_broker_failure(monkeypatch) -> None:
    class _BoomTask:
        def apply_async(self, args: list[str], task_id: str) -> None:
            raise OSError("broker unreachable")

    monkeypatch.setattr(collect_module, "run_source_job", _BoomTask())

    # A dead broker must not raise: the queued row remains as the durable record.
    assert collect_module.enqueue_source_job("job-2") is False


@contextmanager
def _shared_session(session: Session):
    yield session


def _patch_session(monkeypatch, session: Session) -> None:
    monkeypatch.setattr(collect_module, "SessionLocal", lambda: _shared_session(session))


def test_dispatch_enabled_sources_enqueues_due_source(
    session: Session, monkeypatch, tmp_path
) -> None:
    _source(session, str(tmp_path / "repo"))  # enabled, never run -> due
    enqueued: list[str] = []
    _patch_session(monkeypatch, session)
    monkeypatch.setattr(
        collect_module, "enqueue_source_job", lambda job_id: enqueued.append(job_id) or True
    )

    result = collect_module.dispatch_enabled_sources()

    assert result["dispatched"] == ["cve_project"]
    assert len(enqueued) == 1
    run = session.get(IngestRun, enqueued[0])
    assert run is not None and run.status == "queued"


def test_dispatch_enabled_sources_skips_disabled_source(
    session: Session, monkeypatch, tmp_path
) -> None:
    _source(session, str(tmp_path / "repo"), enabled=False)
    _patch_session(monkeypatch, session)
    monkeypatch.setattr(collect_module, "enqueue_source_job", lambda job_id: True)

    assert collect_module.dispatch_enabled_sources()["dispatched"] == []


def test_dispatch_enabled_sources_skips_source_inside_its_interval(
    session: Session, monkeypatch, tmp_path
) -> None:
    source = _source(session, str(tmp_path / "repo"))
    checkpoint = checkpoint_api.ensure_checkpoint(session, source, "git_commit")
    checkpoint_api.record_check_success(session, checkpoint, observed_cursor="sha")
    session.commit()
    _patch_session(monkeypatch, session)
    monkeypatch.setattr(collect_module, "enqueue_source_job", lambda job_id: True)

    assert collect_module.dispatch_enabled_sources()["dispatched"] == []


# -- API surface -------------------------------------------------------------


def test_submit_dispatches_and_creates_queued_run(session: Session, monkeypatch, tmp_path) -> None:
    import app.api.jobs as jobs_module

    dispatched: list[str] = []
    monkeypatch.setattr(
        jobs_module, "enqueue_source_job", lambda job_id: dispatched.append(job_id) or True
    )
    _source(session, str(tmp_path / "repo"))

    response = submit_collect(CollectRequest(source_code="cve_project"), session)

    assert response.status == "queued"
    assert dispatched == [str(response.job_id)]
    run = session.get(IngestRun, response.job_id)
    assert run is not None and run.status == "queued"


def test_submit_unknown_source_returns_404(session: Session) -> None:
    with pytest.raises(HTTPException) as exc:
        submit_collect(CollectRequest(source_code="nope"), session)
    assert exc.value.status_code == 404


def test_submit_disabled_source_returns_409(session: Session, tmp_path) -> None:
    _source(session, str(tmp_path / "repo"), enabled=False)

    with pytest.raises(HTTPException) as exc:
        submit_collect(CollectRequest(source_code="cve_project"), session)
    assert exc.value.status_code == 409


# -- worker job failure path -------------------------------------------------


class _StubSettings:
    def __init__(self, tmp_path) -> None:
        self.repo_root = str(tmp_path / "repos")
        self.raw_store_root = str(tmp_path / "raw")
        self.nvd_api_key = None
        self.ai_product_registry_path = "configs/ai_products.yaml"


def test_run_source_job_marks_row_failed_when_pipeline_build_fails(
    session: Session, monkeypatch, tmp_path
) -> None:
    """A failure *before* the runner (unregistered adapter, bad config) must put the
    client-polled IngestRun into a terminal ``failed`` state, not leave it ``queued``.

    Without this, the API would report the job as ``queued`` forever: the client polls
    a job that never ends and an operator sees no error.
    """
    source = _source(session, str(tmp_path / "repo"), adapter="not_implemented")
    run = _queued_run(session, source)
    _patch_session(monkeypatch, session)
    monkeypatch.setattr(collect_module, "get_settings", lambda: _StubSettings(tmp_path))

    # The exception is recorded AND re-raised (never swallowed).
    with pytest.raises(UnsupportedAdapterError):
        collect_module.run_source_job.run(str(run.id))

    session.expire_all()
    failed = session.get(IngestRun, run.id)
    assert failed is not None
    assert failed.status == "failed"
    assert failed.error_type == "UnsupportedAdapterError"
    assert failed.error_message is not None
    assert failed.finished_at is not None


def test_expired_queue_row_cannot_be_replayed_or_lose_audit_reason(session):
    source = Source(code="expired_queue", name="expired", adapter="fake", category="test")
    session.add(source)
    session.flush()
    run = IngestRun(
        source_id=source.id,
        status="failed",
        error_type="StaleQueueExpired",
        error_message="administrative expiry",
    )
    session.add(run)
    session.commit()
    with pytest.raises(ValueError, match="administratively expired"):
        collect_module.execute_collect_job(
            session, run.id, repo_root="unused", raw_store_root="unused"
        )
    collect_module._mark_job_failed(session, str(run.id), ValueError("redelivery"))
    session.expire_all()
    assert session.get(IngestRun, run.id).error_type == "StaleQueueExpired"
