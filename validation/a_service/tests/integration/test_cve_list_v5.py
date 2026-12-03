"""End-to-end tests for the CVE List V5 collector + parser + upsert pipeline.

These run against a real local Git fixture repo (built by
:mod:`tests.fixtures.git_fixture`) so the A/M/D/R diff and rename logic is exercised
against the actual ``git`` tool, with no network access. The DB is in-memory SQLite.
"""

from __future__ import annotations

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.collectors.cve_list_v5 import CVEListV5Collector
from app.collectors.git_fetcher import GitBlobFetcher
from app.collectors.git_workspace import CheckpointUnreachableError, GitWorkspace
from app.ingestion import checkpoint as checkpoint_api
from app.ingestion.checkpoint import get_checkpoint
from app.ingestion.cve5_parser_adapter import CVE5SourceParser
from app.ingestion.runner import IngestionRunner
from app.models import OutboxEvent, Source, SourceRecord, Vulnerability
from app.storage.raw_store import RawEvidenceStore
from tests.fixtures.git_fixture import build_fixture_repo


@pytest.fixture()
def repo(tmp_path):
    return build_fixture_repo(tmp_path)


@pytest.fixture()
def workspace(tmp_path, repo) -> GitWorkspace:
    repo_dir, _ = repo
    return GitWorkspace(str(repo_dir), tmp_path / "ws", name="cve")


@pytest.fixture()
def source(session: Session) -> Source:
    s = Source(
        code="cve_project", name="CVE List V5", category="vulnerability_database", adapter="cve_git"
    )
    session.add(s)
    session.commit()
    session.refresh(s)
    return s


def _runner(session: Session, raw_root: str) -> IngestionRunner:
    return IngestionRunner(session, RawEvidenceStore(raw_root), parser=CVE5SourceParser())


def _collector(workspace: GitWorkspace) -> CVEListV5Collector:
    return CVEListV5Collector(workspace, bootstrap_mode="full")


async def _run(session, workspace, raw_root, committed=None):
    collector = _collector(workspace)
    return await _runner(session, raw_root).run_source(
        "cve_project", collector, GitBlobFetcher(workspace)
    )


def _vuln_count(session: Session) -> int:
    return session.scalar(select(func.count()).select_from(Vulnerability))


def _record_count(session: Session, source_id) -> int:
    return session.scalar(
        select(func.count()).select_from(SourceRecord).where(SourceRecord.source_id == source_id)
    )


def _events(session: Session) -> list[OutboxEvent]:
    return list(session.scalars(select(OutboxEvent).order_by(OutboxEvent.created_at)).all())


@pytest.mark.asyncio
async def test_bootstrap_creates_vulnerabilities(session, source, workspace, tmp_path):
    result = await _run(session, workspace, str(tmp_path))

    assert result.status == "completed"
    # commit3 leaves CVE-2025-0009 (renamed from 0002) and CVE-2026-0001 gone;
    # HEAD tree contains 0009 only (0001 deleted, 0002 renamed).
    assert _vuln_count(session) == 1
    vulns = session.scalars(select(Vulnerability)).all()
    assert {v.canonical_cve for v in vulns} == {"CVE-2025-0009"}


@pytest.mark.asyncio
async def test_bootstrap_budget_failure_does_not_acknowledge_unprocessed_head(
    session, source, workspace, tmp_path, monkeypatch
):
    original_list_tree = workspace.list_tree

    async def over_budget(ref, prefix=""):
        return [
            "cves/2025/0xxx/CVE-2025-0009.json",
            "cves/2026/1xxx/CVE-2026-12345.json",
        ]

    monkeypatch.setattr(workspace, "list_tree", over_budget)
    collector = CVEListV5Collector(workspace, bootstrap_mode="full", bootstrap_max_items=1)
    result = await _runner(session, str(tmp_path)).run_source(
        source.code, collector, GitBlobFetcher(workspace)
    )
    assert result.status == "failed" and result.error_type == "ConfigCollectorError"
    assert result.successful_noop is False and result.committed_cursor is None
    cp = get_checkpoint(session, source, "git_commit")
    assert cp is not None and cp.observed_cursor is None and cp.committed_cursor is None
    assert cp.last_success_at is None and cp.consecutive_failures == 1
    assert _record_count(session, source.id) == 0 and _vuln_count(session) == 0
    assert _events(session) == []

    # A separate explicit complete attempt still discovers and processes HEAD.
    monkeypatch.setattr(workspace, "list_tree", original_list_tree)
    recovered = await _runner(session, str(tmp_path)).run_source(
        source.code, collector, GitBlobFetcher(workspace)
    )
    assert recovered.status == "completed" and recovered.records_new == 1
    assert cp.committed_cursor == await workspace.upstream_head_sha()
    assert cp.observed_cursor == cp.committed_cursor
    assert _record_count(session, source.id) == 1 and _vuln_count(session) == 1


@pytest.mark.asyncio
async def test_incremental_add_modify(session, source, workspace, tmp_path, repo):
    _repo_dir, shas = repo

    # Bootstrap at c2 (0001 + 0002 present).
    collector = _collector(workspace)
    await collector.workspace.ensure_cloned()
    await collector.workspace.fetch()
    await collector.workspace.checkout(shas["c2"])
    # seed a committed cursor at c2
    cp = checkpoint_api.ensure_checkpoint(session, source, "git_commit")
    checkpoint_api.commit_processing(session, cp, committed_cursor=shas["c2"])
    session.commit()

    # Now fetch HEAD (c3) and collect incrementally from c2.
    result = await _run(session, workspace, str(tmp_path))

    assert result.status == "completed"
    # c2 -> c3: rename 0002->0009 (R), delete 0001 (D). So changes = rename + delete.
    vulns = {v.canonical_cve: v for v in session.scalars(select(Vulnerability)).all()}
    # 0009 created via rename (new id), 0001 deleted -> withdrawn tombstone
    assert "CVE-2025-0009" in vulns
    assert "CVE-2025-0001" in vulns
    assert vulns["CVE-2025-0001"].status == "withdrawn"


@pytest.mark.asyncio
async def test_duplicate_replay_no_extra_records(session, source, workspace, tmp_path):
    await _run(session, workspace, str(tmp_path))
    first = _record_count(session, source.id)
    first_vulns = _vuln_count(session)

    # Re-run from scratch (cursor reset to None) to simulate replay.
    cp = get_checkpoint(session, source, "git_commit")
    checkpoint_api.commit_processing(session, cp, committed_cursor=None)  # type: ignore[arg-type]
    session.commit()

    await _run(session, workspace, str(tmp_path))

    assert _record_count(session, source.id) == first
    assert _vuln_count(session) == first_vulns


@pytest.mark.asyncio
async def test_checkpoint_unreachable_fails_loudly(session, source, workspace, tmp_path):
    cp = checkpoint_api.ensure_checkpoint(session, source, "git_commit")
    checkpoint_api.commit_processing(session, cp, committed_cursor="deadbeef" * 5)
    session.commit()

    collector = _collector(workspace)
    with pytest.raises(CheckpointUnreachableError):
        await collector.collect("deadbeef" * 5)


@pytest.mark.asyncio
async def test_parser_failure_keeps_raw_and_no_forward(session, source, workspace, tmp_path):
    # A broken parser should leave raw evidence saved and the cursor not advanced.
    class _BrokenParser:
        def parse_and_upsert(self, session, content, source_record):
            raise RuntimeError("boom")

    runner = IngestionRunner(session, RawEvidenceStore(str(tmp_path)), parser=_BrokenParser())
    collector = _collector(workspace)
    result = await runner.run_source("cve_project", collector, GitBlobFetcher(workspace))

    assert result.status == "failed"
    cp = get_checkpoint(session, source, "git_commit")
    assert cp.committed_cursor is None  # not advanced
    # raw records were still persisted
    assert _record_count(session, source.id) >= 1
