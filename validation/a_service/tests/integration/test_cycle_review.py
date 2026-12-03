"""Synthetic recovery inspection never changes DB facts, cursors or retained leases."""

import hashlib
import json

import pytest
from sqlalchemy import func, select

from pipeline.cycle_review import inspect_cycle, prepare_recovery_plan
from pipeline.persistence.models import IngestRun, Source, SourceCheckpoint, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore
from tests.integration.test_kev_catalog import _catalog
from tests.integration.test_pipeline_execution import components
from tests.integration.test_processing_cycles import cycle


@pytest.fixture
def cycle_source(session):
    source = Source(
        code="cisa_kev",
        name="Synthetic recovery",
        category="test_fixture",
        adapter="cisa_kev_json",
        enabled=True,
        config={
            "test_data": True,
            "implementation_status": "ready",
            "verification_status": "sample_validated",
        },
    )
    session.add(source)
    session.commit()
    return source


async def test_successful_empty_window_is_terminal(session, tmp_path, cycle_source):
    from pipeline.sources.collection import BaseCollector, CollectionBatch, CollectorCheckpoint
    from pipeline.sources.legacy.factory import SourcePipeline

    class Empty(BaseCollector):
        source_code = "cisa_kev"
        cursor_type = "modified_window"

        async def collect(self, committed_cursor, *, etag=None):
            return CollectionBatch(
                candidate_checkpoint=CollectorCheckpoint(
                    cursor_type=self.cursor_type,
                    value="2026-10-11T00:00:00Z",
                )
            )

    selected = components(_catalog([]))
    await cycle(session, tmp_path, SourcePipeline(Empty(), selected.fetcher, selected.parser))
    snapshot = review(session, tmp_path)
    assert snapshot["state"] == "TERMINAL_COMPLETED"
    assert snapshot["checkpoints"][0]["committed"] == "2026-10-11T00:00:00Z"


async def test_deterministic_quarantine_remains_success_not_replay(session, tmp_path, cycle_source):
    from pipeline.sources.errors import DataCollectorError

    class BadData:
        def parse_and_upsert(self, *args):
            raise DataCollectorError("synthetic deterministic failure")

    await cycle(session, tmp_path, components(_catalog([]), BadData()))
    snapshot = review(session, tmp_path)
    assert snapshot["state"] == "TERMINAL_COMPLETED"
    assert session.scalar(select(SourceRecord)).status == "quarantined"
    assert not snapshot["replay_requested"]


def review(session, tmp_path, batch="one", target="a" * 64, include=True):
    return inspect_cycle(
        session,
        source_code="cisa_kev",
        batch=batch,
        target_sha256=target,
        raw_store=RawEvidenceStore(tmp_path / "raw"),
        store=EvidenceStore(tmp_path),
        include_test_data=include,
    )


async def test_terminal_completed_is_verified_without_writes(session, tmp_path, cycle_source):
    await cycle(session, tmp_path, components(_catalog([])))
    before = session.scalar(select(func.count()).select_from(IngestRun))
    cursor = session.scalar(select(SourceCheckpoint)).committed_cursor
    snapshot = review(session, tmp_path)
    assert snapshot["state"] == "TERMINAL_COMPLETED" and snapshot["findings"] == []
    assert not snapshot["database_written"] and not snapshot["process_quiescence_verified"]
    assert session.scalar(select(func.count()).select_from(IngestRun)) == before
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == cursor
    assert not session.new and not session.dirty and not session.deleted


async def test_known_failed_batch_keeps_lease_and_explicit_review_only_plan(
    session, tmp_path, cycle_source
):
    class Broken:
        def parse_and_upsert(self, *args):
            raise RuntimeError("synthetic unknown failure")

    await cycle(session, tmp_path, components(_catalog([]), Broken()))
    store = EvidenceStore(tmp_path)
    lease = next((store.review_root / "leases").glob("*"))
    original = lease.read_bytes()
    snapshot = review(session, tmp_path)
    assert snapshot["state"] == "TERMINAL_FAILED"
    paths = prepare_recovery_plan(snapshot, request="review-one", store=store)
    plan = json.loads(store.read_review(paths["plan"], paths["plan_sha256"]))
    saved = json.loads(store.read_review(paths["inspection"], paths["inspection_sha256"]))
    assert saved == snapshot and plan["state"] == "REVIEW_ONLY"
    assert not plan["lease_release_authorized"] and not plan["replay_authorized"]
    assert not plan["cursor_change_authorized"] and plan["human_quality"] is None
    assert (
        lease.read_bytes() == original
        and session.scalar(select(SourceCheckpoint)).committed_cursor is None
    )
    with pytest.raises(FileExistsError):
        prepare_recovery_plan(snapshot, request="review-one", store=store)


async def test_lost_completion_does_not_guess_committed_run(
    session, tmp_path, cycle_source, monkeypatch
):
    original = EvidenceStore.write_json

    def broken(self, relative, payload):
        if relative.endswith(".completed.json"):
            raise OSError("synthetic completion write failure")
        return original(self, relative, payload)

    monkeypatch.setattr(EvidenceStore, "write_json", broken)
    with pytest.raises(OSError):
        await cycle(session, tmp_path, components(_catalog([])))
    assert session.scalar(select(SourceRecord)).processed
    snapshot = review(session, tmp_path)
    assert snapshot["state"] == "UNCONFIRMED"
    assert "COMPLETION_MISSING_NO_RUN_ID_BINDING" in snapshot["findings"]
    assert snapshot["lease_present"] and not snapshot["lease_released"]


@pytest.mark.parametrize(
    "change", ["run", "record", "cursor", "raw", "incomplete", "foreign-lease"]
)
async def test_conflicting_evidence_fails_closed(session, tmp_path, cycle_source, change):
    receipt, relative, _ = await cycle(session, tmp_path, components(_catalog([])))
    store = EvidenceStore(tmp_path)
    if change == "raw":
        record = session.scalar(select(SourceRecord))
        from pathlib import Path

        Path(record.raw_object_uri).write_bytes(b"synthetic damage")
    elif change == "foreign-lease":
        lease = hashlib.sha256(f"{'a' * 64}:cisa_kev".encode()).hexdigest()
        store.write_json(f"leases/{lease}.processing.json", {"batch": "other"})
    else:
        if change == "run":
            receipt["result"]["records_new"] += 1
        elif change == "record":
            receipt["records"][0]["processed"] = False
        elif change == "cursor":
            receipt["committed_cursor"] = "not-the-actual-cursor"
        else:
            receipt["references_complete"] = False
        (store.review_root / relative).write_text(json.dumps(receipt), encoding="utf-8")
    snapshot = review(session, tmp_path)
    assert snapshot["state"] == "CONFLICT" and snapshot["findings"]
    assert not snapshot["lease_released"] and not snapshot["replay_requested"]


async def test_wrong_target_fixture_and_dirty_session_are_rejected(session, tmp_path, cycle_source):
    await cycle(session, tmp_path, components(_catalog([])))
    with pytest.raises(ValueError, match="target"):
        review(session, tmp_path, target="b" * 64)
    with pytest.raises(PermissionError):
        review(session, tmp_path, include=False)
    cycle_source.name = "uncommitted change"
    with pytest.raises(ValueError, match="clean"):
        review(session, tmp_path)


def test_safe_paths_and_unknown_batch_remain_unconfirmed(session, tmp_path, cycle_source):
    with pytest.raises(ValueError):
        review(session, tmp_path, batch="../escape")
    snapshot = review(session, tmp_path, batch="never-started")
    assert snapshot["state"] == "UNCONFIRMED"
    assert not snapshot["process_quiescence_verified"]
    with pytest.raises(ValueError):
        prepare_recovery_plan(snapshot, request="../escape", store=EvidenceStore(tmp_path))
