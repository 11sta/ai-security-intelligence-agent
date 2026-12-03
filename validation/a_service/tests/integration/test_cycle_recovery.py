"""Synthetic lease release: terminal proof, once-only claims and retained evidence."""

import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from pipeline.cycle_recovery import RecoveryPermit, load_permit, release_cycle_lease
from pipeline.cycle_review import prepare_recovery_plan
from pipeline.persistence.models import Source, SourceCheckpoint
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore
from tests.integration.test_cycle_review import review
from tests.integration.test_kev_catalog import _catalog
from tests.integration.test_pipeline_execution import components
from tests.integration.test_processing_cycles import cycle


@pytest.fixture
def recovery_source(session):
    session.add(
        Source(
            code="cisa_kev",
            name="Synthetic maintenance",
            category="test_fixture",
            adapter="cisa_kev_json",
            enabled=True,
            config={
                "test_data": True,
                "implementation_status": "ready",
                "verification_status": "sample_validated",
            },
        )
    )
    session.commit()


class Broken:
    def parse_and_upsert(self, *args):
        raise RuntimeError("synthetic transient failure")


def permit_for(snapshot, store, request="release-one"):
    stop = store.write_json(
        f"cycle-recovery/{request}.maintenance.json",
        {
            "source_code": snapshot["source_code"],
            "target_sha256": snapshot["target_sha256"],
            "operator": "synthetic-operator",
            "checked_at": snapshot["checked_at"],
            "all_collectors_stopped": True,
            "all_entrypoints_blocked": True,
        },
    )
    paths = prepare_recovery_plan(snapshot, request=request, store=store)
    now = datetime.now(UTC)
    return RecoveryPermit(
        request=request,
        source_code=snapshot["source_code"],
        batch=snapshot["batch"],
        target_sha256=snapshot["target_sha256"],
        action="release_lease",
        approved=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
        plan=paths["plan"],
        plan_sha256=paths["plan_sha256"],
        maintenance=stop.relative_to(store.review_root).as_posix(),
        maintenance_sha256=hashlib.sha256(stop.read_bytes()).hexdigest(),
    )


def release(session, tmp_path, permit):
    return release_cycle_lease(
        session,
        permit=permit,
        source_code="cisa_kev",
        batch="one",
        target_sha256="a" * 64,
        raw_store=RawEvidenceStore(tmp_path / "raw"),
        store=EvidenceStore(tmp_path),
        release_local=True,
        include_test_data=True,
    )


async def test_release_preserves_lease_bytes_and_db_then_new_cycle_requires_own_call(
    session, tmp_path, recovery_source
):
    await cycle(session, tmp_path, components(_catalog([]), Broken()))
    store = EvidenceStore(tmp_path)
    lease = next((store.review_root / "leases").glob("*"))
    original = lease.read_bytes()
    checkpoint = session.scalar(select(SourceCheckpoint))
    before = (checkpoint.observed_cursor, checkpoint.committed_cursor, checkpoint.version)
    permit = permit_for(review(session, tmp_path), store)
    result = release(session, tmp_path, permit)
    assert result["state"] == "LEASE_RELEASED" and not result["replay_requested"]
    assert not result["database_written"] and not result["cursor_changed"]
    assert (
        not lease.exists() and (store.review_root / result["lease_backup"]).read_bytes() == original
    )
    assert before == (checkpoint.observed_cursor, checkpoint.committed_cursor, checkpoint.version)
    with pytest.raises(ValueError):
        release(session, tmp_path, permit)
    assert (await cycle(session, tmp_path, components(_catalog([])), "new-cycle"))[0]["result"][
        "status"
    ] == "completed"


@pytest.mark.parametrize(
    "change",
    ["approval", "target", "batch", "expired", "stale", "stop", "entrypoint", "lease", "plan-hash"],
)
async def test_invalid_authority_or_changed_evidence_keeps_lease(
    session, tmp_path, recovery_source, change
):
    await cycle(session, tmp_path, components(_catalog([]), Broken()))
    store = EvidenceStore(tmp_path)
    snapshot = review(session, tmp_path)
    if change == "stale":
        snapshot["checked_at"] = (datetime.now(UTC) - timedelta(seconds=61)).isoformat()
    permit = permit_for(snapshot, store)
    update = {}
    if change == "approval":
        update["approved"] = False
    elif change == "target":
        update["target_sha256"] = "b" * 64
    elif change == "batch":
        update["batch"] = "other"
    elif change == "expired":
        update["issued_at"] = datetime.now(UTC) - timedelta(seconds=121)
        update["expires_at"] = datetime.now(UTC) - timedelta(seconds=1)
    elif change in {"stop", "entrypoint"}:
        path = store.review_root / permit.maintenance
        value = json.loads(path.read_text())
        value["all_collectors_stopped" if change == "stop" else "all_entrypoints_blocked"] = False
        path.write_text(json.dumps(value))
        update["maintenance_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    elif change == "lease":
        next((store.review_root / "leases").glob("*")).write_text('{"batch":"other"}')
    elif change == "plan-hash":
        update["plan_sha256"] = "b" * 64
    permit = RecoveryPermit.model_validate({**permit.model_dump(), **update})
    with pytest.raises((PermissionError, ValueError)):
        release(session, tmp_path, permit)
    assert list((store.review_root / "leases").glob("*"))
    assert not list((store.review_root / "cycle-recovery/claims").glob("*"))


async def test_unknown_completion_cannot_be_released(
    session, tmp_path, recovery_source, monkeypatch
):
    write = EvidenceStore.write_json

    def fail(self, relative, payload):
        if relative.startswith("cycles/") and relative.endswith(".completed.json"):
            raise OSError("synthetic lost completion")
        return write(self, relative, payload)

    monkeypatch.setattr(EvidenceStore, "write_json", fail)
    with pytest.raises(OSError):
        await cycle(session, tmp_path, components(_catalog([])))
    permit = permit_for(review(session, tmp_path), EvidenceStore(tmp_path))
    with pytest.raises(ValueError, match="terminal"):
        release(session, tmp_path, permit)
    assert list((tmp_path / "data/pipeline-review/leases").glob("*"))


@pytest.mark.parametrize("stage", ["started", "completed"])
async def test_audit_failure_is_retained_and_never_automatically_retried(
    session, tmp_path, recovery_source, monkeypatch, stage
):
    await cycle(session, tmp_path, components(_catalog([]), Broken()))
    store = EvidenceStore(tmp_path)
    permit = permit_for(review(session, tmp_path), store)
    write = EvidenceStore.write_json

    def fail(self, relative, payload):
        if relative == f"cycle-recovery/release-one.{stage}.json":
            raise OSError("synthetic audit failure")
        return write(self, relative, payload)

    monkeypatch.setattr(EvidenceStore, "write_json", fail)
    with pytest.raises(OSError):
        release(session, tmp_path, permit)
    assert list((store.review_root / "cycle-recovery/claims").glob("*"))
    assert bool(list((store.review_root / "leases").glob("*"))) == (stage == "started")
    assert (store.review_root / "cycle-recovery/release-one.lease.json").exists() == (
        stage == "completed"
    )
    with pytest.raises((FileExistsError, ValueError)):
        release(session, tmp_path, permit)


def test_permit_hash_duplicate_keys_and_traversal_are_rejected(tmp_path):
    store = EvidenceStore(tmp_path)
    path = store.write_new("cycle-recovery/invalid.json", b'{"approved":true,"approved":false}')
    with pytest.raises(ValueError, match="duplicate"):
        load_permit(
            store, "cycle-recovery/invalid.json", hashlib.sha256(path.read_bytes()).hexdigest()
        )
    with pytest.raises(ValueError):
        load_permit(store, "../escape", "a" * 64)


async def test_successful_terminal_stale_lease_can_be_archived(session, tmp_path, recovery_source):
    await cycle(session, tmp_path, components(_catalog([])))
    store = EvidenceStore(tmp_path)
    lease_id = hashlib.sha256(f"{'a' * 64}:cisa_kev".encode()).hexdigest()
    store.write_json(f"leases/{lease_id}.processing.json", {"batch": "one"})
    permit = permit_for(review(session, tmp_path), store)
    assert release(session, tmp_path, permit)["state"] == "LEASE_RELEASED"


async def test_new_cursor_or_active_run_prevents_release(session, tmp_path, recovery_source):
    from pipeline.persistence.models import IngestRun

    await cycle(session, tmp_path, components(_catalog([]), Broken()))
    store = EvidenceStore(tmp_path)
    permit = permit_for(review(session, tmp_path), store)
    source = session.scalar(select(Source))
    session.add(IngestRun(source_id=source.id, status="running"))
    session.commit()
    with pytest.raises(ValueError, match="terminal"):
        release(session, tmp_path, permit)
    assert list((store.review_root / "leases").glob("*"))


async def test_rename_failure_keeps_original_and_claim(
    session, tmp_path, recovery_source, monkeypatch
):
    from pathlib import Path

    await cycle(session, tmp_path, components(_catalog([]), Broken()))
    store = EvidenceStore(tmp_path)
    permit = permit_for(review(session, tmp_path), store)

    def fail(*args):
        raise OSError("synthetic rename failure")

    monkeypatch.setattr(Path, "rename", fail)
    with pytest.raises(OSError):
        release(session, tmp_path, permit)
    assert list((store.review_root / "leases").glob("*"))
    assert list((store.review_root / "cycle-recovery/claims").glob("*"))
    assert (store.review_root / "cycle-recovery/release-one.started.json").exists()
