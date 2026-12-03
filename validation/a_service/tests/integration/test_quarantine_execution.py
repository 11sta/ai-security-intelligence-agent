"""Synthetic replay permission, atomic business/audit and rollback regressions."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import func, select

from pipeline.persistence.models import (
    OutboxEvent,
    QuarantineReplayAttempt,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.quarantine_execution import ReplayPermit, parser_fingerprint, replay_quarantine
from pipeline.quarantine_review import inspect_quarantine, prepare_quarantine_plan
from pipeline.sources.errors import DataCollectorError
from pipeline.storage import EvidenceStore
from tests.integration.test_kev_catalog import _catalog, _entry


def make_permit(snapshot, store, request="replay-one"):
    stop = store.write_json(
        f"quarantine-replay/{request}.maintenance.json",
        {
            "source_code": snapshot["source_code"],
            "target_sha256": snapshot["target_sha256"],
            "operator": "synthetic-operator",
            "checked_at": snapshot["checked_at"],
            "all_collectors_stopped": True,
            "all_entrypoints_blocked": True,
        },
    )
    paths = prepare_quarantine_plan(snapshot, request=request, store=store)
    now = datetime.now(UTC)
    return ReplayPermit(
        request=request,
        source_code=snapshot["source_code"],
        record_id=snapshot["record_id"],
        target_sha256=snapshot["target_sha256"],
        action="replay_quarantine",
        approved=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
        plan=paths["plan"],
        plan_sha256=paths["plan_sha256"],
        maintenance=stop.relative_to(store.review_root).as_posix(),
        maintenance_sha256=hashlib.sha256(stop.read_bytes()).hexdigest(),
        parser_sha256=parser_fingerprint(),
        parser_version="kev-v2",
    )


@pytest.fixture
def replay_case(session, tmp_path):
    source = Source(
        code="cisa_kev",
        name="Synthetic",
        category="test_fixture",
        adapter="cisa_kev_json",
        enabled=True,
        config={"implementation_status": "ready", "verification_status": "sample_validated"},
    )
    session.add(source)
    session.flush()
    raw = RawEvidenceStore(tmp_path / "raw")
    ref = raw.put(
        source_code=source.code,
        native_id="catalog",
        content=_catalog([_entry("CVE-2026-12345")]),
        content_type="application/json",
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="catalog",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        status="quarantined",
        processed=True,
        quarantined_at=datetime.now(UTC),
        processing_error_type="DataCollectorError",
        processing_error_message="retained old reason",
    )
    session.add(record)
    session.add(
        SourceCheckpoint(
            source_id=source.id,
            cursor_type="synthetic",
            observed_cursor="head",
            committed_cursor="head",
            last_checked_at=datetime.now(UTC) - timedelta(seconds=10),
            last_success_at=datetime.now(UTC) - timedelta(seconds=10),
        )
    )
    session.commit()
    session.connection().exec_driver_sql(
        "BEGIN"
    )  # SQLite needs an actual outer transaction for SAVEPOINT rollback.
    store = EvidenceStore(tmp_path)
    snapshot = inspect_quarantine(
        session,
        source_code=source.code,
        record_id=record.id,
        target_sha256="a" * 64,
        raw_store=raw,
        include_test_data=True,
    )
    permit = make_permit(snapshot, store)
    return record, raw, store, permit


def execute(session, case, **kwargs):
    record, raw, store, permit = case
    return replay_quarantine(
        session,
        permit=permit,
        source_code="cisa_kev",
        record_id=record.id,
        target_sha256="a" * 64,
        raw_store=raw,
        store=store,
        write_local=True,
        include_test_data=True,
        **kwargs,
    )


@pytest.mark.parametrize(
    "field", ["last_checked_at", "last_success_at", "committed_cursor", "status"]
)
def test_checkpoint_change_refuses_even_without_version_increment(session, replay_case, field):
    checkpoint = session.scalar(select(SourceCheckpoint))
    value = {
        "last_checked_at": datetime.now(UTC),
        "last_success_at": datetime.now(UTC),
        "committed_cursor": "changed",
        "status": "disabled",
    }[field]
    setattr(checkpoint, field, value)
    session.commit()
    session.connection().exec_driver_sql("BEGIN")
    with pytest.raises(ValueError, match="unchanged quarantine snapshot"):
        execute(session, replay_case)
    assert session.scalar(select(func.count()).select_from(QuarantineReplayAttempt)) == 0
    assert not (replay_case[2].review_root / "quarantine-replay/replay-one.claim.json").exists()


def test_elapsed_age_changes_without_checkpoint_changes_allow_replay(
    session, replay_case, monkeypatch
):
    from pipeline import quarantine_review
    from pipeline.monitoring import source_snapshot

    record, raw, store, permit = replay_case
    saved = json.loads(store.read_review(permit.plan, permit.plan_sha256))
    original = json.loads(store.read_review(saved["snapshot"], saved["snapshot_sha256"]))
    later = datetime.fromisoformat(original["checked_at"]) + timedelta(seconds=10)

    def later_snapshot(*args, **kwargs):
        snapshot = source_snapshot(*args, **kwargs, now=later)
        assert (
            snapshot["cursors"][0]["success_age_seconds"]
            > original["cursors"][0]["success_age_seconds"]
        )
        return snapshot

    monkeypatch.setattr(quarantine_review, "source_snapshot", later_snapshot)
    current = inspect_quarantine(
        session,
        source_code="cisa_kev",
        record_id=record.id,
        target_sha256="a" * 64,
        raw_store=raw,
        include_test_data=True,
    )
    assert current["checkpoint_sha256"] == original["checkpoint_sha256"]
    assert current["cursors"] != original["cursors"]
    result = execute(session, replay_case)
    assert result["state"] == "PENDING_COMMIT" and result["outcome"] == "succeeded"


def test_builtin_success_and_repeat_keep_cursor_and_old_evidence(session, replay_case):
    record, _raw, store, permit = replay_case
    cp = session.scalar(select(SourceCheckpoint))
    before = (cp.observed_cursor, cp.committed_cursor, cp.version)
    result = execute(session, replay_case)
    assert result["state"] == "PENDING_COMMIT" and result["outcome"] == "succeeded"
    session.commit()
    assert record.status == "processed" and record.parser_version == "kev-v2"
    assert record.processing_error_message == "retained old reason" and record.quarantined_at
    assert (cp.observed_cursor, cp.committed_cursor, cp.version) == before
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 1
    events = session.scalar(select(func.count()).select_from(OutboxEvent))
    assert events > 0
    attempt = session.get(QuarantineReplayAttempt, permit.request)
    assert (
        attempt.outcome == "succeeded" and attempt.old_snapshot["historical_parser_version"] is None
    )
    with pytest.raises(ValueError):
        execute(session, replay_case)
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == events
    from pathlib import Path

    assert (
        hashlib.sha256(Path(record.raw_object_uri).read_bytes()).hexdigest() == record.content_hash
    )
    assert (store.review_root / "quarantine-replay/replay-one.claim.json").exists()


@pytest.mark.parametrize("failure", [DataCollectorError, RuntimeError])
def test_parser_partial_writes_rollback_but_failure_audit_commits(
    session, replay_case, monkeypatch, failure
):
    class Broken:
        def parse_and_upsert(self, selected, content, record):
            selected.add(Vulnerability(canonical_cve="CVE-2026-99999", title="must rollback"))
            selected.flush()
            raise failure("private failure body")

    monkeypatch.setattr("pipeline.quarantine_execution._parser", lambda *_: (Broken(), "kev-v2"))
    result = execute(session, replay_case)
    assert result["outcome"] == (
        "parse_failed" if failure is DataCollectorError else "unknown_failed"
    )
    session.commit()
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 0
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0
    record, _, _, permit = replay_case
    assert record.status == "quarantined" and record.parser_version is None
    attempt = session.get(QuarantineReplayAttempt, permit.request)
    assert attempt.error_type == failure.__name__
    assert "private failure body" not in json.dumps(attempt.old_snapshot)


def test_outer_rollback_keeps_claim_and_no_business_success(session, replay_case):
    execute(session, replay_case)
    session.rollback()
    record, _, store, permit = replay_case
    assert record.status == "quarantined"
    assert session.get(QuarantineReplayAttempt, permit.request) is None
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 0
    with pytest.raises(FileExistsError):
        execute(session, replay_case)
    assert (store.review_root / "quarantine-replay/replay-one.claim.json").exists()


@pytest.mark.parametrize(
    "change",
    [
        "approval",
        "expiry",
        "target",
        "record",
        "parser",
        "version",
        "plan",
        "raw",
        "state",
        "fixture",
    ],
)
def test_preconditions_refuse_without_claim_or_writes(session, replay_case, change):
    record, raw, store, permit = replay_case
    changes = {
        "approval": {"approved": False},
        "expiry": {"expires_at": datetime.now(UTC) - timedelta(seconds=1)},
        "target": {"target_sha256": "b" * 64},
        "record": {"record_id": uuid4()},
        "parser": {"parser_sha256": "b" * 64},
        "version": {"parser_version": "wrong"},
        "plan": {"plan_sha256": "b" * 64},
    }
    if change in changes:
        replay_case = (record, raw, store, permit.model_copy(update=changes[change]))
    elif change == "raw":
        from pathlib import Path

        Path(record.raw_object_uri).write_bytes(b"synthetic corruption")
    elif change == "state":
        record.status = "stored"
        session.commit()
    with pytest.raises((ValueError, PermissionError)):
        if change == "fixture":
            replay_quarantine(
                session,
                permit=permit,
                source_code="cisa_kev",
                record_id=record.id,
                target_sha256="a" * 64,
                raw_store=raw,
                store=store,
                write_local=True,
            )
        else:
            execute(session, replay_case)
    assert not (store.review_root / "quarantine-replay/replay-one.claim.json").exists()
    assert session.scalar(select(func.count()).select_from(QuarantineReplayAttempt)) == 0


def test_claim_write_failure_prevents_business_work(session, replay_case, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("synthetic disk failure")

    monkeypatch.setattr(replay_case[2], "write_json", fail)
    with pytest.raises(OSError):
        execute(session, replay_case)
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 0


def test_same_content_new_evidence_preserves_kev_event_semantics(session, replay_case):
    execute(session, replay_case)
    session.commit()
    original, raw, store, _ = replay_case
    before = session.scalar(select(func.count()).select_from(OutboxEvent))
    previous_version = session.scalar(select(Vulnerability.entity_version))
    duplicate = SourceRecord(
        source_id=original.source_id,
        native_id="catalog-second",
        raw_object_uri=original.raw_object_uri,
        content_hash=original.content_hash,
        content_type=original.content_type,
        status="quarantined",
        processed=True,
        quarantined_at=datetime.now(UTC),
        processing_error_type="DataCollectorError",
        processing_error_message="retained second reason",
    )
    session.add(duplicate)
    session.commit()
    session.connection().exec_driver_sql("BEGIN")
    snapshot = inspect_quarantine(
        session,
        source_code="cisa_kev",
        record_id=duplicate.id,
        target_sha256="a" * 64,
        raw_store=raw,
        include_test_data=True,
    )
    permit = make_permit(snapshot, store, request="replay-two")
    assert execute(session, (duplicate, raw, store, permit))["outcome"] == "succeeded"
    session.commit()
    # Same record/permit retry is tested separately above. A different native ID
    # creates additional evidence, for which existing KEV upsert emits updated.
    # Do not suppress that event or treat redistributed evidence as independent.
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == before + 1
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 1
    assert session.scalar(select(Vulnerability.entity_version)) == previous_version + 1
    event = session.scalar(select(OutboxEvent).where(OutboxEvent.event_type == "kev.updated"))
    assert event.entity_version == previous_version + 1
    assert event.evidence_ids == [str(duplicate.id)]
    assert session.scalar(select(func.count()).select_from(QuarantineReplayAttempt)) == 2


@pytest.mark.parametrize("kind", ["not_stopped", "old", "changed", "audit_failure"])
def test_maintenance_snapshot_and_audit_faults(session, replay_case, monkeypatch, kind):
    record, _, store, permit = replay_case
    if kind in {"not_stopped", "old"}:
        confirmation = json.loads(store.read_review(permit.maintenance, permit.maintenance_sha256))
        if kind == "not_stopped":
            confirmation["all_collectors_stopped"] = False
        else:
            confirmation["checked_at"] = (datetime.now(UTC) - timedelta(minutes=10)).isoformat()
        path = store.write_json("bad-maintenance.json", confirmation)
        permit = permit.model_copy(
            update={
                "maintenance": "bad-maintenance.json",
                "maintenance_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
        with pytest.raises((ValueError, PermissionError)):
            execute(session, (record, replay_case[1], store, permit))
    elif kind == "changed":
        record.processing_error_message = "changed since inspection"
        session.commit()
        with pytest.raises(ValueError, match="unchanged"):
            execute(session, replay_case)
    else:
        from sqlalchemy import event

        def fail(mapper, connection, target):
            raise OSError("synthetic audit failure")

        event.listen(QuarantineReplayAttempt, "before_insert", fail)
        try:
            with pytest.raises(OSError):
                execute(session, replay_case)
        finally:
            event.remove(QuarantineReplayAttempt, "before_insert", fail)
        session.rollback()
        assert record.status == "quarantined"
        assert session.scalar(select(func.count()).select_from(Vulnerability)) == 0
        assert (store.review_root / "quarantine-replay/replay-one.claim.json").exists()
    assert session.scalar(select(func.count()).select_from(QuarantineReplayAttempt)) == 0


def test_legacy_parser_permit_does_not_authorize_new_field_parser(session, replay_case):
    record, raw, store, permit = replay_case
    old = permit.model_copy(update={"parser_version": "kev-v1"})
    with pytest.raises(ValueError, match="fixed parser version differs"):
        execute(session, (record, raw, store, old))
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 0
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0
