"""Controlled recovery tests; synthetic raw and isolated database only."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select

from pipeline.kev_reprocessing import digest
from pipeline.persistence.models import OutboxEvent, Source, SourceCheckpoint, SourceRecord, Vulnerability
from pipeline.retained_intake import RetainedInput
from pipeline.version_review_recovery import (
    AUDIT,
    VersionReviewPermit,
    apply_version_review_recovery,
    prepare_version_review_recovery,
    verify_version_review_recovery,
)
from tests.unit.test_cna_version_review import encoded, payload
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_retained_intake import case


def recovery_case(db, root, *, existing=None):
    _, raw, _, _ = case(db, root)
    source = db.scalar(select(Source).where(Source.code == "retained_fixture"))
    ref = raw.put(
        source_code=source.code,
        native_id="CVE-2026-12345",
        content=encoded(payload()),
        content_type="application/json",
    )
    item = RetainedInput(
        source_code=source.code, cve_id="CVE-2026-12345", raw_uri=ref.uri, raw_sha256=ref.sha256
    )
    if existing:
        db.add(
            SourceRecord(
                source_id=source.id,
                native_id=item.cve_id,
                content_hash=ref.sha256,
                raw_object_uri=ref.uri,
                content_type="application/json",
                status=existing,
                processed=existing == "quarantined",
            )
        )
        db.commit()
    plan = prepare_version_review_recovery(db, item=item, raw_store=raw, include_test_data=True)
    now = datetime.now(UTC)
    permit = VersionReviewPermit(
        request="synthetic-review",
        action="retain_cna_version_review",
        target_sha256=plan["target_sha256"],
        plan_sha256=digest(plan),
        operator="synthetic",
        approved=True,
        maintenance_confirmed=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    return item, raw, plan, permit


def apply(db, sample):
    _, raw, plan, permit = sample
    return apply_version_review_recovery(
        db, plan=plan, permit=permit, raw_store=raw, write_local=True, include_test_data=True
    )


def verify(db, sample):
    _, raw, plan, permit = sample
    return verify_version_review_recovery(db, plan=plan, permit=permit, raw_store=raw, include_test_data=True)


@pytest.mark.parametrize("existing", [None, "stored", "review_required", "quarantined"])
def test_recovery_preserves_state_and_cursor_and_is_idempotent(session, tmp_path, existing):
    sample = recovery_case(session, tmp_path, existing=existing)
    result = apply(session, sample)
    assert result["state"] == "PENDING_COMMIT"
    session.commit()
    assert verify(session, sample)["delivery_allowed"] is False
    record = session.get(SourceRecord, UUID(result["record_id"]))
    assert record.status == (existing or "review_required")
    assert record.processed is (existing == "quarantined")
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 0
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 2
    checkpoint = session.scalar(select(SourceCheckpoint))
    assert (checkpoint.observed_cursor, checkpoint.committed_cursor) == ("observed", "committed")
    assert apply(session, sample)["state"] == "ALREADY_RETAINED"
    session.commit()
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 2


def test_outer_rollback_removes_new_record_and_both_audits(session, tmp_path):
    sample = recovery_case(session, tmp_path)
    # Explicit outer SQLite transaction is required for SAVEPOINT rollback proof.
    session.rollback()
    session.connection().exec_driver_sql("BEGIN")
    apply(session, sample)
    session.rollback()
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 0
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0


@pytest.mark.parametrize("mutation", ["snapshot", "audit", "delete_snapshot", "record"])
def test_readback_rejects_tampering_without_repair(session, tmp_path, mutation):
    sample = recovery_case(session, tmp_path)
    apply(session, sample)
    session.commit()
    events = list(session.scalars(select(OutboxEvent)))
    audit = next(e for e in events if e.event_type == AUDIT)
    snapshot = next(e for e in events if e.event_type != AUDIT)
    if mutation == "snapshot":
        snapshot.payload = {**snapshot.payload, "delivery_allowed": True}
    elif mutation == "audit":
        audit.payload = {**audit.payload, "executed_at": "2020-01-01T00:00:00+00:00"}
    elif mutation == "delete_snapshot":
        session.delete(snapshot)
    else:
        session.get(SourceRecord, UUID(sample[2]["record_id"])).status = "processed"
    session.commit()
    with pytest.raises(PermissionError):
        verify(session, sample)


@pytest.mark.parametrize(
    "change",
    [
        {"approved": False},
        {"maintenance_confirmed": False},
        {"target_sha256": "0" * 64},
        {"plan_sha256": "0" * 64},
    ],
)
def test_exact_permit_required(session, tmp_path, change):
    item, raw, plan, permit = recovery_case(session, tmp_path)
    with pytest.raises(PermissionError):
        apply(session, (item, raw, plan, permit.model_copy(update=change)))
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0


def test_fixture_guard_and_raw_drift(session, tmp_path, monkeypatch):
    item, raw, _, _ = recovery_case(session, tmp_path)
    # Only model a valid target identity so the production fixture guard is reached.
    monkeypatch.setattr("pipeline.retained_intake.target_identity", lambda *a, **kw: "synthetic-target")
    with pytest.raises(PermissionError):
        prepare_version_review_recovery(session, item=item, raw_store=raw)
    from pathlib import Path

    Path(item.raw_uri).write_bytes(b"{}")
    with pytest.raises(ValueError):
        prepare_version_review_recovery(session, item=item, raw_store=raw, include_test_data=True)
