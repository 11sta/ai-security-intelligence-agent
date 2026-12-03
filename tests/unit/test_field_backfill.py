"""Append-only backfill and checked projection; real PG is an independent gate."""

import copy
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob, recompute_quality_report
from pipeline.field_backfill import FieldBackfillPermit, apply_field_backfill, verify_field_backfill
from pipeline.field_reprocessing import (
    BACKFILL_EVENT,
    BACKFILL_FIELD,
    plan_digest,
    prepare_field_reprocessing,
)
from pipeline.ingest import SourceFact
from pipeline.persistence.models import FieldAssertion, OutboxEvent, RiskMetric, Source
from pipeline.storage import EvidenceStore
from tests.unit.test_field_reprocessing import seed
from tests.unit.test_persistent_quality import session as session


def case(db, tmp_path, format="cna", *, score=9.8):
    record, raw = seed(db, tmp_path, format, score=score)
    plan = prepare_field_reprocessing(db, record_id=record.id, raw_store=raw, include_test_data=True)
    now = datetime.now(UTC)
    permit = FieldBackfillPermit(
        request="synthetic-backfill",
        action="retain_legacy_field_projection",
        record_id=record.id,
        target_sha256=plan["target_sha256"],
        plan_sha256=plan_digest(plan),
        operator="synthetic",
        approved=True,
        maintenance_confirmed=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    return record, raw, plan, permit


def apply(db, case, **updates):
    _, raw, plan, permit = case
    return apply_field_backfill(
        db,
        plan=plan,
        permit=permit.model_copy(update=updates),
        raw_store=raw,
        write_local=True,
        include_test_data=True,
    )


def verify(db, case, **kwargs):
    record, raw, _, _ = case
    return verify_field_backfill(db, record_id=record.id, raw_store=raw, include_test_data=True, **kwargs)


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_retains_complete_projection_preserves_baseline_and_replays_without_duplicates(
    session, tmp_path, format
):
    sample = case(session, tmp_path, format)
    record, _, plan, _ = sample
    result = apply(session, sample)
    assert result["state"] == "PENDING_COMMIT" and result["database_written"] is None
    session.commit()
    assert verify(session, sample)["projection"] == plan["desired_projection"]
    assert (
        prepare_field_reprocessing(session, record_id=record.id, raw_store=sample[1], include_test_data=True)
        == plan
    )
    assert apply(session, sample)["state"] == "ALREADY_RETAINED"
    assert (
        len(list(session.scalars(select(FieldAssertion).where(FieldAssertion.field_name == BACKFILL_FIELD))))
        == 1
    )
    assert (
        len(list(session.scalars(select(OutboxEvent).where(OutboxEvent.event_type == BACKFILL_EVENT)))) == 1
    )
    assert record.processed and record.parser_version == plan["original_parser"]
    assert result["human_quality"] is None


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_review_is_retained_but_not_approved(session, tmp_path, format):
    sample = case(session, tmp_path, format, score=1.1)
    apply(session, sample)
    session.commit()
    assert verify(session, sample, require_ready=False)["review"]["quality_state"] == "REVIEW"
    with pytest.raises(PermissionError, match="REVIEW"):
        verify(session, sample)
    assert 1.1 in list(session.scalars(select(RiskMetric.score)))


@pytest.mark.parametrize("format", ["cna", "nvd"])
@pytest.mark.parametrize("legacy_receipt", [False, True])
def test_multiple_valid_scores_keep_backfill_history_but_never_authorize_checked(
    session, tmp_path, monkeypatch, format, legacy_receipt
):
    import pipeline.field_backfill as backfill
    from tests.unit.test_cvss_field_review import encoded, multiple_valid_metrics

    record, raw = seed(session, tmp_path, format, raw_override=encoded(multiple_valid_metrics(format)))
    plan = prepare_field_reprocessing(session, record_id=record.id, raw_store=raw, include_test_data=True)
    assert plan["state"] == "MACHINE_REVIEW_REQUIRED"
    assert plan["projection_review"]["reason"] == "MULTIPLE_LATEST_VERSION_VALUES"
    if legacy_receipt:
        # Emulate the previous implementation only while seeding its signed
        # plan/audit. Current verification must accept history but refuse use.
        original = backfill.prepare_field_reprocessing

        def old_prepare(*args, **kwargs):
            value = original(*args, **kwargs)
            value.pop("projection_review")
            value["state"] = "READY_FOR_CONTROLLED_BACKFILL"
            return value

        plan = old_prepare(session, record_id=record.id, raw_store=raw, include_test_data=True)
        monkeypatch.setattr(backfill, "prepare_field_reprocessing", old_prepare)
    now = datetime.now(UTC)
    permit = FieldBackfillPermit(
        request="synthetic-multi-score",
        action="retain_legacy_field_projection",
        record_id=record.id,
        target_sha256=plan["target_sha256"],
        plan_sha256=plan_digest(plan),
        operator="synthetic",
        approved=True,
        maintenance_confirmed=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    sample = (record, raw, plan, permit)
    apply(session, sample)
    session.commit()
    if legacy_receipt:
        monkeypatch.setattr(backfill, "prepare_field_reprocessing", original)
    assert verify(session, sample, require_ready=False)["review"] == plan["review"]
    with pytest.raises(PermissionError, match="machine REVIEW"):
        verify(session, sample)


@pytest.mark.parametrize("change", ["approved", "maintenance", "expired", "target", "plan"])
def test_permit_failures_write_nothing(session, tmp_path, change):
    sample = case(session, tmp_path)
    updates = {
        "approved": {"approved": False},
        "maintenance": {"maintenance_confirmed": False},
        "expired": {"expires_at": datetime.now(UTC) - timedelta(seconds=1)},
        "target": {"target_sha256": "a" * 64},
        "plan": {"plan_sha256": "b" * 64},
    }[change]
    with pytest.raises(PermissionError):
        apply(session, sample, **updates)
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 1


def test_stale_plan_rejected_before_append(session, tmp_path):
    sample = case(session, tmp_path)
    session.scalar(select(RiskMetric)).score = 2.0
    session.commit()
    with pytest.raises(PermissionError, match="changed"):
        apply(session, sample)
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 1


@pytest.mark.parametrize(
    "tamper", ["snapshot", "audit", "delete_snapshot", "delete_audit", "old_fact", "event_record_id"]
)
def test_tampered_receipts_or_old_facts_cannot_be_adopted(session, tmp_path, tamper):
    sample = case(session, tmp_path)
    apply(session, sample)
    session.commit()
    row = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == BACKFILL_FIELD))
    event = session.scalar(select(OutboxEvent).where(OutboxEvent.event_type == BACKFILL_EVENT))
    if tamper == "snapshot":
        value = copy.deepcopy(row.value_json)
        value["plan"]["desired_projection"]["cwes"] = ["CWE-999"]
        row.value_json = value
    elif tamper == "audit":
        event.payload = {**event.payload, "plan_sha256": "0" * 64}
    elif tamper == "event_record_id":
        event.payload = {**event.payload, "record_id": "wrong"}
    elif tamper == "delete_snapshot":
        session.delete(row)
    elif tamper == "delete_audit":
        session.delete(event)
    else:
        session.scalar(select(RiskMetric)).score = 1.0
    session.commit()
    with pytest.raises((PermissionError, ValueError)):
        verify(session, sample)


def checked_case(db, tmp_path, monkeypatch, format="cna"):
    # Synthetic bytes in isolated SQLite, not a real/production admission claim.
    record, raw = seed(db, tmp_path, format)
    src = db.get(Source, record.source_id)
    src.category = "cve"
    src.config = {}
    record.canonical_url = "https://fixture.invalid/retained-cve.json"
    db.commit()
    import pipeline.field_reprocessing as module

    monkeypatch.setattr(module, "_target", lambda *a, **k: "a" * 64)
    plan = prepare_field_reprocessing(db, record_id=record.id, raw_store=raw, include_test_data=True)
    now = datetime.now(UTC)
    permit = FieldBackfillPermit(
        request="synthetic-checked",
        action="retain_legacy_field_projection",
        record_id=record.id,
        target_sha256=plan["target_sha256"],
        plan_sha256=plan_digest(plan),
        operator="synthetic",
        approved=True,
        maintenance_confirmed=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    sample = (record, raw, plan, permit)
    apply(db, sample)
    db.commit()
    store = EvidenceStore(tmp_path)
    source = SourceFact(
        id=src.code, name=src.name, kind="api", category="cve", base_url="https://fixture.invalid"
    )
    path, sha = prepare_cves(
        db,
        source=source,
        source_record_ids=(record.id,),
        raw_store=raw,
        store=store,
        require_quality=True,
    )
    return DeliveryJob.model_validate_json(store.read_review(path, sha)), store


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_checked_job_binds_and_offline_rechecks_complete_projection(session, tmp_path, monkeypatch, format):
    job, store = checked_case(session, tmp_path, monkeypatch, format)
    assert job.a_field_backfill_policy is not None
    report = recompute_quality_report(store, job)
    assert report["state"] == "AUTOMATED_READY"
    assert report["a_field_backfill"]["records"] == 1
    assert job.cve_versions[0]["a_field_backfill"]["projection"]["cwes"] == ["CWE-79"]


@pytest.mark.parametrize("tamper", ["policy", "projection", "review", "missing_record"])
def test_checked_backfill_downgrade_and_tamper_rejected(session, tmp_path, monkeypatch, tamper):
    job, store = checked_case(session, tmp_path, monkeypatch)
    if tamper == "policy":
        altered = job.model_copy(update={"a_field_backfill_policy": None})
    else:
        versions = copy.deepcopy(job.cve_versions)
        if tamper == "projection":
            versions[0]["a_field_backfill"]["projection"]["version_declarations"] = []
        elif tamper == "review":
            versions[0]["a_field_backfill"]["review"]["quality_state"] = "REVIEW"
        else:
            del versions[0]["a_field_backfill"]
        altered = job.model_copy(update={"cve_versions": versions})
    report = recompute_quality_report(store, altered)
    assert report["state"] == "REJECT"
    assert any(i["code"] == "FIELD_BACKFILL_INVALID" for i in report["issues"])


@pytest.mark.parametrize(
    "mutation", ["checkpoint", "evolution", "unproved_entity", "old_event", "identity", "version_regression"]
)
def test_consumption_proof_distinguishes_source_facts_from_later_state(session, tmp_path, mutation):
    from pipeline.persistence.models import SourceCheckpoint, Vulnerability

    sample = case(session, tmp_path)
    record, _, plan, _ = sample
    apply(session, sample)
    session.commit()
    original = copy.deepcopy(plan)
    entity = session.get(Vulnerability, next(iter(session.scalars(select(Vulnerability.id)))))
    if mutation == "checkpoint":
        checkpoint = session.scalar(select(SourceCheckpoint))
        checkpoint.version += 1
        checkpoint.committed_cursor = "later-window"
    elif mutation in {"evolution", "unproved_entity"}:
        entity.title = "Later source presentation"
        entity.entity_version += 1
        if mutation == "evolution":
            session.add(
                OutboxEvent(
                    event_type="vulnerability.updated",
                    entity_type="vulnerability",
                    entity_id=entity.id,
                    entity_version=entity.entity_version,
                    changed_fields=["title"],
                    evidence_ids=[str(record.id)],
                    payload={"source_record_id": str(record.id)},
                )
            )
    elif mutation == "old_event":
        event = session.scalar(select(OutboxEvent).where(OutboxEvent.event_type != BACKFILL_EVENT))
        event.payload = {"tampered": True}
    elif mutation == "identity":
        entity.canonical_cve = "CVE-2026-99999"
    else:
        entity.entity_version -= 1
    session.commit()
    if mutation in {"checkpoint", "evolution"}:
        assert verify(session, sample)["projection"] == original["desired_projection"]
        snapshot = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == BACKFILL_FIELD))
        assert snapshot.value_json["plan"] == original
    else:
        with pytest.raises((ValueError, PermissionError)):
            verify(session, sample)


def test_source_update_followed_by_supplement_requires_complete_version_chain(session, tmp_path):
    from pipeline.persistence.models import Vulnerability

    sample = case(session, tmp_path)
    record, _, _, _ = sample
    apply(session, sample)
    session.commit()
    entity = session.scalar(select(Vulnerability))
    entity.title = "New CNA presentation"
    entity.entity_version += 2
    source_event = OutboxEvent(
        event_type="vulnerability.updated",
        entity_type="vulnerability",
        entity_id=entity.id,
        entity_version=entity.entity_version - 1,
        changed_fields=["title"],
        evidence_ids=[str(record.id)],
        payload={},
    )
    supplement = OutboxEvent(
        event_type="epss.updated",
        entity_type="vulnerability",
        entity_id=entity.id,
        entity_version=entity.entity_version,
        changed_fields=["epss"],
        evidence_ids=[str(record.id)],
        payload={},
    )
    session.add_all([source_event, supplement])
    session.commit()
    assert verify(session, sample)["projection"] == sample[2]["desired_projection"]
    session.delete(source_event)
    session.commit()
    with pytest.raises(PermissionError):
        verify(session, sample)
