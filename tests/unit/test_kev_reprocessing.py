"""Operator-bound legacy field supplements, never forged parser history."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import pipeline.kev_reprocessing as processing
from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob
from pipeline.kev_reprocessing import (
    KevReprocessingPermit,
    apply_kev_reprocessing,
    digest,
    prepare_kev_reprocessing,
    verify_kev_reprocessing,
)
from pipeline.kev_reprocessing_cli import main
from pipeline.parsers.kev import parse_kev_bytes
from pipeline.persistence.kev_upsert import upsert_kev_entry
from pipeline.persistence.models import (
    FieldAssertion,
    OutboxEvent,
    RiskMetric,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from tests.unit.test_combined_delivery import prepared as prepared
from tests.unit.test_kev_field_retention import catalog
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_pipeline_quality import STAMP


def legacy(db, tmp_path, raw_store=None):
    raw = raw_store or RawEvidenceStore(tmp_path / "raw")
    source = Source(
        code="cisa_kev", name="Synthetic legacy KEV", category="vulnerability", adapter="cisa_kev_json"
    )
    db.add(source)
    db.flush()
    content = catalog()
    ref = raw.put(
        source_code=source.code, native_id="catalog", content=content, content_type="application/json"
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="catalog",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        canonical_url="https://fixture.invalid/kev",
        first_seen_at=STAMP,
        parser_version="kev-v1",
        processed=True,
        status="processed",
    )
    db.add(record)
    db.flush()
    # Execute the actual unchanged legacy upsert, not v2 followed by relabeling.
    for entry in parse_kev_bytes(content).entries:
        upsert_kev_entry(
            db,
            cve_id=entry.cve_id,
            vendor=entry.vendor_project,
            product=entry.product,
            date_added=entry.date_added,
            due_date=entry.due_date,
            known_ransomware=entry.known_ransomware,
            required_action=entry.required_action,
            source_record=record,
        )
    db.add(
        SourceCheckpoint(
            source_id=source.id, cursor_type="synthetic", committed_cursor="old", observed_cursor="old"
        )
    )
    db.commit()
    plan = prepare_kev_reprocessing(db, record_id=record.id, raw_store=raw, include_test_data=True)
    now = datetime.now(UTC)
    permit = KevReprocessingPermit(
        request="synthetic-reprocess-one",
        action="supplement_legacy_kev_fields",
        record_id=record.id,
        target_sha256=plan["target_sha256"],
        plan_sha256=digest(plan),
        operator="synthetic-operator",
        approved=True,
        maintenance_confirmed=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    return record.id, content, raw, plan, permit


def apply(db, case, **updates):
    _, _, raw, plan, permit = case
    return apply_kev_reprocessing(
        db,
        plan=plan,
        permit=permit.model_copy(update=updates),
        raw_store=raw,
        write_local=True,
        include_test_data=True,
    )


def count(db, model):
    return db.scalar(select(func.count()).select_from(model))


def test_plan_is_read_only_and_supplement_preserves_original_state(session, tmp_path):
    case = legacy(session, tmp_path)
    record_id, content, _, plan, _ = case
    before = count(session, RiskMetric), session.scalar(select(Vulnerability)).entity_version
    assert plan["entry_count"] == 1 and plan["claim_count"] == 3
    assert count(session, FieldAssertion) == 0 and count(session, OutboxEvent) == 1
    result = apply(session, case)
    assert result["state"] == "PENDING_COMMIT" and result["database_written"] is None
    assert session.get(SourceRecord, record_id).parser_version == "kev-v1"
    assert session.get(SourceRecord, record_id).processed is True
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == "old"
    assert before == (count(session, RiskMetric), session.scalar(select(Vulnerability)).entity_version)
    assert count(session, FieldAssertion) == 3 and count(session, OutboxEvent) == 2
    audit = next(e for e in session.scalars(select(OutboxEvent)) if processing.AUDIT_KEY in e.payload)
    assert audit.payload[processing.AUDIT_KEY]["source_changed"] is False
    assert verify_kev_reprocessing(session, session.get(SourceRecord, record_id), content)["audit_count"] == 1
    with pytest.raises(ValueError, match="clean session"):
        apply(session, case)
    session.commit()
    with Session(session.get_bind()) as fresh:
        repeat = apply(fresh, case)
        assert repeat["state"] == "ALREADY_COMMITTED" and repeat["database_written"] is False
        assert count(fresh, FieldAssertion) == 3 and count(fresh, OutboxEvent) == 2


@pytest.mark.parametrize(
    "updates",
    [
        {"approved": False},
        {"approved": "true"},
        {"maintenance_confirmed": False},
        {"target_sha256": "f" * 64},
        {"plan_sha256": "f" * 64},
        {"expires_at": datetime(2020, 1, 1, tzinfo=UTC)},
    ],
)
def test_invalid_permission_has_no_field_or_event_writes(session, tmp_path, updates):
    case = legacy(session, tmp_path)
    with pytest.raises((ValueError, PermissionError)):
        apply(session, case, **updates)
    assert count(session, FieldAssertion) == 0 and count(session, OutboxEvent) == 1


@pytest.mark.parametrize("change", ["cursor", "entity", "parser"])
def test_stale_plan_refuses_without_changing_legacy_history(session, tmp_path, change, monkeypatch):
    case = legacy(session, tmp_path)
    if change == "cursor":
        session.scalar(select(SourceCheckpoint)).committed_cursor = "new"
    elif change == "entity":
        session.scalar(select(Vulnerability)).title = "New CNA title"
    else:
        monkeypatch.setattr(processing, "parser_fingerprint", lambda: "f" * 64)
    session.commit()
    with pytest.raises(PermissionError, match="state or parser changed"):
        apply(session, case)
    assert count(session, FieldAssertion) == 0 and count(session, OutboxEvent) == 1


def test_failure_rolls_back_new_claims_and_audit(session, tmp_path, monkeypatch):
    case = legacy(session, tmp_path)
    original = processing.persist_entry_claims

    def broken(*args):
        original(*args)
        args[0].flush()
        raise RuntimeError("synthetic failure after claims")

    monkeypatch.setattr(processing, "persist_entry_claims", broken)
    with pytest.raises(RuntimeError, match="synthetic failure"):
        apply(session, case)
    assert count(session, FieldAssertion) == 0 and count(session, OutboxEvent) == 1
    assert session.get(SourceRecord, case[0]).parser_version == "kev-v1"


def test_missing_audit_cannot_downgrade_to_unchecked_legacy_export(session, tmp_path, prepared):
    options, records = prepared
    case = legacy(session, tmp_path, options["raw_store"])
    apply(session, case)
    session.commit()
    with Session(session.get_bind()) as fresh:
        args = dict(
            source=options["structured_source"],
            source_record_ids=(records[1].id,),
            raw_store=options["raw_store"],
            store=options["store"],
            kev_record_id=case[0],
        )
        path, sha = prepare_cves(fresh, **args, require_quality=True)
        job = DeliveryJob.model_validate_json(options["store"].read_review(path, sha))
        receipt = next(v for v in job.cve_versions if v["authority"] == "KEV")["a_field_retention"][
            "reprocessing"
        ]
        assert receipt["state"] == "VERIFIED"
        with pytest.raises(ValueError, match="require checked"):
            prepare_cves(fresh, **args)
        audit = next(e for e in fresh.scalars(select(OutboxEvent)) if processing.AUDIT_KEY in e.payload)
        fresh.delete(audit)
        fresh.flush()
        with pytest.raises(PermissionError, match="audit"):
            prepare_cves(fresh, **args)


def test_cli_check_is_side_effect_free(monkeypatch, capsys):
    monkeypatch.setattr(
        "pipeline.kev_reprocessing_cli.create_engine", lambda *_a, **_k: pytest.fail("connected")
    )
    assert main(["--check"]) == 0
    assert '"database_written": false' in capsys.readouterr().out


@pytest.mark.parametrize("corruption", ["operator", "current", "source_changed", "missing_audit"])
def test_partial_or_invalid_audit_never_verifies(session, tmp_path, corruption):
    case = legacy(session, tmp_path)
    apply(session, case)
    session.commit()
    with Session(session.get_bind()) as fresh:
        audit = next(e for e in fresh.scalars(select(OutboxEvent)) if processing.AUDIT_KEY in e.payload)
        if corruption == "current":
            fresh.scalar(select(FieldAssertion)).is_current = True
        elif corruption == "missing_audit":
            fresh.delete(audit)
        else:
            meta = dict(audit.payload[processing.AUDIT_KEY])
            if corruption == "operator":
                del meta["operator"]
            else:
                meta["source_changed"] = True
            audit.payload = {**audit.payload, processing.AUDIT_KEY: meta}
        fresh.flush()
        with pytest.raises(PermissionError):
            verify_kev_reprocessing(fresh, fresh.get(SourceRecord, case[0]), case[1])
