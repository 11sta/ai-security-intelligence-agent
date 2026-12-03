"""Synthetic retained EPSS scope extension; no network or real database."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from pipeline.epss_reprocessing import EpssScopePermit, apply_epss_scope, prepare_epss_scope
from pipeline.kev_reprocessing import digest
from pipeline.persistence.epss import load_current_epss, upsert_epss_snapshot
from pipeline.persistence.models import FieldAssertion, OutboxEvent, Source, SourceRecord, Vulnerability
from pipeline.persistence.raw_store import RawEvidenceStore
from tests.unit.test_persistent_quality import session as session

IDS = ("CVE-2026-12345", "CVE-2026-12346")


def snapshot(session, raw, source, day="2026-01-02", score="0.2"):
    body = (
        f"#model_version:synthetic-v1,score_date:{day}\ncve,epss,percentile\n{IDS[0]},{score},0.8\n".encode()
    )
    ref = raw.put(source_code=source.code, native_id=day, content=body, content_type="text/csv")
    record = SourceRecord(
        source_id=source.id,
        native_id=day,
        content_hash=ref.sha256,
        raw_object_uri=ref.uri,
        content_type="text/csv",
        processed=True,
        status="processed",
        parser_version="epss-csv-v1",
    )
    session.add(record)
    session.commit()
    return record, body


def seed(session, tmp_path):
    raw = RawEvidenceStore(tmp_path / "raw")
    source = Source(
        code="first_epss",
        name="Synthetic",
        category="test_fixture",
        adapter="epss_csv",
        enabled=True,
        config={
            "endpoint": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
            "implementation_status": "ready",
            "verification_status": "sample_validated",
            "epss_cve_ids": ["CVE-2026-99999"],
        },
    )
    session.add(source)
    session.add_all([Vulnerability(canonical_cve=cid, status="active", entity_version=1) for cid in IDS])
    session.commit()
    record, body = snapshot(session, raw, source)
    return raw, source, record, body


@pytest.fixture
def setup(session, tmp_path):
    return seed(session, tmp_path)


def plan_for(session, setup, ids=IDS):
    return prepare_epss_scope(
        session, record_id=setup[2].id, cve_ids=ids, raw_store=setup[0], include_test_data=True
    )


def permit_for(plan, **changes):
    now = datetime.now(UTC)
    return EpssScopePermit(
        **{
            "request": "synthetic-scope",
            "action": "supplement_retained_epss_scope",
            "record_id": plan["record_id"],
            "target_sha256": plan["target_sha256"],
            "plan_sha256": digest(plan),
            "operator": "synthetic",
            "approved": True,
            "maintenance_confirmed": True,
            "issued_at": now,
            "expires_at": now + timedelta(seconds=120),
            **changes,
        }
    )


def apply(session, setup, plan, permit=None):
    return apply_epss_scope(
        session,
        plan=plan,
        permit=permit or permit_for(plan),
        raw_store=setup[0],
        write_local=True,
        include_test_data=True,
    )


def counts(session):
    return tuple(session.scalar(select(func.count()).select_from(m)) for m in (FieldAssertion, OutboxEvent))


def test_prepare_does_not_write_apply_missing_repeat_and_outer_rollback(session, setup):
    plan = plan_for(session, setup)
    assert plan["missing_cve_ids"] == [IDS[1]] and counts(session) == (0, 0)
    config = dict(setup[1].config)
    assert apply(session, setup, plan) == {"advanced": 1, "unchanged": 0, "stale": 0, "missing": 1}
    assert counts(session) == (1, 2)
    session.commit()
    assert apply(session, setup, plan)["unchanged"] == 1 and counts(session) == (1, 2)
    assert setup[1].config == config and setup[2].processed
    assert load_current_epss(session, cve_id=IDS[0], source_code="first_epss").fact.score == 0.2
    assert load_current_epss(session, cve_id=IDS[1], source_code="first_epss") is None


@pytest.mark.parametrize(
    "change", ["unapproved", "expired", "tamper", "target", "config", "raw", "missing_entity"]
)
def test_invalid_plan_or_permit_rejected_without_mutation(session, setup, change):
    plan = plan_for(session, setup)
    permit = permit_for(plan)
    if change == "unapproved":
        permit = permit.model_copy(update={"approved": False})
    elif change == "expired":
        permit = permit.model_copy(update={"expires_at": datetime.now(UTC) - timedelta(seconds=1)})
    elif change == "tamper":
        plan = {**plan, "cve_ids": [IDS[0]]}
    elif change == "target":
        permit = permit.model_copy(update={"target_sha256": "f" * 64})
    elif change == "config":
        setup[1].config = {**setup[1].config, "epss_cve_ids": [IDS[0]]}
        session.commit()
    elif change == "raw":
        Path(setup[2].raw_object_uri).write_bytes(b"damaged")
    elif change == "missing_entity":
        session.delete(session.scalar(select(Vulnerability).where(Vulnerability.canonical_cve == IDS[1])))
        session.commit()
    with pytest.raises((PermissionError, ValueError)):
        apply(session, setup, plan, permit)
    assert counts(session) == (0, 0)


def test_original_scope_gate_not_relaxed(session, setup):
    with pytest.raises(ValueError, match="fixed explicit"):
        upsert_epss_snapshot(session, setup[3], setup[2], include_ids=frozenset(IDS))


def test_stale_and_same_day_conflict_keep_current_and_rollback(session, setup):
    plan = plan_for(session, setup)
    apply(session, setup, plan)
    session.commit()
    older, _ = snapshot(session, setup[0], setup[1], day="2026-01-01", score="0.1")
    old_plan = prepare_epss_scope(
        session, record_id=older.id, cve_ids=IDS, raw_store=setup[0], include_test_data=True
    )
    # sqlite legacy mode does not begin a physical transaction for SELECT.
    session.connection().exec_driver_sql("BEGIN")
    assert apply(session, setup, old_plan, permit_for(old_plan, request="old"))["stale"] == 1
    session.rollback()
    assert counts(session) == (1, 2)
    conflict, _ = snapshot(session, setup[0], setup[1], score="0.9")
    p = prepare_epss_scope(
        session, record_id=conflict.id, cve_ids=IDS, raw_store=setup[0], include_test_data=True
    )
    with pytest.raises(ValueError, match="same-day"):
        apply(session, setup, p, permit_for(p, request="conflict"))
    assert counts(session) == (1, 2)
    assert load_current_epss(session, cve_id=IDS[0], source_code="first_epss").fact.score == 0.2


def test_flush_failure_rolls_back_entire_savepoint(session, setup, monkeypatch):
    plan = plan_for(session, setup)
    original = session.flush

    def fail_after_audit(*args, **kwargs):
        if any(
            isinstance(v, OutboxEvent) and v.event_type == "source_record.epss_scope" for v in session.new
        ):
            raise RuntimeError("synthetic audit failure")
        return original(*args, **kwargs)

    monkeypatch.setattr(session, "flush", fail_after_audit)
    with pytest.raises(RuntimeError, match="synthetic"):
        apply(session, setup, plan)
    assert counts(session) == (0, 0)
