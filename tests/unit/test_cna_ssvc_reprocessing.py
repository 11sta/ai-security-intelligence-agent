"""Controlled append-only retention for legacy CNA SSVC facts."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from pipeline.cna_ssvc_reprocessing import (
    AUDIT_KEY,
    CnaSsvcReprocessingPermit,
    apply_cna_ssvc_reprocessing,
    digest,
    prepare_cna_ssvc_reprocessing,
    verify_cna_ssvc_reprocessing,
)
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.persistence.field_review import (
    REVIEW_FIELD,
    persist_review,
    require_review_receipt,
    reviewed_item,
)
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
from pipeline.persistence.upsert import upsert_cve
from tests.unit.test_persistent_quality import session as session

CVE_ID = "CVE-2025-29770"
STAMP = datetime(2025, 3, 19, 20, 15, 47, 505000, tzinfo=UTC)


def raw_cna() -> bytes:
    return json.dumps(
        {
            "dataType": "CVE_RECORD",
            "dataVersion": "5.1",
            "cveMetadata": {
                "cveId": CVE_ID,
                "state": "PUBLISHED",
                "datePublished": "2025-03-19T15:31:00.403Z",
                "dateUpdated": "2025-03-19T20:15:47.505Z",
            },
            "containers": {
                "cna": {
                    "title": "Synthetic CVE",
                    "descriptions": [{"lang": "en", "value": "Synthetic retained record."}],
                    "metrics": [
                        {
                            "cvssV3_1": {
                                "version": "3.1",
                                "baseScore": 7.5,
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            }
                        }
                    ],
                },
                "adp": [
                    {
                        "providerMetadata": {"shortName": "CISA-ADP"},
                        "metrics": [
                            {
                                "other": {
                                    "type": "ssvc",
                                    "content": {
                                        "id": CVE_ID,
                                        "role": "CISA Coordinator",
                                        "version": "2.0.3",
                                        "timestamp": "2025-03-19T20:14:04.764365Z",
                                        "options": [
                                            {"Exploitation": "none"},
                                            {"Automatable": "no"},
                                            {"Technical Impact": "partial"},
                                        ],
                                    },
                                }
                            }
                        ],
                    }
                ],
            },
        },
        separators=(",", ":"),
    ).encode()


def legacy(db, tmp_path, *, reviewed=False, invalid_cvss=False, provider="synthetic-provider"):
    raw = RawEvidenceStore(tmp_path / "raw")
    source = Source(
        code="synthetic_cna_ssvc",
        name="Synthetic legacy CNA",
        category="test_fixture",
        adapter="cve_git",
        enabled=True,
        config={"endpoint": "https://github.com/CVEProject/cvelistV5.git", "test_data": True},
    )
    db.add(source)
    db.flush()
    content = raw_cna()
    if reviewed:
        payload = json.loads(content)
        payload["containers"]["cna"]["providerMetadata"] = {"orgId": provider}
        if invalid_cvss:
            payload["containers"]["cna"]["metrics"][0]["cvssV3_1"]["baseScore"] = 1.0
        content = json.dumps(payload).encode()
    ref = raw.put(
        source_code=source.code,
        native_id=CVE_ID,
        content=content,
        content_type="application/json",
    )
    record = SourceRecord(
        source_id=source.id,
        native_id=CVE_ID,
        canonical_url="https://fixture.invalid/CVE-2025-29770.json",
        source_published_at=datetime(2025, 3, 19, 15, 31, 0, 403000, tzinfo=UTC),
        source_modified_at=STAMP,
        first_seen_at=STAMP,
        content_type=ref.content_type,
        content_hash=ref.sha256,
        raw_object_uri=ref.uri,
        schema_version="5.1",
        parser_version="cve5-v4",
        processed=True,
        status="processed",
    )
    db.add(record)
    db.flush()
    parsed = parse_cve_bytes(content, source_record_id=record.id)
    review = None
    if reviewed:
        parsed, review = reviewed_item(db, content, record, format="cna")
        review = review.model_copy(
            update={"evidence": review.evidence.model_copy(update={"parser_version": "cve5-v4"})}
        )
    legacy_item = parsed.model_copy(
        update={"metrics": tuple(metric for metric in parsed.metrics if metric.metric_type != "SSVC")}
    )
    entity = upsert_cve(db, legacy_item, record)
    if review is not None:
        persist_review(db, review=review, record=record, entity=entity)
    db.add(
        SourceCheckpoint(
            source_id=source.id,
            cursor_type="synthetic",
            committed_cursor="committed-old",
            observed_cursor="observed-old",
        )
    )
    db.commit()
    plan = prepare_cna_ssvc_reprocessing(db, record_id=record.id, raw_store=raw, include_test_data=True)
    now = datetime.now(UTC)
    permit = CnaSsvcReprocessingPermit(
        request="synthetic-ssvc-one",
        action="supplement_cna_ssvc_metrics",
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
    return apply_cna_ssvc_reprocessing(
        db,
        plan=plan,
        permit=permit.model_copy(update=updates),
        raw_store=raw,
        write_local=True,
        include_test_data=True,
    )


def count(db, model):
    return db.scalar(select(func.count()).select_from(model))


def test_plan_and_append_only_supplement_preserve_v4_facts_and_cursor(session, tmp_path):
    case = legacy(session, tmp_path)
    record_id, content, raw, plan, _ = case
    record = session.get(SourceRecord, record_id)
    entity = session.scalar(select(Vulnerability))
    checkpoint = session.scalar(select(SourceCheckpoint))
    before = {
        "entity_version": entity.entity_version,
        "record": (record.parser_version, record.processed, record.status, record.content_hash),
        "cursor": (checkpoint.observed_cursor, checkpoint.committed_cursor),
        "cvss": count(session, RiskMetric),
        "events": count(session, OutboxEvent),
    }
    assert plan["metrics_count"] == 1
    assert count(session, RiskMetric) == 1
    result = apply(session, case)
    assert result["state"] == "PENDING_COMMIT" and result["database_written"] is None
    assert result["metric_count"] == 1
    assert count(session, RiskMetric) == 2
    assert count(session, OutboxEvent) == before["events"] + 1
    assert (record.parser_version, record.processed, record.status, record.content_hash) == before["record"]
    assert (checkpoint.observed_cursor, checkpoint.committed_cursor) == before["cursor"]
    assert entity.entity_version == before["entity_version"]
    audit = next(event for event in session.scalars(select(OutboxEvent)) if AUDIT_KEY in event.payload)
    assert audit.event_type == "cna.ssvc.retained"
    assert audit.entity_version == entity.entity_version
    assert audit.payload[AUDIT_KEY]["source_changed"] is False
    assert verify_cna_ssvc_reprocessing(session, record, raw)["state"] == "VERIFIED"
    session.commit()
    with Session(session.get_bind()) as fresh:
        repeat = apply(fresh, case)
        assert repeat["state"] == "ALREADY_COMMITTED"
        assert count(fresh, RiskMetric) == 2 and count(fresh, OutboxEvent) == before["events"] + 1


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
def test_permit_mismatch_is_refused_before_supplement(session, tmp_path, updates):
    case = legacy(session, tmp_path)
    before = count(session, RiskMetric), count(session, OutboxEvent)
    with pytest.raises((PermissionError, ValueError)):
        apply(session, case, **updates)
    session.rollback()
    assert (count(session, RiskMetric), count(session, OutboxEvent)) == before


def test_changed_base_state_invalidates_plan(session, tmp_path):
    case = legacy(session, tmp_path)
    risk = session.scalar(select(RiskMetric))
    risk.score = 8.0
    session.commit()
    before = count(session, RiskMetric), count(session, OutboxEvent)
    with pytest.raises(ValueError, match="existing CNA metrics differ"):
        apply(session, case)
    session.rollback()
    assert (count(session, RiskMetric), count(session, OutboxEvent)) == before


@pytest.mark.parametrize("invalid_cvss", [False, True])
def test_reviewed_legacy_provider_is_verified_without_changing_quality(session, tmp_path, invalid_cvss):
    case = legacy(session, tmp_path, reviewed=True, invalid_cvss=invalid_cvss)
    record_id, content, raw, _, _ = case
    original = list(session.scalars(select(RiskMetric)))
    assert len(original) == (0 if invalid_cvss else 1)
    if original:
        assert original[0].source == "synthetic-provider"
    result = apply(session, case)
    assert result["state"] == "PENDING_COMMIT"
    session.commit()
    record = session.get(SourceRecord, record_id)
    assert verify_cna_ssvc_reprocessing(session, record, raw)["state"] == "VERIFIED"
    assert count(session, RiskMetric) == len(original) + 1
    if invalid_cvss:
        with pytest.raises(ValueError, match="field review requires REVIEW"):
            require_review_receipt(session, record, content, format="cna")
    else:
        require_review_receipt(session, record, content, format="cna")


@pytest.mark.parametrize("tamper", ["receipt", "event", "metric", "delete_receipt"])
def test_reviewed_legacy_cannot_bypass_tampered_baseline(session, tmp_path, tamper):
    case = legacy(session, tmp_path, reviewed=True)
    receipt = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == REVIEW_FIELD))
    if tamper == "receipt":
        value = json.loads(json.dumps(receipt.value_json))
        value["review"]["evidence"]["source_id"] = "wrong-provider"
        receipt.value_json = value
    elif tamper == "delete_receipt":
        session.delete(receipt)
    elif tamper == "event":
        event = session.scalar(select(OutboxEvent))
        event.payload = {k: v for k, v in event.payload.items() if k != "field_review"}
    else:
        session.scalar(select(RiskMetric)).score = 8.0
    session.commit()
    before = count(session, RiskMetric), count(session, OutboxEvent)
    with pytest.raises((ValueError, PermissionError)):
        apply(session, case)
    session.rollback()
    assert (count(session, RiskMetric), count(session, OutboxEvent)) == before


def test_deleted_review_receipt_cannot_downgrade_a_new_plan_to_neutral_parser(session, tmp_path):
    record_id, _, raw, _, _ = legacy(session, tmp_path, reviewed=True, provider="CNA")
    receipt = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == REVIEW_FIELD))
    session.delete(receipt)
    session.commit()
    with pytest.raises(ValueError, match="exactly one persisted field review receipt"):
        prepare_cna_ssvc_reprocessing(session, record_id=record_id, raw_store=raw, include_test_data=True)


def test_unreceipted_existing_ssvc_fact_is_never_adopted(session, tmp_path):
    case = legacy(session, tmp_path)
    record_id, _, raw, _, _ = case
    record = session.get(SourceRecord, record_id)
    entity = session.scalar(select(Vulnerability))
    parsed = parse_cve_bytes(raw_cna(), source_record_id=record.id)
    ssvc = next(metric for metric in parsed.metrics if metric.metric_type == "SSVC")
    session.add(
        RiskMetric(
            vulnerability_id=entity.id,
            metric_type=ssvc.metric_type,
            metric_version=ssvc.metric_version,
            score=ssvc.score,
            percentile=ssvc.percentile,
            vector=ssvc.vector,
            effective_date=ssvc.effective_date,
            source=ssvc.source,
            source_record_id=record.id,
        )
    )
    session.commit()
    with pytest.raises(PermissionError, match="unreceipted partial"):
        prepare_cna_ssvc_reprocessing(session, record_id=record_id, raw_store=raw, include_test_data=True)
