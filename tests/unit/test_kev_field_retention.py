"""Synthetic KEV fields, snapshot isolation and checked handoff completeness."""

import json

import pytest
from sqlalchemy import func, select

from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob
from pipeline.persistence.kev_fields import KEV_FIELDS_PARSER, require_kev_fields, verified_catalog
from pipeline.persistence.kev_parser_adapter import KevSourceParser
from pipeline.persistence.models import FieldAssertion, OutboxEvent, Source, SourceRecord, Vulnerability
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.sources.errors import DataCollectorError
from tests.unit.test_combined_delivery import prepared as prepared
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_pipeline_quality import STAMP


def catalog(**updates):
    value = {
        "catalogVersion": "synthetic-2026-01-02",
        "dateReleased": "2026-01-02T00:00:00Z",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-12345",
                "vendorProject": "Synthetic",
                "product": "Example",
                "vulnerabilityName": "Source title",
                "shortDescription": "Source description",
                "dateAdded": "2026-01-01",
                "dueDate": "2026-02-01",
                "requiredAction": "Apply update",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "Source notes",
                "cwes": ["CWE-79", "CWE-20"],
            }
        ],
    }
    value.update(updates)
    return json.dumps(value).encode()


def persist(db, tmp_path, *, raw_store=None, content=None):
    raw = raw_store or RawEvidenceStore(tmp_path / "raw")
    source = Source(code="cisa_kev", name="Synthetic KEV", category="vulnerability", adapter="cisa_kev_json")
    db.add(source)
    db.flush()
    content = content or catalog()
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
        processed=False,
        status="pending",
    )
    db.add(record)
    db.flush()
    KevSourceParser().parse_and_upsert(db, content, record)
    record.processed = True
    record.status = "processed"
    db.flush()
    return record, content


def test_all_parsed_fields_and_cwe_positions_are_retained(session, tmp_path):
    record, raw = persist(session, tmp_path)
    assert record.parser_version == KEV_FIELDS_PARSER
    claims = list(session.scalars(select(FieldAssertion)))
    assert len(claims) == 3 and all(not c.is_current for c in claims)
    row = next(c for c in claims if c.field_name == "kev_entry")
    assert row.value_json["cwes"] == ["CWE-79", "CWE-20"]
    assert row.value_json["known_ransomware"] == "Unknown"
    assert row.value_json["vulnerability_name"] == "Source title"
    assert row.value_json["short_description"] == "Source description"
    assert row.value_json["notes"] == "Source notes"
    assert row.value_json["required_action"] == "Apply update"
    assert row.value_json["due_date"] == "2026-02-01"
    assert row.evidence_pointer == record.raw_object_uri + "#/vulnerabilities/0"
    cwes = [c for c in claims if c.field_name == "cwe"]
    assert {c.evidence_pointer for c in cwes} == {
        record.raw_object_uri + "#/vulnerabilities/0/cwes/0",
        record.raw_object_uri + "#/vulnerabilities/0/cwes/1",
    }
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 1
    require_kev_fields(session, record, raw)


@pytest.mark.parametrize("change", ["missing", "value", "pointer", "duplicate", "source"])
def test_checked_multiset_refuses_incomplete_or_tampered_claims(session, tmp_path, change):
    record, raw = persist(session, tmp_path)
    row = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == "cwe"))
    if change == "missing":
        session.delete(row)
    elif change == "value":
        row.value_json = {"cwe": "CWE-999"}
    elif change == "pointer":
        row.evidence_pointer = "wrong"
    elif change == "source":
        row.source_name = "cve_project"
    else:
        session.add(
            FieldAssertion(
                vulnerability_id=row.vulnerability_id,
                source_record_id=record.id,
                field_name=row.field_name,
                value_json=row.value_json,
                source_name="cisa_kev",
                extraction_method="parser",
                evidence_pointer=row.evidence_pointer,
                is_current=False,
            )
        )
    session.flush()
    with pytest.raises(PermissionError, match="persisted KEV fields"):
        require_kev_fields(session, record, raw)


def test_new_snapshot_requires_checked_bridge_and_does_not_replace_cna(session, tmp_path, prepared):
    options, records = prepared
    entity = session.scalar(select(Vulnerability))
    before = entity.title, entity.summary
    record, _ = persist(session, tmp_path, raw_store=options["raw_store"])
    args = dict(
        source=options["structured_source"],
        source_record_ids=(records[1].id,),
        raw_store=options["raw_store"],
        store=options["store"],
        kev_record_id=record.id,
    )
    with pytest.raises(ValueError, match="require checked"):
        prepare_cves(session, **args)
    path, digest = prepare_cves(session, **args, require_quality=True)
    job = DeliveryJob.model_validate_json(options["store"].read_review(path, digest))
    assert job.quality_gate is not None
    kev_version = next(v for v in job.cve_versions if v["authority"] == "KEV")
    assert kev_version["a_field_retention"]["state"] == "VERIFIED_AGAINST_RAW"
    assert kev_version["a_field_retention"]["entry_count"] == 1
    assert (entity.title, entity.summary) == before
    row = session.scalar(select(FieldAssertion).where(FieldAssertion.source_record_id == record.id))
    session.delete(row)
    session.flush()
    with pytest.raises(PermissionError, match="persisted KEV fields"):
        prepare_cves(session, **args, require_quality=True)


@pytest.mark.parametrize(
    "updates",
    [
        {"count": 2},
        {"vulnerabilities": [None]},
        {"vulnerabilities": [{"cveID": "CVE-2026-12345", "cwes": "CWE-79"}]},
        {"vulnerabilities": [{"cveID": "CVE-2026-12345", "cwes": [123]}]},
        {"vulnerabilities": [{"cveID": "CVE-2026-12345", "dueDate": "invalid"}]},
    ],
)
def test_no_silent_filtering_of_source_fields(updates):
    with pytest.raises(DataCollectorError):
        verified_catalog(catalog(**updates))


def test_missing_values_remain_unknown_not_zero_or_negative(session, tmp_path):
    record, raw = persist(session, tmp_path, content=catalog(vulnerabilities=[{"cveID": "CVE-2026-12345"}]))
    row = session.scalar(select(FieldAssertion))
    assert row.value_json["known_ransomware"] is None
    assert row.value_json["due_date"] is None and row.value_json["cwes"] == []
    require_kev_fields(session, record, raw)


@pytest.mark.parametrize("change", ["current", "extraction", "extra_source", "extra_field"])
def test_snapshot_metadata_and_unexpected_claims_refuse_checked_handoff(session, tmp_path, prepared, change):
    options, records = prepared
    record, raw = persist(session, tmp_path, raw_store=options["raw_store"])
    row = session.scalar(select(FieldAssertion).where(FieldAssertion.source_record_id == record.id))
    if change == "current":
        row.is_current = True
    elif change == "extraction":
        row.extraction_method = "llm"
    else:
        session.add(
            FieldAssertion(
                vulnerability_id=row.vulnerability_id,
                source_record_id=record.id,
                field_name="unexpected" if change == "extra_field" else row.field_name,
                value_json=row.value_json,
                source_name="other_source" if change == "extra_source" else "cisa_kev",
                extraction_method="parser",
                evidence_pointer=row.evidence_pointer,
                is_current=False,
            )
        )
    session.flush()
    with pytest.raises(PermissionError, match="persisted KEV fields"):
        require_kev_fields(session, record, raw)
    with pytest.raises(PermissionError, match="persisted KEV fields"):
        prepare_cves(
            session,
            source=options["structured_source"],
            source_record_ids=(records[1].id,),
            raw_store=options["raw_store"],
            store=options["store"],
            kev_record_id=record.id,
            require_quality=True,
        )


@pytest.mark.parametrize("check_at", [False, True])
def test_structured_cycle_passes_explicit_kev_to_checked_handoff(session, tmp_path, prepared, check_at):
    import hashlib

    from pipeline.cycle import prepare_cycle_delivery

    options, records = prepared
    record, _ = persist(session, tmp_path, raw_store=options["raw_store"])
    cna = records[1]
    store = options["store"]
    source = options["structured_source"]
    receipt = store.write_json(
        "cycles/structured-kev.completed.json",
        {
            "target_sha256": "a" * 64,
            "source_code": source.id,
            "outcome": "A_TRANSACTION_COMMITTED",
            "result": {"status": "completed"},
            "references_complete": True,
            "records": [
                {
                    "id": str(cna.id),
                    "sha256": cna.content_hash,
                    "status": "processed",
                    "processed": True,
                }
            ],
        },
    )
    args = dict(
        relative="cycles/structured-kev.completed.json",
        receipt_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(),
        target_sha256="a" * 64,
        source=source,
        raw_store=options["raw_store"],
        store=store,
        kev_record_id=record.id,
        check_kev_at=check_at,
    )
    path, sha = prepare_cycle_delivery(session, **args)
    job = DeliveryJob.model_validate_json(store.read_review(path, sha))
    assert job.quality_gate is not None
    kev = next(v for v in job.cve_versions if v["authority"] == "KEV")
    assert kev["source_record_id"] == str(record.id)
    assert kev["a_field_retention"]["state"] == "VERIFIED_AGAINST_RAW"
    assert (job.batch.kev_check is not None) is check_at
    repeated = prepare_cycle_delivery(session, **args)
    again = DeliveryJob.model_validate_json(store.read_review(*repeated))
    assert again.batch.cves == job.batch.cves and again.batch.documents == job.batch.documents
    assert again.cve_versions == job.cve_versions
    if check_at:
        assert again.batch.kev_check.checked_at >= job.batch.kev_check.checked_at
        assert store.read_review(path, sha)
    else:
        assert repeated == (path, sha)
    with pytest.raises(ValueError, match="checked"):
        prepare_cycle_delivery(session, **args, require_quality=False)
