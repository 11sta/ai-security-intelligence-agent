"""Persisted synthetic structured facts; raw and association failures remain gates."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob
from pipeline.ingest import SourceFact
from pipeline.persistence.models import (
    FieldAssertion,
    Identifier,
    Source,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


@pytest.fixture
def structured(session, tmp_path):
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    source = Source(
        code="synthetic_cna",
        name="Synthetic CNA",
        category="vulnerability",
        adapter="cve_git",
        config={"endpoint": "https://fixture.invalid/cna"},
    )
    session.add(source)
    session.flush()
    raw = RawEvidenceStore(tmp_path / "raw")
    payload = {
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": "CVE-2026-12345",
            "state": "PUBLISHED",
            "dateUpdated": stamp.isoformat(),
        },
        "containers": {
            "cna": {
                "title": "Synthetic identity",
                "descriptions": [{"lang": "en", "value": "Synthetic description"}],
                "metrics": [
                    {
                        "cvssV3_1": {
                            "version": "3.1",
                            "baseScore": 9.8,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    }
                ],
                "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
            }
        },
    }
    ref = raw.put(
        source_code=source.code,
        native_id="CVE-2026-12345",
        content=json.dumps(payload).encode(),
        content_type="application/json",
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="CVE-2026-12345",
        canonical_url="https://fixture.invalid/cna",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        processed=True,
        status="processed",
        parser_version="cve5-v1",
        source_modified_at=stamp,
    )
    entity = Vulnerability(canonical_cve="CVE-2026-12345", status="active")
    session.add_all([record, entity])
    session.flush()
    session.add(
        Identifier(
            vulnerability_id=entity.id,
            identifier_type="CVE",
            identifier_value=entity.canonical_cve,
            source_record_id=record.id,
        )
    )
    session.commit()
    fact = SourceFact(
        id=source.code,
        name=source.name,
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/cna",
    )
    return source, record, entity, fact, raw, EvidenceStore(tmp_path)


def test_structured_job_keeps_versions_and_real_fields_without_a_writes(session, structured):
    _, record, entity, source, raw, store = structured
    relative, digest = prepare_cves(
        session, source=source, source_record_ids=(record.id,), raw_store=raw, store=store
    )
    job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
    assert job.document_versions == () and job.human_quality is None
    assert job.cve_versions[0]["entity_version"] == entity.entity_version
    projection = job.batch.cves[0].c_projection
    assert projection["title"] == "Synthetic identity"
    assert projection["cvss_score"] == 9.8 and projection["severity"] == "critical"
    assert projection["cwe_ids"] == ["CWE-79"] and "kev_listed" not in projection
    assert entity.entity_version == 1 and record.processed
    assert prepare_cves(
        session, source=source, source_record_ids=(record.id,), raw_store=raw, store=store
    ) == (relative, digest)


@pytest.mark.parametrize(
    "change", ["fixture", "unprocessed", "corrupt", "identity", "parser", "unlinked", "older"]
)
def test_structured_job_refuses_invalid_processed_provenance(session, structured, change):
    registered, record, entity, source, raw, store = structured
    if change == "fixture":
        registered.config = {"test_data": True}
    if change == "unprocessed":
        record.processed = False
    if change == "corrupt":
        Path(record.raw_object_uri).write_bytes(b"Synthetic corrupt")
    if change == "identity":
        record.native_id = "CVE-2026-98765"
    if change == "parser":
        record.parser_version = "unknown"
    if change == "unlinked":
        entity.canonical_cve = "CVE-2026-98765"
    if change == "older":
        session.add(
            SourceRecord(
                source_id=record.source_id,
                native_id=record.native_id,
                content_hash="a" * 64,
                raw_object_uri="unused",
                content_type="application/json",
                processed=True,
                status="processed",
                source_modified_at=datetime(2026, 2, 1, tzinfo=UTC),
            )
        )
    session.flush()
    with pytest.raises((ValueError, PermissionError)):
        prepare_cves(
            session, source=source, source_record_ids=(record.id,), raw_store=raw, store=store
        )
    assert not list((store.review_root / "deliveries").glob("*.job.json"))


def test_kev_only_is_not_a_cna_dossier(session, structured):
    registered, record, _, source, raw, store = structured
    registered.adapter = "cisa_kev_json"
    record.parser_version = "kev-v1"
    with pytest.raises(ValueError, match="KEV alone"):
        prepare_cves(
            session, source=source, source_record_ids=(record.id,), raw_store=raw, store=store
        )


def test_processed_raw_check_creates_distinct_durable_receipts_not_first_seen(session, structured):
    _, cna, _, source, raw, store = structured
    registered = Source(
        code="synthetic_checked_kev",
        name="Checked KEV",
        category="vulnerability",
        adapter="cisa_kev_json",
        config={"endpoint": "https://fixture.invalid/kev"},
    )
    session.add(registered)
    session.flush()
    payload = json.dumps(
        {
            "catalogVersion": "checked-v1",
            "dateReleased": "2026-01-02T00:00:00Z",
            "count": 1,
            "vulnerabilities": [{"cveID": cna.native_id}],
        }
    ).encode()
    ref = raw.put(
        source_code=registered.code,
        native_id="catalog",
        content=payload,
        content_type="application/json",
    )
    record = SourceRecord(
        source_id=registered.id,
        native_id="catalog",
        canonical_url="https://fixture.invalid/kev",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        parser_version="kev-v1",
        processed=True,
        status="processed",
        first_seen_at=datetime(2026, 1, 2, tzinfo=UTC),
    )
    session.add(record)
    session.commit()
    checks = []
    for _ in range(2):
        relative, digest = prepare_cves(
            session,
            source=source,
            source_record_ids=(cna.id,),
            raw_store=raw,
            store=store,
            kev_record_id=record.id,
            check_kev_at=True,
        )
        job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
        assert job.batch.kev_check is not None
        assert job.batch.kev_check.checked_at > datetime(2026, 1, 2, tzinfo=UTC)
        assert job.batch.kev_check.members[cna.native_id] is True
        checks.append(job.batch.kev_check.check_id)
    assert checks[0] != checks[1]


@pytest.mark.parametrize("member", [True, False])
@pytest.mark.parametrize("released", [True, False])
def test_nvd_and_explicit_kev_supplement_do_not_replace_cna(session, structured, member, released):
    _, cna, entity, source, raw, store = structured
    registered = Source(
        code="synthetic_nvd",
        name="NVD",
        category="vulnerability",
        adapter="nvd_api_v2",
        config={"endpoint": "https://fixture.invalid/nvd"},
    )
    kev = Source(
        code="synthetic_kev",
        name="KEV",
        category="vulnerability",
        adapter="cisa_kev_json",
        config={"endpoint": "https://fixture.invalid/kev"},
    )
    session.add_all([registered, kev])
    session.flush()
    stamp = datetime(2026, 2, 1, tzinfo=UTC)
    payload = {
        "cve": {
            "id": cna.native_id,
            "lastModified": stamp.isoformat(),
            "descriptions": [{"lang": "en", "value": "Must not replace CNA"}],
            "weaknesses": [{"description": [{"value": "CWE-89"}]}],
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:synthetic:product:*:*:*:*:*:*:*:*",
                                }
                            ]
                        }
                    ]
                }
            ],
        }
    }
    ref = raw.put(
        source_code=registered.code,
        native_id=cna.native_id,
        content=json.dumps(payload).encode(),
        content_type="application/json",
    )
    nvd = SourceRecord(
        source_id=registered.id,
        native_id=cna.native_id,
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        processed=True,
        status="processed",
        parser_version="nvd-v1",
        source_modified_at=stamp,
    )
    catalog = {
        "catalogVersion": "synthetic-1",
        "count": int(member),
        "vulnerabilities": [{"cveID": cna.native_id}] if member else [],
    }
    if released:
        catalog["dateReleased"] = "2026-02-01T12:00:00Z"
    ref = raw.put(
        source_code=kev.code,
        native_id="catalog",
        content=json.dumps(catalog).encode(),
        content_type="application/json",
    )
    snapshot = SourceRecord(
        source_id=kev.id,
        native_id="catalog",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        processed=True,
        status="processed",
        parser_version="kev-v1",
    )
    session.add_all([nvd, snapshot])
    session.flush()
    session.add(
        FieldAssertion(
            vulnerability_id=entity.id,
            field_name="cwe_ids",
            value_json={"value": ["CWE-89"]},
            source_record_id=nvd.id,
            source_name=registered.code,
            extraction_method="parser",
        )
    )
    session.commit()
    relative, digest = prepare_cves(
        session,
        source=source,
        source_record_ids=(nvd.id, cna.id),
        raw_store=raw,
        store=store,
        kev_record_id=snapshot.id,
    )
    job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
    resolved = job.batch.cves[0]
    assert resolved.c_projection["description"] == "Synthetic description"
    assert datetime.fromisoformat(resolved.c_projection["modified_at"]) == datetime(
        2026, 1, 1, tzinfo=UTC
    )
    assert resolved.c_projection["cwe_ids"] == ["CWE-79"]
    assert resolved.c_projection["cpe_matches"] == ["cpe:2.3:a:synthetic:product:*:*:*:*:*:*:*:*"]
    assert resolved.c_projection["kev_listed"] is member
    assert len(resolved.assertions) == 3 and len(job.cve_versions) == 3
    assert resolved.selected_nvd.modified_at == stamp
    assert "membership only" in resolved.decisions[-1]
    if released:
        assert resolved.kev.kev_catalog_version == "synthetic-1"
        assert resolved.kev.kev_released_at == datetime(2026, 2, 1, 12, tzinfo=UTC)
        assert resolved.kev.modified_at is None
        assert resolved.assertions[-1].evidence.parser_version == "pipeline-kev-catalog-v2"
        assert job.cve_versions[-1]["catalog_released_at"] == "2026-02-01T12:00:00+00:00"
    else:
        assert resolved.kev.kev_released_at is None
        assert "catalog_released_at" not in job.cve_versions[-1]
        assert "kev_released_at" not in resolved.kev.model_dump()
    assert prepare_cves(
        session,
        source=source,
        source_record_ids=(nvd.id, cna.id),
        raw_store=raw,
        store=store,
        kev_record_id=snapshot.id,
    ) == (relative, digest)


@pytest.mark.parametrize("stamp", [None, "2026-01-01", "bad-date"])
def test_bad_kev_release_cannot_produce_job(session, structured, stamp):
    _, cna, _, source, raw, store = structured
    registered = Source(
        code="synthetic_kev", name="Synthetic", category="vulnerability", adapter="cisa_kev_json"
    )
    session.add(registered)
    session.flush()
    body = json.dumps(
        {"catalogVersion": "v1", "dateReleased": stamp, "count": 0, "vulnerabilities": []}
    ).encode()
    ref = raw.put(
        source_code=registered.code,
        native_id="catalog",
        content=body,
        content_type="application/json",
    )
    record = SourceRecord(
        source_id=registered.id,
        native_id="catalog",
        canonical_url="https://fixture.invalid/kev",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        processed=True,
        status="processed",
        parser_version="kev-v1",
    )
    session.add(record)
    session.commit()
    with pytest.raises(ValueError, match="release timestamp"):
        prepare_cves(
            session,
            source=source,
            source_record_ids=(cna.id,),
            raw_store=raw,
            store=store,
            kev_record_id=record.id,
        )
    assert not list((store.review_root / "deliveries").glob("*.job.json"))


@pytest.mark.parametrize(
    "change", ["version", "unanchored", "wrong_root", "duplicate", "withdrawn"]
)
def test_explicit_versions_identity_and_scope_are_required(session, structured, tmp_path, change):
    _, record, entity, source, raw, store = structured
    ids = (record.id,)
    if change == "version":
        record.source_modified_at = datetime(2026, 2, 1, tzinfo=UTC)
    if change == "unanchored":
        source = source.model_copy(update={"id": "another_source"})
    if change == "wrong_root":
        raw = RawEvidenceStore(tmp_path / "other")
    if change == "duplicate":
        ids = (record.id, record.id)
    if change == "withdrawn":
        entity.status = "withdrawn"
    session.flush()
    with pytest.raises(ValueError):
        prepare_cves(session, source=source, source_record_ids=ids, raw_store=raw, store=store)
