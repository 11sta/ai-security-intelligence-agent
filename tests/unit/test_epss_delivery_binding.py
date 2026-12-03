"""Explicit A-private EPSS reaches the Job and quality gate, never C columns."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pipeline.cve_delivery import prepare_cves
from pipeline.cycle import prepare_cycle_delivery
from pipeline.delivery import DeliveryJob
from pipeline.ingest import SourceFact
from pipeline.neutral.documents import ParsedDocument
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.persistence.base import Base
from pipeline.persistence.documents import upsert_document
from pipeline.persistence.epss import load_current_epss, upsert_epss_snapshot
from pipeline.persistence.models import Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.upsert import upsert_cve
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore

STAMP = datetime(2026, 1, 1, tzinfo=UTC)
IDENTITY = "CVE-2026-4242"
OTHER = "CVE-2026-4343"
EPSS_CODE = "synthetic_epss_delivery"
EPSS_CSV = (
    f"#model_version:synthetic-v1,score_date:2026-02-01\ncve,epss,percentile\n{IDENTITY},0.25,0.8\n"
).encode()
EPSS_WITHOUT_IDENTITY = (
    f"#model_version:synthetic-v1,score_date:2026-02-01\ncve,epss,percentile\n{OTHER},0.5,0.9\n"
).encode()


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as value:
            yield value
    finally:
        engine.dispose()


def _cna_record(session, raw, source, identity=IDENTITY):
    payload = {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": identity, "state": "PUBLISHED", "dateUpdated": STAMP.isoformat()},
        "containers": {
            "cna": {
                "title": "Synthetic EPSS delivery identity",
                "descriptions": [{"lang": "en", "value": "Synthetic delivery description"}],
            }
        },
    }
    content = json.dumps(payload).encode()
    ref = raw.put(
        source_code=source.code, native_id=identity, content=content, content_type="application/json"
    )
    record = SourceRecord(
        source_id=source.id,
        native_id=identity,
        canonical_url="https://fixture.invalid/cna",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        parser_version="cve5-v1",
        source_modified_at=STAMP,
    )
    session.add(record)
    session.flush()
    upsert_cve(session, parse_cve_bytes(content, source_record_id=record.id), record)
    record.processed, record.status = True, "processed"
    session.commit()
    return record


def seeded(session, tmp_path, *, content=EPSS_CSV, category="vulnerability", scope=None, adapter="epss_csv"):
    store = EvidenceStore(tmp_path)
    raw = RawEvidenceStore(store.raw_root)
    cna = Source(
        code="synthetic_cna_delivery",
        name="Synthetic CNA delivery",
        category="vulnerability",
        adapter="cve_git",
        config={"endpoint": "https://fixture.invalid/cna"},
    )
    session.add(cna)
    session.flush()
    record = _cna_record(session, raw, cna)
    epss_source = Source(
        code=EPSS_CODE,
        name="Synthetic EPSS delivery",
        category=category,
        adapter=adapter,
        config={"epss_cve_ids": scope if scope is not None else [IDENTITY]},
    )
    session.add(epss_source)
    session.flush()
    ref = raw.put(
        source_code=epss_source.code,
        native_id="snapshot",
        content=content,
        content_type="text/csv",
    )
    epss_record = SourceRecord(
        source_id=epss_source.id,
        native_id="snapshot",
        canonical_url="https://fixture.invalid/epss",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        first_seen_at=STAMP,
    )
    session.add(epss_record)
    session.flush()
    upsert_epss_snapshot(
        session,
        content,
        epss_record,
        include_ids=frozenset(scope if scope is not None else [IDENTITY]),
    )
    epss_record.processed, epss_record.status = True, "processed"
    session.commit()
    source = SourceFact(
        id=cna.code,
        name=cna.name,
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/cna",
    )
    return source, record, raw, store, epss_record


def checked_job(session, source, record, raw, store, **kwargs):
    relative, digest = prepare_cves(
        session,
        source=source,
        source_record_ids=(record.id,),
        raw_store=raw,
        store=store,
        require_quality=True,
        **kwargs,
    )
    return DeliveryJob.model_validate_json(store.read_review(relative, digest))


def test_explicit_epss_source_binds_fact_evidence_and_quality_report(session, tmp_path):
    source, record, raw, store, epss_record = seeded(session, tmp_path)
    job = checked_job(session, source, record, raw, store, epss_source=EPSS_CODE)
    resolved = job.batch.cves[0]
    current = load_current_epss(session, cve_id=IDENTITY, source_code=EPSS_CODE)
    assert current is not None
    assert resolved.epss == current.fact
    assert resolved.epss_evidence == current.evidence
    assert resolved.epss_evidence is not None
    assert resolved.epss_evidence.raw_sha256 == epss_record.content_hash
    # EPSS projects to nullable C cves columns (not a zero for absence). The Job's
    # c_projection is a JSON round-trip, so score_date is ISO string here.
    assert resolved.c_projection["epss_score"] == current.fact.score
    assert resolved.c_projection["epss_percentile"] == current.fact.percentile
    assert resolved.c_projection["epss_score_date"] == current.fact.score_date.isoformat()
    assert resolved.c_projection["epss_model_version"] == current.fact.model_version
    assert resolved.c_projection["enrichment_steps"]["epss"] is True
    assert job.quality_gate is not None
    snapshot = job.cve_versions[-1]
    assert snapshot["authority"] == "EPSS"
    assert snapshot["raw_sha256"] == epss_record.content_hash
    assert snapshot["score_date"] == "2026-02-01" and snapshot["model_version"] == "synthetic-v1"
    assert snapshot["present"] == [IDENTITY] and snapshot["absent"] == []
    assert snapshot["processing_parser"] == "epss-csv-v1"
    report = audit_batch(store, job.batch)
    assert report["state"] == "AUTOMATED_READY"
    assert report["objects"][0]["epss"]["state"] == "SUPPORTED"
    assert report["epss_binding"]["checked"] == report["epss_binding"]["supported"] == 1
    assert report["epss_binding"]["c_projection_included"] is True
    assert report["epss_binding"]["c_consumer_fields"] == [
        "epss_score",
        "epss_percentile",
        "epss_score_date",
        "epss_model_version",
        "epss_checked_at",
    ]
    relative = f"{epss_record.content_hash[:2]}/{epss_record.content_hash}.bin"
    assert store.read_raw(relative, epss_record.content_hash) == EPSS_CSV


def test_omitting_the_source_keeps_historical_job_shape(session, tmp_path):
    source, record, raw, store, _ = seeded(session, tmp_path)
    baseline = checked_job(session, source, record, raw, store)
    bound = checked_job(session, source, record, raw, store, epss_source=EPSS_CODE)
    assert baseline.batch.cves[0].epss is None
    assert all(entry.get("authority") != "EPSS" for entry in baseline.cve_versions)
    assert "epss_binding" not in audit_batch(store, baseline.batch)
    # Omitting the source keeps the projection free of EPSS keys; only the bound
    # job carries the nullable EPSS columns. Assertions are unchanged.
    assert "epss_score" not in baseline.batch.cves[0].c_projection
    assert "epss" not in baseline.batch.cves[0].c_projection.get("enrichment_steps", {})
    assert baseline.batch.cves[0].assertions == bound.batch.cves[0].assertions
    for key in ("epss_score", "epss_percentile", "epss_score_date", "epss_model_version", "epss_checked_at"):
        assert key in bound.batch.cves[0].c_projection


def test_absence_in_the_snapshot_is_never_a_zero_score(session, tmp_path):
    source, record, raw, store, _ = seeded(session, tmp_path, content=EPSS_WITHOUT_IDENTITY)
    job = checked_job(session, source, record, raw, store, epss_source=EPSS_CODE)
    assert job.batch.cves[0].epss is None
    assert job.batch.cves[0].epss_evidence is None
    assert all(entry.get("authority") != "EPSS" for entry in job.cve_versions)
    assert "epss_binding" not in audit_batch(store, job.batch)


def test_unknown_or_wrong_adapter_source_is_refused(session, tmp_path):
    source, record, raw, store, _ = seeded(session, tmp_path)
    with pytest.raises(ValueError, match="registered EPSS source"):
        checked_job(session, source, record, raw, store, epss_source="not_registered")
    with pytest.raises(ValueError, match="registered EPSS source"):
        checked_job(session, source, record, raw, store, epss_source="synthetic_cna_delivery")


def test_fixture_epss_source_cannot_produce_a_delivery_job(session, tmp_path):
    source, record, raw, store, _ = seeded(session, tmp_path, category="test_fixture")
    with pytest.raises(PermissionError, match="fixture EPSS source"):
        checked_job(session, source, record, raw, store, epss_source=EPSS_CODE)


def test_unreproducible_epss_raw_refuses_before_a_job_exists(session, tmp_path):
    source, record, raw, store, epss_record = seeded(session, tmp_path)
    Path(epss_record.raw_object_uri).write_bytes(EPSS_CSV.replace(b"0.25", b"0.26"))
    with pytest.raises(ValueError):
        prepare_cves(
            session,
            source=source,
            source_record_ids=(record.id,),
            raw_store=raw,
            store=store,
            require_quality=True,
            epss_source=EPSS_CODE,
        )


def test_document_only_cycle_refuses_an_epss_source(session, tmp_path):
    store = EvidenceStore(tmp_path)
    raw = RawEvidenceStore(store.raw_root)
    docs = Source(
        code="synthetic_docs", name="Synthetic docs", category="paper", adapter="arxiv_atom", config={}
    )
    session.add(docs)
    session.flush()
    body = "Synthetic document body for explicit EPSS refusal"
    ref = raw.put(source_code=docs.code, native_id="one", content=body.encode(), content_type="text/plain")
    record = SourceRecord(
        source_id=docs.id,
        native_id="one",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        processed=True,
        status="processed",
        parser_version="synthetic-doc-v1",
    )
    session.add(record)
    session.flush()
    upsert_document(
        session,
        ParsedDocument(
            native_id="one",
            document_type="paper",
            title="Synthetic document",
            summary=body,
            body_text=body,
            body_kind="abstract",
            canonical_url="https://fixture.invalid/doc",
            published_at=STAMP,
            modified_at=STAMP,
        ),
        record,
    )
    session.commit()
    receipt = {
        "target_sha256": "a" * 64,
        "source_code": docs.code,
        "outcome": "A_TRANSACTION_COMMITTED",
        "result": {"status": "completed"},
        "references_complete": True,
        "records": [
            {
                "id": str(record.id),
                "sha256": record.content_hash,
                "status": "processed",
                "processed": True,
            }
        ],
    }
    store.write_json("cycles/docs.completed.json", receipt)
    receipt_sha = hashlib.sha256((store.review_root / "cycles/docs.completed.json").read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="EPSS binding requires structured"):
        prepare_cycle_delivery(
            session,
            relative="cycles/docs.completed.json",
            receipt_sha256=receipt_sha,
            target_sha256="a" * 64,
            source=SourceFact(
                id=docs.code,
                name=docs.name,
                kind="api",
                category="paper",
                base_url="https://fixture.invalid",
            ),
            raw_store=raw,
            store=store,
            epss_source=EPSS_CODE,
        )
