"""Source consumption contracts, using only isolated synthetic raw and A records."""

import hashlib
import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pipeline.cve_delivery import prepare_cves
from pipeline.cycle import prepare_cycle_delivery
from pipeline.delivery import DeliveryJob
from pipeline.enrich.source_document import SOURCE_DOCUMENT_PARSER, source_document
from pipeline.ingest import prepare_delivery
from pipeline.persistence.base import Base
from pipeline.persistence.models import Identifier, Source, SourceRecord, Vulnerability
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore
from tests.unit.test_pipeline_quality import STAMP, cna_batch, cna_payload, retain


def test_source_preserves_complete_upstream_not_merged_dossier(tmp_path):
    store = EvidenceStore(tmp_path)
    payload = cna_payload()
    payload["containers"]["adp"] = [{"providerMetadata": {"shortName": "Synthetic ADP"}}]
    raw, evidence = retain(store, payload, parser=SOURCE_DOCUMENT_PARSER)
    doc = source_document(raw, evidence=evidence)
    assert json.loads(doc.body_text) == payload
    assert doc.url == "https://www.cve.org/CVERecord?id=CVE-2026-12345"
    assert doc.cve_ids == ("CVE-2026-12345",)
    assert doc.metadata["source_scope"] == "single-upstream-record-not-merged-dossier"
    assert doc.classification.needs_review is True
    batch = cna_batch(store)
    # Reuse the same source channel, without claiming a persisted A document row.
    doc = doc.model_copy(update={"evidence": evidence.model_copy(update={"source_id": batch.source.id})})
    checked = batch.model_copy(update={"documents": (doc,)})
    assert audit_batch(store, checked)["state"] == "AUTOMATED_READY"


@pytest.mark.parametrize(
    "field,value", [("body_text", "fabricated source"), ("url", "https://fixture.invalid/fake")]
)
def test_forged_source_content_is_rejected(tmp_path, field, value):
    store = EvidenceStore(tmp_path)
    batch = cna_batch(store)
    raw, evidence = retain(store, cna_payload(), source=batch.source.id, parser=SOURCE_DOCUMENT_PARSER)
    doc = source_document(raw, evidence=evidence).model_copy(update={field: value})
    assert audit_batch(store, batch.model_copy(update={"documents": (doc,)}))["state"] == "REJECT"


def test_source_profile_and_metadata_cannot_be_relabelled(tmp_path):
    store = EvidenceStore(tmp_path)
    batch = cna_batch(store)
    raw, evidence = retain(store, cna_payload(), source=batch.source.id, parser=SOURCE_DOCUMENT_PARSER)
    doc = source_document(raw, evidence=evidence)
    forged = doc.model_copy(update={"metadata": {**doc.metadata, "source_authority": "NVD"}})
    assert audit_batch(store, batch.model_copy(update={"documents": (forged,)}))["state"] == "REJECT"
    with pytest.raises(ValueError, match="raw hash"):
        source_document(raw + b" ", evidence=evidence)
    with pytest.raises(ValueError, match="explicit"):
        source_document(raw, evidence=evidence.model_copy(update={"parser_version": "unknown-v1"}))


def test_nvd_source_has_its_own_identity_and_complete_json(tmp_path):
    store = EvidenceStore(tmp_path)
    payload = {
        "cve": {
            "id": "CVE-2026-12345",
            "lastModified": STAMP.isoformat(),
            "descriptions": [{"lang": "en", "value": "Synthetic NVD description"}],
        }
    }
    raw, evidence = retain(store, payload, source="nvd", parser=SOURCE_DOCUMENT_PARSER)
    doc = source_document(raw, evidence=evidence)
    assert json.loads(doc.body_text) == payload
    assert doc.url == "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"
    assert doc.metadata["source_authority"] == "NVD"


@pytest.mark.parametrize("parser_version", ["cve5-v1", "cve5-v2", "cve5-v3"])
def test_checked_cycle_includes_source_while_low_level_legacy_stays_exact(tmp_path, parser_version):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            source = Source(
                code="synthetic_cna", name="Synthetic", category="vulnerability", adapter="cve_git"
            )
            session.add(source)
            session.flush()
            raw = RawEvidenceStore(tmp_path / "raw")
            content = json.dumps(cna_payload()).encode()
            ref = raw.put(
                source_code=source.code,
                native_id="CVE-2026-12345",
                content=content,
                content_type="application/json",
            )
            record = SourceRecord(
                source_id=source.id,
                native_id="CVE-2026-12345",
                canonical_url="https://fixture.invalid/raw",
                raw_object_uri=ref.uri,
                content_hash=ref.sha256,
                content_type=ref.content_type,
                parser_version=parser_version,
                source_modified_at=STAMP,
                first_seen_at=STAMP,
                processed=True,
                status="processed",
            )
            entity = Vulnerability(canonical_cve=record.native_id, status="active")
            session.add_all([record, entity])
            session.flush()
            session.add(
                Identifier(
                    vulnerability_id=entity.id,
                    identifier_type="CVE",
                    identifier_value=record.native_id,
                    source_record_id=record.id,
                )
            )
            session.commit()
            from pipeline.ingest import SourceFact

            channel = SourceFact(
                id=source.code,
                name=source.name,
                kind="api",
                category="cve",
                base_url="https://fixture.invalid/source",
            )
            store = EvidenceStore(tmp_path)
            options = dict(source=channel, source_record_ids=(record.id,), raw_store=raw, store=store)
            legacy = prepare_cves(session, **options)
            assert not DeliveryJob.model_validate_json(store.read_review(*legacy)).batch.documents
            with pytest.raises(ValueError, match="checked"):
                prepare_cves(session, **options, include_source_documents=True)
            receipt = store.write_json(
                "cycles/source.completed.json",
                {
                    "target_sha256": "a" * 64,
                    "source_code": source.code,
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
                },
            )
            cycle_options = dict(
                relative="cycles/source.completed.json",
                receipt_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(),
                target_sha256="a" * 64,
                source=channel,
                raw_store=raw,
                store=store,
            )
            result = prepare_cycle_delivery(session, **cycle_options)
            job = DeliveryJob.model_validate_json(store.read_review(*result))
            assert len(job.batch.documents) == len(job.batch.cves) == 1
            assert job.quality_gate is not None
            assert job.document_versions[0]["source_record_id"] == str(record.id)
            assert "a_document_id" not in job.batch.documents[0].metadata
            projection = prepare_delivery(job.batch)
            assert projection["documents"][0]["cve_ids"] == [record.native_id]
            assert prepare_cycle_delivery(session, **cycle_options) == result
            assert prepare_cves(session, **options) == legacy
    finally:
        engine.dispose()
