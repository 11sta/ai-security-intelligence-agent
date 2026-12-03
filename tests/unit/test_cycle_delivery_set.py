import hashlib
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pipeline.cycle import prepare_cycle_delivery, read_cycle_delivery_set
from pipeline.ingest import SourceFact
from pipeline.persistence.base import Base
from pipeline.persistence.models import Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


def _cycle_fixture(tmp_path, monkeypatch, *, fail_cohort=None, include_quarantined=False):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    source = Source(
        code="cycle-cna",
        name="Cycle CNA",
        category="cve",
        adapter="cve_api_v5",
        enabled=True,
        config={},
    )
    session.add(source)
    session.flush()
    store = EvidenceStore(tmp_path)
    raw_store = RawEvidenceStore(tmp_path / "raw")
    references = []
    for index in range(201):
        identity = f"CVE-2026-{index + 1:04d}"
        digest = hashlib.sha256(identity.encode()).hexdigest()
        record = SourceRecord(
            source_id=source.id,
            native_id=identity,
            content_type="application/json",
            content_hash=digest,
            raw_object_uri=f"sha256:{digest}",
            parser_version="cve5-v4",
            status="processed",
            processed=True,
        )
        session.add(record)
        session.flush()
        references.append({"id": str(record.id), "sha256": digest, "status": "processed", "processed": True})
    if include_quarantined:
        digest = hashlib.sha256(b"quarantined-cycle-record").hexdigest()
        record = SourceRecord(
            source_id=source.id,
            native_id="CVE-2026-9999",
            content_type="application/json",
            content_hash=digest,
            raw_object_uri=f"sha256:{digest}",
            parser_version="cve5-v4",
            status="quarantined",
            processed=True,
        )
        session.add(record)
        session.flush()
        references.append(
            {"id": str(record.id), "sha256": digest, "status": "quarantined", "processed": True}
        )
    session.commit()
    receipt = {
        "source_code": source.code,
        "target_sha256": "a" * 64,
        "batch": "large-cve-cycle",
        "outcome": "A_TRANSACTION_COMMITTED",
        "result": {"status": "completed"},
        "references_complete": True,
        "records": references,
    }
    relative = "cycles/receipt.json"
    payload = json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2).encode()
    path = store.write_new(relative, payload)
    receipt_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    calls = []

    class FakeJob:
        @classmethod
        def model_validate_json(cls, encoded):
            data = json.loads(encoded)
            cves = [SimpleNamespace(cve_id=row["cve_id"]) for row in data["batch"]["cves"]]
            return SimpleNamespace(batch=SimpleNamespace(cves=cves), quality_gate=data["quality_gate"])

    monkeypatch.setattr("pipeline.cycle.DeliveryJob", FakeJob)
    monkeypatch.setattr("pipeline.cycle._verify_quality", lambda *_: None)

    def fake_prepare_cves(_session, *, source_record_ids, store, **_kwargs):
        call_index = len(calls)
        calls.append(tuple(source_record_ids))
        if call_index == fail_cohort:
            raise ValueError("cohort rejected")
        identities = sorted({_session.get(SourceRecord, row_id).native_id for row_id in source_record_ids})
        job = {
            "batch": {"cves": [{"cve_id": identity} for identity in identities]},
            "quality_gate": {"payload_sha256": "b" * 64, "report_sha256": "c" * 64},
        }
        encoded = json.dumps(job, ensure_ascii=False, sort_keys=True, indent=2).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        store.write_new(f"deliveries/{digest}.job.json", encoded)
        return f"deliveries/{digest}.job.json", digest

    monkeypatch.setattr("pipeline.cycle.prepare_cves", fake_prepare_cves)
    options = {
        "relative": relative,
        "receipt_sha256": receipt_sha,
        "target_sha256": "a" * 64,
        "source": SourceFact(
            id=source.code,
            name=source.name,
            kind="api",
            category="cve",
            base_url="https://cve.example.test",
        ),
        "raw_store": raw_store,
        "store": store,
    }
    return engine, session, store, options, calls


def test_large_structured_cycle_becomes_complete_bounded_delivery_set(tmp_path, monkeypatch):
    engine, session, store, options, calls = _cycle_fixture(tmp_path, monkeypatch)
    try:
        path, digest = prepare_cycle_delivery(session, **options)
        manifest = read_cycle_delivery_set(store, path, digest)

        assert manifest["state"] == "READY"
        assert manifest["cohort_count"] == 2
        assert [job["cve_count"] for job in manifest["jobs"]] == [200, 1]
        assert [len(ids) for ids in calls] == [200, 1]
        assert manifest["reference_count"] == 201
    finally:
        session.close()
        engine.dispose()


def test_partial_delivery_set_is_retained_but_cannot_be_read_as_ready(tmp_path, monkeypatch):
    engine, session, store, options, calls = _cycle_fixture(tmp_path, monkeypatch, fail_cohort=1)
    try:
        path, digest = prepare_cycle_delivery(session, **options)
        payload = json.loads(store.read_review(path, digest))

        assert payload["state"] == "REVIEW"
        assert len(payload["jobs"]) == 1
        assert payload["failure"] == {"cohort": 1, "error_type": "ValueError"}
        assert len(list(store.review_root.glob("deliveries/*.job.json"))) == 1
        with pytest.raises(ValueError, match="incomplete or invalid"):
            read_cycle_delivery_set(store, path, digest)
    finally:
        session.close()
        engine.dispose()


def test_quarantined_terminal_record_is_retained_and_explicitly_excluded(tmp_path, monkeypatch):
    engine, session, store, options, _ = _cycle_fixture(tmp_path, monkeypatch, include_quarantined=True)
    try:
        path, digest = prepare_cycle_delivery(session, **options)
        manifest = read_cycle_delivery_set(store, path, digest)
        references = []
        for shard in manifest["reference_shards"]:
            part = json.loads(store.read_review(shard["path"], shard["sha256"]))
            references.extend(part["records"])

        quarantined = [row for row in references if row["status"] == "quarantined"]
        assert manifest["state"] == "READY"
        assert manifest["reference_count"] == 202
        assert manifest["excluded_quarantined_count"] == 1
        assert len(quarantined) == 1
        assert quarantined[0]["processed"] is True
        assert quarantined[0]["cohort"] is None
        assert len(manifest["jobs"]) == 2
    finally:
        session.close()
        engine.dispose()
