"""Synthetic local journal/processed-A export checks; no C or upstream I/O."""

import hashlib
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from pipeline.delivery import DeliveryJob, deliver_job, prepare_documents
from pipeline.ingest import SourceFact, WritePermit, batch_digest
from pipeline.neutral.documents import ParsedDocument
from pipeline.persistence.documents import upsert_document
from pipeline.persistence.models import Document, Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


@pytest.fixture
def prepared(session, tmp_path):
    source = Source(
        code="export_test",
        name="Synthetic isolated export",
        category="paper",
        adapter="arxiv_atom",
        config={},
    )
    session.add(source)
    session.flush()
    raw = RawEvidenceStore(tmp_path / "data/raw")
    ref = raw.put(
        source_code=source.code,
        native_id="one",
        content=b"Synthetic raw",
        content_type="text/plain",
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="one",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        processed=True,
        status="processed",
        parser_version="synthetic-v1",
    )
    session.add(record)
    session.flush()
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    item = ParsedDocument(
        native_id="one",
        document_type="paper",
        title="Synthetic isolated paper",
        body_text="Synthetic body",
        body_kind="abstract",
        canonical_url="https://fixture.invalid/one",
        published_at=stamp,
        modified_at=stamp,
        metadata={"relevance": {"decision": "review"}},
    )
    doc = upsert_document(session, item, record)
    session.commit()
    fact = SourceFact(
        id=source.code,
        name=source.name,
        kind="api",
        category="paper",
        base_url="https://fixture.invalid",
    )
    store = EvidenceStore(tmp_path)
    relative, digest = prepare_documents(
        session, source=fact, document_ids=(doc.id,), raw_store=raw, store=store
    )
    return source, doc, record, fact, raw, store, relative, digest


def test_export_deterministic_readonly_and_keeps_review_state(session, prepared):
    _source, doc, record, fact, raw, store, relative, digest = prepared
    again = prepare_documents(
        session, source=fact, document_ids=(doc.id,), raw_store=raw, store=store
    )
    assert again == (relative, digest)
    job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
    assert job.human_quality is None and job.batch.cves == ()
    assert job.batch.documents[0].classification.needs_review
    assert job.batch.documents[0].evidence.raw_sha256 == record.content_hash
    assert session.scalar(select(Document)).id == doc.id


def test_legacy_document_job_bytes_and_reading_remain_compatible(prepared):
    *_, store, relative, digest = prepared
    encoded = store.read_review(relative, digest)
    job = DeliveryJob.model_validate_json(encoded)
    assert job.cve_versions == ()
    assert encoded == job.model_dump_json(exclude={"cve_versions"}).encode()
    assert b'"cve_versions"' not in encoded


@pytest.mark.parametrize("length", [40, 1000, 1001, 1920])
def test_paper_summary_uses_existing_c_mapping_without_truncating(session, prepared, length):
    _source, _doc, record, fact, raw, store, _relative, _digest = prepared
    abstract = "x" * length
    item = ParsedDocument(
        native_id="long-paper",
        document_type="paper",
        title="Synthetic paper summary boundary",
        summary=abstract,
        body_text=abstract,
        body_kind="abstract",
        canonical_url="https://fixture.invalid/long-paper",
        published_at=datetime(2026, 1, 1, tzinfo=UTC),
        modified_at=datetime(2026, 1, 1, tzinfo=UTC),
        metadata={"authors": ["Synthetic Author"], "article_version": 2},
    )
    doc = upsert_document(session, item, record)
    session.commit()
    original = doc.content_hash
    relative, digest = prepare_documents(
        session, source=fact, document_ids=(doc.id,), raw_store=raw, store=store
    )
    job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
    exported = job.batch.documents[0]
    assert exported.summary is None and exported.body_text == abstract
    assert exported.metadata["authors"] == ["Synthetic Author"]
    assert exported.metadata["article_version"] == 2
    assert doc.summary == abstract and doc.content_hash == original and doc.version == 1


@pytest.mark.parametrize("length", [1000, 1001])
def test_nonpaper_summary_keeps_contract_limit(session, prepared, length):
    _source, _doc, record, fact, raw, store, _relative, _digest = prepared
    summary = "x" * length
    doc = upsert_document(
        session,
        ParsedDocument(
            native_id="advisory-summary",
            document_type="advisory",
            title="Synthetic advisory summary boundary",
            summary=summary,
            body_text="Synthetic full advisory body",
            body_kind="full_text",
            canonical_url="https://fixture.invalid/advisory",
            published_at=datetime(2026, 1, 1, tzinfo=UTC),
            modified_at=datetime(2026, 1, 1, tzinfo=UTC),
        ),
        record,
    )
    session.commit()
    if length > 1000:
        with pytest.raises(ValueError):
            prepare_documents(
                session, source=fact, document_ids=(doc.id,), raw_store=raw, store=store
            )
    else:
        relative, digest = prepare_documents(
            session, source=fact, document_ids=(doc.id,), raw_store=raw, store=store
        )
        job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
        assert job.batch.documents[0].summary == summary


@pytest.mark.parametrize(
    "change", ["fixture", "not_processed", "body_changed", "raw_corrupt", "wrong_root"]
)
def test_export_rejects_untrusted_or_broken_provenance(session, prepared, change, tmp_path):
    source, doc, record, fact, raw, store, _relative, _digest = prepared
    if change == "fixture":
        source.config = {"test_data": True}
    if change == "not_processed":
        record.processed = False
    if change == "body_changed":
        doc.body_text = "tampered"
    if change == "raw_corrupt":
        from pathlib import Path

        Path(record.raw_object_uri).write_bytes(b"Synthetic corruption")
    if change == "wrong_root":
        raw = RawEvidenceStore(tmp_path / "other")
    with pytest.raises((ValueError, PermissionError)):
        prepare_documents(session, source=fact, document_ids=(doc.id,), raw_store=raw, store=store)


async def test_uncertain_attempt_requires_explicit_same_target_recovery(prepared, monkeypatch):
    from pipeline import delivery

    *_, store, relative, digest = prepared
    job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
    permit = WritePermit(
        approved=True, approved_batch_sha256=batch_digest(job.batch), database_fingerprint="a" * 64
    )
    calls = []

    async def uncertain(batch, *, permit):
        calls.append(batch_digest(batch))
        raise RuntimeError("synthetic lost outcome")

    monkeypatch.setattr(delivery, "c_write_batch", uncertain)
    with pytest.raises(RuntimeError):
        await deliver_job(store, relative=relative, job_sha256=digest, permit=permit, attempt="one")
    assert not list((store.review_root / "deliveries").glob("*.completed.json"))
    with pytest.raises(PermissionError):
        await deliver_job(store, relative=relative, job_sha256=digest, permit=permit, attempt="two")

    async def committed(batch, *, permit):
        calls.append(batch_digest(batch))
        return {"unchanged": 1}

    monkeypatch.setattr(delivery, "c_write_batch", committed)
    result = await deliver_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=permit,
        attempt="two",
        recover_uncertain=True,
    )
    assert result["state"] == "C_TRANSACTION_COMMITTED" and result["human_quality"] is None
    assert result["counts_schema_version"] == 2 and result["counts"] == {"unchanged": 1}
    assert not result["indexing_verified"] and len(calls) == 2
    other = permit.model_copy(update={"database_fingerprint": "b" * 64})
    with pytest.raises(PermissionError):
        await deliver_job(
            store,
            relative=relative,
            job_sha256=digest,
            permit=other,
            attempt="three",
            recover_uncertain=True,
        )


async def test_denied_permit_or_occupied_lease_never_calls_writer(prepared, monkeypatch):
    from pipeline import delivery

    *_, store, relative, digest = prepared

    async def forbidden(*args, **kwargs):
        pytest.fail("must not reach C writer")

    monkeypatch.setattr(delivery, "c_write_batch", forbidden)
    permit = WritePermit(approved_batch_sha256="a" * 64, database_fingerprint="b" * 64)
    with pytest.raises(PermissionError):
        await deliver_job(store, relative=relative, job_sha256=digest, permit=permit, attempt="one")
    job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
    permit = permit.model_copy(
        update={"approved": True, "approved_batch_sha256": batch_digest(job.batch)}
    )
    store.write_json(f"deliveries/{digest}.lease.json", {"attempt": "running"})
    with pytest.raises(FileExistsError):
        await deliver_job(
            store,
            relative=relative,
            job_sha256=digest,
            permit=permit,
            attempt="one",
            recover_uncertain=True,
        )


async def test_changed_job_bytes_fail_hash_before_writer(prepared):
    *_, store, relative, digest = prepared
    path = store.review_root / relative
    path.write_bytes(b"tampered synthetic job")
    assert hashlib.sha256(path.read_bytes()).hexdigest() != digest
    with pytest.raises(ValueError):
        await deliver_job(
            store,
            relative=relative,
            job_sha256=digest,
            permit=WritePermit(approved_batch_sha256="a" * 64, database_fingerprint="b" * 64),
            attempt="one",
        )
