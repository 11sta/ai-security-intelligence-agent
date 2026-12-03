"""Synthetic persistent A -> checked Job preparation, no network or C runtime."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from pipeline.cve_delivery import prepare_cves
from pipeline.cycle import prepare_cycle_delivery
from pipeline.delivery import DeliveryJob, prepare_documents
from pipeline.ingest import SourceFact
from pipeline.persistence.base import Base
from pipeline.persistence.documents import ArxivSourceParser
from pipeline.persistence.models import Document, Identifier, Source, SourceRecord, Vulnerability
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.text_document import TextDocumentParser
from pipeline.quality import audit_batch
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore
from tests.fixtures.feed_capture import rss
from tests.fixtures.policy_capture import policy_html
from tests.unit.test_pipeline_quality import STAMP, advisory, cna_batch, cna_payload


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as value:
            yield value
    finally:
        engine.dispose()


def paper(session, tmp_path):
    source = Source(code="arxiv_ai_security", name="Synthetic paper", category="paper", adapter="arxiv_atom")
    session.add(source)
    session.flush()
    raw = RawEvidenceStore(tmp_path / "persistent-raw")
    content = b"""<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:o="http://a9.com/-/spec/opensearch/1.1/">
      <o:totalResults>1</o:totalResults><o:startIndex>0</o:startIndex>
      <entry><id>http://arxiv.org/abs/2601.12345v1</id><title>Synthetic paper</title>
      <summary>Synthetic line one.\n  Line two.</summary>
      <published>2026-01-01T00:00:00Z</published><updated>2026-01-02T00:00:00Z</updated>
      <author><name>Synthetic Author</name></author></entry></feed>"""
    ref = raw.put(
        source_code=source.code, native_id="snapshot", content=content, content_type="application/atom+xml"
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="snapshot",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        processed=True,
        status="processed",
        first_seen_at=STAMP,
    )
    session.add(record)
    session.flush()
    ArxivSourceParser().parse_and_upsert(session, content, record)
    session.commit()
    fact = SourceFact(
        id=source.code,
        name=source.name,
        kind="api",
        category="paper",
        base_url=SOURCES[source.code].endpoint.url,
    )
    return fact, record, session.scalar(select(Document)), raw, EvidenceStore(tmp_path)


def test_checked_persistent_paper_preserves_original_profile_and_bytes(session, tmp_path):
    source, record, doc, raw, store = paper(session, tmp_path)
    original = doc.content_hash, doc.version, record.parser_version
    legacy_path, legacy_sha = prepare_documents(
        session, source=source, document_ids=(doc.id,), raw_store=raw, store=store
    )
    assert not list(store.raw_root.glob("*/*.bin"))
    relative, digest = prepare_documents(
        session, source=source, document_ids=(doc.id,), raw_store=raw, store=store, require_quality=True
    )
    job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
    assert job.quality_gate is not None and digest != legacy_sha
    assert job.batch.documents[0].body_text == "Synthetic line one. Line two."
    assert job.batch.documents[0].summary is None
    assert job.batch.documents[0].evidence.parser_version == "arxiv-atom-v1"
    assert audit_batch(store, job.batch)["state"] == "AUTOMATED_READY"
    assert (
        store.read_raw(f"{record.content_hash[:2]}/{record.content_hash}.bin", record.content_hash)
        == Path(record.raw_object_uri).read_bytes()
    )
    assert (doc.content_hash, doc.version, record.parser_version) == original
    assert prepare_documents(session, source=source, document_ids=(doc.id,), raw_store=raw, store=store) == (
        legacy_path,
        legacy_sha,
    )


@pytest.mark.parametrize("unknown", [False, True])
def test_cycle_defaults_checked_and_never_falls_back(session, tmp_path, unknown):
    import hashlib

    source, record, doc, raw, store = paper(session, tmp_path)
    if unknown:
        record.parser_version = "unconfirmed-v99"
        session.commit()
    path = store.write_json(
        "cycles/paper.completed.json",
        {
            "target_sha256": "a" * 64,
            "source_code": source.id,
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
    options = dict(
        relative="cycles/paper.completed.json",
        receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        target_sha256="a" * 64,
        source=source,
        raw_store=raw,
        store=store,
    )
    if unknown:
        with pytest.raises(PermissionError, match="review or rejection"):
            prepare_cycle_delivery(session, **options)
        assert not list(store.review_root.glob("deliveries/*.job.json"))
        reports = [json.loads(p.read_bytes()) for p in store.review_root.glob("quality/*/*.json")]
        assert reports[0]["state"] == "REVIEW"
        assert record.parser_version == "unconfirmed-v99"
    else:
        relative, digest = prepare_cycle_delivery(session, **options)
        assert DeliveryJob.model_validate_json(store.read_review(relative, digest)).quality_gate is not None
    relative, digest = prepare_cycle_delivery(session, **options, require_quality=False)
    assert DeliveryJob.model_validate_json(store.read_review(relative, digest)).quality_gate is None
    assert doc.version == 1


@pytest.mark.parametrize("nvd", [False, True])
def test_checked_cve_records_processing_and_projection_versions(session, tmp_path, nvd):
    source = Source(
        code="synthetic_cna_checked", name="Synthetic CNA", category="vulnerability", adapter="cve_git"
    )
    session.add(source)
    session.flush()
    raw = RawEvidenceStore(tmp_path / "original")
    ref = raw.put(
        source_code=source.code,
        native_id="CVE-2026-12345",
        content=json.dumps(cna_payload()).encode(),
        content_type="application/json",
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="CVE-2026-12345",
        canonical_url="https://fixture.invalid/cna",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        parser_version="cve5-v1",
        source_modified_at=STAMP,
        processed=True,
        status="processed",
        first_seen_at=datetime(2026, 2, 1, tzinfo=UTC),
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
    if nvd:
        # Existing processed NVD input, not a renamed CNA assertion.
        payload = {
            "cve": {
                "id": record.native_id,
                "lastModified": STAMP.isoformat(),
                "descriptions": [{"lang": "en", "value": "Synthetic NVD description"}],
            }
        }
        ref = raw.put(
            source_code=source.code,
            native_id=record.native_id,
            content=json.dumps(payload).encode(),
            content_type="application/json",
        )
        source.adapter = "nvd_api_v2"
        record.raw_object_uri, record.content_hash = ref.uri, ref.sha256
        record.parser_version = "nvd-v1"
        session.commit()
    fact = SourceFact(
        id=source.code, name=source.name, kind="api", category="cve", base_url="https://fixture.invalid/cna"
    )
    relative, digest = prepare_cves(
        session,
        source=fact,
        source_record_ids=(record.id,),
        raw_store=raw,
        store=EvidenceStore(tmp_path),
        require_quality=True,
    )
    store = EvidenceStore(tmp_path)
    job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
    original_parser = "nvd-v1" if nvd else "cve5-v1"
    assert job.quality_gate is not None and record.parser_version == original_parser
    assert job.cve_versions[0]["processing_parser"] == original_parser
    assert job.cve_versions[0]["projection_parser"] == job.batch.cves[0].assertions[0].evidence.parser_version
    assert entity.entity_version == 1 and audit_batch(store, job.batch)["state"] == "AUTOMATED_READY"


def test_persistent_advisory_profile_keeps_scopes_and_unresolved_mentions_review(tmp_path):
    store = EvidenceStore(tmp_path)
    doc = advisory(store)
    doc = doc.model_copy(
        update={"evidence": doc.evidence.model_copy(update={"parser_version": "repository-advisory-v1"})}
    )
    batch = cna_batch(store).model_copy(update={"documents": (doc,)})
    assert audit_batch(store, batch)["state"] == "AUTOMATED_READY"
    assert audit_batch(store, batch.model_copy(update={"cves": ()}))["state"] == "REVIEW"
    doc = doc.model_copy(update={"metadata": {"field_provenance": {"title": "CNA"}}})
    report = audit_batch(store, batch.model_copy(update={"documents": (doc,)}))
    assert report["state"] == "REVIEW"
    assert any(i["code"] == "UNSCOPED_DOCUMENT_VERSUS_DOSSIER_PROVENANCE" for i in report["issues"])


def test_checked_raw_corruption_never_overwrites_existing_evidence(session, tmp_path):
    source, _, doc, raw, store = paper(session, tmp_path)
    options = dict(source=source, document_ids=(doc.id,), raw_store=raw, store=store, require_quality=True)
    prepare_documents(session, **options)
    retained = next(store.raw_root.glob("*/*.bin"))
    retained.write_bytes(b"synthetic damaged retained copy")
    with pytest.raises(ValueError, match="hash mismatch"):
        prepare_documents(session, **options)
    assert retained.read_bytes() == b"synthetic damaged retained copy"


def test_cli_refuses_unbound_execute_before_loading_c(tmp_path, monkeypatch, capsys):
    import pipeline.c_delivery_cli as cli
    from pipeline.delivery import save_job

    store = EvidenceStore(tmp_path)
    relative, digest = save_job(store, DeliveryJob(batch=cna_batch(store), document_versions=()))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("A_C_DELIVERY_ISOLATED_TEST", "1")
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+asyncpg://a_delivery_" + "0" * 32 + ":pw@postgres:5432/intel_cdelivery_" + "0" * 32,
    )
    monkeypatch.setattr(cli, "_pinned_shared_parent", lambda: pytest.fail("C must not be loaded"))
    args = [
        "--execute",
        "--isolated-test",
        "--job",
        relative,
        "--job-sha256",
        digest,
        "--attempt",
        "refuse",
        "--actor",
        "synthetic",
    ]
    assert cli.main(args) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "refused"
    assert not list(store.review_root.glob("deliveries/*.started.json"))


def test_cli_legacy_flag_is_not_an_offline_approval(tmp_path, monkeypatch, capsys):
    from pipeline.c_delivery_cli import main

    monkeypatch.chdir(tmp_path)
    assert main(["--dry-run", "--legacy-job"]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "refused"


@pytest.mark.parametrize(
    "code", ["hf_community", "hf_blog", "cac_genai_2023", "checkpoint_ai_research", "langchain_forum"]
)
@pytest.mark.parametrize("mentions", [False, True])
def test_registered_persistent_text_profiles_and_unresolved_mentions(session, tmp_path, code, mentions):
    policy = code == "cac_genai_2023"
    source = Source(
        code=code,
        name="Synthetic registered text",
        category="regulation" if policy else "blog",
        adapter="registered_document",
        config={"endpoint": SOURCES[code].endpoint.url},
    )
    session.add(source)
    session.flush()
    content = policy_html() if policy else rss(code)
    if not mentions:
        content = content.replace(b"CVE-2026-12345", b"a synthetic issue")
    raw = RawEvidenceStore(tmp_path / "persistent-raw")
    ref = raw.put(
        source_code=code,
        native_id="snapshot",
        content=content,
        content_type="text/html" if policy else "application/rss+xml",
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="snapshot",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        processed=True,
        status="processed",
        first_seen_at=STAMP,
    )
    session.add(record)
    session.flush()
    TextDocumentParser(code).parse_and_upsert(session, content, record)
    session.commit()
    doc = session.scalar(select(Document))
    fact = SourceFact(
        id=code,
        name=source.name,
        kind="html" if policy else "rss",
        category=doc.document_type,
        base_url=SOURCES[code].endpoint.url,
    )
    store = EvidenceStore(tmp_path)
    options = dict(source=fact, document_ids=(doc.id,), raw_store=raw, store=store, require_quality=True)
    if mentions:
        with pytest.raises(PermissionError, match="review or rejection"):
            prepare_documents(session, **options)
        assert not list(store.review_root.glob("deliveries/*.job.json"))
        report = json.loads(next(store.review_root.glob("quality/*/*.json")).read_bytes())
        assert report["state"] == "REVIEW"
        assert {i["code"] for i in report["issues"]} == {"MENTION_DOSSIER_NOT_IN_BATCH_REQUIRES_TARGET_CHECK"}
    else:
        relative, digest = prepare_documents(session, **options)
        job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
        assert job.quality_gate is not None and job.batch.documents[0].modified_at is None
        assert job.batch.documents[0].body_kind == ("full_text" if policy else "excerpt")
        assert audit_batch(store, job.batch)["state"] == "AUTOMATED_READY"
    assert record.parser_version == "registered-text-v1" and doc.version == 1
