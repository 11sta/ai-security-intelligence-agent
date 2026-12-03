"""Explicit synthetic persistent document/dossier composition, no C or network."""

import hashlib
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from pipeline.cve_delivery import prepare_cves
from pipeline.cycle import prepare_combined_delivery, prepare_cycle_delivery
from pipeline.delivery import DeliveryJob, prepare_documents
from pipeline.ingest import SourceFact
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.persistence.advisory import AdvisorySourceParser
from pipeline.persistence.models import Document, FieldAssertion, Source, SourceRecord, Vulnerability
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.upsert import upsert_cve
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore
from tests.unit.test_cvss_field_review import multiple_valid_metrics
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_pipeline_quality import IDENTITY, STAMP, cna_payload


@pytest.fixture
def prepared(session, tmp_path, request):
    raw = RawEvidenceStore(tmp_path / "original")
    sources = [
        Source(
            code="vllm_vendor", name="Synthetic vendor", category="advisory", adapter="repository_advisory"
        ),
        Source(
            code="synthetic_combined_cna", name="Synthetic CNA", category="vulnerability", adapter="cve_git"
        ),
    ]
    session.add_all(sources)
    session.flush()
    payload = [
        {
            "ghsa_id": "GHSA-2222-3333-4444",
            "state": "published",
            "html_url": "https://github.com/vllm-project/vllm/security/advisories/GHSA-2222-3333-4444",
            "summary": "Synthetic publisher title",
            "description": "Synthetic publisher body " + IDENTITY,
            "cve_id": IDENTITY,
            "published_at": STAMP.isoformat(),
            "updated_at": STAMP.isoformat(),
        }
    ]
    records = []
    cna = cna_payload()
    if getattr(request, "param", None) == "multiple_contexts":
        cna["containers"]["cna"]["metrics"] = multiple_valid_metrics("cna")["containers"]["cna"]["metrics"]
    for source, native, content, parser in (
        (sources[0], "page", json.dumps(payload).encode(), "repository-advisory-v1"),
        (sources[1], IDENTITY, json.dumps(cna).encode(), "cve5-v1"),
    ):
        ref = raw.put(
            source_code=source.code, native_id=native, content=content, content_type="application/json"
        )
        record = SourceRecord(
            source_id=source.id,
            native_id=native,
            raw_object_uri=ref.uri,
            content_hash=ref.sha256,
            content_type=ref.content_type,
            canonical_url="https://fixture.invalid/raw",
            processed=True,
            status="processed",
            parser_version=parser,
            first_seen_at=STAMP,
            source_modified_at=STAMP,
        )
        session.add(record)
        session.flush()
        if parser == "cve5-v1":
            upsert_cve(session, parse_cve_bytes(content, source_record_id=record.id), record)
        else:
            AdvisorySourceParser(source.code).parse_and_upsert(session, content, record)
        records.append(record)
    session.commit()
    source, cna_source = sources
    options = dict(
        source=SourceFact(
            id=source.code,
            name=source.name,
            kind="api",
            category="advisory",
            base_url=SOURCES[source.code].endpoint.url,
        ),
        structured_source=SourceFact(
            id=cna_source.code,
            name=cna_source.name,
            kind="api",
            category="cve",
            base_url="https://fixture.invalid/cna",
        ),
        document_ids=(session.scalar(select(Document.id)),),
        structured_record_ids=(records[1].id,),
        raw_store=raw,
        store=EvidenceStore(tmp_path),
    )
    return options, records


def load(options, reference):
    return DeliveryJob.model_validate_json(options["store"].read_review(*reference))


def test_combination_preserves_each_projection_and_both_manifests(session, prepared):
    options, records = prepared
    store = options["store"]
    doc_ref = prepare_documents(
        session,
        source=options["source"],
        document_ids=options["document_ids"],
        raw_store=options["raw_store"],
        store=store,
    )
    cve_ref = prepare_cves(
        session,
        source=options["structured_source"],
        source_record_ids=options["structured_record_ids"],
        raw_store=options["raw_store"],
        store=store,
        require_quality=True,
    )
    reference = prepare_combined_delivery(session, **options)
    combined = load(options, reference)
    assert combined.quality_gate is not None and combined.human_quality is None
    assert combined.batch.documents == load(options, doc_ref).batch.documents
    assert combined.batch.cves == load(options, cve_ref).batch.cves
    assert combined.document_versions == load(options, doc_ref).document_versions
    assert combined.cve_versions == load(options, cve_ref).cve_versions
    assert combined.batch.source.id == "vllm_vendor"
    assert combined.batch.cves[0].assertions[0].evidence.source_id == "synthetic_combined_cna"
    assert combined.batch.documents[0].title != combined.batch.cves[0].c_projection["title"]
    assert prepare_combined_delivery(session, **options) == reference
    assert [record.parser_version for record in records] == ["repository-advisory-v1", "cve5-v1"]
    assert all(record.processed for record in records)


@pytest.mark.parametrize("cvss,cpe", [(False, False), (True, False), (False, True), (True, True)])
def test_combined_context_policy_matches_structured_builder(session, prepared, cvss, cpe):
    options, _ = prepared
    structured = prepare_cves(
        session,
        source=options["structured_source"],
        source_record_ids=options["structured_record_ids"],
        raw_store=options["raw_store"],
        store=options["store"],
        require_quality=True,
        contextual_cvss=cvss,
        contextual_cpe=cpe,
    )
    combined = prepare_combined_delivery(session, **options, contextual_cvss=cvss, contextual_cpe=cpe)
    assert load(options, combined).batch.cves == load(options, structured).batch.cves
    if not cvss and not cpe:
        assert prepare_combined_delivery(session, **options) == combined
    else:
        assertion = load(options, combined).batch.cves[0].assertions[0]
        assert (assertion.cvss_context is not None) == cvss
        assert (assertion.cpe_context is not None) == cpe


@pytest.mark.parametrize("prepared", ["multiple_contexts"], indirect=True)
def test_combined_explicit_context_preserves_ambiguous_scores(session, prepared):
    options, _ = prepared
    with pytest.raises((PermissionError, ValueError)):
        prepare_combined_delivery(session, **options)
    path = prepare_combined_delivery(session, **options, contextual_cvss=True)
    job = load(options, path)
    assert job.quality_gate is not None
    assert job.batch.cves[0].c_projection["cvss_score"] is None
    assert len(job.batch.cves[0].assertions[0].fact.metrics) == 2


@pytest.mark.parametrize("cvss,cpe", [(True, False), (False, True), (True, True)])
def test_cycle_combination_transmits_explicit_context_policy(session, prepared, cvss, cpe):
    options, records = prepared
    store = options["store"]
    path = store.write_json(
        "cycles/context.completed.json",
        {
            "target_sha256": "a" * 64,
            "source_code": options["source"].id,
            "outcome": "A_TRANSACTION_COMMITTED",
            "result": {"status": "completed"},
            "references_complete": True,
            "records": [
                {
                    "id": str(records[0].id),
                    "sha256": records[0].content_hash,
                    "status": "processed",
                    "processed": True,
                }
            ],
        },
    )
    cycle = {k: v for k, v in options.items() if k != "document_ids"}
    cycle.update(
        relative="cycles/context.completed.json",
        receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        target_sha256="a" * 64,
    )
    reference = prepare_cycle_delivery(session, **cycle, contextual_cvss=cvss, contextual_cpe=cpe)
    direct = prepare_combined_delivery(
        session, **options, contextual_cvss=cvss, contextual_cpe=cpe, include_related_evidence=True
    )
    assert reference == direct
    with pytest.raises(ValueError):
        prepare_cycle_delivery(
            session, **cycle, contextual_cvss=cvss, contextual_cpe=cpe, require_quality=False
        )


def test_cycle_explicit_composition_without_unchecked_intermediate_jobs(session, prepared):
    options, records = prepared
    store = options["store"]
    path = store.write_json(
        "cycles/combined.completed.json",
        {
            "target_sha256": "a" * 64,
            "source_code": options["source"].id,
            "outcome": "A_TRANSACTION_COMMITTED",
            "result": {"status": "completed"},
            "references_complete": True,
            "records": [
                {
                    "id": str(records[0].id),
                    "sha256": records[0].content_hash,
                    "status": "processed",
                    "processed": True,
                }
            ],
        },
    )
    cycle = {k: v for k, v in options.items() if k != "document_ids"}
    cycle.update(
        relative="cycles/combined.completed.json",
        receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        target_sha256="a" * 64,
    )
    with pytest.raises(ValueError, match="checked documents"):
        prepare_cycle_delivery(session, **cycle, require_quality=False)
    without = {k: v for k, v in cycle.items() if k not in {"structured_source", "structured_record_ids"}}
    with pytest.raises(PermissionError, match="review or rejection"):
        prepare_cycle_delivery(session, **without)
    assert not list(store.review_root.glob("deliveries/*.job.json"))
    ref = prepare_cycle_delivery(session, **cycle)
    assert load(options, ref).quality_gate is not None
    assert len(list(store.review_root.glob("deliveries/*.job.json"))) == 1


@pytest.mark.parametrize(
    "change",
    [
        "wrong-cve",
        "unprocessed",
        "corrupt",
        "older",
        "document-fingerprint",
        "fixture",
        "duplicates",
        "wrong-source",
    ],
)
def test_invalid_or_missing_association_never_saves_a_job(session, prepared, change):
    options, records = prepared
    record = records[1]
    if change == "wrong-cve":
        # Parsed raw cannot be matched to an arbitrary selected identity.
        record.native_id = "CVE-2026-99999"
    elif change == "unprocessed":
        record.processed = False
    elif change == "corrupt":
        Path(record.raw_object_uri).write_bytes(b"synthetic corrupt")
    elif change == "older":
        session.add(
            SourceRecord(
                source_id=record.source_id,
                native_id=record.native_id,
                content_hash="f" * 64,
                raw_object_uri="unused",
                content_type="application/json",
                processed=True,
                status="processed",
                source_modified_at=STAMP,
            )
        )
    elif change == "document-fingerprint":
        session.get(Document, options["document_ids"][0]).title = "unauthorized change"
    elif change == "fixture":
        session.get(Source, record.source_id).config = {"test_data": True}
    elif change == "duplicates":
        options["structured_record_ids"] = (record.id, record.id)
    else:
        options["structured_source"] = options["structured_source"].model_copy(
            update={"id": "unrelated_source"}
        )
    session.flush()
    with pytest.raises((ValueError, PermissionError)):
        prepare_combined_delivery(session, **options)
    assert not list(options["store"].review_root.glob("deliveries/*.job.json"))


def test_current_publisher_conflict_is_review_not_silently_unified(session, prepared):
    options, records = prepared
    # NVD intentionally does not own title/description. Exercise a real shared
    # field (CWE), not a description that the original NVD parser never projects.
    cna = cna_payload()
    cna["containers"]["cna"]["problemTypes"] = [{"descriptions": [{"cweId": "CWE-89"}]}]
    raw = json.dumps(cna).encode()
    original = records[1]
    ref = options["raw_store"].put(
        source_code=options["structured_source"].id,
        native_id=IDENTITY,
        content=raw,
        content_type="application/json",
    )
    original.raw_object_uri, original.content_hash = ref.uri, ref.sha256
    upsert_cve(session, parse_cve_bytes(raw, source_record_id=original.id), original)
    source = Source(
        code="synthetic_combined_nvd", name="Synthetic NVD", category="vulnerability", adapter="nvd_api_v2"
    )
    session.add(source)
    session.flush()
    content = json.dumps(
        {
            "cve": {
                "id": IDENTITY,
                "lastModified": STAMP.isoformat(),
                "weaknesses": [{"description": [{"value": "CWE-79"}]}],
            }
        }
    ).encode()
    ref = options["raw_store"].put(
        source_code=source.code, native_id=IDENTITY, content=content, content_type="application/json"
    )
    record = SourceRecord(
        source_id=source.id,
        native_id=IDENTITY,
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        canonical_url="https://fixture.invalid/nvd",
        processed=True,
        status="processed",
        parser_version="nvd-v1",
        source_modified_at=STAMP,
    )
    session.add(record)
    session.flush()
    entity = session.scalar(select(Vulnerability).where(Vulnerability.canonical_cve == IDENTITY))
    session.add(
        FieldAssertion(
            vulnerability_id=entity.id,
            field_name="cwe_ids",
            value_json={"value": ["CWE-79"]},
            source_name=source.code,
            extraction_method="parser",
            source_record_id=record.id,
        )
    )
    session.commit()
    options["structured_record_ids"] += (record.id,)
    with pytest.raises(PermissionError, match="review or rejection"):
        prepare_combined_delivery(session, **options)
    report = json.loads(next(options["store"].review_root.glob("quality/*/*.json")).read_bytes())
    assert report["state"] == "REVIEW"
    assert any(i["code"] == "PUBLISHER_CONFLICT_RETAINED_NOT_UNIFIED" for i in report["issues"])
    assert not list(options["store"].review_root.glob("deliveries/*.job.json"))


def test_combined_raw_budget_is_shared_and_no_partial_job_is_saved(session, prepared, tmp_path):
    options, records = prepared
    doc = session.get(Document, options["document_ids"][0])
    for record in records:
        payload = json.loads(Path(record.raw_object_uri).read_bytes())
        (payload[0] if isinstance(payload, list) else payload)["synthetic_padding"] = "x" * (
            5_400_000 if isinstance(payload, list) else 3_900_000
        )
        ref = options["raw_store"].put(
            source_code=session.get(Source, record.source_id).code,
            native_id=record.native_id,
            content=json.dumps(payload).encode(),
            content_type="application/json",
        )
        record.raw_object_uri, record.content_hash = ref.uri, ref.sha256
        if record == records[0]:
            doc.raw_object_uri = ref.uri
    nvd_source = Source(
        code="synthetic_budget_nvd",
        name="Synthetic budget NVD",
        category="vulnerability",
        adapter="nvd_api_v2",
    )
    session.add(nvd_source)
    session.flush()
    payload = {
        "cve": {"id": IDENTITY, "lastModified": STAMP.isoformat()},
        "synthetic_padding": "x" * 3_900_000,
    }
    ref = options["raw_store"].put(
        source_code=nvd_source.code,
        native_id=IDENTITY,
        content=json.dumps(payload).encode(),
        content_type="application/json",
    )
    nvd = SourceRecord(
        source_id=nvd_source.id,
        native_id=IDENTITY,
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        canonical_url="https://fixture.invalid/nvd",
        processed=True,
        status="processed",
        parser_version="nvd-v1",
        source_modified_at=STAMP,
    )
    session.add(nvd)
    session.flush()
    entity = session.scalar(select(Vulnerability).where(Vulnerability.canonical_cve == IDENTITY))
    session.add(
        FieldAssertion(
            vulnerability_id=entity.id,
            field_name="cwe_ids",
            value_json={"value": []},
            source_name=nvd_source.code,
            extraction_method="parser",
            source_record_id=nvd.id,
        )
    )
    options["structured_record_ids"] += (nvd.id,)
    source = Source(
        code="synthetic_combined_kev", name="Synthetic KEV", category="vulnerability", adapter="cisa_kev_json"
    )
    session.add(source)
    session.flush()
    payload = {
        "catalogVersion": "synthetic-combined-1",
        "dateReleased": "2026-01-01T00:00:00Z",
        "count": 0,
        "vulnerabilities": [],
        "synthetic_padding": "x" * 5_400_000,
    }
    ref = options["raw_store"].put(
        source_code=source.code,
        native_id="catalog",
        content=json.dumps(payload).encode(),
        content_type="application/json",
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="catalog",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        canonical_url="https://fixture.invalid/kev",
        processed=True,
        status="processed",
        parser_version="kev-v1",
    )
    session.add(record)
    session.commit()
    prepare_cves(
        session,
        source=options["structured_source"],
        source_record_ids=options["structured_record_ids"],
        raw_store=options["raw_store"],
        store=EvidenceStore(tmp_path / "separate"),
        require_quality=True,
        kev_record_id=record.id,
    )
    with pytest.raises(ValueError, match="combined total raw budget"):
        prepare_combined_delivery(session, **options, kev_record_id=record.id)
    assert not list(options["store"].review_root.glob("deliveries/*.job.json"))
    assert not list(options["store"].raw_root.glob("*/*.bin"))


def test_unrelated_dossier_does_not_satisfy_document_mention(session, prepared):
    options, records = prepared
    # Make a second valid, actually persisted dossier rather than fabricate a link.
    source = session.get(Source, records[1].source_id)
    content = cna_payload()
    content["cveMetadata"]["cveId"] = "CVE-2026-99999"
    raw = json.dumps(content).encode()
    ref = options["raw_store"].put(
        source_code=source.code, native_id="CVE-2026-99999", content=raw, content_type="application/json"
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="CVE-2026-99999",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        canonical_url="https://fixture.invalid/cna",
        processed=True,
        status="processed",
        parser_version="cve5-v1",
        source_modified_at=STAMP,
    )
    session.add(record)
    session.flush()
    upsert_cve(session, parse_cve_bytes(raw, source_record_id=record.id), record)
    session.commit()
    options["structured_record_ids"] = (record.id,)
    with pytest.raises(PermissionError, match="review or rejection"):
        prepare_combined_delivery(session, **options)
    report = json.loads(next(options["store"].review_root.glob("quality/*/*.json")).read_bytes())
    assert report["state"] == "REVIEW"
    assert any(i["code"] == "MENTION_DOSSIER_NOT_IN_BATCH_REQUIRES_TARGET_CHECK" for i in report["issues"])
    assert not list(options["store"].review_root.glob("deliveries/*.job.json"))


def test_combined_related_selection_binds_final_batch(session, prepared):
    from pipeline.delivery import _verify_quality
    from pipeline.enrich.selection import read_selection
    from pipeline.ingest import batch_digest

    options, _ = prepared
    legacy = load(options, prepare_combined_delivery(session, **options))
    assert legacy.enrichment_selection is None
    job = load(options, prepare_combined_delivery(session, **options, include_related_evidence=True))
    report = read_selection(options["store"], job.enrichment_selection)
    assert report["state"] == "READY"
    assert report["batch_sha256"] == batch_digest(job.batch)
    assert report["selected_record_ids"] == [str(options["structured_record_ids"][0])]
    assert job.batch.documents == legacy.batch.documents
    assert len(job.batch.cves) == len(legacy.batch.cves)
    for current, previous in zip(job.batch.cves, legacy.batch.cves, strict=True):
        assert current.c_projection == previous.c_projection
        assert current.selected_cna == previous.selected_cna
        assert current.selected_nvd == previous.selected_nvd
        assert [(a.fact, a.evidence, a.cvss_context, a.cpe_context) for a in current.assertions] == [
            (a.fact, a.evidence, a.cvss_context, a.cpe_context) for a in previous.assertions
        ]
        assert all(a.cwe_context is not None for a in current.assertions)
    _verify_quality(options["store"], job, required=True)
    with pytest.raises(PermissionError):
        _verify_quality(
            options["store"], job.model_copy(update={"enrichment_selection": None}), required=True
        )


def test_combined_related_selection_rejects_wrong_primary(session, prepared):
    from pipeline.enrich.selection import EvidenceSelectionError, SelectionBinding, read_selection

    options, _ = prepared
    options = dict(
        options, structured_source=options["structured_source"].model_copy(update={"id": "other_cna"})
    )
    with pytest.raises(EvidenceSelectionError) as caught:
        prepare_combined_delivery(session, **options, include_related_evidence=True)
    report = read_selection(options["store"], SelectionBinding(report_sha256=caught.value.report_sha256))
    assert report["state"] == "REVIEW"
    assert any(
        row["reason"] == "EXPLICIT_PRIMARY_CNA_DELIVERY_CHANNEL_REQUIRED" for row in report["blockers"]
    )


def test_combined_selection_rejects_rehashed_scope_tamper(session, prepared):
    from pipeline.delivery import recompute_quality_report
    from pipeline.enrich.selection import read_selection, retain_selection

    options, _ = prepared
    job = load(options, prepare_combined_delivery(session, **options, include_related_evidence=True))
    report = read_selection(options["store"], job.enrichment_selection)
    report["selected_record_ids"] = []
    forged = job.model_copy(update={"enrichment_selection": retain_selection(options["store"], report)})
    with pytest.raises(PermissionError):
        recompute_quality_report(options["store"], forged)
