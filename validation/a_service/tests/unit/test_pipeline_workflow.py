"""Isolated functional regressions; written before verification, no real data/DB."""

import hashlib
import json
import socket
from datetime import UTC, datetime
from decimal import Decimal

import pytest

from pipeline.aisec.model import classify_with_model
from pipeline.contracts import Classification, DocumentFact, Evidence, document_projection
from pipeline.enrich.cve import CveFact, CvssFact
from pipeline.enrich.epss import parse_epss
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import (
    DeliveryBatch,
    SourceFact,
    WritePermit,
    _equal,
    prepare_delivery,
    write_batch,
)
from pipeline.processing import normalize_text
from pipeline.review import audit_receipt, capture_source, process_receipt
from pipeline.scheduler import Schedule
from pipeline.sources.arxiv import parse_arxiv
from pipeline.sources.http import Capture, Endpoint, capture
from pipeline.sources.registry import SOURCES
from pipeline.sources.structured import cna_document
from pipeline.storage import EvidenceStore


def evidence():
    return Evidence(
        source_id="arxiv_ai_security",
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version="synthetic-unit-v1",
        locator="https://arxiv.org/abs/2601.12345v1",
    )


def atom(version=1):
    return f"""<feed xmlns="http://www.w3.org/2005/Atom"
        xmlns:os="http://a9.com/-/spec/opensearch/1.1/">
      <os:totalResults>1</os:totalResults><os:startIndex>0</os:startIndex>
      <entry><id>http://arxiv.org/abs/2601.12345v{version}</id><title>Synthetic paper</title>
      <summary>Synthetic abstract v{version}</summary>
      <published>2026-01-01T00:00:00Z</published><updated>2026-02-0{version}T00:00:00Z</updated>
      <author><name>Synthetic Author</name></author></entry></feed>""".encode()


def captured(content, *, status=200, complete=True):
    return Capture(
        content,
        hashlib.sha256(content).hexdigest(),
        datetime.now(UTC),
        "application/atom+xml",
        status,
        complete=complete,
    )


def test_arxiv_versions_preserve_stable_identity_and_evidence():
    old = parse_arxiv(atom(), evidence=evidence())[0]
    new = parse_arxiv(atom(2), evidence=evidence())[0]
    assert old.external_id == new.external_id == "2601.12345"
    assert document_projection(old)["id"] == document_projection(new)["id"]
    assert document_projection(old)["content_hash"] != document_projection(new)["content_hash"]
    assert new.body_kind == "abstract" and new.metadata["article_version"] == 2
    assert new.classification.category == "unknown" and new.summary is None


@pytest.mark.parametrize(
    "replacement",
    [
        (b"<os:totalResults>1", b"<os:totalResults>2"),
        (b"<os:startIndex>0", b"<os:startIndex>1"),
        (b"http://arxiv.org/abs/", b"http://evil.invalid/abs/"),
        (b"12345v1", b"12345"),
    ],
)
def test_arxiv_unknown_or_incomplete_versions_pause(replacement):
    with pytest.raises(ValueError):
        parse_arxiv(atom().replace(*replacement), evidence=evidence())


def test_storage_corruption_is_retained_and_rejected(tmp_path):
    store = EvidenceStore(tmp_path)
    relative, digest = store.put_raw(b"synthetic")
    assert store.put_raw(b"synthetic") == (relative, digest)
    path = store.raw_root / relative
    path.write_bytes(b"corrupted")  # Deliberate isolated fault, never a real object.
    with pytest.raises(ValueError):
        store.put_raw(b"synthetic")
    assert path.read_bytes() == b"corrupted"


@pytest.mark.parametrize(
    "relative", ["../secret", "/secret", "C:/secret", "NUL.json", "a\\b", "a:b"]
)
def test_storage_paths_are_not_arbitrary_files(tmp_path, relative):
    with pytest.raises(ValueError):
        EvidenceStore(tmp_path).write_new(relative, b"synthetic")


def test_capture_audit_processing_and_no_implicit_repeated_request(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    calls = []

    def fake_capture(endpoint, *, live):
        calls.append(endpoint.url)
        return captured(atom())

    monkeypatch.setattr("pipeline.review.capture", fake_capture)
    receipt, relative, digest = capture_source(
        store, batch="synthetic", source_id="arxiv_ai_security", live=True
    )
    assert receipt.state == "CAPTURED_UNAUDITED"
    assert (
        audit_receipt(store, relative=relative, receipt_sha256=digest)["status"]
        == "PASS_COLLECTION"
    )
    result, destination = process_receipt(store, relative=relative, receipt_sha256=digest)
    assert result["human_approval"] is None and not result["database_written"]
    assert result["committed_cursor"] is None and len(result["c_documents"]) == 1
    assert destination.count("/") == 1 and len(destination) < 100
    assert result["receipt_sha256"] == digest
    with pytest.raises(FileExistsError):
        capture_source(store, batch="synthetic", source_id="arxiv_ai_security", live=True)
    assert len(calls) == 1
    with pytest.raises(FileExistsError):
        process_receipt(store, relative=relative, receipt_sha256=digest)


@pytest.mark.parametrize("status,complete", [(403, True), (302, True), (200, False)])
def test_error_or_partial_body_never_becomes_processed(tmp_path, monkeypatch, status, complete):
    store = EvidenceStore(tmp_path)
    monkeypatch.setattr(
        "pipeline.review.capture",
        lambda *a, **k: captured(atom(), status=status, complete=complete),
    )
    receipt, relative, digest = capture_source(
        store, batch="synthetic", source_id="arxiv_ai_security", live=True
    )
    assert receipt.state == "PAUSED"
    assert store.read_raw(receipt.raw_relative, receipt.raw_sha256) == atom()
    result, _ = process_receipt(store, relative=relative, receipt_sha256=digest)
    assert result["status"] == "PAUSED_REVIEW" and result["committed_cursor"] is None
    assert not list(store.review_root.rglob("*.processed.json"))


def test_receipt_hash_or_source_forgery_blocks_processing(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    monkeypatch.setattr("pipeline.review.capture", lambda *a, **k: captured(atom()))
    _, relative, digest = capture_source(
        store, batch="synthetic", source_id="arxiv_ai_security", live=True
    )
    with pytest.raises(ValueError):
        audit_receipt(store, relative=relative, receipt_sha256="0" * 64)
    payload = json.loads((store.review_root / relative).read_bytes())
    payload["request_url"] = SOURCES["ollama_vendor"].endpoint.url
    path = store.write_json("forged.json", payload)
    with pytest.raises(ValueError):
        audit_receipt(
            store,
            relative="forged.json",
            receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        )
    assert digest != "0" * 64


def test_private_dns_is_rejected_before_connection(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
        ],
    )
    with pytest.raises(ValueError):
        capture(Endpoint("https://example.com", frozenset({"example.com"})), live=True)


def test_resolver_keeps_cna_identity_cvss_conflicts_and_private_epss():
    cna = CveFact(
        cve_id="CVE-2026-12345",
        title="Synthetic CNA",
        description="Synthetic",
        modified_at=datetime(2026, 1, 1, tzinfo=UTC),
        authority="CNA",
        metrics=(
            CvssFact(
                score=7.5,
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                version="3.1",
                source="CNA",
            ),
        ),
    )
    nvd = CveFact(
        cve_id=cna.cve_id,
        title="Never selected",
        description="Never selected",
        modified_at=datetime(2026, 2, 1, tzinfo=UTC),
        authority="NVD",
        cwe_ids=("CWE-79",),
        metrics=(
            CvssFact(
                score=9.8,
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                version="3.1",
                source="NVD",
            ),
        ),
    )
    result = resolve_cve(
        tuple(FactAssertion(fact=fact, evidence=evidence()) for fact in (cna, nvd))
    )
    assert result.c_projection["title"] == cna.title
    assert result.c_projection["modified_at"] == cna.modified_at
    assert result.c_projection["cvss_score"] == 7.5 and result.c_projection["cwe_ids"] == ["CWE-79"]
    assert any("conflicting NVD" in reason for reason in result.decisions)


def test_resolver_cannot_merge_or_order_unknown_versions():
    first = CveFact(cve_id="CVE-2026-12345", title="first", authority="CNA")
    second = first.model_copy(update={"title": "second"})
    with pytest.raises(ValueError):
        resolve_cve(
            tuple(FactAssertion(fact=fact, evidence=evidence()) for fact in (first, second))
        )
    other = first.model_copy(update={"cve_id": "CVE-2026-67890"})
    with pytest.raises(ValueError):
        resolve_cve(tuple(FactAssertion(fact=fact, evidence=evidence()) for fact in (first, other)))


def test_cve_delivery_json_roundtrip_keeps_typed_orm_projection_and_tamper_refusal():
    fact = CveFact(
        cve_id="CVE-2026-12345",
        authority="CNA",
        modified_at=datetime(2026, 1, 1, tzinfo=UTC),
        description="Synthetic description",
    )
    record = resolve_cve((FactAssertion(fact=fact, evidence=evidence()),))
    batch = delivery().model_copy(update={"cves": (record,)})
    roundtrip = DeliveryBatch.model_validate_json(batch.model_dump_json())
    assert prepare_delivery(roundtrip)["cves"][0]["modified_at"] == fact.modified_at
    tampered = roundtrip.cves[0].model_copy(
        update={"c_projection": {**roundtrip.cves[0].c_projection, "title": "forged"}}
    )
    with pytest.raises(ValueError):
        prepare_delivery(roundtrip.model_copy(update={"cves": (tampered,)}))


def delivery():
    document = parse_arxiv(atom(), evidence=evidence())[0]
    source = SourceFact(
        id=document.evidence.source_id,
        name="Synthetic source",
        kind="api",
        category="paper",
        base_url="https://export.arxiv.org/api/query",
    )
    return DeliveryBatch(source=source, documents=(document,))


def test_delivery_preflight_has_only_c_owned_inputs_and_no_fixture():
    batch = delivery()
    plan = prepare_delivery(batch)
    assert plan["database_written"] is False
    assert not {"index_status", "chunk_count", "indexed_at"} & plan["documents"][0].keys()
    with pytest.raises(ValueError):
        prepare_delivery(
            batch.model_copy(
                update={"documents": (batch.documents[0].model_copy(update={"synthetic": True}),)}
            )
        )
    with pytest.raises(ValueError):
        prepare_delivery(
            batch.model_copy(
                update={
                    "documents": (
                        batch.documents[0],
                        batch.documents[0].model_copy(update={"external_id": "second"}),
                    )
                }
            )
        )


@pytest.mark.asyncio
async def test_ingest_default_refuses_before_c_imports_or_connection(monkeypatch):
    def forbidden(name):
        raise AssertionError("unapproved writer imported C runtime")

    monkeypatch.setattr("pipeline.ingest.importlib.import_module", forbidden)
    permit = WritePermit(approved_batch_sha256="a" * 64, database_fingerprint="b" * 64)
    with pytest.raises(PermissionError):
        await write_batch(delivery(), permit=permit)


def test_schedule_requires_ready_validated_reference_and_known_source():
    assert not Schedule(source_id="arxiv_ai_security", interval_seconds=900).enabled
    with pytest.raises(ValueError):
        Schedule(source_id="arxiv_ai_security", interval_seconds=900, enabled=True)
    with pytest.raises(ValueError):
        Schedule(source_id="unknown", interval_seconds=900)


@pytest.mark.asyncio
async def test_injected_model_no_default_network_and_no_fake_confirmation():
    document: DocumentFact = delivery().documents[0]

    async def fake_model(messages, *, fallback):
        return {
            "category": "model_data",
            "confidence": 0.8,
            "reason": "Synthetic reason",
            "evidence_quote": "Synthetic abstract",
        }, object()

    with pytest.raises(PermissionError):
        await classify_with_model(document, chat_json=fake_model)
    result = await classify_with_model(document, chat_json=fake_model, live=True)
    assert result.method == "model_candidate" and result.needs_review


def test_cna_document_is_rendered_excerpt_not_fake_original_or_title():
    fact = CveFact(
        cve_id="CVE-2026-12345", description="Synthetic CNA description", authority="CNA"
    )
    document = cna_document(fact, evidence=evidence())
    assert document.title == fact.cve_id and document.metadata["title_missing"]
    assert document.body_kind == "excerpt" and document.classification.category == "unknown"


def test_numeric_pg_cvss_comparison_does_not_make_replay_a_change():
    assert _equal("cvss_score", Decimal("9.8"), 9.8)
    assert not _equal("cvss_score", Decimal("9.7"), 9.8)


def test_epss_scoped_absence_is_not_zero_and_other_rows_are_still_validated():
    content = b"#model_version:v-test,score_date:2026-01-01\ncve,epss,percentile\nCVE-2026-12345,0.2,0.3\n"
    assert parse_epss(content, include_ids=frozenset({"CVE-2026-67890"})) == ()
    assert len(parse_epss(content, include_ids=frozenset({"CVE-2026-12345"}))) == 1
    with pytest.raises(ValueError):
        parse_epss(content + b"CVE-2026-67890,2,0.3\n", include_ids=frozenset({"CVE-2026-12345"}))


def test_text_normalization_preserves_first_line_code_indentation():
    assert normalize_text("\n    def example():  \r\n        pass\n") == (
        "    def example():\n        pass"
    )
    with pytest.raises(ValueError):
        normalize_text(" \t\n")


def test_candidate_classification_is_not_published_as_confirmed_c_category():
    document = (
        delivery()
        .documents[0]
        .model_copy(
            update={
                "classification": Classification(
                    category="model_data",
                    confidence=0.8,
                    method="model_candidate",
                    reason="Synthetic candidate",
                    needs_review=True,
                )
            }
        )
    )
    projected = document_projection(document)
    assert projected["ai_security_category"] == "unknown"
    assert projected["meta"]["classification_candidate"] == "model_data"
    assert projected["meta"]["needs_review"] is True
    confirmed = document.model_copy(
        update={
            "classification": Classification(
                category="model_data", method="human", reason="Synthetic human", needs_review=False
            )
        }
    )
    assert document_projection(confirmed)["ai_security_category"] == "model_data"


def test_invalid_transport_metadata_keeps_raw_and_a_paused_receipt(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    monkeypatch.setattr(
        "pipeline.review.capture",
        lambda *a, **k: Capture(
            atom(), hashlib.sha256(atom()).hexdigest(), datetime.now(UTC), "x" * 256
        ),
    )
    receipt, relative, digest = capture_source(
        store, batch="invalid-metadata", source_id="arxiv_ai_security", live=True
    )
    assert receipt.state == "PAUSED" and not receipt.body_complete
    assert store.read_raw(receipt.raw_relative, receipt.raw_sha256) == atom()
    result, _ = process_receipt(store, relative=relative, receipt_sha256=digest)
    assert result["status"] == "PAUSED_REVIEW"


def test_transport_hash_mismatch_keeps_evidence_but_cannot_process(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    monkeypatch.setattr(
        "pipeline.review.capture",
        lambda *a, **k: Capture(atom(), "0" * 64, datetime.now(UTC), "application/atom+xml"),
    )
    receipt, _, _ = capture_source(
        store, batch="invalid-hash", source_id="arxiv_ai_security", live=True
    )
    assert receipt.state == "PAUSED" and receipt.error_type == "ValueError"
    assert store.read_raw(receipt.raw_relative, receipt.raw_sha256) == atom()


def test_truncated_gzip_is_paused_not_accepted_or_silently_dropped(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    content = b"\x1f\x8b\x08\x00"
    monkeypatch.setattr(
        "pipeline.review.capture",
        lambda *a, **k: Capture(
            content, hashlib.sha256(content).hexdigest(), datetime.now(UTC), "application/gzip"
        ),
    )
    _, relative, digest = capture_source(
        store, batch="invalid-gzip", source_id="first_epss", live=True
    )
    result, _ = process_receipt(
        store, relative=relative, receipt_sha256=digest, epss_ids=frozenset({"CVE-2026-12345"})
    )
    assert result["status"] == "PAUSED_REVIEW" and result["error_type"] == "EOFError"
    assert not result["database_written"] and result["committed_cursor"] is None
