"""Actual A runner, synthetic bytes; PG concurrency is separately required."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob
from pipeline.ingest import SourceFact
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.field_review import REVIEW_FIELD, require_review_receipt
from pipeline.persistence.models import (
    FieldAssertion,
    OutboxEvent,
    RiskMetric,
    Source,
    SourceCheckpoint,
    SourceRecord,
)
from pipeline.persistence.nvd_parser_adapter import NvdSourceParser
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.runner import IngestionRunner
from pipeline.relevance.registry import load_product_registry
from pipeline.relevance.service import RelevanceService
from pipeline.sources.collection import BaseCollector, CollectedItem, CollectionBatch, CollectorCheckpoint
from pipeline.storage import EvidenceStore
from tests.unit.test_persistent_quality import session as session

STAMP = datetime(2026, 1, 2, tzinfo=UTC)
IDENTITY = "CVE-2026-12345"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def content(format, *, score=1.1, when=STAMP):
    def metric(value):
        return {"version": "3.1", "baseScore": value, "vectorString": VECTOR}

    if format == "cna":
        value = {
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": IDENTITY, "state": "PUBLISHED", "dateUpdated": when.isoformat()},
            "containers": {
                "cna": {
                    "title": "Synthetic review chain",
                    "descriptions": [{"lang": "en", "value": "Synthetic source description"}],
                    "affected": [
                        {
                            "vendor": "Synthetic",
                            "product": "Example",
                            "versions": [{"version": "1.0", "status": "affected"}],
                        }
                    ],
                    "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
                    "metrics": [{"cvssV3_1": metric(score)}, {"cvssV3_1": metric(9.8)}],
                }
            },
        }
    else:
        value = {
            "cve": {
                "id": IDENTITY,
                "lastModified": when.isoformat(),
                "weaknesses": [{"description": [{"value": "CWE-79"}]}],
                "metrics": {
                    "cvssMetricV31": [
                        {"source": "synthetic.invalid", "cvssData": metric(score)},
                        {"source": "other.invalid", "cvssData": metric(9.8)},
                    ]
                },
            }
        }
    return json.dumps(value).encode()


class Capture(BaseCollector):
    cursor_type = "review_test"

    def __init__(self, code, cursor="one"):
        self.source_code = code
        self.cursor = cursor

    async def collect(self, committed_cursor, *, etag=None):
        return CollectionBatch(
            items=(
                CollectedItem(
                    source_code=self.source_code,
                    native_id=IDENTITY,
                    operation="modified",
                    source_locator="https://fixture.invalid/cve",
                ),
            ),
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type, value=self.cursor, changed=True
            ),
        )


class Fetch:
    def __init__(self, raw):
        self.raw = raw

    async def fetch(self, item):
        return self.raw, "application/json"


def source(session, format):
    item = Source(
        code="cve_project" if format == "cna" else "nvd",
        name="Synthetic isolated test",
        adapter="cve_git" if format == "cna" else "nvd_api_v2",
        category="cve",
    )
    session.add(item)
    session.commit()
    return item


def parser(format):
    return CVE5SourceParser() if format == "cna" else NvdSourceParser()


def count(session, model):
    return session.scalar(select(func.count()).select_from(model))


@pytest.mark.parametrize("format", ["cna", "nvd"])
@pytest.mark.parametrize("receipt", ["current", "legacy", "tampered"])
def test_projection_readiness_gate_preserves_valid_metrics_and_legacy_receipts(
    session, root, format, receipt
):
    from tests.unit.test_cvss_field_review import encoded, multiple_valid_metrics

    src = source(session, format)
    raw = encoded(multiple_valid_metrics(format))
    ref = RawEvidenceStore(root / "r").put(
        source_code=src.code, native_id=IDENTITY, content=raw, content_type="application/json"
    )
    record = SourceRecord(
        source_id=src.id,
        native_id=IDENTITY,
        raw_object_uri=ref.uri,
        canonical_url="https://fixture.invalid/cve",
        content_hash=ref.sha256,
        content_type="application/json",
        first_seen_at=STAMP,
    )
    session.add(record)
    session.flush()
    parser(format).parse_and_upsert(session, raw, record)
    record.processed = True
    record.status = "processed"
    session.commit()
    row = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == REVIEW_FIELD))
    event = session.scalar(select(OutboxEvent))
    assert row.value_json["review"]["quality_state"] == "STRUCTURED_FIELDS_VALIDATED"
    assert row.value_json["projection_review"]["state"] == "REVIEW"
    assert event.payload["field_review"]["quality_state"] == "REVIEW"
    assert count(session, RiskMetric) == 2
    if receipt == "legacy":
        row.value_json = {k: v for k, v in row.value_json.items() if k != "projection_review"}
        old_event = {k: v for k, v in event.payload["field_review"].items() if k != "projection_review"}
        event.payload = {
            **event.payload,
            "field_review": {**old_event, "quality_state": "STRUCTURED_FIELDS_VALIDATED"},
        }
    elif receipt == "tampered":
        row.value_json = {
            **row.value_json,
            "projection_review": {**row.value_json["projection_review"], "state": "READY"},
        }
    session.commit()
    if receipt == "tampered":
        with pytest.raises(ValueError, match="projection review differs"):
            require_review_receipt(session, record, raw, format=format, require_ready=False)
    else:
        require_review_receipt(session, record, raw, format=format, require_ready=False)
        with pytest.raises(ValueError, match="requires REVIEW"):
            require_review_receipt(session, record, raw, format=format)


@pytest.fixture
def root(tmp_path_factory):
    return tmp_path_factory.mktemp("rc")


@pytest.mark.asyncio
@pytest.mark.parametrize("format", ["cna", "nvd"])
async def test_review_is_processed_with_facts_event_cursor_but_not_deliverable(session, root, format):
    src = source(session, format)
    raw = content(format)
    runner = IngestionRunner(session, RawEvidenceStore(root / "r"), parser(format))
    result = await runner.run_source(src.code, Capture(src.code), Fetch(raw))
    assert result.status == "completed" and result.records_failed == result.records_quarantined == 0
    record = session.scalar(select(SourceRecord))
    assert record.processed is True and record.status == "processed"
    receipt = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == REVIEW_FIELD))
    assert receipt.value_json["source_record_id"] == str(record.id)
    assert receipt.value_json["review"]["quality_state"] == "REVIEW" and receipt.is_current
    assert [m.score for m in session.scalars(select(RiskMetric))] == [9.8]
    assert session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == "cwe")).value_json == {
        "cwe": "CWE-79"
    }
    event = session.scalar(select(OutboxEvent))
    assert event.evidence_ids == [str(record.id)]
    assert event.payload["field_review"]["quality_state"] == "REVIEW"
    assert event.payload["field_review"]["review_metric_count"] == 1
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == "one"
    with pytest.raises(ValueError, match="requires REVIEW"):
        require_review_receipt(session, record, raw, format=format)
    with pytest.raises(ValueError, match="requires REVIEW"):
        prepare_cves(
            session,
            source=SourceFact(
                id=src.code, name=src.name, kind="api", category="cve", base_url="https://fixture.invalid"
            ),
            source_record_ids=(record.id,),
            raw_store=runner.raw_store,
            store=EvidenceStore(root),
            require_quality=True,
        )
    # Explicit scheduled duplicate is a no-op for facts/receipt/events, while
    # a new successfully enumerated window may advance its cursor.
    old_counts = tuple(
        count(session, model) for model in (SourceRecord, RiskMetric, FieldAssertion, OutboxEvent)
    )
    again = await runner.run_source(src.code, Capture(src.code, "two"), Fetch(raw))
    assert again.records_duplicate == 1 and again.status == "completed"
    assert (
        tuple(count(session, model) for model in (SourceRecord, RiskMetric, FieldAssertion, OutboxEvent))
        == old_counts
    )
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == "two"


@pytest.mark.asyncio
@pytest.mark.parametrize("format", ["cna", "nvd"])
@pytest.mark.parametrize("complete_cvss4", [False, True])
async def test_valid_review_reaches_checked_handoff_with_raw_and_persisted_readback(
    session, root, format, complete_cvss4
):
    src = source(session, format)
    raw = content(format, score=9.8)
    expected_score = 9.8
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U"
    if complete_cvss4:
        value = json.loads(raw)
        metric = {"version": "4.0", "baseScore": 8.7, "vectorString": vector}
        if format == "cna":
            value["containers"]["cna"]["metrics"] = [{"cvssV4_0": metric}]
        else:
            value["cve"]["metrics"] = {"cvssMetricV40": [{"source": "synthetic.invalid", "cvssData": metric}]}
        raw = json.dumps(value).encode()
        expected_score = 8.7
    runner = IngestionRunner(session, RawEvidenceStore(root / "r"), parser(format))
    result = await runner.run_source(src.code, Capture(src.code), Fetch(raw))
    assert result.status == "completed"
    record = session.scalar(select(SourceRecord))
    require_review_receipt(session, record, raw, format=format)
    store = EvidenceStore(root)
    relative, digest = prepare_cves(
        session,
        source=SourceFact(
            id=src.code, name=src.name, kind="api", category="cve", base_url="https://fixture.invalid"
        ),
        source_record_ids=(record.id,),
        raw_store=runner.raw_store,
        store=store,
        require_quality=True,
        include_source_documents=True,
    )
    job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
    assert job.quality_gate is not None and job.human_quality is None
    assert job.batch.cves[0].c_projection["cvss_score"] == expected_score
    if complete_cvss4:
        assert job.batch.cves[0].c_projection["cvss_vector"] == vector
        receipt = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == REVIEW_FIELD))
        row = receipt.value_json["review"]["metrics"][0]
        assert row["calculated_base"] == 8.7 and row["calculated_vector"] == 6.3
        assert row["score_scope"] == "CVSS-BT" and row["state"] == "VALID_BASE"
        assert session.scalar(select(SourceCheckpoint)).committed_cursor == "one"
    assert job.batch.cves[0].c_projection["cwe_ids"] == ["CWE-79"]
    assert len(job.batch.documents) == 1
    # Neither a missing receipt nor a modified persisted fact may be exported.
    risk = session.scalar(select(RiskMetric))
    risk.score = 1.0
    session.flush()
    with pytest.raises(ValueError, match="CVSS facts differ"):
        require_review_receipt(session, record, raw, format=format)
    session.rollback()
    receipt = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == REVIEW_FIELD))
    session.delete(receipt)
    session.flush()
    with pytest.raises(ValueError, match="exactly one"):
        require_review_receipt(session, record, raw, format=format)


@pytest.mark.asyncio
@pytest.mark.parametrize("format", ["cna", "nvd"])
@pytest.mark.parametrize("mutation", [None, "delete_business_event", "alter_business_receipt"])
async def test_review_event_binding_with_relevance_event(session, root, format, mutation):
    src = source(session, format)
    raw = content(format, score=9.8)
    selected_parser = parser(format)
    selected_parser.relevance = RelevanceService(load_product_registry())
    runner = IngestionRunner(session, RawEvidenceStore(root / "r"), selected_parser)
    result = await runner.run_source(src.code, Capture(src.code), Fetch(raw))
    assert result.status == "completed"
    record = session.scalar(select(SourceRecord))
    events = list(session.scalars(select(OutboxEvent)))
    assert len(events) == 2
    relevance = next(e for e in events if e.event_type == "relevance.assessed")
    business = next(e for e in events if e.event_type != "relevance.assessed")
    assert relevance.evidence_ids == business.evidence_ids == [str(record.id)]
    if mutation == "delete_business_event":
        # A related event cannot substitute for the missing processing event.
        relevance.payload = {**relevance.payload, "field_review": business.payload["field_review"]}
        session.delete(business)
    elif mutation == "alter_business_receipt":
        business.payload = {**business.payload, "field_review": {"raw_sha256": "0" * 64}}
    session.flush()
    if mutation:
        with pytest.raises(ValueError, match="event missing or inconsistent"):
            require_review_receipt(session, record, raw, format=format)
    else:
        require_review_receipt(session, record, raw, format=format)


@pytest.mark.asyncio
@pytest.mark.parametrize("format", ["cna", "nvd"])
async def test_unknown_failure_rolls_back_facts_review_event_processed_and_holds_cursor(
    session, root, monkeypatch, format
):
    import pipeline.persistence.cve5_parser_adapter as cna_adapter
    import pipeline.persistence.nvd_parser_adapter as nvd_adapter

    src = source(session, format)
    module = cna_adapter if format == "cna" else nvd_adapter
    original = module.persist_review

    def fail(*args, **kwargs):
        original(*args, **kwargs)
        args[0].flush()
        raise RuntimeError("synthetic failure after facts/review/event")

    monkeypatch.setattr(module, "persist_review", fail)
    raw = content(format)
    runner = IngestionRunner(session, RawEvidenceStore(root / "r"), parser(format))
    result = await runner.run_source(src.code, Capture(src.code), Fetch(raw))
    assert result.status == "failed" and result.records_failed == 1
    record = session.scalar(select(SourceRecord))
    assert record.processed is False and record.status == "stored"
    assert all(count(session, model) == 0 for model in (RiskMetric, FieldAssertion, OutboxEvent))
    assert session.scalar(select(SourceCheckpoint)).committed_cursor is None
    assert session.scalar(select(SourceCheckpoint)).observed_cursor == "one"
    # Test-controlled recovery is a separate scheduled run, never automatic.
    monkeypatch.setattr(module, "persist_review", original)
    recovery = await runner.run_source(src.code, Capture(src.code, "two"), Fetch(raw))
    assert recovery.status == "completed" and count(session, SourceRecord) == 1
    assert count(session, OutboxEvent) == 1 and count(session, RiskMetric) == 1
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == "two"


@pytest.mark.asyncio
async def test_older_nvd_source_version_keeps_current_review_and_does_not_emit_update(session, root):
    src = source(session, "nvd")
    runner = IngestionRunner(session, RawEvidenceStore(root / "r"), parser("nvd"))
    assert (
        await runner.run_source(src.code, Capture(src.code), Fetch(content("nvd", score=9.8)))
    ).status == "completed"
    current = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == REVIEW_FIELD))
    assert (
        await runner.run_source(
            src.code, Capture(src.code, "two"), Fetch(content("nvd", when=STAMP - timedelta(days=1)))
        )
    ).status == "completed"
    assert count(session, OutboxEvent) == 1 and count(session, RiskMetric) == 2
    assert current.is_current is True
    reviews = list(session.scalars(select(FieldAssertion).where(FieldAssertion.field_name == REVIEW_FIELD)))
    assert len(reviews) == 2 and sum(row.is_current for row in reviews) == 1
