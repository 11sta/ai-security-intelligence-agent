"""The port keeps one model/state-machine identity, not a second A or C schema."""

import importlib

import pytest


@pytest.mark.parametrize(
    "legacy,current,names",
    [
        (
            "app.models.core",
            "pipeline.persistence.models",
            (
                "Source",
                "SourceCheckpoint",
                "SourceRecord",
                "IngestRun",
                "Document",
                "OutboxEvent",
                "EventReceipt",
                "Vulnerability",
                "Identifier",
                "FieldAssertion",
                "AffectedProduct",
                "RiskMetric",
                "AIRelevanceAssessment",
                "UUIDType",
                "JSONBType",
            ),
        ),
        (
            "app.ingestion.runner",
            "pipeline.persistence.runner",
            ("IngestionRunner", "IngestionRunResult", "RawContentFetcher", "SourceParser"),
        ),
        (
            "app.ingestion.checkpoint",
            "pipeline.persistence.checkpoint",
            (
                "get_checkpoint",
                "ensure_checkpoint",
                "record_check_success",
                "record_check_failure",
                "commit_processing",
            ),
        ),
        (
            "app.ingestion.write_gate",
            "pipeline.persistence.write_gate",
            ("acquire_write_gate", "IngestionBusyError"),
        ),
        (
            "app.storage.raw_store",
            "pipeline.persistence.raw_store",
            ("RawEvidenceStore", "RawObjectRef", "RawEvidenceIntegrityError"),
        ),
        (
            "app.collectors.base",
            "pipeline.sources.collection",
            ("BaseCollector", "CollectedItem", "CollectionBatch", "CollectorCheckpoint"),
        ),
        (
            "app.collectors.errors",
            "pipeline.sources.errors",
            (
                "CollectorError",
                "DataCollectorError",
                "ConfigCollectorError",
                "TransientCollectorError",
            ),
        ),
    ],
)
def test_legacy_exports_are_identical_to_pipeline_implementation(legacy, current, names):
    before, after = importlib.import_module(legacy), importlib.import_module(current)
    for name in names:
        assert getattr(before, name) is getattr(after, name)


def test_a_base_and_table_registry_are_shared_but_never_claim_c_tables():
    from app.db import Base as LegacyBase
    from pipeline.persistence.base import Base
    from pipeline.persistence.models import Document, QuarantineReplayAttempt, Source

    assert LegacyBase is Base
    assert set(Base.metadata.tables) == {
        "a_sources",
        "source_checkpoints",
        "ingest_runs",
        "source_records",
        "vulnerabilities",
        "identifiers",
        "field_assertions",
        "affected_products",
        "risk_metrics",
        "a_documents",
        "outbox_events",
        "ai_relevance_assessments",
        "event_receipts",
        "a_quarantine_replay_attempts",
    }
    assert QuarantineReplayAttempt.__table__.metadata is Base.metadata
    assert {key.target_fullname for key in QuarantineReplayAttempt.__table__.foreign_keys} == {
        "a_sources.id",
        "source_records.id",
    }
    assert tuple(column.name for column in QuarantineReplayAttempt.__table__.primary_key) == (
        "request",
    )
    assert Source.__tablename__ == "a_sources" and Document.__tablename__ == "a_documents"
    assert {"sources", "documents", "cves", "cve_documents"}.isdisjoint(Base.metadata.tables)
