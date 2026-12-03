"""Compatibility exports for A internal models; no C model replacement.

Implementation lives in pipeline.persistence.models; keep historical imports compatible.
"""

from pipeline.persistence.models import (
    AffectedProduct,
    AIRelevanceAssessment,
    Base,
    Document,
    EventReceipt,
    FieldAssertion,
    Identifier,
    IngestRun,
    JSONBType,
    OutboxEvent,
    RiskMetric,
    Source,
    SourceCheckpoint,
    SourceRecord,
    UUIDType,
    Vulnerability,
)

__all__ = [
    "AIRelevanceAssessment",
    "AffectedProduct",
    "Base",
    "Document",
    "EventReceipt",
    "FieldAssertion",
    "Identifier",
    "IngestRun",
    "JSONBType",
    "OutboxEvent",
    "RiskMetric",
    "Source",
    "SourceCheckpoint",
    "SourceRecord",
    "UUIDType",
    "Vulnerability",
]
