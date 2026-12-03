"""Offline, read-only A-side evaluation toolkit (A-EVAL).

This package never connects to a database, reaches the network, invokes a model
or mutates the policy under test.  It only consumes already-frozen, local
evidence (checked DeliveryJob files, raw evidence receipts and manual review
sheets) and emits immutable evaluation artifacts under ``data/evals``.

Modules:
    schema: shared frozen contract for the three scoring lines
            (collection / fields / evidence) and the sample freeze manifest.
    freeze: deterministic stratified sample freezing and blind review template
            export (A-EVAL-00).
    evidence_pack: portable, immutable original-evidence pack builder
            (A-EVAL-015).
"""

from __future__ import annotations

from pipeline.evaluation.evidence_pack import (
    EvidencePackManifest,
    build_evidence_pack,
)
from pipeline.evaluation.schema import (
    SCHEMA_VERSION,
    ChallengeCase,
    ChallengeCondition,
    Checkpoint,
    DocSampleCategory,
    ErrorAttribution,
    ErrorRecord,
    EvidenceRef,
    FieldVerdict,
    FreezeManifest,
    MetricRecord,
    MetricStatus,
    PredictionClaim,
    ProjectionDisposition,
    ReviewerVote,
    SampleEntry,
    Stratum,
    SupportReviewRow,
    SupportVerdict,
    TruthBasis,
    TruthReview,
    TruthSlot,
    canonical_digest,
    canonical_json,
    make_metric,
    stable_claim_id,
    stable_slot_id,
)

__all__ = [
    "SCHEMA_VERSION",
    "EvidencePackManifest",
    "build_evidence_pack",
    "ChallengeCase",
    "ChallengeCondition",
    "Checkpoint",
    "DocSampleCategory",
    "ErrorAttribution",
    "ErrorRecord",
    "EvidenceRef",
    "FieldVerdict",
    "FreezeManifest",
    "MetricRecord",
    "MetricStatus",
    "PredictionClaim",
    "ProjectionDisposition",
    "ReviewerVote",
    "SampleEntry",
    "Stratum",
    "SupportReviewRow",
    "SupportVerdict",
    "TruthBasis",
    "TruthSlot",
    "TruthReview",
    "canonical_digest",
    "canonical_json",
    "make_metric",
    "stable_claim_id",
    "stable_slot_id",
]
