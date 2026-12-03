"""Shared frozen schema for the A-side offline evaluation (A-EVAL).

Contract version: ``a-eval-v0.1`` (A-EVAL-00).

The three scoring lines (collection / fields / evidence) and the final
integration report MUST use the identity rules, classifications and metric
accounting defined here.  The module is intentionally side-effect free: it
imports no database, network or model client and never re-derives a "ground
truth" from the parser under test.

Evidence classes are kept separate on purpose (see docs/A_EVALUATION_PLAN.md):

* ``UNREVIEWED_RULE_EXPECTATIONS`` -- expectations derived from source data or
  deterministic rules; they support engineering checks only, never business
  precision/recall.
* ``SYNTHETIC_ORACLE`` -- independently hand-written synthetic expectations.
* ``HUMAN_VERIFIED_SOURCE_TRUTH`` -- two-reviewer blind verification of what the
  *source* declares; it does not prove the claim is true in the real world.

Business precision/recall and evidence support rates stay ``null`` until
``HUMAN_VERIFIED_SOURCE_TRUTH`` exists; the parser must not grade itself and an
AI draft must not be counted as human verification.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal
from uuid import NAMESPACE_URL, uuid5

from pydantic import Field, model_validator

from pipeline.contracts import FactModel

SCHEMA_VERSION: Literal["a-eval-v0.1"] = "a-eval-v0.1"

# ---------------------------------------------------------------------------
# Literal vocabularies (kept as plain Literal aliases to match pipeline style)
# ---------------------------------------------------------------------------

#: Where a truth value came from.
TruthBasis = Literal[
    "UNREVIEWED_RULE_EXPECTATIONS",
    "SYNTHETIC_ORACLE",
    "HUMAN_VERIFIED_SOURCE_TRUTH",
]

#: Primary CVE sampling strata (the main sampling stratum is unique per CVE).
Stratum = Literal[
    "ORDINARY_COMPLETE",  # 普通齐备
    "MULTI_CVSS_CONFLICT",  # 多 CVSS 场景 / 冲突
    "COMPLEX_CPE_VERSION",  # 复杂 CPE / 版本
    "MISSING_SOURCE_UNDECLARED",  # 缺源 / 未声明
    "LEGACY_DUPLICATE_LATE",  # 旧版 / 重复 / 迟到
]

#: Categories of non-CVE documents in the freeze set.
DocSampleCategory = Literal["PAPER", "STANDARD", "REGULATION", "VENDOR_ADVISORY"]

#: The three audited checkpoints.
Checkpoint = Literal[
    "RAW_EXTRACTION",  # 原始提取
    "ENRICHMENT_PERSISTED",  # 富化持久化
    "DELIVERY",  # 最终交付
]

#: Evidence support verdict (the U state folds contradictions / unsupported
#: citations together; I is distinct from U).
SupportVerdict = Literal["UNREVIEWED", "SUPPORTED", "UNSUPPORTED", "INSUFFICIENT"]

#: Field-level correctness verdict used by the field review.
FieldVerdict = Literal["NOT_REVIEWED", "CORRECT", "INCORRECT", "UNCERTAIN"]

#: Who produced a review vote. AI drafts are engineering candidates only and
#: can never be promoted to HUMAN_VERIFIED_SOURCE_TRUTH (A-EVAL-01 issue 1).
ReviewerKind = Literal["HUMAN", "AI_CANDIDATE"]

#: Final projection disposition for a field.
ProjectionDisposition = Literal["SET", "CLEAR", "KEEP", "UNKNOWN", "REVIEW"]

#: Fixed error attribution taxonomy (errors.jsonl).
ErrorAttribution = Literal[
    "COLLECTION_GAP",  # 采集缺口
    "PARSER_OMISSION",  # 解析遗漏
    "NORMALIZATION",  # 归一化错误
    "IDENTITY_ASSOCIATION",  # 身份关联错误
    "SCENARIO_SELECTION",  # 场景选择错误
    "PERSISTENCE",  # 持久化错误
    "DELIVERY_OMISSION",  # 交付遗漏
]

#: Paired evidence intervention conditions (F/M/I/R).
ChallengeCondition = Literal[
    "FULL",  # F: complete evidence
    "REMOVED_DECISIVE",  # M: the decisive evidence is removed
    "REMOVED_IRRELEVANT",  # I: only irrelevant evidence is removed
    "RESTORED",  # R: decisive evidence is restored
]

#: Reviewer role for the two-person blind review plus adjudication.
ReviewerRole = Literal["FIRST", "SECOND", "ADJUDICATOR"]

#: Whether a metric is fully reviewable.
MetricStatus = Literal["COMPLETE", "PARTIAL", "NO_DENOMINATOR"]

#: Source families (authorities) that may appear in A evidence.
SourceFamily = Literal["CNA", "NVD", "KEV", "EPSS", "GHSA", "NVIDIA", "DOCUMENT"]

#: Default CVE field slots under review; mirrors pipeline.quality.CVE_FIELDS but
#: the freeze must not import a machine gate result into a blind review.
CVE_REVIEW_FIELDS: tuple[str, ...] = (
    "title",
    "description",
    "published_at",
    "modified_at",
    "vendors",
    "products",
    "affected_versions",
    "fixed_versions",
    "cvss_score",
    "cvss_vector",
    "cvss_version",
    "severity",
    "cwe_ids",
    "cpe_matches",
    "kev_listed",
    "patch_available",
)

#: Fixed stratum quotas for the first-round CVE freeze (24 unique CVEs).
STRATUM_QUOTAS: dict[str, int] = {
    "ORDINARY_COMPLETE": 8,
    "MULTI_CVSS_CONFLICT": 4,
    "COMPLEX_CPE_VERSION": 4,
    "MISSING_SOURCE_UNDECLARED": 4,
    "LEGACY_DUPLICATE_LATE": 4,
}

#: Per-category preferred quota for non-CVE documents (up to 8).
DOC_QUOTAS: dict[str, int] = {
    "PAPER": 2,
    "STANDARD": 2,
    "REGULATION": 2,
    "VENDOR_ADVISORY": 2,
}

#: Deterministic sampling seed for the first freeze round.
DEFAULT_SAMPLING_SEED = 20261027

# ---------------------------------------------------------------------------
# Stable identity
# ---------------------------------------------------------------------------


def canonical_json(value: Any) -> str:
    """Deterministic JSON text used for all freeze digests."""
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
        default=str,
    )


def canonical_digest(value: Any) -> str:
    """SHA-256 of the canonical JSON form."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _uuid5_hex(prefix: str, key: str) -> str:
    return uuid5(NAMESPACE_URL, f"{prefix}:{key}").hex


def stable_claim_id(
    *,
    sample_id: str,
    checkpoint: str,
    cve_id: str | None,
    source_id: str,
    field: str,
    context: str,
    source_version: str | None,
) -> str:
    """Stable identity for a single atomic claim.

    A bare ``(cve_id, field)`` pair is insufficient because the same field can
    have several declarations across checkpoints, sources, versions and
    CVSS/CPE scenarios.
    """
    key = canonical_json(
        {
            "sample_id": sample_id,
            "checkpoint": checkpoint,
            "cve_id": cve_id,
            "source_id": source_id,
            "field": field,
            "context": context or "",
            "source_version": source_version or "",
        }
    )
    return _uuid5_hex("aeval-claim", key)


def stable_slot_id(
    *,
    sample_id: str,
    cve_id: str | None,
    field: str,
    context: str,
    expected_source_family: str | None,
) -> str:
    """Stable identity for a blind review slot.

    Slots exist even when the parser omitted the field, so the slot identity
    must not depend on a concrete source version or predicted value.  Claim ids
    and slot ids use the same UUID derivation so they can be joined after the
    blind review.
    """
    key = canonical_json(
        {
            "sample_id": sample_id,
            "cve_id": cve_id,
            "field": field,
            "context": context or "",
            "expected_source_family": expected_source_family or "",
        }
    )
    return _uuid5_hex("aeval-slot", key)


# ---------------------------------------------------------------------------
# Frozen samples
# ---------------------------------------------------------------------------


class SampleEntry(FactModel):
    """One frozen sample: a unique CVE dossier or one non-CVE document."""

    sample_id: str = Field(min_length=1, max_length=80, pattern=r"^[A-Z]+-[0-9]{4}$")
    cve_id: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,}$")
    doc_external_id: str | None = Field(default=None, max_length=512)
    doc_category: DocSampleCategory | None = None
    stratum: Stratum | None = None
    source_family: str = Field(min_length=1, max_length=32)
    source_ids: tuple[str, ...] = Field(default=(), max_length=32)
    raw_sha256: tuple[str, ...] = Field(default=(), max_length=100)
    job_relative: str | None = Field(default=None, max_length=512)
    job_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    source_versions: tuple[str, ...] = ()
    selected_reason: str = Field(min_length=1, max_length=2000)
    features: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _identity_coherent(self) -> SampleEntry:
        if self.cve_id is None and self.doc_external_id is None:
            raise ValueError("a sample must be a CVE dossier or a document")
        if self.cve_id is not None and self.stratum is None:
            raise ValueError("CVE samples must carry a stratum")
        if self.cve_id is None and self.doc_category is None:
            raise ValueError("document samples must carry a doc_category")
        for digest in self.raw_sha256:
            if not (len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)):
                raise ValueError("raw evidence digests must be sha256 hex")
        return self


class Shortfall(FactModel):
    """Records a stratum/category that could not reach its quota."""

    bucket: str = Field(min_length=1, max_length=64)
    target: int = Field(ge=0)
    available: int = Field(ge=0)
    selected: int = Field(ge=0)
    reason: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def _consistent(self) -> Shortfall:
        if self.selected > self.target:
            raise ValueError("selected exceeds target")
        if self.selected > self.available:
            raise ValueError("selected exceeds available candidates")
        return self


class FreezeManifest(FactModel):
    """Immutable freeze manifest; its digest excludes the digest field."""

    schema_version: Literal["a-eval-v0.1"] = SCHEMA_VERSION
    run_id: str = Field(min_length=1, max_length=80)
    frozen_at: str = Field(min_length=1, max_length=40)
    cutoff: str = Field(min_length=1, max_length=40)
    sampling_seed: int
    git_sha: str = Field(pattern=r"^[0-9a-f]{7,40}$")
    dirty_summary_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    parser_versions: dict[str, str] = Field(default_factory=dict)
    targets: dict[str, int] = Field(default_factory=dict)
    samples: tuple[SampleEntry, ...] = Field(default=(), max_length=64)
    shortfalls: tuple[Shortfall, ...] = ()
    artifact_digests: dict[str, str] = Field(default_factory=dict)
    checkpoint_coverage: dict[str, str] = Field(default_factory=dict)
    notes: str = Field(default="", max_length=4000)
    manifest_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    def digest_payload(self) -> dict[str, Any]:
        payload = self.model_dump(mode="json")
        payload.pop("manifest_sha256", None)
        if not self.checkpoint_coverage:
            payload.pop("checkpoint_coverage", None)  # historical v0.1 digest compatibility
        return payload

    def with_digest(self) -> FreezeManifest:
        return self.model_copy(update={"manifest_sha256": canonical_digest(self.digest_payload())})

    @model_validator(mode="after")
    def _digest_matches(self) -> FreezeManifest:
        if self.manifest_sha256 is not None:
            expected = canonical_digest(self.digest_payload())
            if self.manifest_sha256 != expected:
                raise ValueError("manifest_sha256 does not match canonical content")
        sample_ids = [sample.sample_id for sample in self.samples]
        if len(set(sample_ids)) != len(sample_ids):
            raise ValueError("duplicate sample_id in freeze")
        return self


# ---------------------------------------------------------------------------
# Predictions and blind review slots
# ---------------------------------------------------------------------------


class EvidenceRef(FactModel):
    """One source backing an atomic claim.

    A delivery claim may be supported by more than one source (for example a
    CWE that is independently present in both the CNA and NVD records). The
    primary single-valued evidence fields on ``PredictionClaim`` mirror
    ``evidence_refs[0]`` for backward compatibility; ``evidence_refs`` is the
    complete, per-field provenance (A-EVAL-01 issue R-02).
    """

    source_id: str = Field(min_length=1, max_length=64)
    source_family: str = Field(min_length=1, max_length=32)
    raw_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    locator: str | None = Field(default=None, max_length=2048)
    parser_version: str | None = Field(default=None, max_length=64)
    source_version: str | None = Field(default=None, max_length=64)


class PredictionClaim(FactModel):
    """One system output at one checkpoint (a row of predictions.jsonl)."""

    claim_id: str = Field(min_length=1, max_length=64)
    sample_id: str = Field(min_length=1, max_length=80)
    cve_id: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,}$")
    doc_external_id: str | None = Field(default=None, max_length=512)
    checkpoint: Checkpoint
    # Primary evidence (mirrors evidence_refs[0] when refs are present). When a
    # delivery field cannot be traced to any source assertion these are
    # explicitly unresolved (source_family="UNRESOLVED") rather than being
    # silently anchored to an unrelated source (A-EVAL-01 R-02).
    source_id: str = Field(min_length=1, max_length=64)
    source_family: str = Field(min_length=1, max_length=32)
    raw_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    source_version: str | None = Field(default=None, max_length=64)
    parser_version: str | None = Field(default=None, max_length=64)
    field: str = Field(min_length=1, max_length=120)
    context: str = Field(default="", max_length=512)
    locator: str | None = Field(default=None, max_length=2048)
    evidence_refs: tuple[EvidenceRef, ...] = ()
    predicted_value: Any = None
    disposition: ProjectionDisposition | None = None
    gate_state: str | None = Field(default=None, max_length=120)
    admitted: bool | None = None
    claim_status: Literal["ASSERTED_VALUE", "EMPTY_PROJECTION", "UNKNOWN_VALUE"] | None = None
    empty_reason: str | None = Field(default=None, max_length=300)

    @model_validator(mode="after")
    def _identity_matches(self) -> PredictionClaim:
        expected = stable_claim_id(
            sample_id=self.sample_id,
            checkpoint=self.checkpoint,
            cve_id=self.cve_id,
            source_id=self.source_id,
            field=self.field,
            context=self.context,
            source_version=self.source_version,
        )
        if self.claim_id != expected:
            raise ValueError("claim_id is not the stable identity of the claim")
        if self.evidence_refs:
            primary = self.evidence_refs[0]
            for name in (
                "source_id",
                "source_family",
                "raw_sha256",
                "source_version",
                "parser_version",
                "locator",
            ):
                if getattr(self, name) != getattr(primary, name):
                    raise ValueError("primary evidence must match evidence_refs[0]")
        return self


class TruthSlot(FactModel):
    """A blind review slot (a row of truth_template.jsonl).

    Review columns start empty and the file MUST NOT contain predicted values,
    machine gate states or quality conclusions, so the reviewer cannot anchor
    on the parser output.  The slot set is defined from the source evidence and
    the task field list, so fields the parser omitted still get a slot.
    """

    slot_id: str = Field(min_length=1, max_length=64)
    sample_id: str = Field(min_length=1, max_length=80)
    cve_id: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,}$")
    doc_external_id: str | None = Field(default=None, max_length=512)
    field: str = Field(min_length=1, max_length=120)
    context: str = Field(default="", max_length=512)
    expected_source_family: str | None = Field(default=None, max_length=32)
    locator_hint: str | None = Field(default=None, max_length=2048)
    raw_sha256_hint: tuple[str, ...] = ()
    # --- review columns (empty on export) ----------------------------------
    basis: TruthBasis | None = None
    source_declared: bool | None = None
    expected_value: Any = None
    field_verdict: FieldVerdict = "NOT_REVIEWED"
    support_verdict: SupportVerdict = "UNREVIEWED"
    excerpt: str | None = None
    rationale: str | None = None
    reviewer: str | None = Field(default=None, max_length=120)
    reviewed_at: str | None = Field(default=None, max_length=40)

    @model_validator(mode="after")
    def _identity_and_blind(self) -> TruthSlot:
        expected = stable_slot_id(
            sample_id=self.sample_id,
            cve_id=self.cve_id,
            field=self.field,
            context=self.context,
            expected_source_family=self.expected_source_family,
        )
        if self.slot_id != expected:
            raise ValueError("slot_id is not the stable identity of the slot")
        return self

    def assert_exported_blind(self) -> None:
        """Fail if a prediction/quality conclusion leaked into a blind export."""
        if self.basis is not None:
            raise ValueError("blind template must not pre-assign a truth basis")
        if self.field_verdict != "NOT_REVIEWED" or self.support_verdict != "UNREVIEWED":
            raise ValueError("blind template must not carry a review verdict")
        if self.expected_value is not None or self.source_declared is not None:
            raise ValueError("blind template must not carry expected values")
        if self.excerpt is not None or self.rationale is not None:
            raise ValueError("blind template review notes must start empty")
        if self.reviewer is not None or self.reviewed_at is not None:
            raise ValueError("blind template must not name a reviewer")


class ReviewerVote(FactModel):
    """One reviewer's independent verdict for a slot."""

    role: ReviewerRole
    reviewer_kind: ReviewerKind = "HUMAN"
    reviewer: str = Field(min_length=1, max_length=120)
    reviewed_at: str = Field(min_length=1, max_length=40)
    source_declared: bool | None = None
    expected_value: Any = None
    field_verdict: FieldVerdict
    support_verdict: SupportVerdict = "UNREVIEWED"
    excerpt: str | None = None
    rationale: str | None = Field(default=None, max_length=4000)


def _canonical_value(value: Any) -> Any:
    """Conservative structural normalizer for reviewer-value agreement.

    No case/whitespace/set normalization is performed. Null, empty strings,
    boolean/number and scalar/list remain distinct. Numeric 1 and 1.0 retain
    numeric equality. Field-specific policies belong to the scoring contract.
    """
    if value is None:
        return ("null",)
    if isinstance(value, bool):
        return ("boolean", value)
    if isinstance(value, str):
        return ("string", value)
    if isinstance(value, (list, tuple)):
        return ("list", tuple(_canonical_value(item) for item in value))
    if isinstance(value, dict):
        return ("object", tuple(sorted((str(key), _canonical_value(item)) for key, item in value.items())))
    return ("number", value)


class TruthReview(FactModel):
    """Returned human truth for a slot; requires two blind reviewers.

    Adjudication is required when the two reviewers disagree on ANY comparable
    dimension (field verdict, expected value, support verdict, whether the
    source declared it), and when a final result matches neither vote without
    an adjudicator. ``final_basis`` must be ``HUMAN_VERIFIED_SOURCE_TRUTH``
    before the row can enter business precision/recall, and every vote that
    promotes it must come from a human (``reviewer_kind="HUMAN"``).
    """

    slot_id: str = Field(min_length=1, max_length=64)
    basis: TruthBasis
    primary: ReviewerVote
    secondary: ReviewerVote
    adjudication: ReviewerVote | None = None
    disagreements: tuple[str, ...] = ()
    final_verdict: FieldVerdict | None = None
    final_value: Any = None
    final_support: SupportVerdict | None = None

    @model_validator(mode="after")
    def _review_integrity(self) -> TruthReview:
        if self.primary.role != "FIRST" or self.secondary.role != "SECOND":
            raise ValueError("primary must be FIRST and secondary SECOND")
        if self.primary.reviewer.strip().casefold() == self.secondary.reviewer.strip().casefold():
            raise ValueError("blind review requires two distinct reviewers")

        primary_value = _canonical_value(self.primary.expected_value)
        secondary_value = _canonical_value(self.secondary.expected_value)
        disagreements: list[str] = []
        if self.primary.field_verdict != self.secondary.field_verdict:
            disagreements.append("field_verdict")
        if primary_value != secondary_value:
            disagreements.append("expected_value")
        if self.primary.support_verdict != self.secondary.support_verdict:
            disagreements.append("support_verdict")
        if self.primary.source_declared != self.secondary.source_declared:
            disagreements.append("source_declared")

        if disagreements and self.adjudication is None:
            raise ValueError("reviewer disagreement requires adjudication: " + ",".join(disagreements))
        if self.adjudication is not None:
            if self.adjudication.role != "ADJUDICATOR":
                raise ValueError("adjudicator role required")
            if self.adjudication.reviewer.strip().casefold() in {
                self.primary.reviewer.strip().casefold(),
                self.secondary.reviewer.strip().casefold(),
            }:
                raise ValueError("adjudicator must be independent of both reviewers")
            if self.final_verdict is not None and (self.final_verdict != self.adjudication.field_verdict):
                raise ValueError("final_verdict must match adjudicator verdict")
            if "final_value" in self.model_fields_set and (
                _canonical_value(self.final_value) != _canonical_value(self.adjudication.expected_value)
            ):
                raise ValueError("final_value must match adjudicator value")
            if self.final_support is not None and (self.final_support != self.adjudication.support_verdict):
                raise ValueError("final_support must match adjudicator support")
        else:
            if self.final_verdict is not None and (
                self.final_verdict != self.primary.field_verdict
                or self.final_verdict != self.secondary.field_verdict
            ):
                raise ValueError("final_verdict without adjudication must match both votes")
            if "final_value" in self.model_fields_set and (
                _canonical_value(self.final_value) != primary_value
                or _canonical_value(self.final_value) != secondary_value
            ):
                raise ValueError("final_value without adjudication must match both votes")
            if self.final_support is not None and (
                self.final_support != self.primary.support_verdict
                or self.final_support != self.secondary.support_verdict
            ):
                raise ValueError("final_support without adjudication must match both votes")

        if self.basis == "HUMAN_VERIFIED_SOURCE_TRUTH":
            votes = [self.primary, self.secondary]
            if self.adjudication is not None:
                votes.append(self.adjudication)
            if any(vote.reviewer_kind == "AI_CANDIDATE" for vote in votes):
                raise ValueError("AI candidate votes cannot be promoted to HUMAN_VERIFIED_SOURCE_TRUTH")
            if self.final_verdict is None or self.final_verdict == "NOT_REVIEWED":
                raise ValueError("verified human truth requires a final verdict")
            chosen = self.adjudication or self.primary
            if "final_value" not in self.model_fields_set:
                object.__setattr__(self, "final_value", chosen.expected_value)
            if self.final_support is None:
                object.__setattr__(self, "final_support", chosen.support_verdict)

        object.__setattr__(self, "disagreements", tuple(disagreements))
        return self


# ---------------------------------------------------------------------------
# Evidence support review
# ---------------------------------------------------------------------------


class SupportReviewRow(FactModel):
    """A row of support_review_template.jsonl for atomic claim support.

    The claim value and its evidence pointer are shown (support review compares
    a claim against its source), but the machine gate verdict starts empty so
    the reviewer does not anchor on the machine decision.
    """

    claim_id: str = Field(min_length=1, max_length=64)
    sample_id: str = Field(min_length=1, max_length=80)
    cve_id: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,}$")
    checkpoint: Checkpoint
    field: str = Field(min_length=1, max_length=120)
    context: str = Field(default="", max_length=512)
    claim_value: Any = None
    source_id: str = Field(min_length=1, max_length=64)
    source_family: str = Field(min_length=1, max_length=32)
    raw_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    parser_version: str | None = Field(default=None, max_length=64)
    locator: str | None = Field(default=None, max_length=2048)
    # Audit-only columns (kept separate from the human review decision).
    machine_gate_state: str | None = Field(default=None, max_length=120)
    admitted: bool | None = None
    evidence_refs: tuple[EvidenceRef, ...] = ()
    # --- review columns (empty on export) ----------------------------------
    support_verdict: SupportVerdict = "UNREVIEWED"
    excerpt: str | None = None
    contradiction_with: str | None = Field(default=None, max_length=512)
    reviewer: str | None = Field(default=None, max_length=120)
    reviewed_at: str | None = Field(default=None, max_length=40)
    rationale: str | None = Field(default=None, max_length=4000)

    def assert_exported_blind(self) -> None:
        if self.support_verdict != "UNREVIEWED":
            raise ValueError("support review must start UNREVIEWED")
        if self.excerpt is not None or self.contradiction_with is not None:
            raise ValueError("support review notes must start empty")
        if self.reviewer is not None or self.reviewed_at is not None or self.rationale is not None:
            raise ValueError("support review must not be pre-filled")
        # The audit-only gate column must never be populated in a blind export;
        # machine gate conclusions live in a separate scoring artifact.
        if self.machine_gate_state is not None:
            raise ValueError("blind support template must not carry a machine gate verdict")


# ---------------------------------------------------------------------------
# Metrics, errors and challenges
# ---------------------------------------------------------------------------


class MetricRecord(FactModel):
    """Uniform metric accounting for every scoring line.

    Every metric carries its numerator, denominator, unknown and not-reviewed
    counts, its scope, basis and metric version.  A zero denominator yields
    ``value=None`` and ``NO_DENOMINATOR``; a denominator that still contains
    unknown or unreviewed items is ``PARTIAL`` so a 100% conclusion can never be
    published before the review is complete.
    """

    metric: str = Field(min_length=1, max_length=120)
    numerator: int = Field(ge=0)
    denominator: int = Field(ge=0)
    unknown: int = Field(default=0, ge=0)
    not_reviewed: int = Field(default=0, ge=0)
    value: float | None = Field(default=None, ge=0.0, le=1.0)
    status: MetricStatus
    scope: str = Field(min_length=1, max_length=300)
    basis: str = Field(min_length=1, max_length=120)
    metric_version: str = Field(default=SCHEMA_VERSION, min_length=1, max_length=40)
    stratification: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _accounting(self) -> MetricRecord:
        if self.numerator + self.unknown + self.not_reviewed > self.denominator:
            raise ValueError("numerator + unknown + not_reviewed exceeds denominator")
        if self.denominator == 0:
            if self.value is not None or self.status != "NO_DENOMINATOR":
                raise ValueError("zero denominator requires value=None and NO_DENOMINATOR")
            return self
        expected = round(self.numerator / self.denominator, 4)
        if self.value is None or abs(self.value - expected) > 1e-9:
            raise ValueError("value must equal numerator/denominator")
        pending = self.unknown + self.not_reviewed > 0
        if pending and self.status != "PARTIAL":
            raise ValueError("pending unknown/unreviewed items require PARTIAL status")
        if not pending and self.status != "COMPLETE":
            raise ValueError("fully reviewed denominator requires COMPLETE status")
        return self


def make_metric(
    *,
    metric: str,
    numerator: int,
    denominator: int,
    scope: str,
    basis: str,
    unknown: int = 0,
    not_reviewed: int = 0,
    stratification: dict[str, Any] | None = None,
    metric_version: str = SCHEMA_VERSION,
) -> MetricRecord:
    """Construct a MetricRecord with value/status derived from the counts."""
    if denominator < 0 or numerator < 0 or unknown < 0 or not_reviewed < 0:
        raise ValueError("counts must be non-negative")
    if numerator + unknown + not_reviewed > denominator:
        raise ValueError("numerator + unknown + not_reviewed exceeds denominator")
    if denominator == 0:
        value: float | None = None
        status: MetricStatus = "NO_DENOMINATOR"
    else:
        value = round(numerator / denominator, 4)
        status = "PARTIAL" if (unknown + not_reviewed) > 0 else "COMPLETE"
    return MetricRecord(
        metric=metric,
        numerator=numerator,
        denominator=denominator,
        unknown=unknown,
        not_reviewed=not_reviewed,
        value=value,
        status=status,
        scope=scope,
        basis=basis,
        metric_version=metric_version,
        stratification=stratification or {},
    )


class ErrorRecord(FactModel):
    """One attributed failure (a row of errors.jsonl)."""

    error_id: str = Field(min_length=1, max_length=64)
    sample_id: str = Field(min_length=1, max_length=80)
    claim_id: str | None = Field(default=None, max_length=64)
    checkpoint: Checkpoint
    attribution: ErrorAttribution
    field: str | None = Field(default=None, max_length=120)
    detail: str = Field(min_length=1, max_length=4000)
    upstream_chain: tuple[str, ...] = ()


class ChallengeCase(FactModel):
    """One paired evidence intervention (F/M/I/R), isolated copy only."""

    challenge_id: str = Field(min_length=1, max_length=80)
    sample_id: str = Field(min_length=1, max_length=80)
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    group_index: int = Field(ge=1, le=20)
    condition: ChallengeCondition
    removed_raw_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    expected_gate_verdict: Literal["REJECT", "ADMIT", "REVIEW"]
    expected_admitted: bool
    isolated_copy: bool = True
    integrity_challenge: bool = False
    notes: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def _conditions(self) -> ChallengeCase:
        if not self.isolated_copy:
            raise ValueError("evidence challenges run on isolated copies only")
        if self.condition == "REMOVED_DECISIVE" and self.removed_raw_sha256 is None:
            raise ValueError("M condition must identify the removed decisive evidence")
        if self.integrity_challenge and self.condition not in {"FULL", "REMOVED_DECISIVE"}:
            raise ValueError("integrity tampering is reported separately from semantic I/R")
        return self
