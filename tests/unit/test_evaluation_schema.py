"""Shared synthetic tests for the offline evaluation schema and freeze (A-EVAL-00).

These tests use only independently hand-built synthetic Job payloads; they do
not touch a database, the network or a model.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from pipeline.evaluation.freeze import freeze_evaluation
from pipeline.evaluation.schema import (
    SCHEMA_VERSION,
    ChallengeCase,
    FreezeManifest,
    MetricRecord,
    PredictionClaim,
    ReviewerVote,
    SupportReviewRow,
    TruthReview,
    TruthSlot,
    canonical_digest,
    make_metric,
    stable_claim_id,
    stable_slot_id,
)

# ---------------------------------------------------------------------------
# Stable identity
# ---------------------------------------------------------------------------


def test_claim_id_stable_and_distinct() -> None:
    common = dict(
        sample_id="CVE-0001",
        checkpoint="RAW_EXTRACTION",
        cve_id="CVE-2026-0001",
        source_id="cve_project",
        field="cvss_score",
        context="metric:3.1:NVD:0",
        source_version="2026-04-01T00:00:00+00:00",
    )
    assert stable_claim_id(**common) == stable_claim_id(**common)
    different_context = stable_claim_id(**{**common, "context": "metric:4.0:CNA:1"})
    different_version = stable_claim_id(**{**common, "source_version": "2026-05-01T00:00:00+00:00"})
    different_field = stable_claim_id(**{**common, "field": "cwe_ids", "context": ""})
    base = stable_claim_id(**common)
    assert len({base, different_context, different_version, different_field}) == 4


def test_claim_id_distinct_across_source_versions() -> None:
    # The same (cve, field) can legitimately have multiple declarations; the
    # identity must not collapse them.
    v1 = stable_claim_id(
        sample_id="CVE-0001",
        checkpoint="RAW_EXTRACTION",
        cve_id="CVE-2026-0001",
        source_id="cve_project",
        field="title",
        context="",
        source_version="2026.10.15",
    )
    v2 = stable_claim_id(
        sample_id="CVE-0001",
        checkpoint="RAW_EXTRACTION",
        cve_id="CVE-2026-0001",
        source_id="cve_project",
        field="title",
        context="",
        source_version="2026.10.16",
    )
    assert v1 != v2
    # The same field at RAW_EXTRACTION and DELIVERY must remain distinct.
    delivered = stable_claim_id(
        sample_id="CVE-0001",
        checkpoint="DELIVERY",
        cve_id="CVE-2026-0001",
        source_id="cve_project",
        field="title",
        context="",
        source_version="2026.10.15",
    )
    assert delivered != v1


def test_slot_id_independent_of_prediction() -> None:
    slot_a = stable_slot_id(
        sample_id="CVE-0001",
        cve_id="CVE-2026-0001",
        field="cvss_score",
        context="metric:3.1:NVD:0",
        expected_source_family="NVD",
    )
    slot_b = stable_slot_id(
        sample_id="CVE-0001",
        cve_id="CVE-2026-0001",
        field="cvss_score",
        context="metric:3.1:NVD:0",
        expected_source_family="NVD",
    )
    assert slot_a == slot_b


# ---------------------------------------------------------------------------
# Metric accounting
# ---------------------------------------------------------------------------


def test_metric_zero_denominator_is_null() -> None:
    record = make_metric(
        metric="precision",
        numerator=0,
        denominator=0,
        scope="synthetic",
        basis="HUMAN_VERIFIED_SOURCE_TRUTH",
    )
    assert record.value is None
    assert record.status == "NO_DENOMINATOR"


def test_metric_partial_when_review_pending() -> None:
    record = make_metric(
        metric="precision",
        numerator=8,
        denominator=10,
        unknown=1,
        not_reviewed=1,
        scope="synthetic",
        basis="HUMAN_VERIFIED_SOURCE_TRUTH",
    )
    assert record.value == 0.8
    assert record.status == "PARTIAL"
    complete = make_metric(
        metric="precision",
        numerator=9,
        denominator=10,
        scope="synthetic",
        basis="HUMAN_VERIFIED_SOURCE_TRUTH",
    )
    assert complete.status == "COMPLETE"


def test_metric_rejects_impossible_accounting() -> None:
    # The factory guard and the pydantic model validator both reject this;
    # pydantic ValidationError is a ValueError subclass.
    with pytest.raises(ValueError):
        make_metric(
            metric="precision",
            numerator=8,
            denominator=10,
            unknown=2,
            not_reviewed=1,
            scope="synthetic",
            basis="X",
        )
    with pytest.raises(ValidationError):
        MetricRecord(
            metric="x",
            numerator=1,
            denominator=0,
            value=1.0,
            status="NO_DENOMINATOR",
            scope="s",
            basis="b",
        )
    with pytest.raises(ValidationError):
        MetricRecord(
            metric="x",
            numerator=5,
            denominator=10,
            value=0.5,
            status="COMPLETE",
            scope="s",
            basis="b",
            not_reviewed=2,
        )


# ---------------------------------------------------------------------------
# Two-reviewer blind integrity (A-EVAL-01 issues 1 & 7)
# ---------------------------------------------------------------------------


def _vote(
    role: str,
    *,
    kind: str = "HUMAN",
    verdict: str = "CORRECT",
    value: Any = 1.0,
    support: str = "UNREVIEWED",
    declared: bool | None = None,
    reviewer: str = "Alice",
) -> ReviewerVote:
    return ReviewerVote(
        role=role,  # type: ignore[arg-type]
        reviewer_kind=kind,  # type: ignore[arg-type]
        reviewer=reviewer,
        reviewed_at="2026-10-27T10:00:00+08:00",
        source_declared=declared,
        expected_value=value,
        field_verdict=verdict,  # type: ignore[arg-type]
        support_verdict=support,  # type: ignore[arg-type]
    )


def test_consensus_review_accepts_matching_votes() -> None:
    review = TruthReview(
        slot_id="slot-1",
        basis="HUMAN_VERIFIED_SOURCE_TRUTH",
        primary=_vote("FIRST", reviewer="Alice"),
        secondary=_vote("SECOND", reviewer="Bob"),
        final_verdict="CORRECT",
        final_value=1.0,
    )
    assert review.disagreements == ()


def test_consensus_review_treats_1_and_1_0_as_equal() -> None:
    review = TruthReview(
        slot_id="slot-1",
        basis="UNREVIEWED_RULE_EXPECTATIONS",
        primary=_vote("FIRST", value=1, reviewer="Alice"),
        secondary=_vote("SECOND", value=1.0, reviewer="Bob"),
        final_verdict="CORRECT",
        final_value=1,
    )
    assert review.disagreements == ()


def test_expected_value_disagreement_requires_adjudication() -> None:
    # Both say CORRECT but disagree on the value (the A-EVAL-01 issue 7 case).
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="slot-1",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", value=1.0, reviewer="Alice"),
            secondary=_vote("SECOND", value=2.0, reviewer="Bob"),
            final_verdict="CORRECT",
        )


def test_final_value_matching_neither_vote_requires_adjudication() -> None:
    # Votes agree (1.0 == 1.0) but final is 99.0 with no adjudicator.
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="slot-1",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", value=1.0, reviewer="Alice"),
            secondary=_vote("SECOND", value=1.0, reviewer="Bob"),
            final_verdict="CORRECT",
            final_value=99.0,
        )


def test_support_verdict_disagreement_requires_adjudication() -> None:
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="slot-1",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", support="SUPPORTED", reviewer="Alice"),
            secondary=_vote("SECOND", support="INSUFFICIENT", reviewer="Bob"),
            final_verdict="CORRECT",
        )


def test_source_declared_disagreement_requires_adjudication() -> None:
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="slot-1",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", declared=True, reviewer="Alice"),
            secondary=_vote("SECOND", declared=False, reviewer="Bob"),
            final_verdict="CORRECT",
        )


def test_adjudication_resolves_disagreement() -> None:
    review = TruthReview(
        slot_id="slot-1",
        basis="HUMAN_VERIFIED_SOURCE_TRUTH",
        primary=_vote("FIRST", value=1.0, reviewer="Alice"),
        secondary=_vote("SECOND", value=2.0, reviewer="Bob"),
        adjudication=_vote("ADJUDICATOR", value=2.0, reviewer="Carol"),
        final_verdict="CORRECT",
        final_value=2.0,
    )
    assert "expected_value" in review.disagreements


def test_adjudicator_role_required() -> None:
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="slot-1",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", value=1.0, reviewer="Alice"),
            secondary=_vote("SECOND", value=2.0, reviewer="Bob"),
            adjudication=_vote("FIRST", value=2.0, reviewer="Carol"),
        )


def test_final_must_match_adjudicator() -> None:
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="slot-1",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", value=1.0, reviewer="Alice"),
            secondary=_vote("SECOND", value=2.0, reviewer="Bob"),
            adjudication=_vote("ADJUDICATOR", value=2.0, reviewer="Carol"),
            final_verdict="CORRECT",
            final_value=1.0,  # disagrees with adjudicator
        )


def test_ai_candidate_cannot_be_human_verified_truth() -> None:
    # FIRST reviewer is an AI draft: the row may exist as engineering record but
    # can never be promoted to HUMAN_VERIFIED_SOURCE_TRUTH (issue 1).
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="slot-1",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", kind="AI_CANDIDATE", reviewer="ChatGPT"),
            secondary=_vote("SECOND", reviewer="Bob"),
            final_verdict="CORRECT",
        )


def test_scalar_vs_one_element_list_is_a_disagreement() -> None:
    # Representation noise that is NOT in the conservative canonicalizer must be
    # surfaced, not silently folded together (issue 3 caution).
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="slot-1",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", value="CWE-120", reviewer="Alice"),
            secondary=_vote("SECOND", value=["CWE-120"], reviewer="Bob"),
            final_verdict="CORRECT",
        )


# ---------------------------------------------------------------------------
# Blind templates must not leak predictions
# ---------------------------------------------------------------------------


def _blind_slot() -> TruthSlot:
    return TruthSlot(
        slot_id=stable_slot_id(
            sample_id="CVE-0001",
            cve_id="CVE-2026-0001",
            field="title",
            context="",
            expected_source_family="CNA",
        ),
        sample_id="CVE-0001",
        cve_id="CVE-2026-0001",
        field="title",
        expected_source_family="CNA",
    )


def test_truth_slot_blind_by_default() -> None:
    slot = _blind_slot()
    slot.assert_exported_blind()  # no raise
    assert slot.field_verdict == "NOT_REVIEWED"
    assert slot.support_verdict == "UNREVIEWED"


@pytest.mark.parametrize(
    "change",
    [
        {"basis": "UNREVIEWED_RULE_EXPECTATIONS"},
        {"field_verdict": "CORRECT"},
        {"support_verdict": "SUPPORTED"},
        {"expected_value": "x"},
        {"source_declared": True},
        {"excerpt": "leak"},
        {"reviewer": "alice"},
    ],
)
def test_truth_slot_rejects_blind_leak(change: dict[str, Any]) -> None:
    slot = _blind_slot().model_copy(update=change)
    with pytest.raises(ValueError):
        slot.assert_exported_blind()


def test_support_row_blind_by_default() -> None:
    row = SupportReviewRow(
        claim_id=stable_claim_id(
            sample_id="CVE-0001",
            checkpoint="DELIVERY",
            cve_id="CVE-2026-0001",
            source_id="cve_project",
            field="title",
            context="",
            source_version=None,
        ),
        sample_id="CVE-0001",
        cve_id="CVE-2026-0001",
        checkpoint="DELIVERY",
        field="title",
        claim_value="x",
        source_id="cve_project",
        source_family="CNA",
        raw_sha256="a" * 64,
        parser_version="cve5-v5",
        locator="https://example.com/CVE-2026-0001",
    )
    row.assert_exported_blind()
    with pytest.raises(ValueError):
        row.model_copy(update={"support_verdict": "SUPPORTED"}).assert_exported_blind()


def test_prediction_claim_requires_matching_identity() -> None:
    kwargs = dict(
        claim_id="deadbeef",
        sample_id="CVE-0001",
        cve_id="CVE-2026-0001",
        checkpoint="RAW_EXTRACTION",
        source_id="cve_project",
        source_family="CNA",
        raw_sha256="a" * 64,
        parser_version="cve5-v5",
        field="title",
        locator="https://example.com/CVE-2026-0001",
        predicted_value="x",
    )
    with pytest.raises(ValidationError):
        PredictionClaim(**kwargs)


# ---------------------------------------------------------------------------
# Manifest digest and challenge rules
# ---------------------------------------------------------------------------


def test_manifest_detects_tampering() -> None:
    manifest = FreezeManifest(
        run_id="r",
        frozen_at="2026-10-27T00:00:00+00:00",
        cutoff="2026-10-27T00:00:00+00:00",
        sampling_seed=1,
        git_sha="4b948e5",
    ).with_digest()
    assert manifest.manifest_sha256 is not None
    tampered = manifest.model_copy(update={"git_sha": "0000000"})
    with pytest.raises(ValidationError):
        tampered.model_validate(tampered.model_dump(mode="json"))


def test_challenge_requires_isolated_copy_and_removed_evidence() -> None:
    with pytest.raises(ValidationError):
        ChallengeCase(
            challenge_id="g1-M",
            sample_id="CVE-0001",
            cve_id="CVE-2026-0001",
            group_index=1,
            condition="REMOVED_DECISIVE",
            removed_raw_sha256=None,
            expected_gate_verdict="REJECT",
            expected_admitted=False,
            isolated_copy=True,
        )
    case = ChallengeCase(
        challenge_id="g1-M",
        sample_id="CVE-0001",
        cve_id="CVE-2026-0001",
        group_index=1,
        condition="REMOVED_DECISIVE",
        removed_raw_sha256="a" * 64,
        expected_gate_verdict="REJECT",
        expected_admitted=False,
    )
    assert case.isolated_copy is True


# ---------------------------------------------------------------------------
# End-to-end freeze on synthetic Jobs
# ---------------------------------------------------------------------------


def _evidence(source_id: str = "cve_project", digest: str = "a" * 64) -> dict[str, Any]:
    return {
        "source_id": source_id,
        "raw_sha256": digest,
        "captured_at": "2026-10-01T00:00:00+00:00",
        "parser_version": "cve5-v5",
        "locator": f"https://example.com/{source_id}/{digest[:8]}",
    }


def _cve(
    cve_id: str,
    *,
    metrics: int = 1,
    cpe: int = 0,
    version_facts: int = 0,
    fixed: int = 0,
    digest: str = "a" * 64,
) -> dict[str, Any]:
    metric_list = [
        {
            "score": 5.0 + index,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "version": "3.1",
            "source": f"src{index}",
        }
        for index in range(metrics)
    ]
    fact = {
        "cve_id": cve_id,
        "authority": "CNA",
        "title": f"title {cve_id}",
        "description": "desc",
        "published_at": "2026-01-01T00:00:00+00:00",
        "modified_at": "2026-02-01T00:00:00+00:00",
        "metrics": metric_list,
        "cwe_ids": ["CWE-79"],
        "cpe_matches": [f"cpe:2.3:a:vendor:product:{index}:*:*:*:*:*:*:*:*" for index in range(cpe)],
        "cna_cpe_uri_declarations": [],
        "vendors": ["vendor"],
        "products": ["product"],
        "affected_versions": ["1.0"],
        "fixed_versions": [f"1.{index}.0" for index in range(fixed)],
        "version_facts": [
            {"version": f"1.{index}.0", "status": "unaffected"} for index in range(version_facts)
        ],
        "kev_listed": False,
        "patch_references": [],
    }
    assertion = {"fact": fact, "evidence": _evidence(digest=digest)}
    projection = {
        "cve_id": cve_id,
        "title": fact["title"],
        "description": "desc",
        "cvss_score": metric_list[0]["score"] if metric_list else None,
        "cvss_vector": metric_list[0]["vector"] if metric_list else None,
        "cvss_version": "3.1" if metric_list else None,
        "severity": "high" if metric_list else None,
        "cwe_ids": ["CWE-79"],
        "vendors": ["vendor"],
        "products": ["product"],
        "affected_versions": ["1.0"],
        "fixed_versions": fact["fixed_versions"],
        "kev_listed": False,
        "enrichment_steps": [],
    }
    return {
        "cve_id": cve_id,
        "assertions": [assertion],
        "selected_cna": fact,
        "selected_nvd": None,
        "kev": None,
        "epss": None,
        "epss_evidence": None,
        "c_projection": projection,
        "decisions": ["synthetic"],
    }


def _document(external_id: str, doc_type: str) -> dict[str, Any]:
    return {
        "external_id": external_id,
        "doc_type": doc_type,
        "title": f"doc {external_id}",
        "body_text": "body",
        "body_kind": "abstract",
        "url": f"https://example.com/{external_id}",
        "evidence": _evidence(source_id="papers", digest=("b" * 64)),
        "cve_ids": [],
        "vendors": [],
        "products": [],
    }


def _job(path: Path, cves: list[dict[str, Any]], docs: list[dict[str, Any]]) -> Path:
    payload = {
        "batch": {
            "source": {
                "id": "cve_project",
                "name": "n",
                "kind": "api",
                "category": "cve",
                "base_url": "https://example.com",
            },
            "documents": docs,
            "cves": cves,
        }
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _small_quotas() -> dict[str, int]:
    return {
        "ORDINARY_COMPLETE": 2,
        "MULTI_CVSS_CONFLICT": 1,
        "COMPLEX_CPE_VERSION": 1,
        "MISSING_SOURCE_UNDECLARED": 1,
        "LEGACY_DUPLICATE_LATE": 1,
    }


def test_freeze_end_to_end_synthetic(tmp_path: Path) -> None:
    review_root = tmp_path / "review"
    deliveries = review_root / "deliveries"
    cves = [
        _cve("CVE-2026-0001"),  # ordinary
        _cve("CVE-2026-0006", digest="11" * 32),  # ordinary
        _cve("CVE-2026-0002", metrics=2, digest="c" * 64),  # multi cvss
        _cve("CVE-2026-0003", cpe=3, version_facts=2, digest="d" * 64),  # complex cpe
        _cve("CVE-2026-0004", metrics=0, digest="e" * 64),  # missing cvss
        _cve("CVE-2026-0005", digest="f" * 64),  # legacy via override
    ]
    docs = [_document("paper1", "paper"), _document("std1", "standard")]
    job_path = _job(deliveries / "synthetic.job.json", cves, docs)

    output_dir = tmp_path / "evals" / "r1"
    common = dict(
        frozen_at="2026-10-27T00:00:00+00:00",
        cutoff="2026-10-27T00:00:00+00:00",
        seed=20261027,
        git_sha="4b948e5",
    )
    manifest = freeze_evaluation(
        job_paths=[job_path],
        review_root=review_root,
        output_dir=output_dir,
        run_id="aeval-synthetic-01",
        cve_quotas=_small_quotas(),
        doc_quotas={"PAPER": 1, "STANDARD": 1, "REGULATION": 0, "VENDOR_ADVISORY": 0},
        legacy_cve_ids=frozenset({"CVE-2026-0005"}),
        notes="synthetic",
        **common,
    )
    assert manifest.schema_version == SCHEMA_VERSION
    strata_counts: dict[str | None, int] = {}
    for sample in manifest.samples:
        strata_counts[sample.stratum] = strata_counts.get(sample.stratum, 0) + 1
    assert strata_counts["ORDINARY_COMPLETE"] == 2
    assert strata_counts["MULTI_CVSS_CONFLICT"] == 1
    assert strata_counts["COMPLEX_CPE_VERSION"] == 1
    assert strata_counts["MISSING_SOURCE_UNDECLARED"] == 1
    assert strata_counts["LEGACY_DUPLICATE_LATE"] == 1
    # 2 non-CVE documents (paper + standard)
    assert sum(1 for s in manifest.samples if s.cve_id is None) == 2

    # Blind templates carry empty review columns.
    truth_lines = [
        json.loads(line)
        for line in (output_dir / "truth_template.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert truth_lines, "truth template must not be empty"
    for line in truth_lines:
        assert line["field_verdict"] == "NOT_REVIEWED"
        assert line["support_verdict"] == "UNREVIEWED"
        assert line["basis"] is None
        assert line["expected_value"] is None
        assert "predicted_value" not in line
        assert "gate_state" not in line
    support_lines = [
        json.loads(line)
        for line in (output_dir / "support_review_template.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert support_lines
    for line in support_lines:
        assert line["support_verdict"] == "UNREVIEWED"
        assert line["reviewer"] is None
        assert line["machine_gate_state"] is None
    predictions = [
        json.loads(line)
        for line in (output_dir / "predictions.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    checkpoints = {line["checkpoint"] for line in predictions}
    assert checkpoints == {"RAW_EXTRACTION", "DELIVERY"}
    # The multi-CVSS sample has scenario contexts in its predictions.
    multi = [line for line in predictions if line["context"].startswith("metric:")]
    assert multi


def test_freeze_refuses_to_overwrite(tmp_path: Path) -> None:
    review_root = tmp_path / "review"
    deliveries = review_root / "deliveries"
    job_path = _job(
        deliveries / "synthetic.job.json",
        [_cve("CVE-2026-0001")],
        [],
    )
    output_dir = tmp_path / "evals" / "r1"
    kwargs = dict(
        job_paths=[job_path],
        review_root=review_root,
        output_dir=output_dir,
        run_id="aeval-overwrite-01",
        cve_quotas={
            "ORDINARY_COMPLETE": 1,
            "MULTI_CVSS_CONFLICT": 0,
            "COMPLEX_CPE_VERSION": 0,
            "MISSING_SOURCE_UNDECLARED": 0,
            "LEGACY_DUPLICATE_LATE": 0,
        },
        doc_quotas={"PAPER": 0, "STANDARD": 0, "REGULATION": 0, "VENDOR_ADVISORY": 0},
        frozen_at="2026-10-27T00:00:00+00:00",
        cutoff="2026-10-27T00:00:00+00:00",
    )
    freeze_evaluation(**kwargs)
    # A second freeze into the same directory must fail without explicit flag.
    with pytest.raises(FileExistsError):
        freeze_evaluation(**kwargs)
    # A flag alone cannot prove an archive was made; use a new run path.
    with pytest.raises(FileExistsError):
        freeze_evaluation(**kwargs, overwrite=True)


def test_freeze_deterministic_and_shortfall(tmp_path: Path) -> None:
    review_root = tmp_path / "review"
    deliveries = review_root / "deliveries"
    # Only ordinary candidates exist -> every hard stratum is a shortfall.
    job_path = _job(deliveries / "synthetic.job.json", [_cve("CVE-2026-0001")], [])
    output_a = tmp_path / "a"
    output_b = tmp_path / "b"
    kwargs = dict(
        job_paths=[job_path],
        review_root=review_root,
        run_id="aeval-synthetic-02",
        cve_quotas=_small_quotas(),
        doc_quotas={"PAPER": 0, "STANDARD": 0, "REGULATION": 0, "VENDOR_ADVISORY": 0},
        frozen_at="2026-10-27T00:00:00+00:00",
        cutoff="2026-10-27T00:00:00+00:00",
        seed=20261027,
        git_sha="4b948e5",
    )
    ma = freeze_evaluation(output_dir=output_a, **kwargs)
    mb = freeze_evaluation(output_dir=output_b, **kwargs)
    # Same inputs -> identical manifest content (excluding run-independent ids).
    assert ma.manifest_sha256 == mb.manifest_sha256
    buckets = {s.bucket: s for s in ma.shortfalls}
    assert "MULTI_CVSS_CONFLICT" in buckets
    assert buckets["MULTI_CVSS_CONFLICT"].selected == 0
    assert "COMPLEX_CPE_VERSION" in buckets
    # Hard samples must not be replaced by ordinary successes.
    assert sum(1 for s in ma.samples if s.stratum == "ORDINARY_COMPLETE") == 1


def test_freeze_manifest_digest_covers_samples(tmp_path: Path) -> None:
    review_root = tmp_path / "review"
    deliveries = review_root / "deliveries"
    job_path = _job(deliveries / "s.job.json", [_cve("CVE-2026-0001")], [])
    output_dir = tmp_path / "evals"
    manifest = freeze_evaluation(
        job_paths=[job_path],
        review_root=review_root,
        output_dir=output_dir,
        run_id="aeval-synthetic-03",
        cve_quotas={
            "ORDINARY_COMPLETE": 1,
            "MULTI_CVSS_CONFLICT": 0,
            "COMPLEX_CPE_VERSION": 0,
            "MISSING_SOURCE_UNDECLARED": 0,
            "LEGACY_DUPLICATE_LATE": 0,
        },
        doc_quotas={"PAPER": 0, "STANDARD": 0, "REGULATION": 0, "VENDOR_ADVISORY": 0},
        frozen_at="2026-10-27T00:00:00+00:00",
        cutoff="2026-10-27T00:00:00+00:00",
        seed=20261027,
        git_sha="4b948e5",
    )
    # Re-validate the written manifest; tampering would fail the digest check.
    written = json.loads((output_dir / "manifest.json").read_text(encoding="utf-8"))
    reloaded = FreezeManifest.model_validate(written)
    assert manifest.manifest_sha256 == canonical_digest(reloaded.digest_payload())
