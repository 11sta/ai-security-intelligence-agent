"""Literal score-context evidence; no invented applicability or scalar selection."""

import hashlib
from datetime import timedelta

import pytest

from pipeline.enrich.cvss_review import CveFieldReview, review_cve
from tests.unit.test_cvss_field_review import (
    encoded,
    evidence,
    multiple_valid_metrics,
    payload,
    plan,
)


def reviewed(value, format="cna"):
    raw = encoded(value)
    return review_cve(raw, format=format, evidence=evidence(raw))


def test_distinct_scenarios_keep_all_values_and_no_global_score():
    result = reviewed(multiple_valid_metrics("cna"))
    original = result.model_dump_json()
    report = result.score_context_review
    assert report["classification"] == "DISTINCT_DECLARED_CONTEXTS"
    assert report["latest_context_count"] == report["latest_candidate_count"] == 2
    assert report["single_value"] is None
    assert report["machine_quality_state"] == "STRUCTURED_FIELDS_VALIDATED"
    assert report["scalar_projection_state"] == report["handoff_state"] == "REVIEW"
    assert report["delivery_allowed"] is report["asset_applicability_verified"] is False
    for row, metric in zip(report["declarations"], result.metrics, strict=True):
        assert row["original_declaration"] == metric.declaration
        assert row["pointer"] == metric.pointer
        assert row["provider"] == "CNA"
        assert row["evidence"] == result.evidence.model_dump(mode="json")
        assert row["score"] == metric.declaration[metric.metric_key]["baseScore"]
        assert row["scenarios"] == metric.declaration["scenarios"]
    # Consumers cannot mutate immutable receipt contents through a derived view.
    report["declarations"][0]["scenarios"][0]["value"] = "changed"
    report["declarations"][1]["original_declaration"].clear()
    assert result.model_dump_json() == original
    assert "score_context_review" not in result.model_dump(mode="json")
    assert CveFieldReview.model_validate_json(original).score_context_review == result.score_context_review


def test_same_provider_same_scenario_conflict_is_not_relabelled_as_different_context():
    value = multiple_valid_metrics("cna")
    value["containers"]["cna"]["metrics"][1]["scenarios"] = value["containers"]["cna"]["metrics"][0][
        "scenarios"
    ]
    report = reviewed(value).score_context_review
    assert report["classification"] == "CONFLICT_WITHIN_DECLARED_CONTEXT"
    assert report["single_value"] is None and report["latest_context_count"] == 1


@pytest.mark.parametrize("scenario", [None, [], [{"value": "text"}], [{"lang": "en", "value": " "}]])
def test_missing_or_malformed_scenario_is_unknown_without_general_inference(scenario):
    value = multiple_valid_metrics("cna")
    entry = value["containers"]["cna"]["metrics"][0]
    if scenario is None:
        entry.pop("scenarios")
    else:
        entry["scenarios"] = scenario
    report = reviewed(value).score_context_review
    assert report["classification"] == "INSUFFICIENT_CONTEXT"
    assert report["declarations"][0]["scenarios"] == scenario
    assert report["declarations"][0]["scenario_state"] == "UNKNOWN_OR_MALFORMED"
    assert report["handoff_state"] == "REVIEW"


def test_nvd_providers_types_and_missing_scenarios_are_preserved():
    value = multiple_valid_metrics("nvd")
    entries = value["cve"]["metrics"]["cvssMetricV31"]
    entries[0]["type"] = "Primary"
    entries[1]["type"] = "Secondary"
    report = reviewed(value, "nvd").score_context_review
    assert report["classification"] == "INSUFFICIENT_CONTEXT"
    assert [r["provider"] for r in report["declarations"]] == ["first.invalid", "second.invalid"]
    assert [r["provider_type"] for r in report["declarations"]] == ["Primary", "Secondary"]
    assert report["single_value"] is None  # Primary does not silently decide authority.


def test_duplicate_values_keep_distinct_pointers_and_all_scenario_evidence():
    result = reviewed(multiple_valid_metrics("cna", duplicate=True))
    report = result.score_context_review
    assert report["classification"] == "SINGLE_VALUE"
    assert report["declaration_count"] == 2
    assert len({r["declaration_id"] for r in report["declarations"]}) == 2
    assert report["single_value"]["score"] == 9.8
    assert report["handoff_state"] == "STRUCTURED_FIELDS_VALIDATED"
    assert report["delivery_allowed"] is False


def test_invalid_scores_are_retained_but_cannot_be_candidates():
    report = reviewed(payload("cna")).score_context_review
    assert report["classification"] == "NO_VALID_SCORE"
    assert report["declaration_count"] == 1 and report["latest_candidate_count"] == 0
    assert report["declarations"][0]["metric_state"] == "REVIEW"
    assert report["single_value"] is None and report["machine_quality_state"] == "REVIEW"


def test_identity_binds_raw_pointer_source_and_parser_not_review_clock():
    result = reviewed(multiple_valid_metrics("cna"))
    shifted = result.model_copy(
        update={
            "evidence": result.evidence.model_copy(
                update={"captured_at": result.evidence.captured_at + timedelta(seconds=1)}
            )
        }
    )
    ids = [r["declaration_id"] for r in result.score_context_review["declarations"]]
    assert ids == [r["declaration_id"] for r in shifted.score_context_review["declarations"]]
    changed = result.model_copy(
        update={
            "evidence": result.evidence.model_copy(
                update={"raw_sha256": hashlib.sha256(b"different").hexdigest()}
            )
        }
    )
    assert ids != [r["declaration_id"] for r in changed.score_context_review["declarations"]]


def test_existing_offline_worker_exposes_derived_context_without_changing_receipts(tmp_path):
    from pipeline.enrich.batch import StructuredReference, enrich_plan
    from pipeline.storage import EvidenceStore

    store = EvidenceStore(tmp_path)
    raw = encoded(multiple_valid_metrics("cna"))
    relative, _ = store.put_raw(raw)
    request = plan(store).model_copy(
        update={
            "structured": (StructuredReference(raw_relative=relative, evidence=evidence(raw), format="cna"),)
        }
    )
    result = enrich_plan(store, request)
    report = result["field_reviews"][0]["score_context_review"]
    assert report["classification"] == "DISTINCT_DECLARED_CONTEXTS"
    assert report["declaration_count"] == 2
    assert result["delivery_allowed"] is False and result["quality_state"] == "REVIEW"
