"""Regression for actual review findings, using independent synthetic oracles."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from pipeline.evaluation.comparison import normalize_value, select_claim
from pipeline.evaluation.freeze import _delivery_claims, _eligible_strata, freeze_evaluation
from pipeline.evaluation.review_cli import import_file
from pipeline.evaluation.reviews import import_review_rows
from pipeline.evaluation.schema import (
    PredictionClaim,
    SupportReviewRow,
    TruthReview,
    TruthSlot,
    stable_claim_id,
    stable_slot_id,
)
from tests.unit.test_evaluation_schema import _cve, _document, _job, _vote


def _slot():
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
    ).model_dump(mode="json")


def _import(templates, rows, **changes):
    return import_review_rows(
        templates, rows, kind="truth", reviewer_kind="AI_CANDIDATE", reviewer="operator-bound-ai", **changes
    )


def test_import_strips_self_claimed_human_truth_and_preserves_false():
    template = _slot()
    result = _import(
        [template],
        [
            {
                **template,
                "basis": "HUMAN_VERIFIED_SOURCE_TRUTH",
                "source_declared": False,
                "expected_value": False,
                "reviewer": "a self-declared human",
            }
        ],
    )
    row = result.rows[0]
    assert row["basis"] is None and row["reviewer_kind"] == "AI_CANDIDATE"
    assert row["expected_value"] is False and row["source_declared"] is False
    assert row["reviewer"] == "operator-bound-ai" and not result.business_truth_approved


def test_support_import_does_not_reuse_hardcoded_legacy_admission():
    template = SupportReviewRow(
        claim_id="old-claim",
        sample_id="CVE-0001",
        checkpoint="DELIVERY",
        field="title",
        source_id="cna",
        source_family="CNA",
        admitted=True,
    ).model_dump(mode="json")
    result = import_review_rows(
        [template], [template], kind="support", reviewer_kind="AI_CANDIDATE", reviewer="ai"
    )
    assert result.rows[0]["admitted"] is None


def test_legacy_excel_claim_lists_are_transport_only_not_score_normalization():
    template = SupportReviewRow(
        claim_id="old-claim",
        sample_id="CVE-0001",
        checkpoint="DELIVERY",
        field="cwe_ids",
        source_id="cna",
        source_family="CNA",
        claim_value=["CWE-120", "CWE-400"],
    ).model_dump(mode="json")
    returned = {**template, "claim_value": str(template["claim_value"])}
    result = import_review_rows(
        [template],
        [returned],
        kind="support",
        reviewer_kind="AI_CANDIDATE",
        reviewer="ai",
        legacy_excel_lists=True,
    )
    assert result.rows[0]["claim_value"] == template["claim_value"]
    with pytest.raises(ValueError, match="immutable"):
        import_review_rows(
            [template],
            [{**returned, "claim_value": "['CWE-120']"}],
            kind="support",
            reviewer_kind="AI_CANDIDATE",
            reviewer="ai",
            legacy_excel_lists=True,
        )


def test_git_identity_includes_untracked_package_files(tmp_path, monkeypatch):
    import hashlib
    from types import SimpleNamespace

    from pipeline.evaluation import freeze as module
    from pipeline.evaluation.schema import canonical_digest

    path = tmp_path / "pipeline" / "evaluation" / "new.py"
    path.parent.mkdir(parents=True)
    path.write_text("code", encoding="utf-8")

    def run(command, **kwargs):
        if command[1] == "rev-parse":
            return SimpleNamespace(stdout="4b948e5\n")
        return SimpleNamespace(stdout="pipeline/evaluation/new.py\0" if command[1] == "ls-files" else "")

    monkeypatch.setattr(module.subprocess, "run", run)
    _, digest = module.collect_git_freeze_info(tmp_path)
    assert digest == canonical_digest({"pipeline/evaluation/new.py": hashlib.sha256(b"code").hexdigest()})


@pytest.mark.parametrize(
    "problem", ["duplicate", "missing", "extra", "modified_evidence", "duplicate_template"]
)
def test_import_rejects_broken_identities_and_changed_evidence(problem):
    template = _slot()
    templates, rows = [template], [template]
    if problem == "duplicate":
        rows = [template, template]
    elif problem == "missing":
        rows = []
    elif problem == "extra":
        rows = [{**template, "slot_id": "unknown"}]
    elif problem == "modified_evidence":
        rows = [{**template, "cve_id": "CVE-2026-9999"}]
    else:
        templates = [template, template]
    with pytest.raises(ValueError):
        _import(templates, rows)


def test_explicit_partial_import_keeps_missing_slots():
    template = _slot()
    imported = _import([template], [], allow_partial=True)
    assert imported.missing_ids == (template["slot_id"],)
    assert imported.rows[0]["import_state"] == "MISSING"
    assert imported.rows[0]["field_verdict"] == "NOT_REVIEWED"


def test_legacy_excel_hash_list_requires_exact_explicit_compatibility():
    template = {**_slot(), "raw_sha256_hint": ["a" * 64]}
    returned = {**template, "raw_sha256_hint": str(template["raw_sha256_hint"])}
    with pytest.raises(ValueError, match="immutable"):
        _import([template], [returned])
    imported = _import([template], [returned], legacy_excel_lists=True)
    assert imported.rows[0]["raw_sha256_hint"] == template["raw_sha256_hint"]
    with pytest.raises(ValueError, match="immutable"):
        _import([template], [{**returned, "raw_sha256_hint": str(["b" * 64])}], legacy_excel_lists=True)


def _claim(checkpoint="RAW_EXTRACTION", source="cna", value="value"):
    return PredictionClaim(
        claim_id=stable_claim_id(
            sample_id="CVE-0001",
            checkpoint=checkpoint,
            cve_id="CVE-2026-0001",
            source_id=source,
            field="title",
            context="",
            source_version=None,
        ),
        sample_id="CVE-0001",
        cve_id="CVE-2026-0001",
        checkpoint=checkpoint,
        source_id=source,
        source_family="CNA",
        field="title",
        predicted_value=value,
    )


def test_delivery_comparison_never_falls_back_to_raw_or_other_source():
    raw = _claim()
    assert select_claim([raw], sample_id="CVE-0001", checkpoint="DELIVERY", field="title") is None
    delivery = _claim("DELIVERY", source="nvd")
    assert (
        select_claim(
            [raw, delivery], sample_id="CVE-0001", checkpoint="DELIVERY", field="title", source_id="cna"
        )
        is None
    )
    with pytest.raises(ValueError):
        select_claim(
            [_claim("DELIVERY"), delivery], sample_id="CVE-0001", checkpoint="DELIVERY", field="title"
        )


@pytest.mark.parametrize(
    "field,left,right",
    [
        ("affected_versions", "1.0RC", "1.0rc"),
        ("products", "X", ["X"]),
        ("cpe_matches", ["a", "b"], ["b", "a"]),
        ("cwe_ids", [], None),
        ("kev_listed", False, 0),
        ("title", "", None),
        ("published_at", "2026-10-27T00:00:00", "2026-10-27T00:00:00Z"),
    ],
)
def test_normalization_preserves_semantic_boundaries(field, left, right):
    assert normalize_value(field, left) != normalize_value(field, right)


def test_normalization_only_equates_explicit_offsets_and_numeric_scores():
    assert normalize_value("cvss_score", "9.30") == normalize_value("cvss_score", 9.3)
    assert normalize_value("published_at", "2026-10-27T08:00:00+08:00") == normalize_value(
        "published_at", "2026-10-27T00:00:00Z"
    )


@pytest.mark.parametrize("first,second", [(False, 0), ("", None), (" x", "x")])
def test_review_agreement_does_not_erase_type_or_empty_semantics(first, second):
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="probe",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", reviewer="one", value=first),
            secondary=_vote("SECOND", reviewer="two", value=second),
            final_verdict="CORRECT",
        )


def test_review_cannot_erase_consensus_value_by_explicit_null():
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="probe",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", reviewer="one", value=1),
            secondary=_vote("SECOND", reviewer="two", value=1),
            final_verdict="CORRECT",
            final_value=None,
        )


def test_adjudicator_is_independent_and_unset_final_is_derived():
    with pytest.raises(ValidationError):
        TruthReview(
            slot_id="probe",
            basis="HUMAN_VERIFIED_SOURCE_TRUTH",
            primary=_vote("FIRST", reviewer="one"),
            secondary=_vote("SECOND", reviewer="two"),
            adjudication=_vote("ADJUDICATOR", reviewer=" ONE "),
            final_verdict="CORRECT",
        )
    review = TruthReview(
        slot_id="probe",
        basis="HUMAN_VERIFIED_SOURCE_TRUTH",
        primary=_vote("FIRST", reviewer="one", value=7),
        secondary=_vote("SECOND", reviewer="two", value=7),
        final_verdict="CORRECT",
    )
    assert review.final_value == 7


def test_strata_do_not_hide_ambiguous_scores_in_complete_or_missing():
    features = {
        "n_metrics": 2,
        "multi_metric_versions": True,
        "n_cpe": 0,
        "n_cpe_uri": 0,
        "n_version_facts": 0,
        "n_fixed": 0,
        "missing_cvss": False,
        "projection_cvss_null": True,
    }
    assert _eligible_strata(features, False) == ("MULTI_CVSS_CONFLICT",)


def _freeze(tmp_path):
    root = tmp_path / "input"
    path = _job(root / "job.json", [_cve("CVE-2026-0001")], [_document("paper1", "paper")])
    out = tmp_path / "frozen"
    manifest = freeze_evaluation(
        job_paths=[path],
        review_root=root,
        output_dir=out,
        run_id="synthetic",
        cve_quotas={"ORDINARY_COMPLETE": 1},
        doc_quotas={"PAPER": 1},
    )
    return out, manifest


def test_docs_have_actual_rows_and_persisted_checkpoint_is_not_faked(tmp_path):
    out, manifest = _freeze(tmp_path)
    for name in ("predictions.jsonl", "truth_template.jsonl", "support_review_template.jsonl"):
        rows = [json.loads(line) for line in (out / name).read_text(encoding="utf-8").splitlines()]
        assert any(row["sample_id"].startswith("DOC-") for row in rows)
        assert not any(row.get("checkpoint") == "ENRICHMENT_PERSISTED" for row in rows)
    assert manifest.checkpoint_coverage["ENRICHMENT_PERSISTED"].startswith("NOT_MEASURED")


def test_partial_directory_cannot_be_overwritten(tmp_path):
    out = tmp_path / "partial"
    out.mkdir()
    (out / "predictions.jsonl").write_text("preserve", encoding="utf-8")
    with pytest.raises(FileExistsError):
        freeze_evaluation(job_paths=[], review_root=tmp_path, output_dir=out, run_id="probe")
    assert (out / "predictions.jsonl").read_text(encoding="utf-8") == "preserve"


def test_import_cli_binds_manifest_and_cannot_overwrite(tmp_path):
    frozen, manifest = _freeze(tmp_path)
    returned = tmp_path / "returned.jsonl"
    returned.write_bytes((frozen / "truth_template.jsonl").read_bytes())
    out = tmp_path / "imported"
    receipt = import_file(
        freeze=frozen,
        returned=returned,
        output=out,
        kind="truth",
        reviewer_kind="AI_CANDIDATE",
        reviewer="ai",
    )
    assert receipt["manifest_sha256"] == manifest.manifest_sha256
    assert receipt["business_metrics"] is None
    with pytest.raises(FileExistsError):
        import_file(
            freeze=frozen,
            returned=returned,
            output=out,
            kind="truth",
            reviewer_kind="AI_CANDIDATE",
            reviewer="ai",
        )
    (frozen / "predictions.jsonl").write_text("tampered", encoding="utf-8")
    with pytest.raises(ValueError, match="digest"):
        import_file(
            freeze=frozen,
            returned=returned,
            output=tmp_path / "not_created",
            kind="truth",
            reviewer_kind="AI_CANDIDATE",
            reviewer="ai",
        )
    assert not (tmp_path / "not_created").exists()


def test_cvss_binding_cannot_join_three_different_metrics():
    entry = {
        "cve_id": "CVE-2026-0001",
        "assertions": [
            {
                "fact": {
                    "authority": "CNA",
                    "metrics": [
                        {"score": 9.8, "vector": "v3", "version": "3.1"},
                        {"score": 9.3, "vector": "v4", "version": "4.0"},
                    ],
                },
                "evidence": {"source_id": "cna", "raw_sha256": "a" * 64, "locator": "local"},
            }
        ],
        "c_projection": {"cvss_score": 9.8, "cvss_vector": "v4", "cvss_version": "4.0"},
    }
    claims = _delivery_claims("CVE-0001", entry)
    assert all(not claim.evidence_refs and claim.admitted is None for claim in claims)
