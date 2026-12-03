"""Checked multi-context evidence does not authorize a single-value CVE delivery."""

import hashlib
import json

import pytest

from pipeline.enrich.batch import StructuredReference, enrich_plan, process_enrichment_plan
from pipeline.enrich.cvss_handoff import prepare_checked_contexts, read_checked_contexts
from pipeline.storage import EvidenceStore
from tests.unit.test_cvss_field_review import encoded, evidence, multiple_valid_metrics, payload, plan


def setup(store, value=None, format="cna"):
    raw = encoded(value if value is not None else multiple_valid_metrics(format))
    relative, _ = store.put_raw(raw)
    return plan(store).model_copy(
        update={
            "structured": (
                StructuredReference(raw_relative=relative, evidence=evidence(raw), format=format),
            ),
            "check_cvss_contexts": True,
        }
    )


def read(store, receipt, request):
    return read_checked_contexts(
        store, relative=receipt["relative"], sha256=receipt["sha256"], expected_plan=request
    )


def test_all_scenarios_checked_without_selecting_scalar_and_idempotent(tmp_path):
    store = EvidenceStore(tmp_path)
    request = setup(store)
    result = enrich_plan(store, request)
    receipt = result["checked_cvss_context_evidence"]
    checked = read(store, receipt, request)
    context = checked["records"][0]
    assert context == result["field_reviews"][0]["score_context_review"]
    assert checked["a_evidence_state"] == "CHECKED" and checked["human_quality"] is None
    assert (
        checked["c_delivery_allowed"]
        is checked["database_written"]
        is checked["provenance_verified"]
        is False
    )
    assert context["single_value"] is None and context["handoff_state"] == "REVIEW"
    assert result["quality_state"] == "REVIEW" and result["delivery_allowed"] is False
    assert len(context["declarations"]) == 2
    assert prepare_checked_contexts(store, request) == receipt
    assert len(list(store.review_root.glob("cvss-context/*.json"))) == 1


@pytest.mark.parametrize(
    "mutation", ["score", "scenario", "provider", "pointer", "drop", "select", "source", "quality"]
)
def test_rehashed_artifact_tampering_cannot_pass_raw_recomputation(tmp_path, mutation):
    store = EvidenceStore(tmp_path)
    request = setup(store)
    receipt = prepare_checked_contexts(store, request)
    checked = read(store, receipt, request)
    row = checked["records"][0]["declarations"][0]
    if mutation == "score":
        row["score"] = 0.0
    elif mutation == "scenario":
        row["scenarios"][0]["value"] = "invented"
    elif mutation == "provider":
        row["provider"] = "invented"
    elif mutation == "pointer":
        row["pointer"] = "/wrong"
    elif mutation == "drop":
        checked["records"][0]["declarations"].pop()
    elif mutation == "select":
        checked["records"][0]["single_value"] = {"score": 9.8}
    elif mutation == "source":
        checked["references"][0]["evidence"]["source_id"] = "wrong"
    else:
        checked["a_evidence_state"] = "APPROVED"
    data = json.dumps(checked, ensure_ascii=False, sort_keys=True, indent=2).encode()
    store.write_new("forged.json", data)
    with pytest.raises(ValueError, match="differs from plan or raw"):
        read(store, {"relative": "forged.json", "sha256": hashlib.sha256(data).hexdigest()}, request)


@pytest.mark.parametrize("bad", ["invalid_score", "same_context", "missing_context", "empty_scores"])
def test_invalid_or_unresolved_evidence_has_no_checked_artifact(tmp_path, bad):
    store = EvidenceStore(tmp_path)
    value = multiple_valid_metrics("cna")
    entries = value["containers"]["cna"]["metrics"]
    if bad == "invalid_score":
        value = payload("cna")
    elif bad == "same_context":
        entries[1]["scenarios"] = entries[0]["scenarios"]
    elif bad == "missing_context":
        entries[0].pop("scenarios")
    else:
        entries.clear()
    request = setup(store, value)
    with pytest.raises(ValueError, match="valid declarations"):
        prepare_checked_contexts(store, request)
    assert not list(store.review_root.glob("cvss-context/*.json"))


def test_nvd_explicit_contexts_and_providers_are_checked_without_primary_selection(tmp_path):
    store = EvidenceStore(tmp_path)
    value = multiple_valid_metrics("nvd")
    entries = value["cve"]["metrics"]["cvssMetricV31"]
    for entry in entries:
        entry["scenarios"] = [{"lang": "en", "value": "Declared scenario"}]
    request = setup(store, value, "nvd")
    checked = read(store, prepare_checked_contexts(store, request), request)
    assert [r["provider"] for r in checked["records"][0]["declarations"]] == [
        "first.invalid",
        "second.invalid",
    ]
    assert checked["records"][0]["single_value"] is None


@pytest.mark.parametrize("bad", ["source", "duplicate", "mode"])
def test_plan_binding_rejects_source_duplicates_and_mode_mismatch(tmp_path, bad):
    store = EvidenceStore(tmp_path)
    request = setup(store)
    if bad == "source":
        request = request.model_copy(update={"source": request.source.model_copy(update={"id": "different"})})
    elif bad == "duplicate":
        request = request.model_copy(update={"structured": request.structured * 2})
    else:
        request = request.model_copy(update={"review_cvss_fields": False})
    with pytest.raises(ValueError):
        enrich_plan(store, request)
    assert not list(store.review_root.glob("cvss-context/*.json"))


def test_raw_loss_and_partial_artifact_remain_rejected(tmp_path):
    store = EvidenceStore(tmp_path)
    request = setup(store)
    receipt = prepare_checked_contexts(store, request)
    artifact = store.review_root / receipt["relative"]
    artifact.write_bytes(b"partial")
    with pytest.raises(ValueError, match="hash"):
        prepare_checked_contexts(store, request)
    assert artifact.read_bytes() == b"partial"
    raw = store.raw_root / request.structured[0].raw_relative
    raw.unlink()
    with pytest.raises(FileNotFoundError):
        prepare_checked_contexts(store, request)


def test_existing_file_worker_and_legacy_flag_serialization(tmp_path):
    store = EvidenceStore(tmp_path)
    assert "check_cvss_contexts" not in plan(store).model_dump(mode="json")
    legacy = setup(store).model_copy(update={"check_cvss_contexts": False})
    assert "checked_cvss_context_evidence" not in enrich_plan(store, legacy)
    request = setup(store)
    path = store.write_json("plan.json", request.model_dump(mode="json"))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    result, relative = process_enrichment_plan(store, relative="plan.json", plan_sha256=digest)
    assert result["plan_sha256"] == digest and relative.endswith(".review.json")
    checked = read(store, result["checked_cvss_context_evidence"], request)
    assert checked["a_evidence_state"] == "CHECKED" and checked["human_quality"] is None
