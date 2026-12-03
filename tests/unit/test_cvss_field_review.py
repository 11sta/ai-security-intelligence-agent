"""Synthetic-only field review: preservation without silent delivery approval."""

import hashlib
import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from pipeline.contracts import Evidence
from pipeline.enrich.batch import EnrichmentPlan, StructuredReference, enrich_plan, process_enrichment_plan
from pipeline.enrich.cve import parse_cna, parse_nvd
from pipeline.enrich.cvss_review import review_cve
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.storage import EvidenceStore

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def metric(score=9.8):
    return {"version": "3.1", "baseScore": score, "vectorString": VECTOR}


def payload(format):
    if format == "cna":
        return {
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
            "containers": {
                "cna": {
                    "title": "Synthetic identity",
                    "descriptions": [{"lang": "en", "value": "Synthetic description"}],
                    "affected": [
                        {
                            "vendor": "Synthetic",
                            "product": "Example",
                            "versions": [
                                {"version": "1.0", "status": "affected"},
                                {"version": "2.0", "status": "unaffected"},
                            ],
                        }
                    ],
                    "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
                    "metrics": [
                        {"cvssV3_1": metric(1.1), "scenarios": [{"lang": "en", "value": "Synthetic scope"}]}
                    ],
                }
            },
        }
    return {
        "cve": {
            "id": "CVE-2026-12345",
            "weaknesses": [{"description": [{"value": "CWE-79"}]}],
            "metrics": {
                "cvssMetricV31": [
                    {"source": "synthetic.invalid", "type": "Secondary", "cvssData": metric(1.1)},
                    {"source": "other-synthetic.invalid", "type": "Primary", "cvssData": metric()},
                ]
            },
        }
    }


def encoded(value):
    return json.dumps(value, allow_nan=False).encode()


def evidence(raw):
    return Evidence(
        source_id="synthetic",
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version="synthetic-capture",
        locator="https://fixture.invalid/record",
    )


def multiple_valid_metrics(format, *, duplicate=False):
    value = payload(format)
    first = metric()
    second = (
        metric()
        if duplicate
        else {
            "version": "3.1",
            "baseScore": 8.8,
            "vectorString": VECTOR.replace("/UI:N", "/UI:R"),
        }
    )
    if format == "cna":
        value["containers"]["cna"]["metrics"] = [
            {"cvssV3_1": first, "scenarios": [{"lang": "en", "value": "Synthetic first"}]},
            {"cvssV3_1": second, "scenarios": [{"lang": "en", "value": "Synthetic second"}]},
        ]
    else:
        value["cve"]["metrics"]["cvssMetricV31"] = [
            {"source": "first.invalid", "cvssData": first},
            {"source": "second.invalid", "cvssData": second},
        ]
    return value


@pytest.mark.parametrize("format", ["cna", "nvd"])
@pytest.mark.parametrize("duplicate", [False, True])
def test_projection_review_distinguishes_valid_scores_from_single_value_readiness(format, duplicate):
    from pipeline.enrich.cvss_review import CveFieldReview

    raw = encoded(multiple_valid_metrics(format, duplicate=duplicate))
    result = review_cve(raw, format=format, evidence=evidence(raw))
    assert result.quality_state == "STRUCTURED_FIELDS_VALIDATED"
    assert all(r.state == "VALID_BASE" for r in result.metrics)
    assert len(result.available_fields.metrics) == len(result.metrics) == 2
    assert result.handoff_state == ("STRUCTURED_FIELDS_VALIDATED" if duplicate else "REVIEW")
    assert result.projection_review["state"] == ("READY" if duplicate else "REVIEW")
    # Legacy v1 receipt bytes/shape are unchanged; the current gate is derived.
    saved = result.model_dump(mode="json")
    assert "projection_review" not in saved and "handoff_state" not in saved
    assert CveFieldReview.model_validate(saved).handoff_state == result.handoff_state
    if not duplicate:
        assert result.projection_review["reason"] == "MULTIPLE_LATEST_VERSION_VALUES"
        assert len(result.projection_review["declarations"]) == 2
        assert result.projection_review["declarations"][0]["pointer"] == result.metrics[0].pointer
        assert result.metrics[0].declaration != result.metrics[1].declaration


def test_offline_review_reports_projection_review_without_dropping_scenarios(tmp_path):
    store = EvidenceStore(tmp_path)
    raw = encoded(multiple_valid_metrics("cna"))
    relative, _ = store.put_raw(raw)
    request = plan(store).model_copy(
        update={
            "structured": (StructuredReference(raw_relative=relative, evidence=evidence(raw), format="cna"),)
        }
    )
    result = enrich_plan(store, request)
    assert result["quality_state"] == "REVIEW" and result["delivery_allowed"] is False
    row = result["field_reviews"][0]
    assert row["quality_state"] == "STRUCTURED_FIELDS_VALIDATED" and row["handoff_state"] == "REVIEW"
    assert row["projection_review"]["reason"] == "MULTIPLE_LATEST_VERSION_VALUES"
    assert len(row["metrics"]) == 2


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_projection_review_uses_existing_latest_version_policy_without_dropping_older_metrics(format):
    value = multiple_valid_metrics(format, duplicate=True)
    older = [
        {"version": "3.0", "baseScore": 9.8, "vectorString": VECTOR.replace("3.1", "3.0")},
        {
            "version": "3.0",
            "baseScore": 8.8,
            "vectorString": VECTOR.replace("3.1", "3.0").replace("/UI:N", "/UI:R"),
        },
    ]
    if format == "cna":
        value["containers"]["cna"]["metrics"].extend({"cvssV3_0": m} for m in older)
    else:
        value["cve"]["metrics"]["cvssMetricV30"] = [
            {"source": "synthetic.invalid", "cvssData": m} for m in older
        ]
    raw = encoded(value)
    review = review_cve(raw, format=format, evidence=evidence(raw))
    assert len(review.available_fields.metrics) == 4
    assert review.projection_review["version"] == "3.1"
    assert review.handoff_state == "STRUCTURED_FIELDS_VALIDATED"


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_bad_score_preserves_other_fields_and_all_providers_without_approval(format):
    value = payload(format)
    raw = encoded(value)
    parser = parse_cna if format == "cna" else parse_nvd
    with pytest.raises(ValueError, match="score differs"):
        parser(raw)
    result = review_cve(raw, format=format, evidence=evidence(raw))
    assert result.quality_state == "REVIEW" and result.delivery_allowed is False
    assert result.available_fields.cwe_ids == ("CWE-79",)
    assert result.metrics[0].reason == "BASE_SCORE_VECTOR_MISMATCH"
    assert result.metrics[0].calculated_base == 9.8
    row = result.metrics[0]
    assert row.declaration[row.metric_key]["baseScore"] == 1.1
    assert row.declaration[row.metric_key]["vectorString"] == VECTOR
    # Every retained declaration resolves against the unchanged original bytes.
    for row in result.metrics:
        original = value
        for bit in row.pointer.split("/")[1:]:
            original = original[int(bit)] if isinstance(original, list) else original[bit]
        assert original == row.declaration[row.metric_key]
    if format == "cna":
        assert result.available_fields.title == "Synthetic identity"
        assert len(result.available_fields.version_facts) == 2
        assert result.available_fields.fixed_versions == ()
        assert result.metrics[0].declaration["scenarios"][0]["value"] == "Synthetic scope"
        assert result.available_fields.metrics == ()
    else:
        assert len(result.metrics) == 2
        assert result.metrics[1].state == "VALID_BASE"
        assert result.available_fields.metrics[0].source == "other-synthetic.invalid"
        assert result.metrics[0].declaration["type"] == "Secondary"
    assert raw == encoded(value)
    with pytest.raises(ValidationError):
        DeliveryBatch.model_validate(result.model_dump())


@pytest.mark.parametrize(
    "replacement",
    [
        None,
        {},
        {"version": "4.0"},
        metric(True),
        {**metric(), "vectorString": "CVSS:3.1/AV:N/AV:L"},
        {**metric(), "vectorString": 123},
        {**metric(), "vectorString": VECTOR + "/ZZ:fake"},
        {**metric(), "baseScore": "wrong"},
    ],
)
def test_malformed_metrics_remain_review_without_inventing_score(replacement):
    value = payload("cna")
    value["containers"]["cna"]["metrics"][0]["cvssV3_1"] = replacement
    raw = encoded(value)
    result = review_cve(raw, format="cna", evidence=evidence(raw))
    assert result.metrics[0].state == "REVIEW"
    assert result.metrics[0].reason == "INVALID_CVSS_DECLARATION"
    assert result.available_fields.metrics == ()
    assert result.available_fields.cwe_ids == ("CWE-79",)


def test_missing_metric_body_and_provider_are_accounted_for():
    value = payload("nvd")
    value["cve"]["metrics"]["cvssMetricV31"] = [{}, {"cvssData": metric()}]
    raw = encoded(value)
    result = review_cve(raw, format="nvd", evidence=evidence(raw))
    assert len(result.metrics) == 2 and all(row.state == "REVIEW" for row in result.metrics)
    assert result.available_fields.metrics == ()


def test_non_cvss_failures_hash_and_budget_still_fail_closed():
    raw = encoded(payload("cna"))
    with pytest.raises(ValueError, match="hash mismatch"):
        review_cve(raw + b" ", format="cna", evidence=evidence(raw))
    with pytest.raises(ValueError, match="response size"):
        review_cve(b"x" * 4_000_001, format="cna", evidence=evidence(raw))
    value = payload("cna")
    value["cveMetadata"]["state"] = "REJECTED"
    raw = encoded(value)
    with pytest.raises(ValueError, match="withdrawal"):
        review_cve(raw, format="cna", evidence=evidence(raw))
    value = payload("cna")
    value["containers"]["cna"]["affected"][0]["versions"][0]["status"] = "invented"
    raw = encoded(value)
    with pytest.raises(ValueError):
        review_cve(raw, format="cna", evidence=evidence(raw))


def plan(store):
    raw = encoded(payload("nvd"))
    relative, _ = store.put_raw(raw)
    return EnrichmentPlan(
        source=SourceFact(
            id="synthetic", name="Synthetic", kind="api", category="cve", base_url="https://fixture.invalid"
        ),
        structured=(StructuredReference(raw_relative=relative, evidence=evidence(raw), format="nvd"),),
        review_cvss_fields=True,
    )


def test_existing_worker_plan_emits_review_only_and_never_delivery(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    request = plan(store)

    def forbidden(*args, **kwargs):
        raise AssertionError("review attempted C projection or delivery")

    monkeypatch.setattr("pipeline.enrich.batch.prepare_delivery", forbidden)
    path = store.write_json("plans/review.json", request.model_dump(mode="json"))
    result, output = process_enrichment_plan(
        store, relative="plans/review.json", plan_sha256=hashlib.sha256(path.read_bytes()).hexdigest()
    )
    assert result["quality_state"] == "REVIEW"
    assert result["delivery_allowed"] is False
    assert not {"delivery_batch", "batch_sha256", "c_cves", "c_documents"} & result.keys()
    assert result["human_approval"] is None and result["database_written"] is False
    assert result["committed_cursor"] is None and result["index_triggered"] is False
    assert (
        json.loads((store.review_root / output).read_bytes())["field_reviews"][0]["metrics"][0][
            "declaration"
        ]["source"]
        == "synthetic.invalid"
    )
    with pytest.raises(FileExistsError):
        process_enrichment_plan(
            store, relative="plans/review.json", plan_sha256=hashlib.sha256(path.read_bytes()).hexdigest()
        )


def test_default_mode_and_plan_bytes_stay_strict(tmp_path):
    store = EvidenceStore(tmp_path)
    request = plan(store).model_copy(update={"review_cvss_fields": False})
    assert "review_cvss_fields" not in request.model_dump()
    with pytest.raises(ValueError, match="score differs"):
        enrich_plan(store, request)


def test_review_cannot_skip_other_inputs(tmp_path):
    from pipeline.enrich.batch import RawReference

    store = EvidenceStore(tmp_path)
    request = plan(store)
    ref = request.structured[0]
    with pytest.raises(ValueError, match="structured-only"):
        enrich_plan(
            store,
            request.model_copy(
                update={"kev": RawReference(raw_relative=ref.raw_relative, evidence=ref.evidence)}
            ),
        )


def test_valid_assessment_is_not_human_accuracy_or_delivery_ready(tmp_path):
    store = EvidenceStore(tmp_path)
    value = payload("nvd")
    value["cve"]["metrics"]["cvssMetricV31"].pop(0)
    raw = encoded(value)
    relative, _ = store.put_raw(raw)
    request = plan(store).model_copy(
        update={
            "structured": (StructuredReference(raw_relative=relative, evidence=evidence(raw), format="nvd"),)
        }
    )
    result = enrich_plan(store, request)
    assert result["quality_state"] == "STRUCTURED_FIELDS_VALIDATED"
    assert result["delivery_allowed"] is False and result["provenance_verified"] is False


def test_review_fields_cannot_be_laundered_through_existing_quality_gate(tmp_path):
    from pipeline.enrich.resolver import FactAssertion, resolve_cve
    from pipeline.quality import audit_batch

    store = EvidenceStore(tmp_path)
    raw = encoded(payload("nvd"))
    store.put_raw(raw)
    original_evidence = evidence(raw).model_copy(update={"parser_version": "pipeline-nvd-v1"})
    reviewed = review_cve(raw, format="nvd", evidence=original_evidence)
    # Even extracting the valid surviving metric cannot hide the bad original
    # metric from the existing raw-byte quality recheck.
    resolved = resolve_cve((FactAssertion(fact=reviewed.available_fields, evidence=original_evidence),))
    report = audit_batch(store, DeliveryBatch(source=plan(store).source, cves=(resolved,)))
    assert report["state"] == "REJECT"
    assert any(
        issue["code"] == "STRUCTURED_RAW_UNAVAILABLE_OR_INVALID"
        for row in report["objects"]
        for issue in row["issues"]
    )


@pytest.mark.parametrize(
    "version,score,vector",
    [
        ("4.0", 6.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U"),
        ("3.1", 1.7, "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:N/I:L/A:N/E:P/RL:O/RC:R"),
    ],
)
def test_optional_score_groups_are_never_relabelled_as_base(version, score, vector):
    value = payload("cna")
    key = "cvssV4_0" if version == "4.0" else "cvssV3_1"
    value["containers"]["cna"]["metrics"] = [
        {key: {"version": version, "baseScore": score, "vectorString": vector}}
    ]
    raw = encoded(value)
    result = review_cve(raw, format="cna", evidence=evidence(raw))
    assert result.quality_state == "REVIEW" and result.available_fields.metrics == ()
    assert result.metrics[0].reason == "BASE_SCORE_VECTOR_MISMATCH"
    assert result.metrics[0].declaration[key]["baseScore"] == score
    assert result.metrics[0].calculated_base == (8.7 if version == "4.0" else 1.9)


@pytest.mark.parametrize("format", ["cna", "nvd"])
@pytest.mark.parametrize("score,valid", [(6.3, False), (8.7, True), (6.4, False)])
def test_full_vector_review_preserves_declaration_and_actual_conflicts(format, score, valid):
    value = payload(format)
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U"
    data = {"version": "4.0", "baseScore": score, "vectorString": vector}
    if format == "cna":
        value["containers"]["cna"]["metrics"] = [{"cvssV4_0": data}]
    else:
        value["cve"]["metrics"] = {"cvssMetricV40": [{"source": "synthetic.invalid", "cvssData": data}]}
    raw = encoded(value)
    result = review_cve(raw, format=format, evidence=evidence(raw))
    row = result.metrics[0]
    assert row.calculated_base == 8.7 and row.calculated_vector == 6.3
    assert row.score_scope == "CVSS-BT"
    assert row.declaration[row.metric_key] == data
    assert result.delivery_allowed is False
    assert result.handoff_state == ("STRUCTURED_FIELDS_VALIDATED" if valid else "REVIEW")
    assert row.reason == ("BASE_VALIDATED" if valid else "BASE_SCORE_VECTOR_MISMATCH")
    assert len(result.available_fields.metrics) == int(valid)
    assert type(result).model_validate(result.model_dump(mode="json")) == result


def test_legacy_base_review_serialization_omits_new_context_fields():
    value = payload("nvd")
    raw = encoded(value)
    result = review_cve(raw, format="nvd", evidence=evidence(raw))
    for row in result.model_dump(mode="json")["metrics"]:
        assert "calculated_vector" not in row and "score_scope" not in row
