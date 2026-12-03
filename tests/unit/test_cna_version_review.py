"""Synthetic declarations only; anomalous versions never become deliverable facts."""

import copy
import hashlib
import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.batch import EnrichmentPlan, StructuredReference, enrich_plan
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.cvss_review import review_cve
from pipeline.enrich.version_review import review_cna_versions
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.storage import EvidenceStore


def payload():
    return {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "title": "Synthetic version review",
                "descriptions": [{"lang": "en", "value": "Synthetic description"}],
                "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
                "affected": [
                    {
                        "vendor": "Synthetic",
                        "product": "Example",
                        "versions": [
                            {"version": "1.0", "status": "affected"},
                            {
                                "version": "0",
                                "lessThan": "2.0\n3.0",
                                "versionType": "semver",
                                "status": "affected",
                            },
                        ],
                    }
                ],
            }
        },
    }


def encoded(value):
    return json.dumps(value, allow_nan=False).encode()


def evidence(raw):
    return Evidence(
        source_id="synthetic",
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version="synthetic",
        locator="https://fixture.invalid/record",
    )


def test_preserves_declarations_and_fields_without_inventing_partial_ranges():
    value = payload()
    original = copy.deepcopy(value)
    raw = encoded(value)
    for parser in (parse_cna, lambda data: review_cve(data, format="cna", evidence=evidence(data))):
        with pytest.raises(ValueError, match="bounded CNA version"):
            parser(raw)
    result = review_cna_versions(raw, evidence=evidence(raw))
    assert value == original and encoded(value) == raw
    assert result.evidence.raw_sha256 == hashlib.sha256(raw).hexdigest()
    assert result.quality_state == result.handoff_state == "REVIEW"
    assert result.delivery_allowed is False
    assert result.available_fields.title == "Synthetic version review"
    assert result.available_fields.cwe_ids == ("CWE-79",)
    assert result.available_fields.products == ("example",)
    assert result.available_fields.affected_versions == ()
    assert result.omitted_version_product_indices == (0,)
    assert [r.declaration for r in result.version_reviews] == original["containers"]["cna"]["affected"][0][
        "versions"
    ]
    assert result.version_reviews[1].pointer == "/containers/cna/affected/0/versions/1"
    assert result.version_reviews[0].state == "VALID_DECLARATION"
    assert result.version_reviews[1].state == "REVIEW"


def test_valid_product_and_bad_cvss_are_independently_retained():
    value = payload()
    cna = value["containers"]["cna"]
    cna["affected"].append(
        {"vendor": "Synthetic", "product": "Other", "versions": [{"version": "4.0", "status": "affected"}]}
    )
    cna["metrics"] = [
        {
            "cvssV3_1": {
                "version": "3.1",
                "baseScore": 1.1,
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        }
    ]
    raw = encoded(value)
    result = review_cna_versions(raw, evidence=evidence(raw))
    assert result.metrics[0].reason == "BASE_SCORE_VECTOR_MISMATCH"
    assert result.available_fields.metrics == ()
    assert len(result.available_fields.affected_versions) == 1
    assert result.available_fields.affected_versions[0] == 'Other: {"status": "affected", "version": "4.0"}'
    assert len(result.version_reviews) == 3
    assert result.handoff_state == "REVIEW"


def test_valid_input_agrees_with_existing_review_but_never_authorizes_delivery():
    value = payload()
    value["containers"]["cna"]["affected"][0]["versions"].pop()
    raw = encoded(value)
    current = review_cve(raw, format="cna", evidence=evidence(raw))
    result = review_cna_versions(raw, evidence=evidence(raw))
    assert result.available_fields == current.available_fields
    assert result.handoff_state == "STRUCTURED_FIELDS_VALIDATED"
    assert result.delivery_allowed is False


@pytest.mark.parametrize(
    "field,value",
    [("affected", {}), ("affected", [None]), ("affected", [{"versions": "bad"}]), ("metrics", "bad")],
)
def test_other_schema_errors_are_not_swallowed(field, value):
    data = payload()
    data["containers"]["cna"][field] = value
    raw = encoded(data)
    with pytest.raises((ValueError, TypeError)):
        review_cna_versions(raw, evidence=evidence(raw))


def test_hash_mismatch_rejected_before_extraction():
    raw = encoded(payload())
    with pytest.raises(ValueError, match="hash mismatch"):
        review_cna_versions(raw + b" ", evidence=evidence(raw))


@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_non_json_numbers_are_not_hidden_by_omitting_an_invalid_version(value):
    data = payload()
    data["containers"]["cna"]["affected"][0]["versions"][1]["lessThan"] = value
    raw = json.dumps(data).encode()
    with pytest.raises(ValueError, match="JSON compliant"):
        review_cna_versions(raw, evidence=evidence(raw))


def test_worker_entry_and_strict_quality_reject_subset(tmp_path):
    from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
    from pipeline.enrich.resolver import FactAssertion, resolve_cve
    from pipeline.quality import audit_batch

    store = EvidenceStore(tmp_path)
    raw = encoded(payload())
    relative, _ = store.put_raw(raw)
    ev = evidence(raw)
    source = SourceFact(
        id="synthetic", name="Synthetic", kind="api", category="cve", base_url="https://fixture.invalid"
    )
    plan = EnrichmentPlan(
        source=source,
        structured=(StructuredReference(raw_relative=relative, evidence=ev, format="cna"),),
        review_cna_version_fields=True,
    )
    result = enrich_plan(store, plan)
    assert result["quality_state"] == "REVIEW" and result["delivery_allowed"] is False
    assert result["database_written"] is False and result["committed_cursor"] is None
    reviewed = review_cna_versions(raw, evidence=ev)
    resolved = resolve_cve(
        (
            FactAssertion(
                fact=reviewed.available_fields,
                evidence=ev.model_copy(update={"parser_version": CNA_PROJECTION_PARSER}),
            ),
        )
    )
    assert audit_batch(store, DeliveryBatch(source=source, cves=(resolved,)))["state"] == "REJECT"
    for updates in (
        {"review_cvss_fields": True},
        {"preflight_all_fields": True},
        {"structured": (plan.structured[0].model_copy(update={"format": "nvd"}),)},
    ):
        with pytest.raises(ValueError):
            enrich_plan(store, plan.model_copy(update=updates))
    legacy = plan.model_copy(update={"review_cna_version_fields": False})
    assert "review_cna_version_fields" not in legacy.model_dump()
    with pytest.raises(ValueError, match="bounded CNA version"):
        enrich_plan(store, legacy)
