"""Coverage diagnostics use synthetic inputs, never human truth or C writes."""

import json

import pytest

from pipeline.enrich.cve import parse_cna
from pipeline.enrich.resolver import FactAssertion
from pipeline.quality import _cve_fields, _utilization, audit_batch
from pipeline.storage import EvidenceStore
from tests.unit.test_pipeline_quality import batch_from, cna_batch, cna_payload, retain


def row(report, name):
    return next(r for obj in report["objects"] for r in obj.get("utilization", []) if r["field"] == name)


def test_coverage_denominator_unknowns_and_human_truth_are_explicit(tmp_path):
    store = EvidenceStore(tmp_path)
    batch = cna_batch(store)
    legacy = audit_batch(store, batch)
    assert "enrichment_utilization" not in legacy
    report = audit_batch(store, batch, scoped_sources=True, assess_utilization=True)
    coverage = report["enrichment_utilization"]
    assert coverage["denominator"] == 17
    assert sum(coverage["counts"].values()) == 17
    assert coverage["adopted"] < 17
    assert coverage["sufficiency_state"] == "INCOMPLETE"
    assert coverage["independent_accuracy"] is None and coverage["human_quality"] is None
    assert report["state"] == "AUTOMATED_READY"
    assert row(report, "title")["state"] == "ADOPTED"
    assert row(report, "cvss_score")["state"] == "NOT_DECLARED_IN_PARSED_INPUTS"
    for name in ("cpe_matches", "kev_listed", "epss"):
        assert row(report, name)["state"] == "SOURCE_NOT_CONNECTED"
        assert name not in batch.cves[0].c_projection
    assert json.loads(batch.model_dump_json())["cves"][0]["epss"] is None


def test_declared_but_unparsed_cpe_requires_review(tmp_path):
    store = EvidenceStore(tmp_path)
    report = audit_batch(store, cna_batch(store, cpes=True), assess_utilization=True)
    assert row(report, "cpe_matches")["state"] == "PARSER_UNSUPPORTED"
    assert report["state"] == "REVIEW"
    assert any(i["code"] == "ENRICHMENT_PARSER_UNSUPPORTED:cpe_matches" for i in report["issues"])


@pytest.mark.parametrize("field", ["fixed_versions", "title", "affected_versions", "patch_available"])
def test_available_field_omission_is_detected_and_mutated_batch_is_rejected(tmp_path, field):
    store = EvidenceStore(tmp_path)
    batch = cna_batch(store)
    record = batch.cves[0]
    assert field in record.c_projection
    projection = {k: v for k, v in record.c_projection.items() if k != field}
    changed = record.model_copy(update={"c_projection": projection})
    issues = []
    rows = _utilization(changed, _cve_fields(changed, cna_cpe=False, scoped_sources=True), issues)
    assert next(r for r in rows if r["field"] == field)["state"] == "AVAILABLE_NOT_USED"
    assert any(i["code"] == "ENRICHMENT_AVAILABLE_NOT_USED:" + field for i in issues)
    report = audit_batch(store, batch.model_copy(update={"cves": (changed,)}), assess_utilization=True)
    assert report["state"] == "REJECT"


def test_patch_unknown_is_not_false_and_does_not_invent_poc(tmp_path):
    store = EvidenceStore(tmp_path)
    payload = cna_payload()
    payload["containers"]["cna"]["descriptions"][0]["value"] = "Synthetic vulnerability description."
    raw, evidence = retain(store, payload)
    batch = batch_from(FactAssertion(fact=parse_cna(raw), evidence=evidence))
    report = audit_batch(store, batch, assess_utilization=True)
    assert row(report, "patch_available")["state"] == "NOT_DECLARED_IN_PARSED_INPUTS"
    assert "patch_available" not in batch.cves[0].c_projection
    assert "poc" not in batch.cves[0].c_projection


def test_empty_batch_has_no_cve_coverage_claim(tmp_path):
    report = audit_batch(EvidenceStore(tmp_path), batch_from(), assess_utilization=True)
    assert report["state"] == "REVIEW"
    assert report["enrichment_utilization"]["denominator"] == 0
    assert report["enrichment_utilization"]["sufficiency_state"] == "NO_CVE_INPUTS"
