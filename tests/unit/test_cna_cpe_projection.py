"""CNA CPE extraction is source evidence, never an applicability verdict."""

import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.batch import EnrichmentPlan, StructuredReference, enrich_plan
from pipeline.enrich.cpe import CNA_CPE_PROJECTION_PARSER
from pipeline.enrich.cve import parse_cna, parse_nvd
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.enrich.selection import field_dispositions
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore

CPE = "cpe:2.3:a:synthetic:package:*:*:*:*:*:*:*:*"
STAMP = datetime(2026, 1, 1, tzinfo=UTC)
SOURCE = SourceFact(
    id="cna", name="Synthetic CNA", kind="api", category="advisory", base_url="https://fixture.invalid/source"
)


def retain(store, cpes):
    payload = {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "title": "Synthetic",
                "affected": [{"vendor": "synthetic", "product": "package", "cpes": cpes}],
            }
        },
    }
    raw = json.dumps(payload).encode()
    relative, sha = store.put_raw(raw)
    evidence = Evidence(
        source_id="cna",
        raw_sha256=sha,
        captured_at=STAMP,
        parser_version=CNA_CPE_PROJECTION_PARSER,
        locator="https://fixture.invalid/raw",
    )
    return raw, relative, evidence


def test_current_projection_rechecks_cna_cpe_and_correct_source(tmp_path):
    store = EvidenceStore(tmp_path)
    raw, _, evidence = retain(store, [CPE, CPE])
    assert parse_cna(raw).cpe_matches == ()  # Historical metric receipts stay byte-compatible.
    fact = parse_cna(raw, include_cpe_evidence=True)
    assert fact.cpe_matches == (CPE,)
    resolved = resolve_cve((FactAssertion(fact=fact, evidence=evidence),))
    report = audit_batch(
        store, DeliveryBatch(source=SOURCE, cves=(resolved,)), scoped_sources=True, assess_utilization=True
    )
    assert report["state"] == "AUTOMATED_READY"
    field = next(f for f in report["objects"][0]["fields"] if f["field"] == "cpe_matches")
    assert field["status"] == "SUPPORTED" and field["evidence_indices"] == [0]
    trace = next(t for t in field_dispositions((resolved,)) if t["field"] == "cpe_matches")
    assert trace["source_id"] == "cna" and trace["raw_sha256"] == evidence.raw_sha256
    assert trace["json_container_selector"] == "/containers/cna/affected"
    assert trace["disposition"] == "ADOPTED_OR_EQUAL"
    legacy = FactAssertion(
        fact=parse_cna(raw), evidence=evidence.model_copy(update={"parser_version": CNA_PROJECTION_PARSER})
    )
    old_report = audit_batch(
        store,
        DeliveryBatch(source=SOURCE, cves=(resolve_cve((legacy,)),)),
        scoped_sources=True,
        assess_utilization=True,
    )
    assert old_report["state"] == "REVIEW"
    tampered = resolved.model_copy(update={"assertions": (legacy.model_copy(update={"evidence": evidence}),)})
    assert audit_batch(store, DeliveryBatch(source=SOURCE, cves=(tampered,)))["state"] == "REJECT"


@pytest.mark.parametrize("value", [CPE, [None], ["cpe:/a:synthetic:package"], [CPE + "\n"], [CPE] * 1001])
def test_cpe_invalid_or_unbounded_declarations_not_silently_dropped(tmp_path, value):
    raw, _, _ = retain(EvidenceStore(tmp_path), value)
    with pytest.raises((ValueError, TypeError)):
        parse_cna(raw, include_cpe_evidence=True)


def test_all_field_preflight_uses_actual_quality_and_preserves_legacy_plan(tmp_path):
    store = EvidenceStore(tmp_path)
    raw, relative, evidence = retain(store, [CPE])
    plan = EnrichmentPlan(
        source=SOURCE,
        structured=(StructuredReference(raw_relative=relative, evidence=evidence, format="cna"),),
    )
    assert "preflight_all_fields" not in plan.model_dump(mode="json")
    assert "quality_report" not in enrich_plan(store, plan)
    result = enrich_plan(store, plan.model_copy(update={"preflight_all_fields": True}))
    assert result["quality_state"] == "AUTOMATED_READY"
    assert result["quality_report"]["enrichment_utilization"]["denominator"] == 17
    assert result["c_cves"][0]["cpe_matches"] == [CPE]
    assert result["delivery_allowed"] is False and result["database_written"] is False
    with pytest.raises(ValueError, match="CVSS-only"):
        enrich_plan(store, plan.model_copy(update={"review_cvss_fields": True, "preflight_all_fields": True}))


def test_nvd_cpe_conflict_retained_without_overwriting_cna(tmp_path):
    store = EvidenceStore(tmp_path)
    raw, _, evidence = retain(store, [CPE])
    other = CPE.replace(":package:", ":other:")
    nvd_raw = json.dumps(
        {
            "cve": {
                "id": "CVE-2026-12345",
                "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": other}]}]}],
            }
        }
    ).encode()
    _, sha = store.put_raw(nvd_raw)
    nvd_evidence = evidence.model_copy(
        update={"raw_sha256": sha, "source_id": "nvd", "parser_version": "pipeline-nvd-v1"}
    )
    resolved = resolve_cve(
        (
            FactAssertion(fact=parse_cna(raw, include_cpe_evidence=True), evidence=evidence),
            FactAssertion(fact=parse_nvd(nvd_raw), evidence=nvd_evidence),
        )
    )
    assert resolved.c_projection["cpe_matches"] == [CPE]
    assert resolved.selected_nvd.cpe_matches == (other,)
    report = audit_batch(
        store, DeliveryBatch(source=SOURCE, cves=(resolved,)), scoped_sources=True, assess_utilization=True
    )
    assert report["state"] == "REVIEW"
    assert any(i["code"] == "PUBLISHER_CONFLICT_RETAINED_NOT_UNIFIED" for i in report["issues"])
    field = next(f for f in report["objects"][0]["fields"] if f["field"] == "cpe_matches")
    assert field["status"] == "CONFLICT_RETAINED" and field["evidence_indices"] == [0]
