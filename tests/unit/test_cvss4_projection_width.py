"""Complete upstream evidence versus the unchanged bounded C vector contract."""

import json

import pytest

from pipeline.enrich.cve import CveFact, CvssFact, cve_projection, parse_nvd
from pipeline.enrich.cvss4 import ORDERED_VALUES, base_score, omit_undefined_optional
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore
from tests.unit.test_pipeline_quality import STAMP, batch_from, retain

BASE = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
UNDEFINED = "/".join(f"{key}:X" for key, _ in ORDERED_VALUES[11:])
FULL = BASE + "/" + UNDEFINED


def test_long_vector_is_retained_but_only_undefined_metrics_are_omitted_for_c():
    assert len(FULL) == 174
    metric = CvssFact(score=base_score(BASE), vector=FULL, version="4.0", source="synthetic")
    fact = CveFact(cve_id="CVE-2026-12345", authority="NVD", metrics=(metric,))
    projection = cve_projection(fact)
    assert metric.vector == fact.metrics[0].vector == FULL
    assert projection["cvss_vector"] == BASE
    assert projection["cvss_score"] == base_score(BASE) == base_score(FULL)
    assert projection["enrichment_steps"]["cvss_vector_compacted"] is True


def test_existing_short_vectors_keep_exact_projection_and_no_new_flag():
    vector = BASE + "/E:X"
    fact = CveFact(
        cve_id="CVE-2026-12345",
        authority="NVD",
        metrics=(CvssFact(score=base_score(vector), vector=vector, version="4.0", source="synthetic"),),
    )
    assert cve_projection(fact)["cvss_vector"] == vector
    assert "cvss_vector_compacted" not in cve_projection(fact)["enrichment_steps"]


def test_defined_optional_metrics_are_preserved_and_oversized_projection_refused():
    vector = FULL.replace("/E:X", "/E:P").replace("/U:X", "/U:Red")
    assert omit_undefined_optional(vector) == BASE + "/E:P/U:Red"
    all_defined = (
        BASE
        + "/E:A/CR:H/IR:M/AR:L/MAV:N/MAC:L/MAT:P/MPR:L/MUI:A/MVC:N/MVI:H/MVA:L/MSC:L/MSI:S/MSA:H/S:P/AU:Y/R:A/V:D/RE:L/U:Red"
    )
    assert len(all_defined) > 128
    fact = CveFact(
        cve_id="CVE-2026-12345",
        authority="NVD",
        metrics=(
            CvssFact(score=base_score(all_defined), vector=all_defined, version="4.0", source="synthetic"),
        ),
    )
    assert fact.metrics[0].vector == all_defined
    with pytest.raises(ValueError, match="exceeds C contract"):
        cve_projection(fact)


@pytest.mark.parametrize(
    "vector", [FULL + "/U:X", FULL.replace("/E:X", "/E:Z"), FULL.replace("/AV:N", "/AV:X"), FULL + "/BOGUS:X"]
)
def test_reduction_never_hides_invalid_input(vector):
    with pytest.raises(ValueError):
        omit_undefined_optional(vector)
    with pytest.raises(ValueError):
        CvssFact(score=base_score(BASE), vector=vector, version="4.0", source="synthetic")


def test_score_mismatch_still_refused_for_long_vectors():
    with pytest.raises(ValueError, match="base score differs"):
        CvssFact(score=0.0, vector=FULL, version="4.0", source="synthetic")


def test_nvd_quality_replay_and_resolver_keep_full_evidence(tmp_path):
    store = EvidenceStore(tmp_path)
    payload = {
        "cve": {
            "id": "CVE-2026-12345",
            "lastModified": STAMP.isoformat(),
            "metrics": {
                "cvssMetricV40": [
                    {
                        "source": "synthetic",
                        "cvssData": {"version": "4.0", "vectorString": FULL, "baseScore": base_score(FULL)},
                    }
                ]
            },
        }
    }
    raw, evidence = retain(store, payload, source="nvd", parser="pipeline-nvd-v1")
    fact = parse_nvd(raw)
    record = resolve_cve((FactAssertion(fact=fact, evidence=evidence),))
    batch = batch_from(*record.assertions)
    assert fact.metrics[0].vector == FULL
    assert record.c_projection["cvss_vector"] == BASE
    assert audit_batch(store, batch)["state"] == "AUTOMATED_READY"
    saved = json.loads(record.model_dump_json())
    assert saved["assertions"][0]["fact"]["metrics"][0]["vector"] == FULL
