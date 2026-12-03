"""CVSS 4 vector grammar checks; these are synthetic, not human labels."""

import json
from datetime import UTC, datetime
from itertools import product
from pathlib import Path

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact, CvssFact, cve_projection, parse_cna, parse_nvd
from pipeline.enrich.cvss4 import ORDERED_VALUES, base_score, score_scope, validate_vector, vector_score
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from tests.fixtures.cvss4_reference import EXPECTED_SCORES, OPTIONS

BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"


def test_valid_base_and_optional_groups_are_preserved() -> None:
    vector = (
        BASE
        + "/E:A/CR:H/IR:M/AR:L/MAV:N/MAC:L/MAT:P/MPR:L/MUI:A/MVC:N/MVI:H/MVA:L/MSC:L/MSI:S/MSA:H/S:P/AU:Y/R:A/V:D/RE:L/U:Red"
    )
    assert validate_vector(vector) == vector
    assert CvssFact(score=5.1, vector=BASE, version="4.0", source="synthetic").vector == BASE


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:4.0/AV:N",
        BASE.replace("/AC:L", "/AT:N/AC:L"),
        BASE + "/E:A/E:P",
        BASE + "/E:Z",
        BASE.replace("AV:N", "AV:X"),
        BASE.replace("UI:N", "UI:NA"),
        BASE + "/U:red",
        BASE + "/U:Redwood",
        BASE + "/SI:N\n",
        BASE + "/",
        BASE.replace("CVSS:4.0", "CVSS:3.1"),
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N",
    ],
)
def test_invalid_or_noncanonical_vectors_are_rejected(vector: str) -> None:
    with pytest.raises(ValueError):
        validate_vector(vector)


def test_projection_revalidates_unchecked_cvss4_copy() -> None:
    metric = CvssFact(score=5.1, vector=BASE, version="4.0", source="synthetic")
    fact = CveFact(cve_id="CVE-2026-12345", authority="CNA", metrics=(metric,))
    assert cve_projection(fact)["cvss_vector"] == BASE
    bad_metric = metric.model_copy(update={"vector": BASE + "/E:Z"})
    forged = fact.model_copy(update={"metrics": (bad_metric,)})
    with pytest.raises(ValueError, match="CVSS4"):
        cve_projection(forged)


def test_cvss4_nvd_bucket_requires_matching_metric_version() -> None:
    payload = {
        "cve": {
            "id": "CVE-2026-12345",
            "metrics": {
                "cvssMetricV40": [
                    {
                        "source": "synthetic",
                        "cvssData": {"version": "3.1", "baseScore": 5.1, "vectorString": BASE},
                    }
                ]
            },
        }
    }
    with pytest.raises(ValueError, match="format/version"):
        parse_nvd(json.dumps(payload).encode())


@pytest.mark.parametrize("parser", ["cna", "nvd"])
def test_cna_and_nvd_extract_valid_cvss4_vector(parser: str) -> None:
    if parser == "cna":
        payload = {
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
            "containers": {
                "cna": {"metrics": [{"cvssV4_0": {"version": "4.0", "baseScore": 5.1, "vectorString": BASE}}]}
            },
        }
        fact = parse_cna(json.dumps(payload).encode())
    else:
        payload = {
            "cve": {
                "id": "CVE-2026-12345",
                "metrics": {
                    "cvssMetricV40": [
                        {
                            "source": "synthetic",
                            "cvssData": {"version": "4.0", "baseScore": 5.1, "vectorString": BASE},
                        }
                    ]
                },
            }
        }
        fact = parse_nvd(json.dumps(payload).encode())
    assert fact.metrics[0].version == "4.0"
    assert fact.metrics[0].vector == BASE


def test_all_base_combinations_match_pinned_official_javascript() -> None:
    names = [name for name, _ in ORDERED_VALUES[:11]]
    assert len(EXPECTED_SCORES) == 104976
    for values, expected in zip(product(*OPTIONS), EXPECTED_SCORES, strict=True):
        vector = "CVSS:4.0/" + "/".join(f"{name}:{value}" for name, value in zip(names, values, strict=True))
        assert base_score(vector) == expected / 10, vector


@pytest.mark.parametrize(
    "optional,expected",
    [("", 5.1), ("/E:U", 1.2), ("/CR:L/IR:L/AR:L", 5.1), ("/MAV:P/MSI:S", 5.9), ("/S:P", 5.1)],
)
def test_optional_metrics_do_not_replace_base_score(optional: str, expected: float) -> None:
    vector = BASE + optional
    assert base_score(vector) == 5.1
    # JSON baseScore remains Base; the complete vector is retained separately.
    assert CvssFact(score=5.1, vector=vector, version="4.0", source="synthetic").vector == vector
    assert vector_score(vector) == expected


def test_complete_vectors_match_pinned_official_javascript() -> None:
    reference = json.loads((Path(__file__).parents[1] / "fixtures/cvss4_optional_reference.json").read_text())
    assert reference["reference_commit"] == "c5b0d409ae9f57c44264c6ce5f27d89298e1d32a"
    assert len(reference["cases"]) == 390
    for vector, expected, expected_base in reference["cases"]:
        assert vector_score(vector) == expected, vector
        assert base_score(vector) == expected_base, vector


@pytest.mark.parametrize(
    "optional,expected",
    [
        ("", "CVSS-B"),
        ("/E:X/CR:X", "CVSS-B"),
        ("/E:A", "CVSS-BT"),
        ("/CR:H", "CVSS-BE"),
        ("/E:U/MSI:S", "CVSS-BTE"),
        ("/S:P/AU:Y", "CVSS-B"),
    ],
)
def test_nomenclature_uses_explicit_non_undefined_groups(optional: str, expected: str) -> None:
    assert score_scope(BASE + optional) == expected


def test_threat_score_cannot_replace_declared_base_score() -> None:
    with pytest.raises(ValueError, match="Base metrics"):
        CvssFact(score=1.2, vector=BASE + "/E:U", version="4.0", source="synthetic")


@pytest.mark.parametrize("score_function", [base_score, vector_score, score_scope])
def test_complete_scoring_does_not_hide_invalid_optional_metrics(score_function) -> None:
    with pytest.raises(ValueError):
        score_function(BASE + "/E:U/E:A")


@pytest.mark.parametrize("score", [0.0, 5.0, 5.2, 6.0, 10.0])
def test_mismatched_score_is_rejected(score: float) -> None:
    with pytest.raises(ValueError, match="CVSS4 base score"):
        CvssFact(score=score, vector=BASE, version="4.0", source="synthetic")


def test_zero_impact_and_maximum_and_js_rounding() -> None:
    assert base_score(BASE.replace("VC:L/VI:L", "VC:N/VI:N")) == 0.0
    maximum = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    assert base_score(maximum) == 10.0
    assert base_score(maximum.replace("SC:H/SI:H/SA:H", "SC:N/SI:N/SA:N")) == 9.3


def test_projection_rejects_unchecked_score_copy() -> None:
    metric = CvssFact(score=5.1, vector=BASE, version="4.0", source="synthetic")
    fact = CveFact(cve_id="CVE-2026-12345", authority="CNA", metrics=(metric,))
    forged = fact.model_copy(update={"metrics": (metric.model_copy(update={"score": 6.0}),)})
    with pytest.raises(ValueError, match="CVSS4 base score"):
        cve_projection(forged)


def test_resolver_rejects_invalid_unselected_old_candidate() -> None:
    metric = CvssFact(score=5.1, vector=BASE, version="4.0", source="synthetic")
    fact = CveFact(
        cve_id="CVE-2026-12345",
        authority="CNA",
        metrics=(metric,),
        modified_at=datetime(2026, 2, 1, tzinfo=UTC),
    )
    evidence = Evidence(
        source_id="synthetic",
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 2, 1, tzinfo=UTC),
        parser_version="synthetic-v1",
        locator="https://fixture.invalid/cvss4",
    )
    old = fact.model_copy(
        update={
            "modified_at": datetime(2026, 1, 1, tzinfo=UTC),
            "metrics": (metric.model_copy(update={"score": 6.0}),),
        }
    )
    with pytest.raises(ValueError, match="CVSS4 base score"):
        resolve_cve(
            (
                FactAssertion(fact=old, evidence=evidence),
                FactAssertion(fact=fact, evidence=evidence),
            )
        )


def test_cvss4_is_selected_by_existing_version_policy() -> None:
    v3 = CvssFact(
        score=9.8,
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        version="3.1",
        source="synthetic",
    )
    v4 = CvssFact(score=5.1, vector=BASE, version="4.0", source="synthetic")
    fact = CveFact(cve_id="CVE-2026-12345", authority="CNA", metrics=(v3, v4))
    projected = cve_projection(fact)
    assert (projected["cvss_score"], projected["cvss_version"], projected["cvss_vector"]) == (
        5.1,
        "4.0",
        BASE,
    )


@pytest.mark.parametrize("parser", ["cna", "nvd"])
def test_parsers_reject_inconsistent_cvss4_scores(parser: str) -> None:
    metric = {"version": "4.0", "baseScore": 6.0, "vectorString": BASE}
    if parser == "cna":
        payload = {
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
            "containers": {"cna": {"metrics": [{"cvssV4_0": metric}]}},
        }
        parse = parse_cna
    else:
        payload = {
            "cve": {
                "id": "CVE-2026-12345",
                "metrics": {"cvssMetricV40": [{"source": "synthetic", "cvssData": metric}]},
            }
        }
        parse = parse_nvd
    with pytest.raises(ValueError, match="CVSS4 base score"):
        parse(json.dumps(payload).encode())
