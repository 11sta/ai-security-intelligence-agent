"""Version-specific NVD severity bands, not synthetic human truth labels."""

import pytest

from pipeline.enrich.cve import CveFact, CvssFact, cve_projection, severity


@pytest.mark.parametrize("version", ["2.0", "3.0", "3.1", "4.0"])
@pytest.mark.parametrize("score", [None, 0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0])
def test_version_boundaries(score, version):
    if score is None:
        expected = "unknown"
    elif score == 0 and version != "2.0":
        expected = "none"
    elif score < 4:
        expected = "low"
    elif score < 7:
        expected = "medium"
    elif score < 9 or version == "2.0":
        expected = "high"
    else:
        expected = "critical"
    assert severity(score, version=version) == expected


@pytest.mark.parametrize("score", [None, 0, 0.1, 3.9, 4, 6.9, 7, 8.9, 9, 10])
def test_legacy_one_argument_calls_keep_modern_bands(score):
    assert severity(score) == severity(score, version="3.1")


@pytest.mark.parametrize("version", ["2.0", "3.0", "3.1", "4.0"])
@pytest.mark.parametrize("score", [True, False, -0.1, 10.1, float("nan"), float("inf")])
def test_invalid_scores_are_not_assigned_a_band(score, version):
    with pytest.raises(ValueError, match="invalid CVSS score"):
        severity(score, version=version)


@pytest.mark.parametrize("version", ["", "unknown", "2", "5.0"])
@pytest.mark.parametrize("score", [None, 0, 10])
def test_unrecognised_version_cannot_silently_choose_a_scale(score, version):
    with pytest.raises(ValueError, match="supported CVSS version"):
        severity(score, version=version)


@pytest.mark.parametrize(
    "vector,score,expected",
    [("AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0, "high"), ("AV:L/AC:H/Au:M/C:N/I:N/A:N", 0.0, "low")],
)
def test_cve_projection_uses_its_metric_version_without_changing_the_fact(vector, score, expected):
    metric = CvssFact(version="2.0", vector=vector, score=score, source="synthetic")
    fact = CveFact(cve_id="CVE-2026-99999", authority="CNA", metrics=(metric,))
    output = cve_projection(fact)
    assert output["severity"] == expected
    assert output["cvss_score"] == score and output["cvss_version"] == "2.0"
    assert fact.metrics == (metric,)
