"""Synthetic vector validation and independent formula checks; no ground truth."""

import itertools
import json
import math

import pytest

from pipeline.enrich.cve import CveFact, CvssFact, cve_projection, parse_cna, parse_nvd
from pipeline.enrich.cvss3 import base_score

BASE = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.mark.parametrize("version", ["3.0", "3.1"])
@pytest.mark.parametrize(
    "metrics,score",
    [
        (BASE, 9.8),
        (BASE.replace("PR:N", "PR:L"), 8.8),
        (BASE.replace("PR:N", "PR:L").replace("S:U", "S:C"), 9.9),
        (BASE.replace("PR:N", "PR:H").replace("S:U", "S:C"), 9.1),
        (BASE.replace("S:U", "S:C"), 10.0),
        (BASE.replace("I:H/A:H", "I:N/A:N"), 7.5),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        (BASE.replace("C:H/I:H/A:H", "C:N/I:N/A:N"), 0.0),
    ],
)
def test_base_known_scores(version, metrics, score):
    vector = f"CVSS:{version}/{metrics}"
    assert base_score(vector, version=version) == score
    assert (
        CvssFact(score=score, vector=vector, version=version, source="synthetic").vector == vector
    )


def test_order_and_optional_metrics_do_not_change_base_score():
    vector = "CVSS:3.1/" + "/".join(reversed(BASE.split("/")))
    optional = "/E:U/RL:O/RC:R/CR:H/IR:M/AR:L/MAV:P/MAC:H/MPR:H/MUI:R/MS:C/MC:N/MI:N/MA:N"
    assert base_score(vector + optional, version="3.1") == 9.8
    assert base_score(vector + optional.replace(":H", ":X"), version="3.1") == 9.8


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:3.1/AV:N",
        "CVSS:3.1/" + BASE + "/AV:N",
        "CVSS:3.1/" + BASE + "/E:H/E:H",
        "CVSS:3.1/" + BASE + "/UNKNOWN:N",
        "CVSS:3.1/" + BASE + "/",
        "CVSS:3.1/" + BASE + "/E:Z",
        "CVSS:3.1/" + BASE.replace("AV:N", "AV:X"),
        "CVSS:3.1/" + BASE.replace("PR:N", "PR:NN"),
        "CVSS:3.1/" + BASE.replace("AV:N", "av:N"),
        "CVSS:3.1/" + BASE + "/E:H\n",
        " CVSS:3.1/" + BASE,
        "CVSS:3.0/" + BASE,
        "CVSS:4.0/" + BASE,
        "CVSS:3.1/" + BASE + "/E:H:U",
        "CVSS:3.1/" + BASE.replace("I:H/", ""),
    ],
)
def test_incomplete_unknown_duplicate_or_noncanonical_refused(vector):
    with pytest.raises(ValueError):
        base_score(vector, version="3.1")


def test_declared_score_is_not_replaced_or_temporal_score_accepted():
    with pytest.raises(ValueError, match="base score differs"):
        CvssFact(score=9.7, vector="CVSS:3.1/" + BASE, version="3.1", source="synthetic")
    with pytest.raises(ValueError, match="base score differs"):
        CvssFact(
            score=8.2,
            vector="CVSS:3.1/" + BASE + "/E:U/RL:O/RC:R",
            version="3.1",
            source="synthetic",
        )
    assert (
        CvssFact(
            score=9.8, vector="CVSS:3.1/" + BASE + "/E:X", version="3.1", source="synthetic"
        ).score
        == 9.8
    )


@pytest.mark.parametrize("parser", ["cna", "nvd"])
def test_actual_cna_nvd_extractors_reject_wrong_declared_score(parser):
    metric = {"version": "3.1", "baseScore": 9.8, "vectorString": "CVSS:3.1/" + BASE}
    if parser == "cna":
        payload = {
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
            "containers": {"cna": {"metrics": [{"cvssV3_1": metric}]}},
        }
        extractor = parse_cna
    else:
        payload = {
            "cve": {
                "id": "CVE-2026-12345",
                "metrics": {"cvssMetricV31": [{"source": "synthetic", "cvssData": metric}]},
            }
        }
        extractor = parse_nvd
    assert extractor(json.dumps(payload).encode()).metrics[0].score == 9.8
    metric["baseScore"] = 9.7
    with pytest.raises(ValueError, match="base score differs"):
        extractor(json.dumps(payload).encode())


def test_projection_cannot_bypass_checks_with_unvalidated_model_copy():
    metric = CvssFact(score=9.8, vector="CVSS:3.1/" + BASE, version="3.1", source="synthetic")
    fact = CveFact(cve_id="CVE-2026-12345", authority="CNA", metrics=(metric,))
    assert cve_projection(fact)["cvss_score"] == 9.8
    forged = fact.model_copy(update={"metrics": (metric.model_copy(update={"score": 9.7}),)})
    with pytest.raises(ValueError, match="base score differs"):
        cve_projection(forged)


def test_nvd_key_must_match_declared_cvss3_version():
    payload = {
        "cve": {
            "id": "CVE-2026-12345",
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "synthetic",
                        "cvssData": {
                            "version": "3.0",
                            "baseScore": 9.8,
                            "vectorString": "CVSS:3.0/" + BASE,
                        },
                    }
                ]
            },
        }
    }
    with pytest.raises(ValueError, match="format/version disagree"):
        parse_nvd(json.dumps(payload).encode())


def test_all_base_combinations_against_independent_float_reference():
    # Independent standard float implementation with FIRST appendix A rounding.
    # This is synthetic equation parity, not labels or vulnerability assessments.
    for values in itertools.product("NALP", "LH", "NLH", "NR", "UC", "HLN", "HLN", "HLN"):
        av, ac, pr, ui, scope, c, i, a = values
        impacts = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - impacts[c]) * (1 - impacts[i]) * (1 - impacts[a])
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        exploit = (
            8.22
            * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[av]
            * {"L": 0.77, "H": 0.44}[ac]
            * {"N": 0.85, "L": 0.62 if scope == "U" else 0.68, "H": 0.27 if scope == "U" else 0.5}[
                pr
            ]
            * {"N": 0.85, "R": 0.62}[ui]
        )
        raw = min(impact + exploit if scope == "U" else 1.08 * (impact + exploit), 10)
        scaled = round(raw * 100000)
        expected = (
            0.0
            if impact <= 0
            else (scaled / 100000 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10)
        )
        metrics = "/".join(
            f"{key}:{value}"
            for key, value in zip(("AV", "AC", "PR", "UI", "S", "C", "I", "A"), values, strict=True)
        )
        for version in ("3.0", "3.1"):
            assert base_score(f"CVSS:{version}/{metrics}", version=version) == expected
