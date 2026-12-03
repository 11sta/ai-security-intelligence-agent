"""Synthetic CVSS2 formula/contract regressions, never manual ground truth."""

import itertools
import json
import math

import pytest

from pipeline.enrich.cve import CveFact, CvssFact, cve_projection, parse_cna, parse_nvd
from pipeline.enrich.cvss2 import VALUES, base_score

BASE = "AV:N/AC:L/Au:N/C:C/I:C/A:C"


@pytest.mark.parametrize("prefix", ["", "CVSS:2.0/"])
@pytest.mark.parametrize(
    "metrics,score",
    [
        (BASE, 10.0),
        ("AV:N/AC:L/Au:N/C:N/I:N/A:C", 7.8),
        ("AV:L/AC:H/Au:N/C:C/I:C/A:C", 6.2),
        ("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5),
        ("AV:L/AC:H/Au:M/C:N/I:N/A:N", 0.0),
    ],
)
def test_known_base_scores_and_vector_spelling_preserved(prefix, metrics, score):
    vector = prefix + metrics
    assert base_score(vector, version="2.0") == score
    metric = CvssFact(score=score, vector=vector, version="2.0", source="synthetic")
    assert metric.vector == vector and metric.score == score


def test_all_729_base_combinations_against_independent_float_formula():
    # Formula parity only: not labels, real data or a vulnerability assessment.
    for values in itertools.product("LAN", "HML", "MSN", "NPC", "NPC", "NPC"):
        av, ac, au, c, i, a = values
        weights = {"N": 0.0, "P": 0.275, "C": 0.660}
        impact = 10.41 * (1 - (1 - weights[c]) * (1 - weights[i]) * (1 - weights[a]))
        exploit = (
            20
            * {"L": 0.395, "A": 0.646, "N": 1.0}[av]
            * {"H": 0.35, "M": 0.61, "L": 0.71}[ac]
            * {"M": 0.45, "S": 0.56, "N": 0.704}[au]
        )
        raw = (0.6 * impact + 0.4 * exploit - 1.5) * (0 if impact == 0 else 1.176)
        expected = math.floor(raw * 10 + 0.5) / 10
        vector = "/".join(
            f"{key}:{value}"
            for key, value in zip(("AV", "AC", "Au", "C", "I", "A"), values, strict=True)
        )
        assert 0 <= expected <= 10
        assert base_score(vector, version="2.0") == expected
        assert base_score("CVSS:2.0/" + vector, version="2.0") == expected


def test_order_and_all_optional_values_preserve_base():
    vector = "/".join(reversed(BASE.split("/")))
    for key in ("E", "RL", "RC", "CDP", "TD", "CR", "IR", "AR"):
        for value in VALUES[key]:
            assert base_score(f"{vector}/{key}:{value}", version="2.0") == 10.0
    optional = "/E:POC/RL:OF/RC:UR/CDP:LM/TD:M/CR:H/IR:L/AR:ND"
    assert base_score(vector + optional, version="2.0") == 10.0
    assert (
        CvssFact(score=10, vector=vector + optional, version="2.0", source="test").vector
        == vector + optional
    )


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "AV:N",
        BASE.replace("Au:N/", ""),
        BASE + "/AV:N",
        BASE + "/E:ND/E:ND",
        BASE + "/UNKNOWN:N",
        BASE + "/",
        BASE.replace("AV:N", "AV:ND"),
        BASE.replace("Au:N", "AU:N"),
        BASE.replace("Au:N", "Au:X"),
        BASE.replace("C:C", "C:H"),
        BASE.replace("AC:L", "AC:Low"),
        BASE + "/E:P",
        BASE + "/RL:O",
        BASE + "/RC:R",
        BASE + "/CDP:M",
        BASE + "/TD:LM",
        BASE + "/AR:X",
        BASE + "/E:H:U",
        BASE + "/E:ND\n",
        " " + BASE,
        "(" + BASE + ")",
        "CVSS:3.1/" + BASE,
        "CVSS:2.0",
        "CVSS:2.0//" + BASE,
        BASE + "/E:ND" * 60,
    ],
)
def test_incomplete_ambiguous_noncanonical_or_overbudget_refused(vector):
    with pytest.raises(ValueError):
        base_score(vector, version="2.0")


@pytest.mark.parametrize("version", ["2", "3.0", "3.1", "4.0", ""])
def test_other_declared_versions_refused(version):
    with pytest.raises(ValueError, match="declared version"):
        base_score(BASE, version=version)


def test_base_not_temporal_or_roundup_and_no_automatic_correction():
    # FIRST example 3.3.1 rounds to nearest 7.8; CVSS3 Roundup would give 7.9.
    vector = "AV:N/AC:L/Au:N/C:N/I:N/A:C/E:F/RL:OF/RC:C"
    assert base_score(vector, version="2.0") == 7.8
    for score in (7.9, 6.4):
        with pytest.raises(ValueError, match="CVSS2 base score differs"):
            CvssFact(score=score, vector=vector, version="2.0", source="test")


def payload_for(parser, metric):
    if parser == "cna":
        return {
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
            "containers": {"cna": {"metrics": [{"cvssV2_0": metric}]}},
        }
    return {
        "cve": {
            "id": "CVE-2026-12345",
            "metrics": {"cvssMetricV2": [{"source": "synthetic", "cvssData": metric}]},
        }
    }


@pytest.mark.parametrize("parser,extractor", [("cna", parse_cna), ("nvd", parse_nvd)])
def test_actual_extractors_and_projection_keep_valid_original_refuse_bad_score(parser, extractor):
    metric = {"version": "2.0", "baseScore": 10.0, "vectorString": BASE}
    fact = extractor(json.dumps(payload_for(parser, metric)).encode())
    projected = cve_projection(fact)
    assert projected["cvss_score"] == 10.0
    assert projected["cvss_vector"] == BASE and projected["cvss_version"] == "2.0"
    assert fact.metrics[0].source in {"CNA", "synthetic"}
    metric["baseScore"] = 9.9
    with pytest.raises(ValueError, match="CVSS2 base score differs"):
        extractor(json.dumps(payload_for(parser, metric)).encode())


@pytest.mark.parametrize("parser,extractor", [("cna", parse_cna), ("nvd", parse_nvd)])
def test_source_metric_key_must_match_declared_version(parser, extractor):
    metric = {
        "version": "3.1",
        "baseScore": 9.8,
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }
    with pytest.raises(ValueError, match="format/version disagree"):
        extractor(json.dumps(payload_for(parser, metric)).encode())


@pytest.mark.parametrize("update", [{"score": 9.9}, {"vector": "AV:N"}])
def test_unchecked_copy_cannot_bypass_projection_even_when_not_selected(update):
    valid = CvssFact(score=10, vector=BASE, version="2.0", source="test")
    newer = CvssFact(
        score=9.8,
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        version="3.1",
        source="test",
    )
    fact = CveFact(cve_id="CVE-2026-12345", authority="CNA", metrics=(valid, newer))
    assert cve_projection(fact)["cvss_score"] == 9.8
    copied = fact.model_copy(update={"metrics": (valid.model_copy(update=update), newer)})
    with pytest.raises(ValueError):
        cve_projection(copied)
