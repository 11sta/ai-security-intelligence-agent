"""Synthetic CWE identities and absence; not taxonomy membership or labels."""

import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact, cve_projection, parse_cna, parse_nvd
from pipeline.enrich.cwe import extract_cwes, validate_cwe_id
from pipeline.enrich.resolver import FactAssertion, resolve_cve


def parse(parser, items):
    if parser == "cna":
        payload = {
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
            "containers": {"cna": {"problemTypes": [{"descriptions": items}]}},
        }
        return parse_cna(json.dumps(payload).encode())
    payload = {"cve": {"id": "CVE-2026-12345", "weaknesses": [{"description": items}]}}
    return parse_nvd(json.dumps(payload).encode())


@pytest.mark.parametrize(
    "value,error",
    [
        (None, TypeError),
        (True, TypeError),
        (79, TypeError),
        ({"id": 79}, TypeError),
        ("", ValueError),
        ("CWE-0", ValueError),
        ("CWE-079", ValueError),
        ("CWE-７９", ValueError),
        ("cwe-79", ValueError),
        ("CWE-79\n", ValueError),
        ("CWE-79;DROP", ValueError),
        ("CWE-100000", ValueError),
        ("NVD-CWE-noinfo", ValueError),
    ],
)
def test_bad_identity_not_coerced_or_silently_dropped(value, error):
    with pytest.raises(error):
        validate_cwe_id(value)
    with pytest.raises(error):
        parse("cna", [{"cweId": value}])


@pytest.mark.parametrize("parser", ["cna", "nvd"])
def test_multiple_ids_deduplicate_roundtrip_and_project(parser):
    fact = parse(parser, [{"value": "CWE-89"}, {"value": "CWE-79"}, {"value": "CWE-89"}])
    assert fact.cwe_ids == ("CWE-79", "CWE-89")
    assert cve_projection(fact)["cwe_ids"] == ["CWE-79", "CWE-89"]
    assert cve_projection(fact)["enrichment_steps"]["cwe"] is True
    assert CveFact.model_validate_json(fact.model_dump_json()) == fact


@pytest.mark.parametrize("marker", ["NVD-CWE-noinfo", "NVD-CWE-Other"])
def test_known_unknown_markers_not_fake_id_or_completed_step(marker):
    fact = parse("nvd", [{"value": marker}])
    assert fact.cwe_ids == ()
    result = cve_projection(fact)
    assert "cwe_ids" not in result and "cwe" not in result["enrichment_steps"]
    assert parse("nvd", [{"value": marker}, {"value": "CWE-79"}]).cwe_ids == ("CWE-79",)


def test_cna_prose_not_guessed_explicit_id_has_priority():
    assert parse("cna", [{"description": "CWE-79 mentioned, not assigned"}]).cwe_ids == ()
    assert parse("cna", [{"value": "Unclassified weakness"}]).cwe_ids == ()
    assert parse("cna", [{"cweId": "CWE-89", "value": "CWE-79"}]).cwe_ids == ("CWE-89",)
    with pytest.raises(ValueError):
        parse("cna", [{"cweId": "", "value": "CWE-79"}])


@pytest.mark.parametrize(
    "value", ["NVD-CWE-other", "CWE-79 SQL injection", "cwe-79", "unclassified"]
)
def test_bad_nvd_value_not_documented_unknown(value):
    with pytest.raises(ValueError):
        parse("nvd", [{"value": value}])


@pytest.mark.parametrize(
    "groups,error",
    [
        (None, TypeError),
        ({}, TypeError),
        ([None], TypeError),
        ([{}], ValueError),
        ([{"description": None}], TypeError),
        ([{"description": [79]}], TypeError),
        ([{"description": [{}]}], ValueError),
    ],
)
def test_bad_shape_not_empty_success(groups, error):
    with pytest.raises(error):
        extract_cwes(groups, cna=False)


def test_budget_checked_before_deduplication():
    with pytest.raises(ValueError, match="budget"):
        extract_cwes([{"description": [{"value": "CWE-79"}] * 1001}], cna=False)
    with pytest.raises(ValueError, match="budget"):
        CveFact(cve_id="CVE-2026-12345", authority="NVD", cwe_ids=("CWE-79",) * 1001)


def test_copied_bad_ids_refused_even_in_old_candidate():
    valid = parse("cna", [{"cweId": "CWE-79"}])
    older = valid.model_copy(
        update={"cwe_ids": ("CWE-0",), "modified_at": datetime(2026, 1, 1, tzinfo=UTC)}
    )
    newer = valid.model_copy(update={"modified_at": datetime(2026, 2, 1, tzinfo=UTC)})
    proof = Evidence(
        source_id="synthetic_cna",
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 2, 1, tzinfo=UTC),
        parser_version="test",
        locator="https://fixture.invalid/cna",
    )
    with pytest.raises(ValueError):
        cve_projection(older)
    base = FactAssertion(fact=valid, evidence=proof)
    with pytest.raises(ValueError):
        resolve_cve(
            (base.model_copy(update={"fact": older}), base.model_copy(update={"fact": newer}))
        )


def test_absence_not_no_weakness_claim():
    assert extract_cwes([], cna=True) == extract_cwes([], cna=False) == ()
    assert "cwe_ids" not in cve_projection(CveFact(cve_id="CVE-2026-12345", authority="CNA"))
