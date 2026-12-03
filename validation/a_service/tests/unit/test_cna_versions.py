"""Synthetic source-version declarations, not inferred fixes or ground truth."""

import copy
import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact, cve_projection, parse_cna
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.enrich.versions import validate_version_entry

RANGE = {"version": "1.0", "status": "affected", "versionType": "semver", "lessThan": "2.*"}


def payload(entries, **product_updates):
    return {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "affected": [
                    {
                        "vendor": "Synthetic",
                        "product": "Test",
                        "versions": entries,
                        **product_updates,
                    }
                ]
            }
        },
    }


def evidence():
    return Evidence(
        source_id="synthetic_cna",
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version="test",
        locator="https://fixture.invalid/cna",
    )


@pytest.mark.parametrize(
    "entry",
    [
        {"version": "1", "status": "affected"},
        {"version": "1", "status": "unaffected", "versionType": "custom"},
        {"version": "unknown", "status": "unknown"},
        RANGE,
        {"version": "0", "status": "affected", "versionType": "git", "lessThanOrEqual": "abc123"},
        {
            **RANGE,
            "changes": [{"at": "1.8", "status": "unknown"}, {"at": "1.4", "status": "unaffected"}],
        },
    ],
)
def test_valid_declarations_preserve_strings_boundaries_and_order(entry):
    before = copy.deepcopy(entry)
    assert validate_version_entry(entry) is None
    fact = parse_cna(json.dumps(payload([entry], defaultStatus="unknown")).encode())
    retained = fact.version_facts[0]
    assert all(retained[key] == value for key, value in entry.items())
    assert retained["default_status"] == "unknown"
    assert entry == before
    assert fact.fixed_versions == ()
    result = cve_projection(fact)
    assert "fixed_versions" not in result
    if entry["status"] != "affected":
        assert "affected_versions" not in result


@pytest.mark.parametrize(
    "entry,error",
    [
        ("1.0", TypeError),
        ({"version": "1"}, ValueError),
        ({"status": "affected"}, ValueError),
        ({"version": True, "status": "affected"}, TypeError),
        ({"version": "", "status": "affected"}, ValueError),
        ({"version": "1\x00", "status": "affected"}, ValueError),
        ({"version": "1" * 1025, "status": "affected"}, ValueError),
        ({"version": "1", "status": "fixed"}, ValueError),
        ({"version": "1", "status": True}, TypeError),
        ({"version": "1", "status": "affected", "lessThan": "2"}, ValueError),
        ({**RANGE, "lessThanOrEqual": "2"}, ValueError),
        ({**RANGE, "lessThan": None}, TypeError),
        ({**RANGE, "versionType": ""}, ValueError),
        ({**RANGE, "versionType": "v" * 129}, ValueError),
        ({**RANGE, "unexpected": "1"}, ValueError),
        ({**RANGE, "changes": []}, ValueError),
        ({**RANGE, "changes": [{"at": "1.2"}]}, ValueError),
        ({**RANGE, "changes": [{"at": "1.2", "status": "fixed"}]}, ValueError),
        ({**RANGE, "changes": [{"at": "1.2", "status": "unknown", "extra": 1}]}, ValueError),
        ({**RANGE, "changes": [{"at": "1.2", "status": "affected"}] * 2}, ValueError),
        (
            {
                **RANGE,
                "changes": [
                    {"at": "1.2", "status": "affected"},
                    {"at": "1.2", "status": "unaffected"},
                ],
            },
            ValueError,
        ),
        (
            {
                "version": "1",
                "status": "affected",
                "changes": [{"at": "2", "status": "unaffected"}],
            },
            ValueError,
        ),
    ],
)
def test_invalid_declarations_refused_not_coerced_or_partially_exported(entry, error):
    with pytest.raises(error):
        validate_version_entry(entry)
    with pytest.raises(error):
        parse_cna(json.dumps(payload([entry])).encode())


def test_changes_budget_and_retained_entry_budget_no_truncation():
    entry = {**RANGE, "changes": [{"at": str(i), "status": "unknown"} for i in range(101)]}
    with pytest.raises(ValueError, match="bounded"):
        validate_version_entry(entry)
    with pytest.raises(ValueError, match="budget"):
        parse_cna(json.dumps(payload([RANGE] * 5001)).encode())


@pytest.mark.parametrize(
    "status,error", [("fixed", ValueError), (False, TypeError), ("", ValueError)]
)
def test_invalid_product_default_status_not_ignored(status, error):
    with pytest.raises(error):
        parse_cna(json.dumps(payload([], defaultStatus=status)).encode())


def test_whole_product_batch_validated_before_any_fact_returned():
    raw = payload([RANGE])
    raw["containers"]["cna"]["affected"].append(
        {"vendor": "Other", "product": "Test", "versions": [{"version": "2", "status": "fixed"}]}
    )
    with pytest.raises(ValueError):
        parse_cna(json.dumps(raw).encode())


def test_unaffected_unknown_and_changes_never_guessed_as_fixed():
    fact = parse_cna(
        json.dumps(
            payload(
                [
                    RANGE,
                    {"version": "2", "status": "unaffected"},
                    {"version": "3", "status": "unknown"},
                ]
            )
        ).encode()
    )
    assert len(fact.version_facts) == 3 and len(fact.affected_versions) == 1
    assert fact.fixed_versions == () and "fixed_versions" not in cve_projection(fact)


def test_unknown_version_order_not_guessed_or_ranges_expanded():
    # These declarations are preserved, not asserted to be correctly ordered.
    # A lexical/semver comparison would invent semantics for a custom scheme.
    entry = {"version": "zz", "status": "affected", "versionType": "custom", "lessThan": "aa"}
    fact = parse_cna(json.dumps(payload([entry])).encode())
    assert fact.version_facts[0]["lessThan"] == "aa"
    assert len(fact.affected_versions) == 1


def test_unchecked_copy_refused_in_projection_and_resolver_including_old_candidate():
    checked = parse_cna(json.dumps(payload([RANGE])).encode())
    invalid = checked.model_copy(
        update={
            "version_facts": ({"version": "1", "status": "affected", "lessThan": "2"},),
            "modified_at": datetime(2026, 1, 1, tzinfo=UTC),
        }
    )
    newer = checked.model_copy(update={"modified_at": datetime(2026, 2, 1, tzinfo=UTC)})
    with pytest.raises(ValueError, match="versionType"):
        cve_projection(invalid)
    with pytest.raises(ValueError, match="versionType"):
        resolve_cve(
            (
                FactAssertion(fact=checked, evidence=evidence()).model_copy(
                    update={"fact": invalid}
                ),
                FactAssertion(fact=newer, evidence=evidence()),
            )
        )


def test_nvd_version_facts_keep_separate_shape_contract():
    fact = CveFact(
        cve_id="CVE-2026-12345",
        authority="NVD",
        version_facts=({"criteria": "synthetic", "vulnerable": True},),
    )
    assert cve_projection(fact)["cve_id"] == fact.cve_id
