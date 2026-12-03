"""Synthetic declarations exercise boundaries, ambiguity and provenance, not GT."""

import copy
import hashlib
import json
from datetime import UTC, datetime

import pytest

from pipeline.asset_assessment_cli import assess_inventory
from pipeline.contracts import Evidence
from pipeline.enrich.asset_match import AssetIdentity, assess_asset
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.resolver import FactAssertion

CVE = "CVE-2026-12345"


def payload(entries=None, **updates):
    product = {
        "vendor": "Example",
        "product": "Package",
        "defaultStatus": "unaffected",
        "versions": entries
        if entries is not None
        else [{"version": "0", "lessThan": "1.3.0", "versionType": "semver", "status": "affected"}],
        **updates,
    }
    return json.dumps(
        {
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": CVE, "state": "PUBLISHED"},
            "containers": {"cna": {"affected": [product]}},
        }
    ).encode()


def evidence(raw):
    return Evidence(
        source_id="synthetic",
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version="pipeline-cna-asset-v1",
        locator="https://fixture.invalid/cna",
    )


def assess(version="1.2.0", raw=None, **asset_updates):
    content = raw if raw is not None else payload()
    assertion = FactAssertion(fact=parse_cna(content), evidence=evidence(content))
    asset = AssetIdentity(
        id="synthetic-asset", vendor="example", product="package", version=version, **asset_updates
    )
    return assess_asset(asset, CVE, (assertion,))


@pytest.mark.parametrize(
    ("version", "status"),
    [
        ("0.0.0", "affected_candidate"),
        ("1.2.0", "affected_candidate"),
        ("1.3.0", "not_affected"),
        ("1.10.0", "not_affected"),
        ("1.3.0rc1", "unknown"),
        ("1.3.0-rc.1", "unknown"),
        ("latest", "unknown"),
        (None, "unknown"),
        ("01.2.0", "unknown"),
        ("1.2.3.4", "unknown"),
    ],
)
def test_release_boundaries_and_unsupported_versions(version, status):
    assert assess(version).status == status


def test_inclusive_bound_and_lower_bound():
    raw = payload(
        [{"version": "1.0.0", "lessThanOrEqual": "1.3.0", "versionType": "semver", "status": "affected"}]
    )
    assert assess("1.3.0", raw).status == "affected_candidate"
    assert assess("0.9.0", raw).status == "not_affected"


@pytest.mark.parametrize("version_type", ["custom", "git", "rpm", "python"])
def test_other_version_schemes_are_never_guessed(version_type):
    raw = payload([{"version": "0", "lessThan": "1.3.0", "versionType": version_type, "status": "affected"}])
    assert assess(raw=raw).status == "unknown"


def test_display_string_is_not_a_comparison_expression():
    raw = payload([{"version": "<1.3.0", "status": "affected"}])
    assert assess(raw=raw).status == "unknown"


def test_absence_of_default_does_not_imply_unaffected():
    raw = payload(defaultStatus="unknown")
    assert assess("2.0.0", raw).status == "unknown"


def test_status_changes_are_applied_by_version_not_source_order():
    raw = payload(
        [
            {
                "version": "0",
                "lessThan": "2.0.0",
                "versionType": "semver",
                "status": "affected",
                "changes": [{"at": "1.7.0", "status": "affected"}, {"at": "1.4.0", "status": "unaffected"}],
            }
        ]
    )
    assert assess("1.5.0", raw).status == "not_affected"
    assert assess("1.7.0", raw).status == "affected_candidate"


def test_overlaps_and_uncomparable_changes_fail_closed():
    entry = {"version": "0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected"}
    assert assess(raw=payload([entry, {**entry, "status": "unaffected"}])).status == "unknown"
    assert (
        assess(raw=payload([{**entry, "changes": [{"at": "3.0.0", "status": "unaffected"}]}])).status
        == "unknown"
    )
    assert (
        assess(
            raw=payload(
                [
                    {
                        **entry,
                        "changes": [
                            {"at": "1.0", "status": "affected"},
                            {"at": "1.0.0", "status": "unaffected"},
                        ],
                    }
                ]
            )
        ).status
        == "unknown"
    )


def test_vendor_alias_and_missing_source_identity_require_review():
    assert assess(raw=payload(vendor="Example-Org")).reason == "source_identity_requires_review"
    assert assess(raw=payload(vendor="n/a", product="n/a")).status == "unknown"
    assert assess(raw=payload(product="package-extra")).status == "different_product"


def test_inputs_are_not_mutated_and_evidence_is_retained():
    raw = payload()
    assertion = FactAssertion(fact=parse_cna(raw), evidence=evidence(raw))
    previous = copy.deepcopy(assertion.model_dump())
    result = assess_asset(
        AssetIdentity(id="x", vendor="example", product="package", version="1.2.0"), CVE, (assertion,)
    )
    assert result.evidence[0].raw_sha256 == hashlib.sha256(raw).hexdigest()
    assert result.declarations[0]["lessThan"] == "1.3.0"
    assert assertion.model_dump() == previous
    assert "exploitability" in result.limitation


def test_wrong_cve_and_missing_assertions_are_unknown():
    asset = AssetIdentity(id="x", vendor="example", product="package", version="1.2.0")
    raw = payload()
    assertion = FactAssertion(fact=parse_cna(raw), evidence=evidence(raw))
    assert assess_asset(asset, "CVE-2026-99999", (assertion,)).status == "unknown"
    assert assess_asset(asset, CVE, ()).status == "unknown"


def test_csv_replay_requires_hash_and_unique_ids():
    raw = payload()
    inv = "id,vendor,product,version\nx,example,package,1.2.0\ny,example,package,1.3.0\n"
    result = assess_inventory(raw, evidence(raw), inv)
    assert [r["status"] for r in result["results"]] == ["affected_candidate", "not_affected"]
    assert result["database_written"] is False and result["network_used"] is False
    with pytest.raises(ValueError, match="hash mismatch"):
        assess_inventory(raw + b" ", evidence(raw), inv)
    with pytest.raises(ValueError, match="duplicate"):
        assess_inventory(raw, evidence(raw), inv + "x,example,package,1.0.0\n")
    with pytest.raises(ValueError, match="columns"):
        assess_inventory(raw, evidence(raw), "id,version\nx,1.0.0\n")
    with pytest.raises(ValueError, match="duplicate inventory column"):
        assess_inventory(raw, evidence(raw), "id,vendor,product,version,id\nx,example,package,1.0.0,y\n")
