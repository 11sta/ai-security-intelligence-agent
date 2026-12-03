"""Source-scoped repairs: no CNA impersonation or silent loss of retained facts."""

import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact, cve_projection
from pipeline.enrich.github_patch import parse_github_patch
from pipeline.enrich.increment import advance_cve, state_resolution
from pipeline.enrich.resolver import FactAssertion, resolve_cve

ID = "CVE-2026-12345"
GH = "GHSA-2222-3333-4444"


def raw(**updates):
    value = {
        "cve_id": ID,
        "ghsa_id": GH,
        "updated_at": "2026-01-03T00:00:00Z",
        "withdrawn_at": None,
        "vulnerabilities": [
            {
                "package": {"name": "package", "ecosystem": "pip"},
                "first_patched_version": "3.13.0rc0",
                "vulnerable_version_range": "<3.13.0rc0",
            }
        ],
    }
    return json.dumps(value | updates).encode()


def assertion(fact, key="a"):
    return FactAssertion(
        fact=fact,
        evidence=Evidence(
            source_id="github_advisory" if fact.authority == "GHSA" else "cna",
            raw_sha256=key * 64,
            captured_at=datetime(2026, 1, 5, tzinfo=UTC),
            parser_version="test",
            locator="https://fixture.invalid/raw",
        ),
    )


def test_prerelease_and_source_scopes_retained_without_identity_rewrite():
    gh = parse_github_patch(raw(), cve_id=ID, ghsa_id=GH)
    cna = CveFact(
        cve_id=ID,
        authority="CNA",
        title="CNA title",
        description="CNA description",
        modified_at=datetime(2026, 1, 1, tzinfo=UTC),
        affected_versions=("package: <3.14.0",),
    )
    resolved = resolve_cve((assertion(cna), assertion(gh, "b")))
    assert resolved.c_projection["fixed_versions"] == ["package: 3.13.0rc0"]
    assert resolved.c_projection["patch_available"] is True
    assert resolved.c_projection["enrichment_steps"]["fixed_versions"] is True
    assert resolved.c_projection["title"] == cna.title
    assert resolved.c_projection["description"] == cna.description
    assert resolved.c_projection["modified_at"] == cna.modified_at
    assert resolved.c_projection["affected_versions"] == list(cna.affected_versions)
    assert "modified_at" not in cve_projection(gh)
    assert "ghsa_id" not in cna.model_dump(mode="json")


@pytest.mark.parametrize(
    "mutation",
    [
        "withdrawn",
        "missing_version",
        "naive_date",
        "scope",
        "duplicate",
        "bad_package",
        "missing_withdrawal",
        "multiple",
        "oversize",
        "unknown_patch",
    ],
)
def test_unusable_declarations_refused_not_false(mutation):
    value = json.loads(raw())
    if mutation == "withdrawn":
        value["withdrawn_at"] = "2026-01-04T00:00:00Z"
    elif mutation == "missing_version":
        del value["updated_at"]
    elif mutation == "naive_date":
        value["updated_at"] = "2026-01-03T00:00:00"
    elif mutation == "scope":
        value["cve_id"] = "CVE-2026-54321"
    elif mutation == "bad_package":
        value["vulnerabilities"][0]["package"]["name"] = "=malicious"
    elif mutation == "missing_withdrawal":
        del value["withdrawn_at"]
    elif mutation == "unknown_patch":
        value["vulnerabilities"][0]["first_patched_version"] = None
    encoded = json.dumps([value, value] if mutation == "multiple" else value).encode()
    if mutation == "duplicate":
        encoded = b'{"ghsa_id":"x","ghsa_id":"y"}'
    elif mutation == "oversize":
        encoded = b" " * 4_000_001
    with pytest.raises(TypeError if mutation == "missing_version" else ValueError):
        parse_github_patch(encoded, cve_id=ID, ghsa_id=GH)


def test_copy_cannot_smuggle_GH_identity_fields():
    fact = parse_github_patch(raw(), cve_id=ID, ghsa_id=GH)
    with pytest.raises(ValueError, match="restricted"):
        resolve_cve((assertion(fact.model_copy(update={"title": "spoofed CNA"})),))


def test_independent_head_keeps_missing_old_and_refuses_same_version_conflict():
    gh = parse_github_patch(raw(), cve_id=ID, ghsa_id=GH)
    cna = CveFact(
        cve_id=ID, authority="CNA", title="title", modified_at=datetime(2026, 1, 1, tzinfo=UTC)
    )
    state = advance_cve(None, resolve_cve((assertion(cna), assertion(gh, "b"))))
    assert advance_cve(state, resolve_cve((assertion(cna),))) == state
    old = gh.model_copy(
        update={
            "modified_at": datetime(2026, 1, 2, tzinfo=UTC),
            "fixed_versions": ("package: 1.0",),
        }
    )
    assert advance_cve(state, resolve_cve((assertion(old, "c"),))) == state
    conflicting = gh.model_copy(update={"fixed_versions": ("package: 2.0",)})
    with pytest.raises(ValueError, match="conflicting content"):
        advance_cve(state, resolve_cve((assertion(conflicting, "c"),)))
    newer = gh.model_copy(
        update={
            "modified_at": datetime(2026, 1, 4, tzinfo=UTC),
            "fixed_versions": ("package: 4.0rc1",),
        }
    )
    advanced = advance_cve(state, resolve_cve((assertion(newer, "c"),)))
    assert state_resolution(advanced).c_projection["fixed_versions"] == ["package: 4.0rc1"]
    assert state_resolution(advanced).c_projection["modified_at"] == cna.modified_at


def test_distinct_advisory_identities_are_not_silently_replaced():
    first = parse_github_patch(raw(), cve_id=ID, ghsa_id=GH)
    second = first.model_copy(update={"ghsa_id": "GHSA-5555-6666-7777"})
    with pytest.raises(ValueError, match="multiple advisory"):
        resolve_cve((assertion(first), assertion(second, "b")))
