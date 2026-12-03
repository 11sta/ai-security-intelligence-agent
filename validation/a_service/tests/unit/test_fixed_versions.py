"""Literal fixes and explicitly authorized reparsing, never inferred release facts."""

import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact, cve_projection, parse_cna
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER, extract_fixed_claims
from pipeline.enrich.increment import advance_cve, state_resolution
from pipeline.enrich.reparse import correct_fixed_derivation, state_digest
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import WritePermit

DECLARATION = "This issue applies only to the V0 engine and is fixed in 0.8.0."


@pytest.mark.parametrize(
    "description", [DECLARATION, "This vulnerability is fixed in version 2.3.4."]
)
def test_literal_fix_preserves_condition_and_offsets(description):
    text = "Background. " + description
    (claim,) = extract_fixed_claims(text, product="vllm")
    assert text[claim.start : claim.end] == description == claim.statement
    assert claim.product == "vllm"
    assert claim.version in {"0.8.0", "2.3.4"}


@pytest.mark.parametrize(
    "text",
    [
        "V0 is disabled by default since 0.8.0; V1 is unaffected. Maintainers decided not to fix.",
        "This issue is not fixed in 0.8.0.",
        "This issue may be fixed in 0.8.0.",
        "This issue will be fixed in 0.8.0.",
        "For example, This issue is fixed in 0.8.0.",
        'The report quotes "This issue is fixed in 0.8.0."',
        "This issue is fixed in 0.8.0. This vulnerability is fixed in 0.9.0.",
        "Affected < 0.8.0; unaffected 0.8.0.",
        "This issue is fixed in a future release.",
    ],
)
def test_ambiguous_or_negative_is_not_a_fix(text):
    assert extract_fixed_claims(text, product="vllm") == ()


def parsed(*, duplicate_product=False):
    product = {
        "vendor": "vllm",
        "product": "vllm",
        "versions": [{"status": "affected", "version": "< 0.8.0"}],
    }
    payload = {
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": "CVE-2026-12345",
            "state": "PUBLISHED",
            "dateUpdated": "2026-01-01T00:00:00Z",
        },
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": DECLARATION}],
                "affected": [product] * (2 if duplicate_product else 1),
            }
        },
    }
    return parse_cna(json.dumps(payload).encode())


def pair():
    new = parsed()
    old = new.model_copy(update={"fixed_versions": (), "fixed_version_claims": ()})
    evidence = Evidence(
        source_id="synthetic_cna",
        raw_sha256="a" * 64,
        captured_at=datetime(2026, 1, 2, tzinfo=UTC),
        parser_version="cve5-v1",
        locator="https://fixture.invalid/record",
    )
    prior = advance_cve(None, resolve_cve((FactAssertion(fact=old, evidence=evidence),)))
    incoming = resolve_cve(
        (
            FactAssertion(
                fact=new,
                evidence=evidence.model_copy(update={"parser_version": CNA_PROJECTION_PARSER}),
            ),
        )
    )
    return prior, incoming


def test_single_product_only_and_legacy_serialization():
    fact = parsed()
    assert fact.fixed_versions == ("vllm: 0.8.0",)
    assert cve_projection(fact)["enrichment_steps"]["fixed_versions"] is True
    assert parsed(duplicate_product=True).fixed_versions == ()
    old = CveFact(cve_id=fact.cve_id, authority="CNA")
    assert "fixed_version_claims" not in old.model_dump()
    assert CveFact.model_validate_json(old.model_dump_json()) == old


def test_unchecked_claim_tampering_is_rejected():
    fact = parsed()
    forged = fact.model_copy(update={"fixed_versions": ("vllm: 9.9.9",)})
    with pytest.raises(ValueError, match="literal source"):
        cve_projection(forged)
    claim = fact.fixed_version_claims[0].model_copy(update={"start": 1})
    with pytest.raises(ValueError, match="literal source"):
        cve_projection(fact.model_copy(update={"fixed_version_claims": (claim,)}))


def test_correction_requires_bound_prior_state_and_preserves_evidence():
    prior, incoming = pair()
    with pytest.raises(ValueError, match="same source version"):
        advance_cve(prior, incoming)
    current = correct_fixed_derivation(prior, incoming, expected_sha256=state_digest(prior))
    assert state_resolution(current).c_projection["fixed_versions"] == ["vllm: 0.8.0"]
    assert current.assertions[0].fact.modified_at == prior.assertions[0].fact.modified_at
    assert current.assertions[0].evidence.raw_sha256 == prior.assertions[0].evidence.raw_sha256
    assert advance_cve(current, incoming) == current
    with pytest.raises(ValueError, match="prior state differs"):
        correct_fixed_derivation(current, incoming, expected_sha256=state_digest(prior))
    with pytest.raises(ValueError, match="no eligible"):
        correct_fixed_derivation(current, incoming, expected_sha256=state_digest(current))


@pytest.mark.parametrize(
    "field,value", [("title", "changed"), ("modified_at", datetime(2026, 1, 3, tzinfo=UTC))]
)
def test_correction_cannot_change_other_facts(field, value):
    prior, incoming = pair()
    assertion = incoming.assertions[0]
    changed = resolve_cve(
        (assertion.model_copy(update={"fact": assertion.fact.model_copy(update={field: value})}),)
    )
    with pytest.raises(ValueError, match="other facts"):
        correct_fixed_derivation(prior, changed, expected_sha256=state_digest(prior))


@pytest.mark.parametrize(
    "field,value",
    [
        ("raw_sha256", "b" * 64),
        ("locator", "https://fixture.invalid/other"),
        ("captured_at", datetime(2026, 2, 1, tzinfo=UTC)),
    ],
)
def test_correction_cannot_substitute_evidence(field, value):
    prior, incoming = pair()
    assertion = incoming.assertions[0]
    changed = resolve_cve(
        (
            assertion.model_copy(
                update={"evidence": assertion.evidence.model_copy(update={field: value})}
            ),
        )
    )
    with pytest.raises(ValueError, match="capture evidence"):
        correct_fixed_derivation(prior, changed, expected_sha256=state_digest(prior))


def test_correction_retains_independent_nvd_and_refuses_source_loss():
    prior, incoming = pair()
    nvd = FactAssertion(
        fact=CveFact(cve_id=prior.cve_id, authority="NVD", cwe_ids=("CWE-770",)),
        evidence=prior.assertions[0].evidence.model_copy(update={"source_id": "synthetic_nvd"}),
    )
    prior = advance_cve(prior, resolve_cve((nvd,)))
    with pytest.raises(ValueError, match="add/drop"):
        correct_fixed_derivation(prior, incoming, expected_sha256=state_digest(prior))
    full = resolve_cve((*incoming.assertions, nvd))
    current = correct_fixed_derivation(prior, full, expected_sha256=state_digest(prior))
    assert nvd in current.assertions
    assert current.c_projection["cwe_ids"] == ["CWE-770"]


def test_correction_normalizes_source_order_like_ordinary_increment():
    prior, incoming = pair()
    nvd = FactAssertion(
        fact=CveFact(cve_id=prior.cve_id, authority="NVD", cwe_ids=("CWE-770",)),
        evidence=prior.assertions[0].evidence.model_copy(update={"source_id": "synthetic_nvd"}),
    )
    prior = advance_cve(prior, resolve_cve((nvd,)))
    normal = resolve_cve((*incoming.assertions, nvd))
    reversed_input = resolve_cve((nvd, *incoming.assertions))
    current = correct_fixed_derivation(prior, reversed_input, expected_sha256=state_digest(prior))
    expected = correct_fixed_derivation(prior, normal, expected_sha256=state_digest(prior))
    assert current == expected
    assert state_digest(advance_cve(current, reversed_input)) == state_digest(current)
    assert state_digest(advance_cve(current, normal)) == state_digest(current)


def test_parser_upgrade_with_no_fix_does_not_invent_one():
    prior, _ = pair()
    old = prior.assertions[0]
    fact = old.fact.model_copy(
        update={"description": "V0 disabled since 0.8.0; maintainers decided not to fix."}
    )
    old = old.model_copy(update={"fact": fact})
    prior = advance_cve(None, resolve_cve((old,)))
    incoming = resolve_cve(
        (
            old.model_copy(
                update={
                    "evidence": old.evidence.model_copy(
                        update={"parser_version": CNA_PROJECTION_PARSER}
                    )
                }
            ),
        )
    )
    current = correct_fixed_derivation(prior, incoming, expected_sha256=state_digest(prior))
    assert "fixed_versions" not in current.c_projection
    assert "fixed_versions" not in current.c_projection["enrichment_steps"]


@pytest.mark.parametrize("scope", [{"bad": "a" * 64}, {"CVE-2026-12345": "nohash"}])
def test_invalid_operator_correction_scope_is_rejected(scope):
    with pytest.raises(ValueError, match="correction state"):
        WritePermit(
            approved_batch_sha256="a" * 64, database_fingerprint="b" * 64, cve_reparse_states=scope
        )
