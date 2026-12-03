"""Source version ordering must not depend on identity or capture clocks."""

import hashlib
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact
from pipeline.enrich.increment import CveVersionState, advance_cve, state_resolution
from pipeline.enrich.resolver import FactAssertion, resolve_cve


def assertion(authority="CNA", day=1, *, source=None, **fields):
    fact = CveFact(
        cve_id="CVE-2026-12345",
        authority=authority,
        modified_at=datetime(2026, 1, day, tzinfo=UTC) if day else None,
        **fields,
    )
    evidence = Evidence(
        source_id=source or authority.lower(),
        raw_sha256=hashlib.sha256(fact.model_dump_json().encode()).hexdigest(),
        captured_at=datetime(2026, 2, 1, tzinfo=UTC),
        parser_version="test-v1",
        locator="https://fixture.invalid/record",
    )
    return FactAssertion(fact=fact, evidence=evidence)


def initial():
    return advance_cve(
        None, resolve_cve((assertion(title="CNA identity", description="CNA description"),))
    )


def test_partial_nvd_increment_retains_cna_identity_and_timestamp():
    previous = initial()
    incoming = resolve_cve((assertion("NVD", 2, cwe_ids=("CWE-79",)),))
    current = advance_cve(previous, incoming)
    result = state_resolution(current)
    assert result.c_projection["title"] == "CNA identity"
    assert result.c_projection["description"] == "CNA description"
    assert result.c_projection["modified_at"] == datetime(2026, 1, 1, tzinfo=UTC)
    assert result.c_projection["cwe_ids"] == ["CWE-79"]
    assert len(current.assertions) == 2
    assert advance_cve(current, incoming) == current


def test_older_source_cannot_regress_the_accepted_projection_or_state():
    latest = resolve_cve((assertion("NVD", 3, cwe_ids=("CWE-79",)),))
    previous = advance_cve(initial(), latest)
    older = resolve_cve((assertion("NVD", 2, cwe_ids=("CWE-89",)),))
    assert advance_cve(previous, older) == previous


@pytest.mark.parametrize("authority", ["CNA", "NVD"])
def test_same_version_conflict_is_not_ordered_by_capture_time(authority):
    first = assertion(authority, 2, cwe_ids=("CWE-79",))
    previous = advance_cve(None, resolve_cve((first,)))
    changed = assertion(authority, 2, cwe_ids=("CWE-89",))
    with pytest.raises(ValueError, match="same source version"):
        advance_cve(previous, resolve_cve((changed,)))


def test_recapture_alone_keeps_the_original_evidence_and_state():
    previous = initial()
    first = previous.assertions[0]
    recaptured = first.model_copy(
        update={
            "evidence": first.evidence.model_copy(
                update={"captured_at": datetime(2026, 3, 1, tzinfo=UTC)}
            )
        }
    )
    assert advance_cve(previous, resolve_cve((recaptured,))) == previous


@pytest.mark.parametrize("old_day,new_day", [(None, None), (None, 2), (1, None)])
def test_changed_content_with_unknown_source_version_is_refused(old_day, new_day):
    old = assertion(day=old_day, title="first")
    previous = advance_cve(None, resolve_cve((old,)))
    changed = assertion(day=new_day, title="second")
    with pytest.raises(ValueError, match="missing source version"):
        advance_cve(previous, resolve_cve((changed,)))


def test_same_fact_different_raw_at_same_version_is_refused():
    previous = initial()
    old = previous.assertions[0]
    different = old.model_copy(
        update={"evidence": old.evidence.model_copy(update={"raw_sha256": "f" * 64})}
    )
    with pytest.raises(ValueError, match="same source version"):
        advance_cve(previous, resolve_cve((different,)))


def test_stored_state_projection_tampering_is_refused():
    previous = initial()
    forged = previous.model_copy(
        update={"c_projection": {**previous.c_projection, "title": "forged"}}
    )
    with pytest.raises(ValueError, match="state differs"):
        advance_cve(forged, resolve_cve(previous.assertions))


def test_state_roundtrip_does_not_serialize_epss_into_c():
    previous = initial()
    assert CveVersionState.model_validate_json(previous.model_dump_json()) == previous
    assert "epss" not in previous.model_dump_json()


def test_changed_cna_uses_its_version_and_keeps_independent_nvd():
    previous = advance_cve(
        initial(),
        resolve_cve(
            (assertion("NVD", 3, cpe_matches=("cpe:2.3:a:example:product:*:*:*:*:*:*:*:*",)),)
        ),
    )
    current = advance_cve(previous, resolve_cve((assertion(day=2, title="new CNA identity"),)))
    resolved = state_resolution(current)
    assert resolved.c_projection["title"] == "new CNA identity"
    assert resolved.c_projection["modified_at"].day == 2
    assert resolved.c_projection["cpe_matches"] == ["cpe:2.3:a:example:product:*:*:*:*:*:*:*:*"]


def test_new_cna_can_supply_identity_after_newer_nvd_observation():
    previous = advance_cve(None, resolve_cve((assertion("NVD", 3),)))
    current = advance_cve(previous, resolve_cve((assertion(day=1, title="CNA identity"),)))
    assert state_resolution(current).c_projection["modified_at"].day == 1
    assert state_resolution(current).c_projection["title"] == "CNA identity"


def test_kev_membership_change_without_version_stays_unorderable():
    previous = advance_cve(None, resolve_cve((assertion("KEV", None, kev_listed=True),)))
    with pytest.raises(ValueError, match="missing source version"):
        advance_cve(previous, resolve_cve((assertion("KEV", None, kev_listed=False),)))


def test_another_cve_cannot_replace_version_state():
    old = initial()
    row = assertion()
    row = row.model_copy(update={"fact": row.fact.model_copy(update={"cve_id": "CVE-2026-54321"})})
    with pytest.raises(ValueError, match="another CVE"):
        advance_cve(old, resolve_cve((row,)))


def test_duplicate_heads_or_wrong_state_schema_are_refused():
    previous = initial()
    duplicate = previous.model_copy(update={"assertions": previous.assertions * 2})
    with pytest.raises(ValueError, match="unique source heads"):
        state_resolution(duplicate)
    with pytest.raises(ValueError):
        CveVersionState.model_validate({**previous.model_dump(), "schema_version": 2})
