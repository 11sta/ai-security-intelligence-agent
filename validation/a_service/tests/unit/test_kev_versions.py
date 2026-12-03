"""Synthetic catalog release evidence; never use capture time to order KEV."""

import json
from datetime import UTC, datetime

import pytest

from pipeline.enrich.cve import CveFact, parse_kev_catalog
from pipeline.enrich.increment import advance_cve, state_resolution
from pipeline.enrich.resolver import resolve_cve
from tests.unit.test_cve_increment import assertion, initial


def kev(day, listed=True, label=None):
    return assertion(
        "KEV",
        None,
        kev_listed=listed,
        kev_catalog_version=label or f"opaque-{day}",
        kev_released_at=datetime(2026, 1, day, tzinfo=UTC),
    )


def catalog(**updates):
    return json.dumps(
        {
            "catalogVersion": "opaque-version",
            "dateReleased": "2026-01-02T12:03:04.123Z",
            "count": 1,
            "vulnerabilities": [{"cveID": "CVE-2026-12345"}],
            **updates,
        }
    ).encode()


def test_catalog_preserves_release_time_without_inventing_cve_date():
    parsed = parse_kev_catalog(catalog())
    assert parsed.released_at == datetime(2026, 1, 2, 12, 3, 4, 123000, tzinfo=UTC)
    assert parsed.version == "opaque-version"
    old = json.loads(catalog())
    del old["dateReleased"]
    assert parse_kev_catalog(json.dumps(old).encode()).released_at is None


@pytest.mark.parametrize(
    "stamp", [None, 123, "", "2026-01-02", "2026-01-02T01:00:00", "2026-13-01T01:00:00Z"]
)
def test_explicit_invalid_release_is_not_treated_as_missing(stamp):
    with pytest.raises(ValueError):
        parse_kev_catalog(catalog(dateReleased=stamp))


def test_independent_release_advances_keeps_cna_identity_and_rejects_old_release():
    first = advance_cve(initial(), resolve_cve((kev(2),)))
    updated = advance_cve(first, resolve_cve((kev(3, False, "aaa"),)))
    values = state_resolution(updated).c_projection
    assert values["kev_listed"] is False  # Only absence from this validated catalog.
    assert values["title"] == "CNA identity"
    assert values["modified_at"] == datetime(2026, 1, 1, tzinfo=UTC)
    assert advance_cve(updated, resolve_cve((kev(2),))) == updated
    assert advance_cve(updated, resolve_cve((kev(3, False, "aaa"),))) == updated
    assert resolve_cve((kev(3, False, "aaa"), kev(2))).kev == kev(3, False, "aaa").fact


@pytest.mark.parametrize(
    "incoming", [kev(2, False), kev(2, True, "different"), kev(3, False, "opaque-2")]
)
def test_same_release_or_reused_label_conflict_is_refused(incoming):
    first = advance_cve(None, resolve_cve((kev(2),)))
    with pytest.raises(ValueError, match="same source version"):
        advance_cve(first, resolve_cve((incoming,)))
    with pytest.raises(ValueError, match="same source version"):
        resolve_cve((kev(2), incoming))


def test_missing_legacy_release_is_not_automatically_promoted():
    old = advance_cve(None, resolve_cve((assertion("KEV", None, kev_listed=True),)))
    with pytest.raises(ValueError, match="missing source version"):
        advance_cve(old, resolve_cve((kev(2),)))


@pytest.mark.parametrize(
    "updates",
    [
        {"kev_released_at": None},
        {"kev_catalog_version": None},
        {"authority": "CNA"},
        {"modified_at": datetime(2026, 1, 2, tzinfo=UTC)},
    ],
)
def test_unchecked_copy_cannot_bypass_paired_release_metadata(updates):
    row = kev(2)
    bad = row.model_copy(update={"fact": row.fact.model_copy(update=updates)})
    with pytest.raises(ValueError):
        resolve_cve((bad,))


def test_legacy_fact_json_does_not_gain_empty_metadata():
    value = CveFact(cve_id="CVE-2026-12345", authority="KEV", kev_listed=True).model_dump(
        mode="json"
    )
    assert "kev_catalog_version" not in value and "kev_released_at" not in value


def test_enrichment_plan_carries_catalog_version_to_assertion(tmp_path):
    from pipeline.enrich.batch import enrich_plan
    from pipeline.storage import EvidenceStore
    from tests.unit.test_enrichment_batch import example, retained

    store = EvidenceStore(tmp_path)
    plan = example(store).model_copy(update={"kev": retained(store, catalog(), "synthetic_kev")})
    output = enrich_plan(store, plan)
    facts = output["delivery_batch"]["cves"][0]["assertions"]
    found = next(row["fact"] for row in facts if row["fact"]["authority"] == "KEV")
    assert found["kev_catalog_version"] == "opaque-version"
    assert found["kev_released_at"].startswith("2026-01-02T12:03:04.123")
    assert found["modified_at"] is None
