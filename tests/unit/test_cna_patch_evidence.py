"""Versioned patch availability is a publisher declaration, not inferred safety."""

import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.delivery import DeliveryJob, save_checked_job
from pipeline.enrich.cve import cve_projection, parse_cna
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER, LEGACY_CNA_PROJECTION_PARSER
from pipeline.enrich.increment import advance_cve
from pipeline.enrich.reparse import correct_fixed_derivation, state_digest
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore


def raw(*, description="Synthetic report.", tags=None, url="https://fixture.invalid/fix"):
    payload = {
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": "CVE-2026-12345",
            "state": "PUBLISHED",
            "dateUpdated": "2026-01-01T00:00:00Z",
        },
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": description}],
                "affected": [
                    {
                        "vendor": "synthetic",
                        "product": "synthetic",
                        "versions": [{"version": "1.0.0", "status": "unaffected"}],
                    }
                ],
                "references": [{"url": url, "tags": tags or []}],
            }
        },
    }
    return json.dumps(payload).encode()


def assertion(store, content, *, legacy=False):
    _, digest = store.put_raw(content)
    return FactAssertion(
        fact=parse_cna(content, include_patch_evidence=not legacy),
        evidence=Evidence(
            source_id="synthetic_cna",
            raw_sha256=digest,
            captured_at=datetime(2026, 1, 2, tzinfo=UTC),
            parser_version=LEGACY_CNA_PROJECTION_PARSER if legacy else CNA_PROJECTION_PARSER,
            locator="https://fixture.invalid/cve",
        ),
    )


def batch(row):
    return DeliveryBatch(
        source=SourceFact(
            id="synthetic_cna",
            name="Synthetic CNA",
            kind="api",
            category="cve",
            base_url="https://fixture.invalid",
        ),
        cves=(resolve_cve((row,)),),
    )


@pytest.mark.parametrize(
    "description", ["This issue is fixed in version 1.2.3.", "This vulnerability is fixed in 1.2.3."]
)
def test_literal_fix_projects_patch_and_keeps_legacy_projection(tmp_path, description):
    store = EvidenceStore(tmp_path)
    content = raw(description=description)
    new, old = assertion(store, content), assertion(store, content, legacy=True)
    assert resolve_cve((new,)).c_projection["patch_available"] is True
    assert "patch_available" not in resolve_cve((old,)).c_projection
    assert cve_projection(new.fact)["patch_available"] is True
    assert old.fact == new.fact
    assert "patch_references" not in old.fact.model_dump()
    assert audit_batch(store, batch(new))["state"] == "AUTOMATED_READY"
    assert audit_batch(store, batch(old))["state"] == "AUTOMATED_READY"
    prior = advance_cve(None, resolve_cve((old,)))
    corrected = correct_fixed_derivation(prior, resolve_cve((new,)), expected_sha256=state_digest(prior))
    assert corrected.c_projection["patch_available"] is True
    assert advance_cve(corrected, resolve_cve((new,))) == corrected


def test_explicit_patch_tag_does_not_invent_a_release(tmp_path):
    store = EvidenceStore(tmp_path)
    row = assertion(store, raw(tags=["patch", "issue-tracking"]))
    assert row.fact.patch_references == ("https://fixture.invalid/fix",)
    projected = resolve_cve((row,)).c_projection
    assert projected["patch_available"] is True
    assert "fixed_versions" not in projected
    report = audit_batch(store, batch(row))
    assert report["state"] == "AUTOMATED_READY"
    patch = next(f for f in report["objects"][0]["fields"] if f["field"] == "patch_available")
    assert patch["status"] == "SUPPORTED" and patch["evidence_indices"] == [0]


@pytest.mark.parametrize(
    "description,tags",
    [
        ("Unaffected 1.2.3; affected before 1.2.3.", []),
        ("This issue may be fixed in 1.2.3.", []),
        ("This issue is not fixed in 1.2.3.", []),
        ("Synthetic report.", ["exploit"]),
        ("Synthetic report.", ["issue-tracking"]),
    ],
)
def test_unaffected_or_link_without_patch_tag_stays_unknown(description, tags):
    fact = parse_cna(raw(description=description, tags=tags))
    assert fact.patch_references == ()
    assert "patch_available" not in cve_projection(fact)


@pytest.mark.parametrize(
    "url", ["file:///tmp/fix", "https://user:secret@fixture.invalid/fix", "javascript:alert(1)"]
)
def test_invalid_declared_patch_reference_fails_closed(url):
    with pytest.raises(ValueError):
        parse_cna(raw(tags=["patch"], url=url))


def test_old_patch_tag_bytes_keep_old_semantics_and_unknown_profile_is_review(tmp_path):
    store = EvidenceStore(tmp_path)
    content = raw(tags=["patch"])
    old = assertion(store, content, legacy=True)
    assert "patch_references" not in old.fact.model_dump()
    assert "patch_available" not in resolve_cve((old,)).c_projection
    assert audit_batch(store, batch(old))["state"] == "AUTOMATED_READY"
    unknown = old.model_copy(
        update={"evidence": old.evidence.model_copy(update={"parser_version": "unknown"})}
    )
    assert audit_batch(store, batch(unknown))["state"] == "REVIEW"


def test_forged_patch_reference_rejects_and_never_saves_job(tmp_path):
    store = EvidenceStore(tmp_path)
    row = assertion(store, raw(tags=["patch"]))
    forged = row.model_copy(
        update={"fact": row.fact.model_copy(update={"patch_references": ("https://fixture.invalid/forged",)})}
    )
    candidate = batch(forged)
    assert audit_batch(store, candidate)["state"] == "REJECT"
    with pytest.raises(PermissionError, match="no deliverable"):
        save_checked_job(store, DeliveryJob(batch=candidate, document_versions=()))
    assert not list(store.review_root.glob("deliveries/*.job.json"))


def test_patch_reference_cannot_be_smuggled_into_old_derivation_correction(tmp_path):
    store = EvidenceStore(tmp_path)
    content = raw(tags=["patch"])
    old, new = assertion(store, content, legacy=True), assertion(store, content)
    prior = advance_cve(None, resolve_cve((old,)))
    with pytest.raises(ValueError, match="other facts"):
        correct_fixed_derivation(prior, resolve_cve((new,)), expected_sha256=state_digest(prior))
