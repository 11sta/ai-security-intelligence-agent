"""Receipt evidence, compatibility and unsafe-copy boundaries."""

import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact
from pipeline.enrich.kev_check import KevCheckReceipt, check_retained_catalog
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import DeliveryBatch, SourceFact, prepare_delivery
from tests.unit.test_kev_versions import catalog


def make():
    raw = catalog()
    return check_retained_catalog(
        raw,
        expected_sha256=hashlib.sha256(raw).hexdigest(),
        identities=("CVE-2026-12345", "CVE-2026-54321"),
    )


def test_new_complete_check_is_not_first_seen_or_source_release():
    a, b = make(), make()
    assert a.check_id != b.check_id and b.checked_at >= a.checked_at
    assert a.checked_at > a.catalog_released_at
    assert a.members == {"CVE-2026-12345": True, "CVE-2026-54321": False}
    assert a.check_mode == "retained_catalog"


@pytest.mark.parametrize(
    "mutation", ["hash", "incomplete", "no_release", "duplicate", "empty_scope"]
)
def test_no_receipt_from_invalid_or_incomplete_check(mutation):
    raw = catalog()
    ids = ("CVE-2026-12345",)
    expected = hashlib.sha256(raw).hexdigest()
    if mutation == "hash":
        expected = "0" * 64
    elif mutation == "incomplete":
        raw = catalog(count=3)
        expected = hashlib.sha256(raw).hexdigest()
    elif mutation == "no_release":
        data = json.loads(raw)
        del data["dateReleased"]
        raw = json.dumps(data).encode()
        expected = hashlib.sha256(raw).hexdigest()
    elif mutation == "duplicate":
        ids *= 2
    elif mutation == "empty_scope":
        ids = ()
    with pytest.raises(ValueError):
        check_retained_catalog(raw, expected_sha256=expected, identities=ids)


def test_future_and_inverted_completion_are_rejected_even_from_copy():
    r = make()
    for update in [
        {"checked_at": r.started_at - timedelta(seconds=1)},
        {"checked_at": datetime.now(UTC) + timedelta(days=1)},
        {"members": {"CVE-2026-12345": "false"}},
    ]:
        invalid = r.model_copy(update=update)
        with pytest.raises(ValueError):
            KevCheckReceipt.model_validate_json(invalid.model_dump_json())


def test_legacy_batch_has_no_new_key_or_schema_dependency():
    batch = DeliveryBatch(
        source=SourceFact(
            id="source",
            name="Source",
            kind="api",
            category="cve",
            base_url="https://fixture.invalid/api",
        )
    )
    assert "kev_check" not in batch.model_dump(mode="json")
    assert prepare_delivery(batch)["cves"] == []


def test_receipt_scope_and_members_must_match_retained_assertions():
    receipt = make()
    source = SourceFact(
        id="source",
        name="Source",
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/api",
    )
    records = []
    for identity, member in receipt.members.items():
        evidence = Evidence(
            source_id="cisa_kev",
            raw_sha256=receipt.raw_sha256,
            captured_at=receipt.started_at,
            parser_version="test",
            locator="https://fixture.invalid/kev",
        )
        fact = CveFact(
            cve_id=identity,
            authority="KEV",
            kev_listed=member,
            kev_catalog_version=receipt.catalog_version,
            kev_released_at=receipt.catalog_released_at,
        )
        records.append(resolve_cve((FactAssertion(fact=fact, evidence=evidence),)))
    batch = DeliveryBatch(source=source, cves=tuple(records), kev_check=receipt)
    assert prepare_delivery(batch)["batch_sha256"]
    bad = batch.model_copy(
        update={
            "kev_check": receipt.model_copy(
                update={"members": {k: not v for k, v in receipt.members.items()}}
            )
        }
    )
    with pytest.raises(ValueError, match="source assertions"):
        prepare_delivery(bad)
