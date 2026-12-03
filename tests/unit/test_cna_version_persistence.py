"""A-only complete version declarations; synthetic data, no inferred fixes."""

import copy
import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import func, select

from pipeline.enrich.versions import (
    CNA_VERSION_DECLARATIONS,
    CNA_VERSION_FIELD,
    extract_version_declarations,
)
from pipeline.parsers.cve5 import CVE5ParseError, _boundary, parse_cve_bytes
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.models import AffectedProduct, FieldAssertion, OutboxEvent, Source, SourceRecord
from tests.unit.test_persistent_quality import session as session

STAMP = datetime(2026, 1, 1, tzinfo=UTC)
PRODUCT = {
    "vendor": "Synthetic",
    "product": "Example",
    "defaultStatus": "unknown",
    "versions": [
        {
            "version": "1.0",
            "status": "affected",
            "versionType": "custom",
            "lessThan": "3.*",
            "changes": [{"at": "2.0", "status": "unaffected"}, {"at": "2.1", "status": "affected"}],
        },
        {"version": "3.0", "status": "unaffected"},
        {"version": "4.0", "status": "unknown", "versionType": "semver", "lessThanOrEqual": "4.5"},
    ],
}


def test_historical_boundary_helper_remains_non_inferential():
    assert _boundary("affected") is None
    assert _boundary("unaffected") is None


def content(products, when=STAMP):
    return json.dumps(
        {
            "dataType": "CVE_RECORD",
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED", "dateUpdated": when.isoformat()},
            "containers": {"cna": {"affected": products}},
        }
    ).encode()


def test_order_boundaries_changes_and_unknown_are_retained_without_aliasing():
    raw = copy.deepcopy(PRODUCT)
    parsed = parse_cve_bytes(
        content([raw, {"product": "Other", "defaultStatus": "unaffected"}]), source_record_id=uuid4()
    )
    declarations = parsed.metadata[CNA_VERSION_DECLARATIONS]
    assert declarations == [PRODUCT, {"product": "Other", "defaultStatus": "unaffected"}]
    assert "versions" not in declarations[1]
    raw["versions"][0]["changes"][0]["status"] = "affected"
    assert declarations[0]["versions"][0]["changes"][0]["status"] == "unaffected"
    assert all(
        p.status == "unknown" and p.fixed_version is None and p.version_start is None for p in parsed.products
    )


@pytest.mark.parametrize("product", [{"product": "X"}, {"product": "X", "versions": []}])
def test_missing_and_empty_versions_do_not_become_a_default_range(product):
    assert extract_version_declarations([product]) == [product]


@pytest.mark.parametrize(
    "entry",
    [
        {"version": "1"},
        {"version": "1", "status": "invalid"},
        {"version": "1", "status": "affected", "lessThan": "2"},
        {
            "version": "1",
            "status": "affected",
            "versionType": "custom",
            "lessThan": "2",
            "lessThanOrEqual": "3",
        },
        {"version": "1", "status": "affected", "unexpected": True},
    ],
)
def test_invalid_range_is_rejected_instead_of_silently_flattened(entry):
    with pytest.raises(CVE5ParseError, match="version declarations"):
        parse_cve_bytes(content([{"product": "X", "versions": [entry]}]), source_record_id=uuid4())


def test_whole_record_product_and_version_budgets():
    with pytest.raises(ValueError, match="product budget"):
        extract_version_declarations([{}] * 1001)
    with pytest.raises(ValueError, match="version budget"):
        extract_version_declarations([{"versions": [{"version": "1", "status": "unknown"}] * 2501}] * 2)


def add_record(session, source, stamp, products=None):
    r = SourceRecord(
        source_id=source.id,
        native_id="CVE-2026-12345",
        content_hash=hashlib.sha256(content([PRODUCT] if products is None else products, stamp)).hexdigest(),
        content_type="application/json",
        raw_object_uri="synthetic-raw",
        first_seen_at=stamp,
    )
    session.add(r)
    session.flush()
    return r


def test_full_declaration_persists_with_pointer_and_old_version_cannot_override(session):
    source = Source(code="synthetic_cna", name="Synthetic", adapter="cve_git", category="test_fixture")
    session.add(source)
    session.flush()
    current = add_record(session, source, STAMP)
    CVE5SourceParser().parse_and_upsert(session, content([PRODUCT]), current)
    session.flush()
    claim = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == CNA_VERSION_FIELD))
    assert claim.value_json == PRODUCT
    assert claim.source_record_id == current.id
    assert claim.evidence_pointer == "synthetic-raw#/containers/cna/affected/0"
    identity = session.scalar(select(AffectedProduct))
    assert identity.status == "unknown" and identity.fixed_version is None and identity.version_start is None
    events = session.scalar(select(func.count()).select_from(OutboxEvent))
    older = add_record(session, source, STAMP - timedelta(days=1), [])
    CVE5SourceParser().parse_and_upsert(session, content([], STAMP - timedelta(days=1)), older)
    session.flush()
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == events
    assert (
        session.scalar(
            select(FieldAssertion).where(FieldAssertion.field_name == CNA_VERSION_FIELD)
        ).value_json
        == PRODUCT
    )
    revised = {"product": "Example", "versions": [{"version": "5", "status": "unknown"}]}
    newer = add_record(session, source, STAMP + timedelta(days=1), [revised])
    CVE5SourceParser().parse_and_upsert(session, content([revised], STAMP + timedelta(days=1)), newer)
    session.flush()
    claims = list(
        session.scalars(
            select(FieldAssertion)
            .where(FieldAssertion.field_name == CNA_VERSION_FIELD)
            .order_by(FieldAssertion.asserted_at)
        )
    )
    assert len(claims) == 2 and claim.is_current is False
    active = next(c for c in claims if c.is_current)
    assert active.value_json == revised and active.source_record_id == newer.id
    assert claim.value_json == PRODUCT


def test_outer_rollback_removes_declaration_and_event_together(session):
    source = Source(code="synthetic_cna", name="Synthetic", adapter="cve_git", category="test_fixture")
    session.add(source)
    session.commit()
    r = add_record(session, source, STAMP)
    session.commit()
    CVE5SourceParser().parse_and_upsert(session, content([PRODUCT]), r)
    session.flush()
    session.rollback()
    assert session.scalar(select(func.count()).select_from(FieldAssertion)) == 0
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0
