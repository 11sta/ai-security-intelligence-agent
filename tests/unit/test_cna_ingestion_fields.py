"""Synthetic native/legacy CNA extraction and persistence; no real data or network."""

import hashlib
import json
from uuid import uuid4

import pytest
from sqlalchemy import select

from pipeline.enrich.cwe import extract_cwes
from pipeline.parsers.cve5 import CVE5_PARSER_VERSION, CVE5ParseError, parse_cve_bytes
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.models import FieldAssertion, Source, SourceRecord
from tests.unit.test_persistent_quality import session as session


def payload(descriptions):
    return json.dumps(
        {
            "dataType": "CVE_RECORD",
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
            "containers": {"cna": {"problemTypes": [{"descriptions": descriptions}]}},
        }
    ).encode()


@pytest.mark.parametrize(
    "descriptions,expected",
    [
        ([{"type": "CWE", "cweId": "CWE-79", "description": "XSS"}], ("CWE-79",)),
        ([{"cweId": "CWE-89", "value": "CWE-79"}], ("CWE-89",)),
        ([{"type": "CWE", "value": "CWE-79"}], ("CWE-79",)),
        ([{"description": "May mention CWE-79 in prose"}], ()),
        ([{"value": "NVD-CWE-noinfo"}], ()),
        ([{"cweId": "CWE-89"}, {"cweId": "CWE-79"}, {"cweId": "CWE-79"}], ("CWE-79", "CWE-89")),
        ([], ()),
    ],
)
def test_ingestion_and_enrichment_share_cwe_identity_rules(descriptions, expected):
    content = payload(descriptions)
    parsed = parse_cve_bytes(content, source_record_id=uuid4())
    assert parsed.cwes == expected
    assert parsed.cwes == extract_cwes([{"descriptions": descriptions}], cna=True)
    assert parsed.metadata["containers"]["cna"]["problemTypes"][0]["descriptions"] == descriptions


@pytest.mark.parametrize("value", [None, True, 79, "CWE-0", "CWE-079", "CWE-79 trailing", "NVD-CWE-noinfo"])
def test_invalid_explicit_identity_is_not_silently_dropped_or_replaced(value):
    with pytest.raises(CVE5ParseError, match="invalid CNA CWE"):
        parse_cve_bytes(payload([{"cweId": value, "value": "CWE-89"}]), source_record_id=uuid4())


def test_cwe_budget_and_malformed_shapes_are_rejected():
    with pytest.raises(CVE5ParseError):
        parse_cve_bytes(payload([{"cweId": "CWE-79"}] * 1001), source_record_id=uuid4())
    with pytest.raises(CVE5ParseError):
        parse_cve_bytes(payload(["CWE-79"]), source_record_id=uuid4())


def test_native_cwe_persists_with_record_and_parser_version(session):
    source = Source(code="synthetic_cna", name="Synthetic CNA", adapter="cve_git", category="test_fixture")
    session.add(source)
    session.flush()
    record = SourceRecord(
        source_id=source.id,
        native_id="CVE-2026-12345",
        content_hash=hashlib.sha256(payload([{"cweId": "CWE-79"}])).hexdigest(),
        content_type="application/json",
        raw_object_uri="synthetic-not-a-real-raw-object",
    )
    session.add(record)
    session.flush()
    CVE5SourceParser().parse_and_upsert(session, payload([{"cweId": "CWE-79"}]), record)
    session.flush()
    claims = list(session.scalars(select(FieldAssertion).where(FieldAssertion.source_record_id == record.id)))
    assert [(c.field_name, c.value_json, c.is_current) for c in claims if c.field_name == "cwe"] == [
        ("cwe", {"cwe": "CWE-79"}, True)
    ]
    review = next(c for c in claims if c.field_name == "structured_field_review")
    assert review.value_json["review"]["quality_state"] == "STRUCTURED_FIELDS_VALIDATED"
    assert record.parser_version == CVE5_PARSER_VERSION == "cve5-v5"
    # Parsing does not take over the runner's processed/cursor/commit decision.
    assert record.processed is False
