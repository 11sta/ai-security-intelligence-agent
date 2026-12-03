"""CISA ADP SSVC is structured into A metrics with its own authority."""

import hashlib
import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import select

from pipeline.parsers.cve5 import CVE5ParseError, parse_cve_bytes
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.models import RiskMetric, Source, SourceRecord
from tests.unit.test_persistent_quality import session as session

CVE_ID = "CVE-2025-29770"


def payload(
    *, provider="CISA-ADP", declared_id=CVE_ID, options=None, timestamp="2025-03-19T20:14:04.764365Z"
):
    return json.dumps(
        {
            "dataType": "CVE_RECORD",
            "dataVersion": "5.1",
            "cveMetadata": {
                "cveId": CVE_ID,
                "state": "PUBLISHED",
                "datePublished": "2025-03-19T15:31:00.403Z",
                "dateUpdated": "2025-03-19T20:15:47.505Z",
            },
            "containers": {
                "cna": {"title": "Example", "descriptions": [{"lang": "en", "value": "Example."}]},
                "adp": [
                    {
                        "providerMetadata": {"shortName": provider},
                        "metrics": [
                            {
                                "other": {
                                    "type": "ssvc",
                                    "content": {
                                        "id": declared_id,
                                        "role": "CISA Coordinator",
                                        "version": "2.0.3",
                                        "timestamp": timestamp,
                                        "options": options
                                        or [
                                            {"Exploitation": "none"},
                                            {"Automatable": "no"},
                                            {"Technical Impact": "partial"},
                                        ],
                                    },
                                }
                            }
                        ],
                    }
                ],
            },
        },
        separators=(",", ":"),
    ).encode()


def test_cisa_adp_ssvc_is_a_versioned_metric_with_locator():
    parsed = parse_cve_bytes(payload(), source_record_id=uuid4())
    assert len(parsed.metrics) == 1
    metric = parsed.metrics[0]
    assert metric.metric_type == "SSVC"
    assert metric.metric_version == "2.0.3"
    assert metric.source == "CISA-ADP"
    assert metric.score is None and metric.percentile is None
    assert metric.effective_date == datetime(2025, 3, 19, 20, 14, 4, 764365, tzinfo=UTC)
    assert json.loads(metric.vector) == {
        "id": CVE_ID,
        "options": [
            {"Exploitation": "none"},
            {"Automatable": "no"},
            {"Technical Impact": "partial"},
        ],
        "pointer": "/containers/adp/0/metrics/0/other/content",
        "role": "CISA Coordinator",
    }


@pytest.mark.parametrize(
    "invalid",
    [
        {"declared_id": "CVE-2025-30165"},
        {"timestamp": "2025-03-19T20:14:04"},
        {"options": [{"Exploitation": "none", "Automatable": "no"}]},
        {"options": ["unknown"]},
    ],
)
def test_malformed_cisa_adp_ssvc_is_rejected(invalid):
    with pytest.raises(CVE5ParseError):
        parse_cve_bytes(payload(**invalid), source_record_id=uuid4())


def test_non_cisa_adp_ssvc_stays_raw_and_is_not_relabelled():
    parsed = parse_cve_bytes(payload(provider="other-adp"), source_record_id=uuid4())
    assert parsed.metrics == ()
    assert parsed.metadata["containers"]["adp"][0]["providerMetadata"]["shortName"] == "other-adp"


def test_cisa_adp_ssvc_is_written_with_source_record_and_raw_pointer(session):
    content = payload()
    source = Source(
        code="cve_project",
        name="CVE Program",
        category="test_fixture",
        adapter="cve_git",
        enabled=True,
        config={"endpoint": "https://github.com/CVEProject/cvelistV5.git"},
    )
    session.add(source)
    session.flush()
    record = SourceRecord(
        source_id=source.id,
        native_id=CVE_ID,
        content_hash=hashlib.sha256(content).hexdigest(),
        content_type="application/json",
        raw_object_uri="raw/sha256/example.json",
        canonical_url="https://raw.githubusercontent.com/CVEProject/cvelistV5/example.json",
        first_seen_at=datetime(2025, 3, 20, tzinfo=UTC),
    )
    session.add(record)
    session.flush()

    CVE5SourceParser().parse_and_upsert(session, content, record)
    session.flush()

    metric = session.scalar(select(RiskMetric).where(RiskMetric.source_record_id == record.id))
    assert metric is not None
    assert (metric.metric_type, metric.metric_version, metric.source) == ("SSVC", "2.0.3", "CISA-ADP")
    assert metric.score is None and metric.percentile is None
    assert json.loads(metric.vector)["pointer"] == "/containers/adp/0/metrics/0/other/content"
    assert record.parser_version == "cve5-v5"
