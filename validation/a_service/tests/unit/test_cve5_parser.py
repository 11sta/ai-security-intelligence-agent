"""Unit tests for the CVE v5 parser (pure function, no DB, no network)."""

import json
import uuid

import pytest

from app.parsers.cve5 import CVE5ParseError, UnsupportedDataVersionError, parse_cve_bytes

SR = uuid.uuid4()


def test_native_cve5_cvss_object_is_extracted() -> None:
    record = json.loads(_payload())
    record["containers"]["cna"]["metrics"] = [
        {
            "cvssV3_1": {
                "version": "3.1",
                "baseScore": 8.8,
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            },
        }
    ]
    item = parse_cve_bytes(json.dumps(record).encode(), source_record_id=SR)
    assert item.metrics[0].score == 8.8
    assert item.metrics[0].metric_version == "3.1"


def test_cna_title_wins_over_description_fallback() -> None:
    record = json.loads(_payload())
    record["containers"]["cna"]["title"] = "Official supplied title"
    item = parse_cve_bytes(json.dumps(record).encode(), source_record_id=SR)
    assert item.title == "Official supplied title"
    assert item.summary == "A summary"


def _payload(cve_id="CVE-2026-0001", **overrides) -> bytes:
    record = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": cve_id,
            "state": "PUBLISHED",
            "datePublished": "2026-01-02T03:04:05.000Z",
            "dateUpdated": "2026-01-03T03:04:05.000Z",
        },
        "containers": {
            "cna": {
                "providerMetadata": {"orgId": "vendor"},
                "descriptions": [{"lang": "en", "value": "A summary"}],
                "affected": [
                    {
                        "vendor": "acme",
                        "product": "widget",
                        "versions": [{"version": "1.0", "status": "affected"}],
                        "status": "affected",
                    }
                ],
                "problemTypes": [{"descriptions": [{"type": "CWE", "value": "CWE-79"}]}],
                "metrics": [
                    {
                        "cvssMetricV31": [
                            {
                                "source": "vendor",
                                "cvssV3_1": {"baseScore": 8.8, "vectorString": "AV:N/AC:L"},
                            }
                        ]
                    }
                ],
                "references": [{"url": "https://example.com/a", "name": "A"}],
            },
            "adp": [{"providerMetadata": {"orgId": "cisa"}}],
        },
    }
    record.update(overrides)
    return json.dumps(record).encode()


def test_parses_stable_fields() -> None:
    item = parse_cve_bytes(_payload(), source_record_id=SR)
    assert [i.identifier_value for i in item.identifiers] == ["CVE-2026-0001"]
    assert item.title == "A summary"
    assert item.products[0].vendor == "acme"
    assert item.products[0].product == "widget"
    assert item.cwes == ("CWE-79",)
    assert item.metrics[0].metric_type == "CVSS"
    assert item.metrics[0].score == 8.8
    assert len(item.references) == 1
    assert item.metadata["state"] == "PUBLISHED"
    assert item.metadata["data_version"] == "5.1"
    # ADP containers retained verbatim
    assert item.metadata["containers"]["adp"][0]["providerMetadata"]["orgId"] == "cisa"


def test_rejected_state_is_preserved() -> None:
    record = json.loads(_payload())
    record["cveMetadata"]["state"] = "REJECTED"
    item = parse_cve_bytes(json.dumps(record).encode(), source_record_id=SR)
    assert item.metadata["state"] == "REJECTED"


def test_invalid_json_raises() -> None:
    with pytest.raises(CVE5ParseError):
        parse_cve_bytes(b"not json", source_record_id=SR)


def test_non_object_raises() -> None:
    with pytest.raises(CVE5ParseError):
        parse_cve_bytes(b"[1,2,3]", source_record_id=SR)


def test_missing_description_uses_cve_id_as_title() -> None:
    record = json.loads(_payload())
    record["containers"]["cna"]["descriptions"] = []

    item = parse_cve_bytes(json.dumps(record).encode(), source_record_id=SR)

    assert item.title == "CVE-2026-0001"


def test_missing_cve_id_raises() -> None:
    record = json.loads(_payload())
    record["cveMetadata"].pop("cveId")
    with pytest.raises(CVE5ParseError):
        parse_cve_bytes(json.dumps(record).encode(), source_record_id=SR)


def test_unsupported_data_version_raises() -> None:
    with pytest.raises(UnsupportedDataVersionError):
        parse_cve_bytes(_payload(dataVersion="4.0"), source_record_id=SR)


def test_missing_data_version_raises() -> None:
    record = json.loads(_payload())
    record.pop("dataVersion")
    with pytest.raises(CVE5ParseError):
        parse_cve_bytes(json.dumps(record).encode(), source_record_id=SR)


def test_no_products_no_cwes_no_metrics_is_fine() -> None:
    record = json.loads(_payload())
    record["containers"]["cna"].pop("affected")
    record["containers"]["cna"].pop("problemTypes")
    record["containers"]["cna"].pop("metrics")
    item = parse_cve_bytes(json.dumps(record).encode(), source_record_id=SR)
    assert item.products == ()
    assert item.cwes == ()
    assert item.metrics == ()
