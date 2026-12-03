"""Unit tests for the pure NVD parser (no network, no database)."""

from __future__ import annotations

import json
import uuid

import pytest

from app.collectors.errors import DataCollectorError
from app.parsers.nvd import parse_nvd_cve_bytes, parse_nvd_page, vulnerability_cve_id


def _cve(**overrides) -> dict:
    cve = {
        "id": "CVE-2024-1234",
        "sourceIdentifier": "nvd@nist.gov",
        "published": "2024-01-15T10:00:00.000",
        "lastModified": "2024-02-01T12:30:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [
            {"lang": "es", "value": "ignorado"},
            {"lang": "en", "value": "A flaw in Acme Widget."},
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8,
                    },
                }
            ]
        },
        "weaknesses": [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "description": [{"lang": "en", "value": "CWE-79"}],
            },
            {
                "source": "nvd@nist.gov",
                "type": "Secondary",
                "description": [{"lang": "en", "value": "NVD-CWE-noinfo"}],
            },
        ],
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "1.0",
                                "versionEndExcluding": "2.0",
                            }
                        ],
                    }
                ]
            }
        ],
        "references": [
            {"url": "https://example.com/adv", "source": "nvd@nist.gov", "tags": ["Patch"]}
        ],
    }
    cve.update(overrides)
    return {"cve": cve}


def _encode(obj: dict) -> bytes:
    return json.dumps(obj).encode()


def test_parse_page_reads_envelope() -> None:
    payload = _encode(
        {
            "resultsPerPage": 1,
            "startIndex": 0,
            "totalResults": 2,
            "vulnerabilities": [_cve()],
        }
    )
    page = parse_nvd_page(payload)
    assert page.total_results == 2
    assert page.results_per_page == 1
    assert page.start_index == 0
    assert len(page.vulnerabilities) == 1


def test_parse_page_rejects_missing_vulnerabilities() -> None:
    with pytest.raises(DataCollectorError):
        parse_nvd_page(_encode({"resultsPerPage": 0}))


def test_parse_cve_extracts_neutral_contract() -> None:
    item = parse_nvd_cve_bytes(_encode(_cve()), uuid.uuid4())

    assert item.identifiers[0].identifier_type == "CVE"
    assert item.identifiers[0].identifier_value == "CVE-2024-1234"
    # NVD never owns the title; only the English description is contributed.
    assert item.title is None
    assert item.summary == "A flaw in Acme Widget."

    assert [m.metric_type for m in item.metrics] == ["CVSS"]
    assert item.metrics[0].score == 9.8
    assert item.metrics[0].metric_version == "3.1"
    assert item.metrics[0].source == "NVD"

    # only real CWE ids survive (NVD-CWE-noinfo is dropped)
    assert item.cwes == ("CWE-79",)

    assert len(item.products) == 1
    product = item.products[0]
    assert product.cpe == "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
    assert product.version_start == "1.0"
    assert product.version_start_type == "included"
    assert product.version_end == "2.0"
    assert product.version_end_type == "excluded"
    assert product.status == "affected"

    assert len(item.references) == 1
    assert str(item.references[0].url) == "https://example.com/adv"
    assert item.references[0].label == "Patch"

    assert item.metadata["vuln_status"] == "Analyzed"
    assert item.published_at is not None
    assert item.modified_at is not None


def test_parse_cve_filters_non_http_references() -> None:
    payload = _cve(
        references=[
            {"url": "ftp://example.com/x", "source": "nvd"},
            {"url": "not-a-url", "source": "nvd"},
            {"url": "https://ok.example.com/y", "source": "nvd", "tags": []},
        ]
    )
    item = parse_nvd_cve_bytes(_encode(payload), uuid.uuid4())
    assert [str(r.url) for r in item.references] == ["https://ok.example.com/y"]


def test_parse_cve_rejects_invalid_id() -> None:
    with pytest.raises(DataCollectorError):
        parse_nvd_cve_bytes(_encode(_cve(id="NOT-A-CVE")), uuid.uuid4())


def test_parse_cve_rejects_malformed_json() -> None:
    with pytest.raises(DataCollectorError):
        parse_nvd_cve_bytes(b"{not json", uuid.uuid4())


def test_vulnerability_cve_id_validates() -> None:
    assert vulnerability_cve_id(_cve()) == "CVE-2024-1234"
    assert vulnerability_cve_id({"cve": {"id": "../../etc/passwd"}}) is None
    assert vulnerability_cve_id({"nope": 1}) is None
