"""Pure parser tests for the CISA KEV catalog parser."""

from __future__ import annotations

import json

import pytest

from app.parsers.kev import KevParseError, parse_kev_bytes


def _catalog(entries: list[dict] | None = None, *, version: str = "2026.09.27") -> bytes:
    return json.dumps(
        {
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": version,
            "dateReleased": "2026-09-27T00:00:00.000Z",
            "count": len(entries or []),
            "vulnerabilities": entries or [],
        }
    ).encode()


def _entry(cve_id: str, **overrides) -> dict:
    base = {
        "cveID": cve_id,
        "vendorProject": "Acme",
        "product": "Widget",
        "vulnerabilityName": "Acme Widget RCE",
        "dateAdded": "2024-01-15",
        "shortDescription": "RCE in Widget",
        "requiredAction": "Apply patch",
        "dueDate": "2024-02-05",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "",
        "cwes": ["CWE-79"],
    }
    base.update(overrides)
    return base


def test_parses_catalog_meta_and_entries():
    cat = parse_kev_bytes(_catalog([_entry("CVE-2024-1708")]))
    assert cat.meta.catalog_version == "2026.09.27"
    assert cat.meta.count == 1
    assert cat.meta.date_released is not None
    assert len(cat.entries) == 1
    e = cat.entries[0]
    assert e.cve_id == "CVE-2024-1708"
    assert e.vendor_project == "Acme"
    assert e.product == "Widget"
    assert e.cwes == ("CWE-79",)
    assert e.date_added is not None and e.date_added.isoformat() == "2024-01-15"
    assert e.due_date is not None and e.due_date.isoformat() == "2024-02-05"


def test_known_ransomware_true_false_none():
    known = parse_kev_bytes(
        _catalog([_entry("CVE-1", knownRansomwareCampaignUse="Known")])
    ).entries[0]
    unknown = parse_kev_bytes(
        _catalog([_entry("CVE-2", knownRansomwareCampaignUse="Unknown")])
    ).entries[0]
    missing = parse_kev_bytes(_catalog([_entry("CVE-3", knownRansomwareCampaignUse="")])).entries[0]
    assert known.known_ransomware is True
    assert unknown.known_ransomware is False
    assert missing.known_ransomware is None


def test_invalid_json_raises():
    with pytest.raises(KevParseError):
        parse_kev_bytes(b"not json")


def test_missing_vulnerabilities_array_raises():
    with pytest.raises(KevParseError):
        parse_kev_bytes(json.dumps({"catalogVersion": "1", "count": 0}).encode())


def test_missing_catalog_version_raises():
    with pytest.raises(KevParseError):
        parse_kev_bytes(json.dumps({"vulnerabilities": []}).encode())


def test_entry_without_cve_id_raises():
    with pytest.raises(KevParseError):
        parse_kev_bytes(_catalog([_entry("", cveID="")]))


def test_empty_catalog_is_valid():
    cat = parse_kev_bytes(_catalog([]))
    assert cat.entries == ()
    assert cat.meta.count == 0
