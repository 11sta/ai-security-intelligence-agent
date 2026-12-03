"""CISA Known Exploited Vulnerabilities (KEV) catalog parser (pure function).

The KEV catalog is a *single* JSON document describing every CVE CISA has confirmed
as actively exploited in the wild. Unlike the CVE v5 record parser (which models the
identity of one CVE), this parser models *enrichment*: for each entry it extracts the
exploitation facts CISA asserts about an already-known CVE.

The parser is deliberately side-effect free — it takes bytes and returns a parsed
contract; it never touches checkpoints, sessions, raw stores, or the outbox.

Catalog shape (authoritative schema from CISA, verified 2026-09):

    {
      "title": "CISA Catalog of Known Exploited Vulnerabilities",
      "catalogVersion": "2026.09.27",
      "dateReleased": "2026-09-27T...Z",
      "count": 1234,
      "vulnerabilities": [
        {
          "cveID": "CVE-2024-1708",
          "vendorProject": "...",
          "product": "...",
          "vulnerabilityName": "...",
          "dateAdded": "2024-02-19",
          "shortDescription": "...",
          "requiredAction": "...",
          "dueDate": "2024-03-11",
          "knownRansomwareCampaignUse": "Known" | "Unknown",
          "notes": "...",
          "cwes": ["CWE-79"]
        }
      ]
    }
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any


class KevParseError(ValueError):
    """The document is not a parseable KEV catalog."""


@dataclass(frozen=True)
class KevCatalogMeta:
    """Catalog-level identity used as the ETag-style cursor."""

    title: str | None
    catalog_version: str
    date_released: datetime | None
    count: int


@dataclass(frozen=True)
class KevEntry:
    """One known-exploited CVE entry, extracted to stable fields."""

    cve_id: str
    vendor_project: str
    product: str
    vulnerability_name: str
    date_added: date | None
    short_description: str | None
    required_action: str | None
    due_date: date | None
    known_ransomware: bool | None  # None when CISA could not confirm
    notes: str | None
    cwes: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class KevCatalog:
    """A fully parsed KEV catalog: metadata plus every entry."""

    meta: KevCatalogMeta
    entries: tuple[KevEntry, ...]


def _parse_date(value: Any) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


def _parse_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value)
    try:
        # Python 3.11+ accepts the trailing "Z" directly.
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _parse_entry(raw: dict[str, Any]) -> KevEntry:
    cve_id = str(raw.get("cveID") or "").strip()
    if not cve_id:
        raise KevParseError("KEV entry has no cveID")

    ransomware = raw.get("knownRansomwareCampaignUse")
    ransomware_bool: bool | None
    if ransomware == "Known":
        ransomware_bool = True
    elif ransomware == "Unknown":
        ransomware_bool = False
    else:
        # Missing or unexpected value: we do not know, which is *not* the same as
        # "confirmed not used". Preserve that distinction with None.
        ransomware_bool = None

    cwes = tuple(str(c) for c in (raw.get("cwes") or []) if isinstance(c, str) and c)

    return KevEntry(
        cve_id=cve_id,
        vendor_project=str(raw.get("vendorProject") or ""),
        product=str(raw.get("product") or ""),
        vulnerability_name=str(raw.get("vulnerabilityName") or ""),
        date_added=_parse_date(raw.get("dateAdded")),
        short_description=(raw.get("shortDescription") or None),
        required_action=(raw.get("requiredAction") or None),
        due_date=_parse_date(raw.get("dueDate")),
        known_ransomware=ransomware_bool,
        notes=(raw.get("notes") or None),
        cwes=cwes,
    )


def parse_kev_bytes(payload: bytes) -> KevCatalog:
    """Parse raw KEV catalog JSON bytes into :class:`KevCatalog`."""
    try:
        record = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise KevParseError(f"invalid KEV JSON: {exc}") from exc

    if not isinstance(record, dict):
        raise KevParseError("KEV catalog must be a JSON object")

    vulns = record.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise KevParseError("KEV catalog has no 'vulnerabilities' array")

    catalog_version = str(record.get("catalogVersion") or "")
    if not catalog_version:
        raise KevParseError("KEV catalog has no catalogVersion")

    entries = tuple(_parse_entry(v) for v in vulns if isinstance(v, dict))

    meta = KevCatalogMeta(
        title=(record.get("title") or None),
        catalog_version=catalog_version,
        date_released=_parse_datetime(record.get("dateReleased")),
        count=int(record.get("count") or len(entries)),
    )

    return KevCatalog(meta=meta, entries=entries)


__all__ = [
    "KevCatalog",
    "KevCatalogMeta",
    "KevEntry",
    "KevParseError",
    "parse_kev_bytes",
]
