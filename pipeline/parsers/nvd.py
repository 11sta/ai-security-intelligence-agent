"""Pure parser for NVD API 2.0 (``/rest/json/cves/2.0``) responses.

Two entry points, both pure functions (no session, no network):

* :func:`parse_nvd_page` — validates the response envelope and returns the raw
  per-vulnerability objects, so the collector can enumerate CVEs without a second
  network round-trip.
* :func:`parse_nvd_cve_bytes` — turns one vulnerability object into the neutral
  :class:`ParsedIntelItem` contract.

NVD is an ``analysis_enrichment`` source: it does not own the canonical identity of
a CVE, it contributes CVSS metrics, CWE weakness classes, affected CPEs, references
and the (English) description. Those are applied to an existing entity by
``app.ingestion.nvd_upsert`` without overwriting identity fields.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from pydantic import HttpUrl, TypeAdapter, ValidationError

from pipeline.neutral.intel import (
    AffectedProduct,
    IdentifierInput,
    Metric,
    ParsedIntelItem,
    Reference,
)
from pipeline.sources.errors import DataCollectorError

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE = re.compile(r"^CWE-\d+$")
_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
# Validates an evidence link into the contract's HttpUrl type (and rejects anything
# that is not a well-formed http(s) URL) without hand-rolling URL parsing.
_HTTP_URL = TypeAdapter(HttpUrl)
_BOUND_TYPES: tuple[tuple[str, Literal["included", "excluded"]], ...] = (
    ("Including", "included"),
    ("Excluding", "excluded"),
)


@dataclass(frozen=True)
class NvdPage:
    """Envelope of one NVD response page plus the raw vulnerability objects."""

    total_results: int
    results_per_page: int
    start_index: int
    vulnerabilities: tuple[dict, ...]


def vulnerability_cve_id(vulnerability: dict) -> str | None:
    """Return a validated ``CVE-YYYY-NNNN`` id from a raw NVD vulnerability object.

    Shared with the collector so pagination and ``native_id`` selection both use the
    same validation (this id ends up in a filesystem path, so it must be sanitised).
    """
    cve = vulnerability.get("cve") if isinstance(vulnerability, dict) else None
    if not isinstance(cve, dict):
        return None
    cve_id = str(cve.get("id") or "")
    return cve_id if _CVE_ID.match(cve_id) else None


def parse_nvd_page(content: bytes) -> NvdPage:
    """Validate the NVD response envelope and return the raw vulnerability dicts."""
    payload = _load_object(content)
    raw = payload.get("vulnerabilities")
    if not isinstance(raw, list):
        raise DataCollectorError("NVD response has no 'vulnerabilities' list")

    vulnerabilities = tuple(item for item in raw if isinstance(item, dict))
    return NvdPage(
        total_results=_as_int(payload.get("totalResults"), len(vulnerabilities)),
        results_per_page=_as_int(payload.get("resultsPerPage"), len(vulnerabilities)),
        start_index=_as_int(payload.get("startIndex"), 0),
        vulnerabilities=vulnerabilities,
    )


def parse_nvd_cve_bytes(content: bytes, source_record_id: UUID) -> ParsedIntelItem:
    """Parse one NVD vulnerability object (``{"cve": {...}}``) into the neutral contract."""
    payload = _load_object(content)
    cve = payload.get("cve")
    if not isinstance(cve, dict):
        raise DataCollectorError("NVD vulnerability object has no 'cve' mapping")

    cve_id = vulnerability_cve_id(payload)
    if cve_id is None:
        raise DataCollectorError("NVD object has an invalid or missing CVE id")

    return ParsedIntelItem(
        identifiers=(IdentifierInput(identifier_type="CVE", identifier_value=cve_id),),
        # NVD has no human title; the identity source owns it. We only contribute
        # the English description as a summary assertion downstream.
        title=None,
        summary=_english_description(cve),
        products=_products(cve),
        cwes=_cwes(cve),
        metrics=_metrics(cve),
        references=_references(cve),
        published_at=_parse_dt(cve.get("published")),
        modified_at=_parse_dt(cve.get("lastModified")),
        source_record_id=source_record_id,
        metadata={
            "vuln_status": cve.get("vulnStatus"),
            "source_identifier": cve.get("sourceIdentifier"),
            "feed": "nvd",
        },
    )


# -- internal ---------------------------------------------------------------


def _load_object(content: bytes) -> dict:
    try:
        payload = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DataCollectorError(f"NVD payload is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise DataCollectorError("NVD payload is not a JSON object")
    return payload


def _as_int(value: object, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    return default


def _parse_dt(value: object) -> datetime | None:
    """Parse NVD's ISO-8601 timestamps (whose trailing ``Z`` is optional/absent)."""
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _english_description(cve: dict) -> str | None:
    for entry in cve.get("descriptions") or []:
        if isinstance(entry, dict) and entry.get("lang") == "en" and entry.get("value"):
            return str(entry["value"])
    return None


def _cwes(cve: dict) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for weakness in cve.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for desc in weakness.get("description") or []:
            if isinstance(desc, dict):
                value = str(desc.get("value") or "")
                if _CWE.match(value):
                    seen.setdefault(value, None)
    return tuple(seen)


def _metrics(cve: dict) -> tuple[Metric, ...]:
    metrics_block = cve.get("metrics")
    if not isinstance(metrics_block, dict):
        return ()

    out: list[Metric] = []
    for key in _METRIC_KEYS:
        for entry in metrics_block.get(key) or []:
            if not isinstance(entry, dict):
                continue
            data = entry.get("cvssData")
            if not isinstance(data, dict):
                continue
            score = data.get("baseScore")
            if not isinstance(score, (int, float)) or isinstance(score, bool) or score < 0:
                continue
            vector = data.get("vectorString")
            version = data.get("version")
            out.append(
                Metric(
                    metric_type="CVSS",
                    metric_version=str(version) if version is not None else None,
                    score=float(score),
                    percentile=None,
                    vector=str(vector) if vector else None,
                    effective_date=None,
                    source="NVD",
                )
            )
    return tuple(out)


def _products(cve: dict) -> tuple[AffectedProduct, ...]:
    out: list[AffectedProduct] = []
    for configuration in cve.get("configurations") or []:
        if not isinstance(configuration, dict):
            continue
        for node in configuration.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, dict):
                    continue
                criteria = match.get("criteria")
                if not criteria:
                    continue
                start, start_type = _version_bound(match, "Start")
                end, end_type = _version_bound(match, "End")
                out.append(
                    AffectedProduct(
                        cpe=str(criteria),
                        version_start=start,
                        version_start_type=start_type,
                        version_end=end,
                        version_end_type=end_type,
                        status="affected" if match.get("vulnerable", True) else "unaffected",
                    )
                )
    return tuple(out)


def _version_bound(match: dict, suffix: str) -> tuple[str | None, Literal["included", "excluded"] | None]:
    for kind, label in _BOUND_TYPES:
        value = match.get(f"version{suffix}{kind}")
        if value:
            return str(value), label
    return None, None


def _references(cve: dict) -> tuple[Reference, ...]:
    out: list[Reference] = []
    for entry in cve.get("references") or []:
        if not isinstance(entry, dict):
            continue
        raw_url = str(entry.get("url") or "")
        # Only accept real http(s) references: a malformed URL must never break the
        # whole CVE, and non-web schemes have no place in evidence links.
        if not raw_url.lower().startswith(("http://", "https://")):
            continue
        try:
            url = _HTTP_URL.validate_python(raw_url)
        except ValidationError:
            # A single malformed link is dropped rather than failing the whole record.
            continue
        tags = entry.get("tags")
        label = ", ".join(str(t) for t in tags) if isinstance(tags, list) and tags else None
        out.append(Reference(url=url, label=label))
    return tuple(out)


__all__ = ["NvdPage", "parse_nvd_cve_bytes", "parse_nvd_page", "vulnerability_cve_id"]
