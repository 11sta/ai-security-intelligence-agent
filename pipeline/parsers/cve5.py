"""CVE Record Format v5 parser (pure function).

This parser turns one raw CVE v5 JSON document into a source-neutral
:class:`app.contracts.intel.ParsedIntelItem`. It is deliberately side-effect free:
it takes bytes, returns a parsed contract, and never touches checkpoints, sessions,
raw stores, or the outbox. That keeps it replayable and independently testable.

Only the *stable* fields are extracted in this first version. Everything the CVE
Program publishes that we do not yet model (for example the raw ``containers``
object) is retained verbatim in ``metadata`` so no upstream evidence is lost even
before we model it.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import HttpUrl, TypeAdapter, ValidationError

from pipeline.enrich.cwe import extract_cwes
from pipeline.enrich.versions import CNA_VERSION_DECLARATIONS, extract_version_declarations
from pipeline.neutral.intel import (
    AffectedProduct,
    IdentifierInput,
    Metric,
    ParsedIntelItem,
    Reference,
)

# dataVersion values the CVE v5 schema has actually shipped. Newer minor versions
# stay backward-compatible in practice, but we refuse to silently parse a major
# version we have never seen, because its container layout may have changed.
SUPPORTED_DATA_VERSIONS = frozenset({"5.0", "5.1", "5.1.0"})
CVE5_PARSER_VERSION = "cve5-v5"

# Validates a CNA-supplied reference into the contract's HttpUrl type; a malformed
# link is dropped rather than failing the whole record.
_HTTP_URL = TypeAdapter(HttpUrl)


class CVE5ParseError(ValueError):
    """The document is not parseable as a CVE v5 record."""


class UnsupportedDataVersionError(CVE5ParseError):
    """The record's ``dataVersion`` is outside what this parser understands."""


def _parse_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    # CVE v5 timestamps are ISO-8601 UTC, e.g. "2026-01-02T03:04:05.000Z".
    text = str(value)
    try:
        # CVE v5 timestamps are ISO-8601 UTC ("...Z" or "...+00:00"). Python 3.11+
        # accepts "Z" directly.
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _cna(record: dict[str, Any]) -> dict[str, Any]:
    containers = record.get("containers") or {}
    return containers.get("cna") or {}


def _adp(record: dict[str, Any]) -> list[dict[str, Any]]:
    containers = record.get("containers") or {}
    return list(containers.get("adp") or [])


def _products(cna: dict[str, Any]) -> tuple[AffectedProduct, ...]:
    """Product identity view only; authoritative ranges are separate assertions."""
    out: list[AffectedProduct] = []
    for affected in cna.get("affected") or []:
        vendor = affected.get("vendor")
        product = affected.get("product")
        if vendor is None and product is None:
            continue
        out.append(
            AffectedProduct(
                vendor=vendor,
                product=product,
                # A product may contain both affected and unaffected ranges.
                # Neither its first entry nor defaultStatus describes all versions.
                status="unknown",
            )
        )
    return tuple(out)


def _boundary(value: Any) -> None:
    """Historical alias compatibility: version status is never a range boundary."""
    return None


def _cwes(cna: dict[str, Any]) -> tuple[str, ...]:
    # Share the resolver's bounded identity extraction: native cweId takes
    # precedence, legacy exact values remain supported, prose is never guessed.
    groups = cna.get("problemTypes")
    try:
        return extract_cwes([] if groups is None else groups, cna=True)
    except (ValueError, TypeError) as exc:
        raise CVE5ParseError("invalid CNA CWE declarations; retain raw evidence") from exc


def _metrics(cna: dict[str, Any]) -> tuple[Metric, ...]:
    out: list[Metric] = []
    for metric in cna.get("metrics") or []:
        # Native CVE 5.x uses {"cvssV3_1": {...}} directly. Some retained
        # legacy fixtures use NVD-style grouped lists; accept both explicitly.
        groups = [metric]
        for value in metric.values():
            if isinstance(value, list):
                groups.extend(entry for entry in value if isinstance(entry, dict))
        for entry in groups:
            for key, declared_version in (
                ("cvssV4_0", "4.0"),
                ("cvssV3_1", "3.1"),
                ("cvssV3_0", "3.0"),
                ("cvssV2_0", "2.0"),
            ):
                cvss = entry.get(key)
                if not cvss:
                    continue
                base_score = cvss.get("baseScore")
                vector = cvss.get("vectorString")
                version = cvss.get("version") or declared_version
                out.append(
                    Metric(
                        metric_type="CVSS",
                        metric_version=str(version)[:50] if version else None,
                        score=float(base_score) if base_score is not None else None,
                        vector=vector,
                        source=str(entry.get("source") or "CNA")[:100],
                    )
                )
    return tuple(out)


def _adp_ssvc_metrics(record: dict[str, Any], cve_id: str) -> tuple[Metric, ...]:
    """Structure CISA ADP SSVC while keeping its authority distinct from CNA."""
    containers = record.get("containers") or {}
    if not isinstance(containers, dict):
        raise CVE5ParseError("CVE containers must be an object")
    adps = containers.get("adp") or []
    if not isinstance(adps, list) or len(adps) > 100:
        raise CVE5ParseError("bounded CVE ADP container list required")
    parsed: list[Metric] = []
    for adp_index, adp in enumerate(adps):
        if not isinstance(adp, dict):
            raise CVE5ParseError("CVE ADP container must be an object")
        provider = adp.get("providerMetadata")
        if not isinstance(provider, dict) or provider.get("shortName") != "CISA-ADP":
            continue
        rows = adp.get("metrics") or []
        if not isinstance(rows, list) or len(rows) > 100:
            raise CVE5ParseError("bounded CISA ADP metric list required")
        for metric_index, row in enumerate(rows):
            if not isinstance(row, dict):
                raise CVE5ParseError("CISA ADP metric must be an object")
            other = row.get("other")
            if not isinstance(other, dict) or other.get("type") != "ssvc":
                continue
            content = other.get("content")
            if not isinstance(content, dict) or content.get("id") != cve_id:
                raise CVE5ParseError("CISA ADP SSVC CVE identity mismatch")
            role = content.get("role")
            version = content.get("version")
            timestamp = content.get("timestamp")
            options = content.get("options")
            if (
                not isinstance(role, str)
                or not role.strip()
                or len(role) > 100
                or not isinstance(version, str)
                or not version.strip()
                or len(version) > 50
                or not isinstance(timestamp, str)
                or not isinstance(options, list)
                or not 1 <= len(options) <= 20
            ):
                raise CVE5ParseError("invalid CISA ADP SSVC declaration")
            effective_date = _parse_datetime(timestamp)
            if effective_date is None or effective_date.tzinfo is None:
                raise CVE5ParseError("CISA ADP SSVC timestamp must include a timezone")
            normalized_options: list[dict[str, str]] = []
            for option in options:
                if (
                    not isinstance(option, dict)
                    or len(option) != 1
                    or any(
                        not isinstance(key, str)
                        or not key.strip()
                        or len(key) > 100
                        or not isinstance(value, str)
                        or not value.strip()
                        or len(value) > 100
                        for key, value in option.items()
                    )
                ):
                    raise CVE5ParseError("invalid CISA ADP SSVC option")
                normalized_options.append(option)
            # This value is a standalone RFC 6901 JSON Pointer, not a URI fragment.
            pointer = f"/containers/adp/{adp_index}/metrics/{metric_index}/other/content"
            vector = json.dumps(
                {"id": cve_id, "role": role, "options": normalized_options, "pointer": pointer},
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            try:
                parsed.append(
                    Metric(
                        metric_type="SSVC",
                        metric_version=version,
                        vector=vector,
                        effective_date=effective_date,
                        source="CISA-ADP",
                    )
                )
            except (TypeError, ValueError) as exc:
                raise CVE5ParseError("invalid CISA ADP SSVC declaration") from exc
    return tuple(parsed)


def _references(cna: dict[str, Any]) -> tuple[Reference, ...]:
    out: list[Reference] = []
    for ref in cna.get("references") or []:
        raw_url = ref.get("url")
        if not raw_url:
            continue
        try:
            url = _HTTP_URL.validate_python(str(raw_url))
        except ValidationError:
            # A single malformed link is dropped rather than failing the whole record.
            continue
        out.append(Reference(url=url, label=(ref.get("name") or None)))
    return tuple(out)


def _descriptions(cna: dict[str, Any]) -> tuple[str | None, str | None]:
    title: str | None = None
    summary: str | None = None
    for desc in cna.get("descriptions") or []:
        value = desc.get("value")
        if not value:
            continue
        lang = desc.get("lang", "en")
        if title is None:
            title = value
        if lang == "en":
            summary = value
            break
    return title, summary


def parse_cve_bytes(payload: bytes, *, source_record_id: UUID) -> ParsedIntelItem:
    """Parse raw CVE v5 JSON bytes into a neutral parsed contract."""
    try:
        record = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CVE5ParseError(f"invalid CVE v5 JSON: {exc}") from exc

    if not isinstance(record, dict):
        raise CVE5ParseError("CVE v5 record must be a JSON object")

    # Deletion tombstone: synthesized by the Git fetcher when a CVE file is removed
    # upstream. It is not a CVE v5 record, so route it to a withdrawn parse directly.
    if record.get("state") == "DELETED" and record.get("cveId"):
        cve_id = str(record["cveId"])
        return ParsedIntelItem(
            identifiers=(
                IdentifierInput(identifier_type="CVE", identifier_value=cve_id, relation_type="primary"),
            ),
            title=cve_id,
            summary=None,
            source_record_id=source_record_id,
            metadata={
                "data_version": None,
                "state": "DELETED",
                "cna_provider": None,
                "containers": None,
            },
        )

    data_version = str(record.get("dataVersion") or "")
    major = data_version.split(".")[0]
    if major != "5":
        # Not a v5 record at all (or missing). Refuse rather than guess.
        if data_version and data_version not in SUPPORTED_DATA_VERSIONS:
            raise UnsupportedDataVersionError(f"unsupported dataVersion: {data_version!r}")
        raise CVE5ParseError("missing or unsupported dataVersion")

    metadata_block = record.get("cveMetadata")
    cve_id_value = metadata_block.get("cveId") if isinstance(metadata_block, dict) else None
    if not cve_id_value:
        raise CVE5ParseError("record has no cveMetadata.cveId")

    cna = _cna(record)
    try:
        declarations = extract_version_declarations(cna.get("affected", []))
    except (ValueError, TypeError) as exc:
        raise CVE5ParseError("invalid CNA version declarations; retain raw evidence") from exc
    title, summary = _descriptions(cna)

    identifiers = (
        IdentifierInput(identifier_type="CVE", identifier_value=str(cve_id_value), relation_type="primary"),
    )
    published_at = _parse_datetime((record.get("cveMetadata") or {}).get("datePublished"))
    modified_at = _parse_datetime((record.get("cveMetadata") or {}).get("dateUpdated"))

    # Retain the raw containers (CNA + every ADP) verbatim so no upstream evidence
    # is dropped before a later resolver models it.
    metadata: dict[str, Any] = {
        "data_version": data_version,
        "state": record.get("cveMetadata", {}).get("state"),
        "cna_provider": cna.get("providerMetadata", {}).get("orgId"),
        "containers": record.get("containers"),
        CNA_VERSION_DECLARATIONS: declarations,
    }

    return ParsedIntelItem(
        identifiers=identifiers,
        title=str(cna.get("title") or title or cve_id_value)[:500],
        summary=summary,
        products=_products(cna),
        cwes=_cwes(cna),
        metrics=(*_metrics(cna), *_adp_ssvc_metrics(record, str(cve_id_value))),
        references=_references(cna),
        published_at=published_at,
        modified_at=modified_at,
        source_record_id=source_record_id,
        metadata=metadata,
    )


class CVE5Parser:
    """Callable facade; keeps the module import path stable for the runner."""

    def parse(self, payload: bytes, *, source_record_id: UUID) -> ParsedIntelItem:
        return parse_cve_bytes(payload, source_record_id=source_record_id)
