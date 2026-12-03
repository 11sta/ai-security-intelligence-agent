"""Snapshot-scoped KEV claims: retention is not a current CNA fact or human review."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.parsers.kev import KevCatalog, KevEntry, parse_kev_bytes
from pipeline.persistence.models import FieldAssertion, SourceRecord, Vulnerability
from pipeline.sources.errors import DataCollectorError

KEV_FIELDS_PARSER = "kev-v2"
KEV_ENTRY_FIELD = "kev_entry"


def entry_claims(catalog: KevCatalog, entry: KevEntry, index: int) -> list[tuple[str, dict[str, Any], str]]:
    """Keep every parsed field, including explicit unknowns and catalog identity."""
    values = asdict(entry)
    values["cwes"] = list(entry.cwes)
    for key in ("date_added", "due_date"):
        values[key] = values[key].isoformat() if values[key] is not None else None
    # False means the publisher's 'Unknown', never a confirmed negative.
    values["known_ransomware"] = (
        "Known" if entry.known_ransomware is True else "Unknown" if entry.known_ransomware is False else None
    )
    values["catalog_version"] = catalog.meta.catalog_version
    values["catalog_released_at"] = (
        catalog.meta.date_released.isoformat() if catalog.meta.date_released else None
    )
    pointer = f"#/vulnerabilities/{index}"
    return [(KEV_ENTRY_FIELD, values, pointer)] + [
        ("cwe", {"cwe": cwe}, pointer + f"/cwes/{offset}") for offset, cwe in enumerate(entry.cwes)
    ]


def verified_catalog(content: bytes) -> KevCatalog:
    """Do not call a partially enumerated/filtered catalog fully processed."""
    try:
        original = json.loads(content)
        catalog = parse_kev_bytes(content)
    except (ValueError, TypeError, UnicodeError) as exc:
        raise DataCollectorError("invalid KEV catalog; raw retained") from exc
    rows = original["vulnerabilities"]
    if (
        len(rows) != len(catalog.entries)
        or ("count" in original and original["count"] != len(rows))
        or len({e.cve_id for e in catalog.entries}) != len(rows)
        or any(
            "cwes" in row
            and (
                not isinstance(row["cwes"], list) or any(not isinstance(c, str) or not c for c in row["cwes"])
            )
            for row in rows
        )
        or any(
            (row.get("dateAdded") and entry.date_added is None)
            or (row.get("dueDate") and entry.due_date is None)
            for row, entry in zip(rows, catalog.entries, strict=True)
        )
    ):
        raise DataCollectorError("incomplete or invalid KEV field enumeration")
    return catalog


def persist_entry_claims(
    session: Session,
    record: SourceRecord,
    entity: Vulnerability,
    catalog: KevCatalog,
    entry: KevEntry,
    index: int,
) -> None:
    for field, value, pointer in entry_claims(catalog, entry, index):
        session.add(
            FieldAssertion(
                vulnerability_id=entity.id,
                field_name=field,
                value_json=value,
                source_record_id=record.id,
                source_name="cisa_kev",
                extraction_method="parser",
                confidence=1.0,
                evidence_pointer=record.raw_object_uri + pointer,
                # Immutable per-snapshot claims; never promote an old catalog over
                # CNA/NVD or another snapshot's current presentation.
                is_current=False,
            )
        )


def require_kev_fields(session: Session, record: SourceRecord, content: bytes) -> None:
    """Read-only exact multiset check: missing/extra/duplicate/tampered claims refuse."""
    catalog = verified_catalog(content)
    expected = Counter(
        (entry.cve_id, field, json.dumps(value, sort_keys=True), record.raw_object_uri + pointer)
        for index, entry in enumerate(catalog.entries)
        for field, value, pointer in entry_claims(catalog, entry, index)
    )
    rows = session.execute(
        select(
            Vulnerability.canonical_cve,
            FieldAssertion.field_name,
            FieldAssertion.value_json,
            FieldAssertion.evidence_pointer,
            FieldAssertion.source_name,
            FieldAssertion.extraction_method,
            FieldAssertion.is_current,
        )
        .join(Vulnerability, Vulnerability.id == FieldAssertion.vulnerability_id)
        .where(FieldAssertion.source_record_id == record.id)
    ).all()
    # Inspect all claims for this snapshot: filtering by expected source/field
    # would hide unexpected additions. Snapshot retention must never become a
    # current fact, nor silently change from deterministic parsing to inference.
    if any(
        source != "cisa_kev" or extraction != "parser" or current is not False
        for _, _, _, _, source, extraction, current in rows
    ):
        raise PermissionError("persisted KEV fields have invalid snapshot metadata")
    actual = Counter(
        (identity, field, json.dumps(value, sort_keys=True), pointer)
        for identity, field, value, pointer, _, _, _ in rows
    )
    if actual != expected:
        raise PermissionError("persisted KEV fields differ from raw; checked handoff refused")
