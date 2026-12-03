"""Minimal deterministic CVE upsert + outbox events.

This is the first, deliberately simple version of the entity layer:

* ``CVE-XXXX-YYYY`` identifier resolves to exactly one ``Vulnerability`` row.
* First sighting creates the row and emits ``vulnerability.created``.
* A later sighting (a different source_record / content) updates the same row and
  emits ``vulnerability.updated``.
* A REJECTED state (or a deletion tombstone) marks the row withdrawn and emits
  ``vulnerability.withdrawn``.

No cross-source disambiguation, field-resolution, or confidence scoring happens here
yet — those are later steps. The invariant this layer must hold is: **one CVE, many
source_records, one vulnerability.**
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from pipeline.enrich.versions import (
    CNA_VERSION_DECLARATIONS,
    CNA_VERSION_FIELD,
    extract_version_declarations,
)
from pipeline.neutral.intel import ParsedIntelItem
from pipeline.persistence.models import (
    AffectedProduct,
    FieldAssertion,
    Identifier,
    OutboxEvent,
    RiskMetric,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.write_gate import acquire_write_gate

_WITHDRAWN_STATES = {"REJECTED", "DELETED"}


def _comparable(dt: datetime | None) -> datetime | None:
    """Normalise a datetime for ordering across aware/naive boundaries.

    SQLite drops timezone info, so a value read back from the store may be naive
    while a freshly parsed ``modified_at`` is aware (or vice versa). Comparing the
    two directly raises ``TypeError``; normalising both to UTC-naive makes the
    version guard dialect-agnostic.
    """
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def _state_from_parsed(item: ParsedIntelItem) -> str:
    state = str(item.metadata.get("state") or "").upper()
    if state in _WITHDRAWN_STATES:
        return "withdrawn"
    return "active"


def _cve_id(item: ParsedIntelItem) -> str:
    for ident in item.identifiers:
        if ident.identifier_type == "CVE":
            return ident.identifier_value
    raise ValueError("parsed item has no CVE identifier")


def _upsert_vulnerability(
    session: Session,
    item: ParsedIntelItem,
    *,
    cve_id: str,
) -> tuple[Vulnerability, bool, bool]:
    """Return ``(vulnerability, created, applied)``.

    ``applied`` is False when the incoming record is *older* than what the row
    already holds (its ``source_modified_at`` is strictly earlier), in which case
    the identity fields are left untouched and no ``updated`` event should fire.
    A missing ``modified_at`` on either side is treated conservatively: an
    incoming record with no timestamp never overwrites an existing one that has a
    timestamp, so out-of-order arrivals cannot regress the current fact (I6).
    """
    acquire_write_gate(session)
    existing = session.scalar(
        select(Vulnerability)
        .join(Identifier, Identifier.vulnerability_id == Vulnerability.id)
        .where(
            Identifier.identifier_type == "CVE",
            Identifier.identifier_value == cve_id,
        )
        .with_for_update(of=Vulnerability)
    )

    state = _state_from_parsed(item)

    if existing is None:
        vulnerability = Vulnerability(
            canonical_cve=cve_id,
            title=item.title,
            summary=item.summary,
            status=state,
            entity_version=1,
            source_modified_at=_comparable(item.modified_at),
            first_seen_at=datetime.now(UTC),
            last_updated_at=datetime.now(UTC),
        )
        session.add(vulnerability)
        session.flush()
        session.add(
            Identifier(
                vulnerability_id=vulnerability.id,
                identifier_type="CVE",
                identifier_value=cve_id,
                relation_type="primary",
                source_record_id=item.source_record_id,
                confidence=1.0,
            )
        )
        session.flush()
        return vulnerability, True, True

    # Version guard (I6): never let a strictly older record overwrite newer facts.
    incoming = _comparable(item.modified_at)
    current = _comparable(existing.source_modified_at)
    if current is not None and (incoming is None or incoming < current):
        # The stale record is left as historical evidence (its source_record row
        # still exists), but must not change the current presentation.
        return existing, False, False

    existing.title = item.title or existing.title
    existing.summary = item.summary or existing.summary
    if state == "withdrawn":
        existing.status = "withdrawn"
    elif existing.status == "withdrawn" and state == "active":
        # A REJECT can be re-instated; reflect that rather than staying stuck.
        existing.status = "active"
    if incoming is not None:
        existing.source_modified_at = incoming
    existing.entity_version = (existing.entity_version or 1) + 1
    existing.last_updated_at = datetime.now(UTC)
    return existing, False, True


def _emit(
    session: Session,
    *,
    event_type: str,
    vulnerability: Vulnerability,
    evidence_ids: list[uuid.UUID],
    changed_fields: list[str] | None = None,
) -> None:
    session.add(
        OutboxEvent(
            event_type=event_type,
            entity_type="vulnerability",
            entity_id=vulnerability.id,
            entity_version=vulnerability.entity_version,
            changed_fields=changed_fields or [],
            evidence_ids=[str(e) for e in evidence_ids],
            payload={"canonical_cve": vulnerability.canonical_cve},
            schema_version="1.0",
        )
    )


def _persist_structured(
    session: Session,
    item: ParsedIntelItem,
    source_record: SourceRecord,
    vulnerability: Vulnerability,
) -> None:
    """Persist supplied CNA facts without guessing missing enrichment values."""
    fields: list[tuple[str, list[dict[str, Any]]]] = [
        ("cwe", [{"cwe": cwe} for cwe in item.cwes]),
        (
            "references",
            [{"urls": [str(ref.url) for ref in item.references]}] if item.references else [],
        ),
    ]
    if CNA_VERSION_DECLARATIONS in item.metadata:
        # Revalidate even internal contract callers before writing assertions.
        # Legacy inputs without this explicit view do not claim a new extraction.
        fields.append(
            (CNA_VERSION_FIELD, extract_version_declarations(item.metadata[CNA_VERSION_DECLARATIONS]))
        )
    for field_name, values in fields:
        session.execute(
            update(FieldAssertion)
            .where(
                FieldAssertion.vulnerability_id == vulnerability.id,
                FieldAssertion.field_name == field_name,
                FieldAssertion.source_name == "cve_project",
                FieldAssertion.is_current.is_(True),
            )
            .values(is_current=False)
        )
        for index, value in enumerate(values):
            session.add(
                FieldAssertion(
                    vulnerability_id=vulnerability.id,
                    field_name=field_name,
                    value_json=value,
                    source_record_id=source_record.id,
                    source_name="cve_project",
                    extraction_method="parser",
                    confidence=1.0,
                    evidence_pointer=(
                        f"{source_record.raw_object_uri}#/containers/cna/affected/{index}"
                        if field_name == CNA_VERSION_FIELD
                        else source_record.raw_object_uri
                    ),
                    is_current=True,
                )
            )
    for metric in item.metrics:
        session.add(
            RiskMetric(
                vulnerability_id=vulnerability.id,
                metric_type=metric.metric_type,
                metric_version=metric.metric_version,
                score=metric.score,
                percentile=metric.percentile,
                vector=metric.vector,
                effective_date=metric.effective_date or item.modified_at,
                source=metric.source,
                source_record_id=source_record.id,
            )
        )
    for product in item.products:
        session.add(
            AffectedProduct(
                vulnerability_id=vulnerability.id,
                source_record_id=source_record.id,
                **product.model_dump(),
            )
        )


def upsert_cve(
    session: Session,
    item: ParsedIntelItem,
    source_record: SourceRecord,
) -> Vulnerability:
    """Apply one parsed CVE record to the vulnerability table and emit an event."""
    cve_id = _cve_id(item)
    vulnerability, created, applied = _upsert_vulnerability(session, item, cve_id=cve_id)

    state = _state_from_parsed(item)
    evidence_ids = [source_record.id]

    if applied:
        _persist_structured(session, item, source_record, vulnerability)

    if created:
        event_type = "vulnerability.created"
        if state == "withdrawn":
            event_type = "vulnerability.withdrawn"
        _emit(session, event_type=event_type, vulnerability=vulnerability, evidence_ids=evidence_ids)
        return vulnerability

    # A stale (older) record must not emit an update: the current fact did not change.
    if not applied:
        return vulnerability

    if state == "withdrawn":
        _emit(
            session,
            event_type="vulnerability.withdrawn",
            vulnerability=vulnerability,
            evidence_ids=evidence_ids,
        )
    else:
        _emit(
            session,
            event_type="vulnerability.updated",
            vulnerability=vulnerability,
            evidence_ids=evidence_ids,
        )

    return vulnerability


__all__ = ["_cve_id", "upsert_cve"]
