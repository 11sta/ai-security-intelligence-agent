"""KEV enrichment upsert + outbox events.

CISA KEV is a *referencing* source: it does not create the canonical identity of a
CVE (that belongs to ``cve_project``), it asserts one fact about an already-known CVE
— "CISA has confirmed this is actively exploited in the wild."

The invariant this layer holds:

* one CVE id → one ``Vulnerability`` (reused if it already exists, created otherwise —
  KEV is an ``original`` source and may be the first to observe a CVE),
* the KEV facts are written as a ``RiskMetric(metric_type="KEV")`` so they never
  overwrite identity fields (title/summary come from the identity source),
* the event namespace is ``kev.added`` / ``kev.updated`` (separate from
  ``vulnerability.*``), per the solution document.

"Not in KEV" must never be recorded as "not exploited": a CVE absent from the
catalog simply has no KEV metric.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.persistence.models import (
    Identifier,
    OutboxEvent,
    RiskMetric,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.write_gate import acquire_write_gate


def _find_by_cve(session: Session, cve_id: str) -> Vulnerability | None:
    acquire_write_gate(session)
    return session.scalar(
        select(Vulnerability)
        .join(Identifier, Identifier.vulnerability_id == Vulnerability.id)
        .where(
            Identifier.identifier_type == "CVE",
            Identifier.identifier_value == cve_id,
        )
        .with_for_update(of=Vulnerability)
    )


def _ensure_vulnerability(
    session: Session,
    cve_id: str,
    *,
    vendor: str,
    product: str,
    source_record_id: uuid.UUID,
) -> tuple[Vulnerability, bool]:
    """Return (vulnerability, created), reusing an existing row by CVE identifier."""
    existing = _find_by_cve(session, cve_id)
    if existing is not None:
        return existing, False

    vulnerability = Vulnerability(
        canonical_cve=cve_id,
        title=f"{vendor} {product}".strip() or cve_id,
        summary=None,
        status="active",
        entity_version=1,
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
            source_record_id=source_record_id,
            confidence=1.0,
        )
    )
    session.flush()
    return vulnerability, True


def _emit(
    session: Session,
    *,
    event_type: str,
    vulnerability: Vulnerability,
    evidence_ids: list[uuid.UUID],
    kev: dict,
) -> None:
    session.add(
        OutboxEvent(
            event_type=event_type,
            entity_type="vulnerability",
            entity_id=vulnerability.id,
            entity_version=vulnerability.entity_version,
            changed_fields=["kev"],
            evidence_ids=[str(e) for e in evidence_ids],
            payload={"canonical_cve": vulnerability.canonical_cve, "kev": kev},
            schema_version="1.0",
        )
    )


def upsert_kev_entry(
    session: Session,
    *,
    cve_id: str,
    vendor: str,
    product: str,
    date_added: date | None,
    due_date: date | None,
    known_ransomware: bool | None,
    required_action: str | None,
    source_record: SourceRecord,
) -> Vulnerability:
    """Apply one KEV catalog entry: ensure the entity and record the KEV metric."""
    vulnerability, created = _ensure_vulnerability(
        session,
        cve_id,
        vendor=vendor,
        product=product,
        source_record_id=source_record.id,
    )

    # KEV metric: one current row per (vulnerability, source_record). A catalog
    # re-emission with identical content is already deduplicated upstream by the
    # runner's content-hash check, so reaching here means this KEV fact is new.
    metric = RiskMetric(
        vulnerability_id=vulnerability.id,
        metric_type="KEV",
        score=None,
        source="CISA_KEV",
        source_record_id=source_record.id,
        effective_date=date_added,
    )
    session.add(metric)

    kev_payload = {
        "kev": True,
        "date_added": date_added.isoformat() if date_added else None,
        "due_date": due_date.isoformat() if due_date else None,
        "required_action": required_action,
        "known_ransomware_campaign_use": (
            "Known" if known_ransomware is True else "Unknown" if known_ransomware is False else None
        ),
        "source": "CISA_KEV",
    }

    event_type = "kev.added" if created else "kev.updated"
    if not created:
        vulnerability.entity_version = (vulnerability.entity_version or 1) + 1
    vulnerability.last_updated_at = datetime.now(UTC)
    _emit(
        session,
        event_type=event_type,
        vulnerability=vulnerability,
        evidence_ids=[source_record.id],
        kev=kev_payload,
    )
    return vulnerability


__all__ = ["upsert_kev_entry"]
