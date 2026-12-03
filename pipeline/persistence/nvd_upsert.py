"""NVD enrichment upsert + outbox events (append-only *assertion* layer).

NVD is an ``analysis_enrichment`` source: it does **not** own the canonical identity
of a CVE (that belongs to ``cve_project``). It contributes an analysis view — CVSS
scores, CWE weakness classes, affected CPEs, references and the English description.

The invariant this layer holds:

* one CVE id → one ``Vulnerability`` (reused if it already exists, created otherwise —
  NVD is an ``original`` source and may be the first to observe a CVE),
* **identity fields are never overwritten**: ``Vulnerability.title`` / ``summary`` are
  left untouched. NVD facts are stored as append-only ``FieldAssertion`` rows (with
  ``is_current`` marking the active view) and as ``RiskMetric`` / ``AffectedProduct``
  rows, so the identity source and the analysis source never fight over one column,
* the event namespace is ``nvd.added`` / ``nvd.updated`` (separate from
  ``vulnerability.*`` and ``kev.*``), matching the KEV precedent.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.orm import Session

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
from pipeline.persistence.upsert import _comparable
from pipeline.persistence.write_gate import acquire_write_gate

_SOURCE_NAME = "nvd"
_EXTRACTION_METHOD = "parser"


def _cve_id(item: ParsedIntelItem) -> str:
    for ident in item.identifiers:
        if ident.identifier_type == "CVE":
            return ident.identifier_value
    raise ValueError("parsed NVD item has no CVE identifier")


def _find_vulnerability(session: Session, cve_id: str) -> Vulnerability | None:
    acquire_write_gate(session)
    # ``canonical_cve`` is unique, so check it first; fall back to the identifier
    # join for a row whose canonical column was never populated.
    existing = session.scalar(
        select(Vulnerability).where(Vulnerability.canonical_cve == cve_id).with_for_update(of=Vulnerability)
    )
    if existing is not None:
        return existing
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
    source_record_id: uuid.UUID,
) -> tuple[Vulnerability, bool]:
    """Return (vulnerability, created). Identity fields stay NULL — NVD must not own them."""
    existing = _find_vulnerability(session, cve_id)
    if existing is not None:
        return existing, False

    vulnerability = Vulnerability(
        canonical_cve=cve_id,
        title=None,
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


def _assert_field(
    session: Session,
    vulnerability: Vulnerability,
    *,
    field_name: str,
    values: list[dict],
    source_record: SourceRecord,
) -> None:
    """Replace the *current* assertions for one field with a new set.

    Append-only history is preserved: prior current rows are flipped to
    ``is_current=False`` rather than deleted, and the new rows become current. This
    keeps the resolver able to see how a field changed over time.
    """
    session.execute(
        update(FieldAssertion)
        .where(
            FieldAssertion.vulnerability_id == vulnerability.id,
            FieldAssertion.field_name == field_name,
            FieldAssertion.source_name == _SOURCE_NAME,
            FieldAssertion.is_current.is_(True),
        )
        .values(is_current=False)
        .execution_options(synchronize_session=False)
    )
    for value in values:
        session.add(
            FieldAssertion(
                vulnerability_id=vulnerability.id,
                field_name=field_name,
                value_json=value,
                source_record_id=source_record.id,
                source_name=_SOURCE_NAME,
                extraction_method=_EXTRACTION_METHOD,
                confidence=1.0,
                evidence_pointer=source_record.raw_object_uri,
                is_current=True,
            )
        )


def _emit(
    session: Session,
    *,
    event_type: str,
    vulnerability: Vulnerability,
    evidence_ids: list[uuid.UUID],
    changed_fields: list[str],
    payload: dict,
) -> None:
    session.add(
        OutboxEvent(
            event_type=event_type,
            entity_type="vulnerability",
            entity_id=vulnerability.id,
            entity_version=vulnerability.entity_version,
            changed_fields=changed_fields,
            evidence_ids=[str(e) for e in evidence_ids],
            payload=payload,
            schema_version="1.0",
        )
    )


def upsert_nvd_item(
    session: Session,
    item: ParsedIntelItem,
    source_record: SourceRecord,
) -> Vulnerability:
    """Apply one parsed NVD CVE: assertions + metrics + products, then emit an event."""
    cve_id = _cve_id(item)
    vulnerability, created = _ensure_vulnerability(session, cve_id, source_record_id=source_record.id)

    # Source-local ordering: an older NVD version must not replace newer
    # assertions or emit an update. CNA identity timestamps are not NVD clocks.
    if not created:
        latest = session.scalar(
            select(SourceRecord.source_modified_at)
            .where(
                SourceRecord.source_id == source_record.source_id,
                SourceRecord.native_id == source_record.native_id,
                SourceRecord.id != source_record.id,
                SourceRecord.processed.is_(True),
                SourceRecord.status == "processed",
                SourceRecord.source_modified_at.is_not(None),
            )
            .order_by(SourceRecord.source_modified_at.desc())
            .limit(1)
        )
        incoming = _comparable(item.modified_at)
        current = _comparable(latest)
        if current is not None and (incoming is None or incoming < current):
            return vulnerability

    changed_fields: list[str] = []

    if item.summary:
        _assert_field(
            session,
            vulnerability,
            field_name="summary",
            values=[{"text": item.summary, "feed": _SOURCE_NAME}],
            source_record=source_record,
        )
        changed_fields.append("summary")

    vuln_status = item.metadata.get("vuln_status")
    if vuln_status:
        _assert_field(
            session,
            vulnerability,
            field_name="vuln_status",
            values=[{"status": str(vuln_status), "feed": _SOURCE_NAME}],
            source_record=source_record,
        )
        changed_fields.append("vuln_status")

    if item.cwes:
        _assert_field(
            session,
            vulnerability,
            field_name="cwe",
            values=[{"cwe": cwe} for cwe in item.cwes],
            source_record=source_record,
        )
        changed_fields.append("cwe")

    if item.references:
        _assert_field(
            session,
            vulnerability,
            field_name="references",
            values=[{"urls": [str(ref.url) for ref in item.references]}],
            source_record=source_record,
        )
        changed_fields.append("references")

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
    if item.metrics:
        changed_fields.append("cvss")

    for product in item.products:
        session.add(
            AffectedProduct(
                vulnerability_id=vulnerability.id,
                vendor=product.vendor,
                product=product.product,
                ecosystem=product.ecosystem,
                package_name=product.package_name,
                purl=product.purl,
                cpe=product.cpe,
                version_scheme=product.version_scheme,
                version_start=product.version_start,
                version_start_type=product.version_start_type,
                version_end=product.version_end,
                version_end_type=product.version_end_type,
                fixed_version=product.fixed_version,
                status=product.status,
                source_record_id=source_record.id,
            )
        )
    if item.products:
        changed_fields.append("cpe")

    event_type = "nvd.added" if created else "nvd.updated"
    if not created:
        vulnerability.entity_version = (vulnerability.entity_version or 1) + 1
    vulnerability.last_updated_at = datetime.now(UTC)
    _emit(
        session,
        event_type=event_type,
        vulnerability=vulnerability,
        evidence_ids=[source_record.id],
        changed_fields=changed_fields,
        payload={
            "canonical_cve": vulnerability.canonical_cve,
            "nvd": {
                "vuln_status": vuln_status,
                "cvss_count": len(item.metrics),
                "cwe_count": len(item.cwes),
                "cpe_count": len(item.products),
                "reference_count": len(item.references),
            },
        },
    )
    return vulnerability


__all__ = ["upsert_nvd_item"]
