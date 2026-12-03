"""Explicit A-private EPSS snapshot persistence; caller owns commit and raw storage."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from pipeline.contracts import Evidence
from pipeline.enrich.epss import PARSER_VERSION, EpssFact, parse_epss
from pipeline.enrich.resolver import EpssAssertion
from pipeline.persistence.models import (
    FieldAssertion,
    OutboxEvent,
    Source,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.write_gate import acquire_write_gate
from pipeline.sources.errors import TransientCollectorError


def _scope(include_ids: frozenset[str]) -> None:
    if not 1 <= len(include_ids) <= 500 or any(
        re.fullmatch(r"CVE-\d{4}-\d{4,}", identity) is None for identity in include_ids
    ):
        raise ValueError("one to 500 explicit EPSS CVE identities required")


def _retained(session: Session, row: FieldAssertion, source: Source, identity: str) -> EpssAssertion:
    assertion = EpssAssertion.model_validate(row.value_json)
    record = session.get(SourceRecord, row.source_record_id)
    if (
        assertion.fact.cve_id != identity
        or assertion.evidence.source_id != source.code
        or record is None
        or record.source_id != source.id
        or not record.processed
        or record.status != "processed"
        or record.parser_version != PARSER_VERSION
        or assertion.evidence.raw_sha256 != record.content_hash
        or assertion.evidence.parser_version != PARSER_VERSION
        or row.evidence_pointer != record.raw_object_uri
    ):
        raise ValueError("retained EPSS fact lacks consistent processed provenance")
    return assertion


def load_current_epss_record(
    session: Session, *, cve_id: str, source_code: str
) -> tuple[EpssAssertion, SourceRecord] | None:
    """Current score plus the exact processed snapshot it came from; never a zero.

    Delivery needs the originating ``SourceRecord`` to retain/re-read the same
    bytes for the quality report, so both are returned together under the same
    provenance checks.
    """
    source = session.scalar(select(Source).where(Source.code == source_code))
    entity = session.scalar(select(Vulnerability).where(Vulnerability.canonical_cve == cve_id))
    if source is None or source.adapter != "epss_csv" or entity is None:
        raise ValueError("registered EPSS source and existing CVE required")
    rows = session.scalars(
        select(FieldAssertion)
        .where(
            FieldAssertion.vulnerability_id == entity.id,
            FieldAssertion.source_name == source.code,
            FieldAssertion.field_name == "epss",
            FieldAssertion.is_current.is_(True),
        )
        .limit(2)
    ).all()
    if len(rows) > 1:
        raise ValueError("multiple current EPSS facts; explicit repair required")
    if not rows:
        return None
    row = rows[0]
    record = session.get(SourceRecord, row.source_record_id)
    if record is None:
        raise ValueError("retained EPSS fact lacks a source record")
    return _retained(session, row, source, cve_id), record


def load_current_epss(session: Session, *, cve_id: str, source_code: str) -> EpssAssertion | None:
    """Read the latest known score with its actual date; absence never becomes zero."""
    loaded = load_current_epss_record(session, cve_id=cve_id, source_code=source_code)
    return loaded[0] if loaded is not None else None


def upsert_epss_snapshot(
    session: Session, content: bytes, source_record: SourceRecord, *, include_ids: frozenset[str]
) -> dict[str, int]:
    """Validate a complete snapshot then append facts/events in the caller's transaction.

    Source scope must be fixed in its stored config. Existing ingestion gate is
    acquired before sorted entity row locks. No identity creation, C writes,
    network, DDL, processed/cursor changes or internal commit are performed here.
    """
    _scope(include_ids)
    if hashlib.sha256(content).hexdigest() != source_record.content_hash:
        raise ValueError("EPSS bytes differ from retained raw hash")
    facts = parse_epss(content, include_ids=include_ids)
    source = session.get(Source, source_record.source_id)
    if (
        source is None
        or source.adapter != "epss_csv"
        or (source.config or {}).get("epss_cve_ids") != sorted(include_ids)
    ):
        raise ValueError("registered EPSS source with fixed explicit CVE scope required")
    return _upsert_validated_snapshot(session, facts, source_record, source, include_ids)


def _upsert_validated_snapshot(
    session: Session,
    facts: tuple[EpssFact, ...],
    source_record: SourceRecord,
    source: Source,
    include_ids: frozenset[str],
) -> dict[str, int]:
    """Shared mutation core; callers must validate raw and scope admission first."""
    acquire_write_gate(session)
    entities = {
        row.canonical_cve: row
        for row in session.scalars(
            select(Vulnerability)
            .where(Vulnerability.canonical_cve.in_(sorted(include_ids)))
            .order_by(Vulnerability.canonical_cve)
            .with_for_update(of=Vulnerability)
        )
    }
    if set(entities) != set(include_ids) or any(row.status != "active" for row in entities.values()):
        raise ValueError("EPSS scope must contain only existing active A CVEs")
    evidence = Evidence(
        source_id=source.code,
        raw_sha256=source_record.content_hash,
        captured_at=source_record.first_seen_at.replace(tzinfo=UTC)
        if source_record.first_seen_at.tzinfo is None
        else source_record.first_seen_at,
        parser_version=PARSER_VERSION,
        locator=source_record.canonical_url or (source.config or {}).get("endpoint", ""),
    )
    actions: list[tuple[EpssFact, Vulnerability, FieldAssertion | None, bool, bool]] = []
    for fact in sorted(facts, key=lambda row: row.cve_id):
        entity = entities[fact.cve_id]
        rows = session.scalars(
            select(FieldAssertion)
            .where(
                FieldAssertion.vulnerability_id == entity.id,
                FieldAssertion.source_name == source.code,
                FieldAssertion.field_name == "epss",
                or_(
                    FieldAssertion.is_current.is_(True),
                    FieldAssertion.value_json["fact"]["score_date"].as_string()
                    == fact.score_date.isoformat(),
                ),
            )
            .limit(101)
        ).all()
        if len(rows) > 100 or sum(row.is_current for row in rows) > 1:
            raise ValueError("EPSS history/current audit budget or consistency failure")
        current = next((row for row in rows if row.is_current), None)
        prior = None
        duplicate = False
        for row in rows:
            checked = _retained(session, row, source, fact.cve_id)
            if checked.fact.score_date == fact.score_date and checked.fact != fact:
                raise ValueError("conflicting same-day EPSS facts; retain raw and review")
            duplicate |= row.source_record_id == source_record.id
            if row is current:
                prior = checked.fact
        if (
            current is None
            and session.scalar(
                select(FieldAssertion.id)
                .where(
                    FieldAssertion.vulnerability_id == entity.id,
                    FieldAssertion.source_name == source.code,
                    FieldAssertion.field_name == "epss",
                )
                .limit(1)
            )
            is not None
        ):
            raise ValueError("EPSS history exists without current fact")
        newer = prior is None or fact.score_date > prior.score_date
        actions.append((fact, entity, current, newer, duplicate))
    counts = {"advanced": 0, "unchanged": 0, "stale": 0, "missing": len(include_ids) - len(facts)}
    for fact, entity, current, newer, duplicate in actions:
        if not duplicate:
            session.add(
                FieldAssertion(
                    vulnerability_id=entity.id,
                    field_name="epss",
                    value_json=EpssAssertion(fact=fact, evidence=evidence).model_dump(mode="json"),
                    source_record_id=source_record.id,
                    source_name=source.code,
                    extraction_method="parser",
                    confidence=1.0,
                    evidence_pointer=source_record.raw_object_uri,
                    is_current=newer,
                )
            )
        if newer:
            if current is not None:
                current.is_current = False
            entity.entity_version = (entity.entity_version or 1) + 1
            entity.last_updated_at = datetime.now(UTC)
            session.add(
                OutboxEvent(
                    event_type="epss.updated",
                    entity_type="vulnerability",
                    entity_id=entity.id,
                    entity_version=entity.entity_version,
                    changed_fields=["epss"],
                    evidence_ids=[str(source_record.id)],
                    payload={
                        "canonical_cve": fact.cve_id,
                        "epss": fact.model_dump(mode="json"),
                        "source_code": source.code,
                    },
                    schema_version="1.0",
                )
            )
            counts["advanced"] += 1
        elif (
            current is not None
            and fact.score_date < EpssFact.model_validate(current.value_json["fact"]).score_date
        ):
            counts["stale"] += 1
        else:
            counts["unchanged"] += 1
    source_record.parser_version = PARSER_VERSION
    source_record.schema_version = "first-epss-csv-v1"
    session.flush()
    return counts


class EpssSourceParser:
    """Inject into the existing runner with explicitly supplied collector/fetcher."""

    def __init__(self, include_ids: frozenset[str]) -> None:
        _scope(include_ids)
        self.include_ids = include_ids

    def parse_and_upsert(self, session: Session, content: bytes, source_record: SourceRecord) -> None:
        try:
            upsert_epss_snapshot(session, content, source_record, include_ids=self.include_ids)
        except (ValueError, TypeError, KeyError) as exc:
            # A broken/conflicting whole snapshot must not be quarantined and
            # committed as a successful scan; runner retains raw and holds cursor.
            raise TransientCollectorError("EPSS snapshot rejected; inspect retained raw") from exc
