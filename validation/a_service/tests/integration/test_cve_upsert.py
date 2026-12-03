"""Unit tests for the minimal deterministic CVE upsert + outbox events.

These isolate the entity-layer invariant — one CVE, many source_records, one
vulnerability — and the three event types, without any Git or network.
"""

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.contracts.intel import IdentifierInput, ParsedIntelItem
from app.ingestion.upsert import upsert_cve
from app.models import Identifier, OutboxEvent, Source, SourceRecord, Vulnerability


def _parsed(cve_id: str, *, state: str = "PUBLISHED", title: str = "T") -> ParsedIntelItem:
    return ParsedIntelItem(
        identifiers=(IdentifierInput(identifier_type="CVE", identifier_value=cve_id),),
        title=title,
        source_record_id=uuid.uuid4(),
        metadata={"state": state},
    )


def _source(session: Session) -> Source:
    s = Source(code="cve_project", name="CVE", category="vuln", adapter="cve_git")
    session.add(s)
    session.commit()
    session.refresh(s)
    return s


def _record(session: Session, source: Source, native_id: str, content_hash: str) -> SourceRecord:
    r = SourceRecord(
        source_id=source.id,
        native_id=native_id,
        content_type="application/json",
        content_hash=content_hash,
        raw_object_uri=f"raw/{native_id}",
        status="stored",
    )
    session.add(r)
    session.commit()
    session.refresh(r)
    return r


def _events(session: Session) -> list[OutboxEvent]:
    return list(session.scalars(select(OutboxEvent).order_by(OutboxEvent.created_at)).all())


def test_created_emits_created_event(session):
    source = _source(session)
    sr = _record(session, source, "CVE-2026-0001", "h1")
    upsert_cve(session, _parsed("CVE-2026-0001"), sr)
    session.commit()

    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 1
    events = _events(session)
    assert [e.event_type for e in events] == ["vulnerability.created"]


def test_second_version_updates_same_vulnerability(session):
    source = _source(session)
    sr1 = _record(session, source, "CVE-2026-0001", "h1")
    sr2 = _record(session, source, "CVE-2026-0001", "h2")  # same CVE, new content
    upsert_cve(session, _parsed("CVE-2026-0001", title="v1"), sr1)
    upsert_cve(session, _parsed("CVE-2026-0001", title="v2"), sr2)
    session.commit()

    # one vulnerability, two source records
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 1
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 2
    events = _events(session)
    assert [e.event_type for e in events] == ["vulnerability.created", "vulnerability.updated"]
    # entity_version bumped
    vuln = session.scalar(select(Vulnerability))
    assert vuln.entity_version == 2
    assert vuln.title == "v2"


def test_rejected_emits_withdrawn_event(session):
    source = _source(session)
    sr1 = _record(session, source, "CVE-2026-0001", "h1")
    upsert_cve(session, _parsed("CVE-2026-0001"), sr1)
    sr2 = _record(session, source, "CVE-2026-0001", "h2")
    upsert_cve(session, _parsed("CVE-2026-0001", state="REJECTED"), sr2)
    session.commit()

    vuln = session.scalar(select(Vulnerability))
    assert vuln.status == "withdrawn"
    events = _events(session)
    assert events[-1].event_type == "vulnerability.withdrawn"


def test_deleted_tombstone_emits_withdrawn(session):
    source = _source(session)
    sr1 = _record(session, source, "CVE-2026-0001", "h1")
    upsert_cve(session, _parsed("CVE-2026-0001"), sr1)
    sr2 = _record(session, source, "CVE-2026-0001", "h2")
    upsert_cve(session, _parsed("CVE-2026-0001", state="DELETED"), sr2)
    session.commit()

    vuln = session.scalar(select(Vulnerability))
    assert vuln.status == "withdrawn"
    assert _events(session)[-1].event_type == "vulnerability.withdrawn"


def test_identifier_linked_to_vulnerability(session):
    source = _source(session)
    sr = _record(session, source, "CVE-2026-0001", "h1")
    upsert_cve(session, _parsed("CVE-2026-0001"), sr)
    session.commit()

    ident = session.scalar(select(Identifier).where(Identifier.identifier_value == "CVE-2026-0001"))
    assert ident is not None
    assert ident.identifier_type == "CVE"
    vuln = session.scalar(select(Vulnerability))
    assert ident.vulnerability_id == vuln.id
