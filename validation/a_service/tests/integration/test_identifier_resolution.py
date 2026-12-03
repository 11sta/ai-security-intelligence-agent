"""Conservative entity-resolution tests for A step 4."""

import pytest
from sqlalchemy.orm import Session

from app.models import Source, SourceRecord, Vulnerability
from app.resolution import (
    EntityResolutionConflict,
    TrustedIdentifier,
    link_trusted_identifiers,
    resolve_vulnerability,
)


def _evidence(session: Session, native_id: str) -> SourceRecord:
    source = session.query(Source).filter_by(code="resolver-test").one_or_none()
    if source is None:
        source = Source(code="resolver-test", name="resolver-test", category="test", adapter="fake")
        session.add(source)
        session.flush()
    record = SourceRecord(
        source_id=source.id,
        native_id=native_id,
        content_type="application/json",
        content_hash=native_id.ljust(64, "0")[:64],
        raw_object_uri=f"raw/{native_id}",
    )
    session.add(record)
    session.flush()
    return record


def test_explicit_aliases_resolve_to_one_entity(session: Session) -> None:
    record = _evidence(session, "one")
    vulnerability = Vulnerability(canonical_cve="CVE-2026-12345")
    session.add(vulnerability)
    session.flush()
    aliases = [
        TrustedIdentifier("cve", "cve-2026-12345", relation_type="primary"),
        TrustedIdentifier("ghsa", "GHSA-2345-6789-cfgh"),
    ]

    link_trusted_identifiers(session, vulnerability, aliases, source_record_id=record.id)

    assert resolve_vulnerability(session, aliases).id == vulnerability.id


def test_conflicting_aliases_are_not_auto_merged(session: Session) -> None:
    first_record = _evidence(session, "first")
    second_record = _evidence(session, "second")
    first = Vulnerability(canonical_cve="CVE-2026-11111")
    second = Vulnerability(canonical_cve="CVE-2026-22222")
    session.add_all([first, second])
    session.flush()
    link_trusted_identifiers(
        session,
        first,
        [TrustedIdentifier("CVE", "CVE-2026-11111")],
        source_record_id=first_record.id,
    )
    link_trusted_identifiers(
        session,
        second,
        [TrustedIdentifier("CVE", "CVE-2026-22222")],
        source_record_id=second_record.id,
    )

    with pytest.raises(EntityResolutionConflict):
        resolve_vulnerability(
            session,
            [
                TrustedIdentifier("CVE", "CVE-2026-11111"),
                TrustedIdentifier("CVE", "CVE-2026-22222"),
            ],
        )


def test_similarity_signals_are_not_identifier_inputs(session: Session) -> None:
    assert resolve_vulnerability(session, []) is None
