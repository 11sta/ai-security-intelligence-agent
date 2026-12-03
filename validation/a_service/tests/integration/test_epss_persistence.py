"""EPSS real runner/savepoint/history regression on isolated synthetic inputs."""

import hashlib

import pytest
from sqlalchemy import func, select

from pipeline.persistence.epss import EpssSourceParser, load_current_epss, upsert_epss_snapshot
from pipeline.persistence.execution import execute_source
from pipeline.persistence.models import (
    FieldAssertion,
    OutboxEvent,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from tests.fixtures.epss_fixture import IDS, components, csv, seed_known_cves


@pytest.fixture
def admitted(session):
    source = Source(
        code="synthetic_epss",
        name="Synthetic EPSS",
        category="test_fixture",
        adapter="epss_csv",
        enabled=True,
        config={
            "test_data": True,
            "implementation_status": "ready",
            "verification_status": "sample_validated",
            "epss_cve_ids": sorted(IDS),
        },
    )
    session.add(source)
    seed_known_cves(session, title="CNA identity", summary="CNA text")
    session.commit()
    return source


def test_pg_fixture_seeding_satisfies_existing_identifier_audit(session):
    from scripts.audit_database import check_vulnerabilities_without_identifier

    seed_known_cves(session)
    session.commit()
    assert check_vulnerabilities_without_identifier(session.get_bind()).count == 0


async def run(session, tmp_path, content):
    return await execute_source(
        session,
        "synthetic_epss",
        raw_store=RawEvidenceStore(tmp_path),
        repo_root=str(tmp_path),
        live=True,
        write_local=True,
        include_test_data=True,
        components=components("synthetic_epss", content),
    )


async def test_zero_replay_old_day_new_day_missing_and_identity_preserved(
    session, tmp_path, admitted
):
    first = csv(model="m" * 64)
    assert (await run(session, tmp_path, first)).status == "completed"
    score = load_current_epss(session, cve_id="CVE-2099-10001", source_code=admitted.code)
    assert score.fact.score == 0 and len(score.fact.model_version) == 64
    assert load_current_epss(session, cve_id="CVE-2099-10002", source_code=admitted.code) is None
    assert (await run(session, tmp_path, first)).records_fetched == 0
    assert (await run(session, tmp_path, csv(1, "0.2"))).status == "completed"
    assert (
        load_current_epss(session, cve_id="CVE-2099-10001", source_code=admitted.code).fact.score
        == 0
    )
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 1
    assert (await run(session, tmp_path, csv(3, "0.7"))).status == "completed"
    assert session.scalar(select(func.count()).select_from(FieldAssertion)) == 3
    events = session.scalars(select(OutboxEvent).order_by(OutboxEvent.entity_version)).all()
    assert [event.entity_version for event in events] == [2, 3]
    assert all(event.event_type == "epss.updated" for event in events)
    entities = session.scalars(select(Vulnerability).order_by(Vulnerability.canonical_cve)).all()
    assert [(row.title, row.summary, row.entity_version) for row in entities] == [
        ("CNA identity", "CNA text", 3),
        ("CNA identity", "CNA text", 1),
    ]
    missing = csv(4).replace(b"CVE-2099-10001", b"CVE-2099-99999")
    assert (await run(session, tmp_path, missing)).status == "completed"
    assert (
        load_current_epss(
            session, cve_id="CVE-2099-10001", source_code=admitted.code
        ).fact.score_date.day
        == 3
    )
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 2


@pytest.mark.parametrize("bad", [csv(2, "0.9"), csv(3) + b"CVE-2099-99999,nan,0.4\n"])
async def test_conflict_or_invalid_out_of_scope_row_holds_cursor_and_evidence(
    session, tmp_path, admitted, bad
):
    assert (await run(session, tmp_path, csv())).status == "completed"
    cursor = session.scalar(select(SourceCheckpoint)).committed_cursor
    result = await run(session, tmp_path, bad)
    assert result.status == "failed" and result.records_quarantined == 0
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == cursor
    retained = session.scalar(
        select(SourceRecord).where(SourceRecord.content_hash == hashlib.sha256(bad).hexdigest())
    )
    assert retained is not None and not retained.processed and retained.status == "stored"
    assert session.scalar(select(func.count()).select_from(FieldAssertion)) == 1
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 1


async def test_same_day_same_facts_new_raw_keeps_provenance_without_event(
    session, tmp_path, admitted
):
    assert (await run(session, tmp_path, csv())).status == "completed"
    assert (await run(session, tmp_path, csv() + b"\n")).status == "completed"
    assert session.scalar(select(func.count()).select_from(FieldAssertion)) == 2
    assert (
        session.scalar(
            select(func.count())
            .select_from(FieldAssertion)
            .where(FieldAssertion.is_current.is_(True))
        )
        == 1
    )
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 1


async def test_second_cve_conflict_does_not_apply_first_cve_newer_fact(session, tmp_path, admitted):
    assert (await run(session, tmp_path, csv(2, second="0.2"))).status == "completed"
    only_second = csv(3, "0.3").replace(b"10001", b"10002")
    assert (await run(session, tmp_path, only_second)).status == "completed"
    result = await run(session, tmp_path, csv(3, "0.4", second="0.9"))
    assert result.status == "failed"
    assert (
        load_current_epss(
            session, cve_id="CVE-2099-10001", source_code=admitted.code
        ).fact.score_date.day
        == 2
    )
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 3


async def test_bad_scope_or_unknown_entity_is_not_created(session, tmp_path, admitted):
    entity = session.scalar(
        select(Vulnerability).where(Vulnerability.canonical_cve == "CVE-2099-10002")
    )
    session.delete(entity)
    session.commit()
    assert (await run(session, tmp_path, csv())).status == "failed"
    assert session.scalar(select(func.count()).select_from(FieldAssertion)) == 0
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 1


def test_explicit_outer_rollback_restores_business_and_event_state(session, tmp_path, admitted):
    body = csv()
    ref = RawEvidenceStore(tmp_path).put(
        source_code=admitted.code, native_id="snapshot", content=body, content_type="text/csv"
    )
    record = SourceRecord(
        source_id=admitted.id,
        native_id="snapshot",
        content_hash=ref.sha256,
        raw_object_uri=ref.uri,
        canonical_url="https://fixture.invalid/epss",
        content_type="text/csv",
    )
    session.add(record)
    session.flush()
    assert upsert_epss_snapshot(session, body, record, include_ids=IDS)["advanced"] == 1
    assert session.in_transaction()
    session.rollback()
    assert session.scalar(select(func.count()).select_from(FieldAssertion)) == 0
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0


@pytest.mark.parametrize("change", ["record_hash", "parser", "pointer", "multiple_current"])
async def test_stored_provenance_or_current_corruption_fails_closed(
    session, tmp_path, admitted, change
):
    assert (await run(session, tmp_path, csv())).status == "completed"
    row = session.scalar(select(FieldAssertion))
    record = session.get(SourceRecord, row.source_record_id)
    if change == "record_hash":
        record.content_hash = "a" * 64
    elif change == "parser":
        record.parser_version = "unknown"
    elif change == "pointer":
        row.evidence_pointer = "wrong"
    else:
        session.add(
            FieldAssertion(
                vulnerability_id=row.vulnerability_id,
                field_name="epss",
                value_json=row.value_json,
                source_record_id=record.id,
                source_name=admitted.code,
                extraction_method="parser",
                is_current=True,
            )
        )
    session.flush()
    with pytest.raises(ValueError):
        load_current_epss(session, cve_id="CVE-2099-10001", source_code=admitted.code)


@pytest.mark.parametrize("scope", [frozenset(), frozenset({"invalid"})])
def test_invalid_parser_scope_refused(scope):
    with pytest.raises(ValueError):
        EpssSourceParser(scope)
