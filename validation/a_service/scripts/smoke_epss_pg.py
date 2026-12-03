"""EPSS parser/history/Outbox and two actual PG transactions in isolated E2E."""

import asyncio
import gzip

from sqlalchemy import func, select

from app.config import require_isolated_test_database
from app.db import SessionLocal
from pipeline.persistence.epss import load_current_epss, upsert_epss_snapshot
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
from pipeline.persistence.write_gate import IngestionBusyError, acquire_write_gate
from pipeline.sources.legacy.epss_csv import EpssHttpResult
from pipeline.sources.legacy.factory import EPSS_ENDPOINT, build_pipeline
from tests.fixtures.epss_fixture import IDS, csv, seed_known_cves


def verify_epss():
    require_isolated_test_database()
    code = "first_epss"
    with SessionLocal.begin() as session:
        source = session.scalar(select(Source).where(Source.code == code))
        assert source is not None, "isolated API source registration missing"
        assert (
            session.scalar(
                select(func.count())
                .select_from(SourceRecord)
                .where(SourceRecord.source_id == source.id)
            )
            == 0
        ), "isolated EPSS source already has evidence; do not overwrite"
        source.name = "Synthetic scoped EPSS"
        source.category = "test_fixture"
        source.adapter = "epss_csv"
        source.enabled = True
        source.config = {
            "test_data": True,
            "implementation_status": "ready",
            "verification_status": "sample_validated",
            "epss_cve_ids": sorted(IDS),
            "endpoint": EPSS_ENDPOINT,
        }
        seed_known_cves(session)
        session.flush()
        source_id = source.id

    async def run(body):
        with SessionLocal() as session:
            source = session.get(Source, source_id)
            selected = build_pipeline(source, repo_root="data/repos")
            captured = gzip.compress(body, mtime=0)
            selected.collector._transport = lambda _url: EpssHttpResult(200, captured)
            return await execute_source(
                session,
                code,
                raw_store=RawEvidenceStore(),
                repo_root="data/repos",
                live=True,
                write_local=True,
                include_test_data=True,
                components=selected,
            )

    def snapshot():
        with SessionLocal() as session:
            events = session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(
                    OutboxEvent.entity_id.in_(
                        select(Vulnerability.id).where(Vulnerability.canonical_cve.in_(IDS))
                    )
                )
            )
            rows = session.scalar(
                select(func.count())
                .select_from(SourceRecord)
                .where(SourceRecord.source_id == source_id)
            )
            cursor = session.scalar(
                select(SourceCheckpoint).where(SourceCheckpoint.source_id == source_id)
            ).committed_cursor
            return events, rows, cursor

    body = csv(model="m" * 64)
    assert asyncio.run(run(body)).status == "completed"
    initial = snapshot()
    assert initial[:2] == (1, 1)
    with SessionLocal() as session:
        current = load_current_epss(session, cve_id="CVE-2099-10001", source_code=code)
        assert current.fact.score == 0 and len(current.fact.model_version) == 64
        assert load_current_epss(session, cve_id="CVE-2099-10002", source_code=code) is None
    assert asyncio.run(run(body)).records_fetched == 0 and snapshot() == initial
    with SessionLocal() as holder:
        acquire_write_gate(holder)
        try:
            asyncio.run(run(csv(3, "0.7")))
        except IngestionBusyError:
            pass
        else:
            raise AssertionError("EPSS contender bypassed existing PG ingestion gate")
        assert snapshot() == initial
        holder.rollback()
    assert asyncio.run(run(csv(3, "0.7"))).status == "completed"
    assert asyncio.run(run(csv(1, "0.2"))).status == "completed"
    before_bad = snapshot()
    assert before_bad[:2] == (2, 3)
    result = asyncio.run(run(csv(3, "0.9")))
    assert result.status == "failed" and result.records_quarantined == 0
    after_bad = snapshot()
    assert after_bad[0] == before_bad[0] and after_bad[2] == before_bad[2]
    with SessionLocal() as session:
        current = load_current_epss(session, cve_id="CVE-2099-10001", source_code=code)
        assert current.fact.score == 0.7 and current.fact.score_date.day == 3
        entity = session.scalar(
            select(Vulnerability).where(Vulnerability.canonical_cve == current.fact.cve_id)
        )
        assert entity.title == "Synthetic CNA identity" and entity.entity_version == 3
        assert (
            session.scalar(
                select(func.count())
                .select_from(FieldAssertion)
                .where(FieldAssertion.source_name == code)
            )
            == 3
        )
        refused = session.scalar(
            select(SourceRecord).where(
                SourceRecord.source_id == source_id, SourceRecord.processed.is_(False)
            )
        )
        assert refused.status == "stored"
    assert asyncio.run(run(csv(4, "0.4", second="0.2"))).status == "completed"
    assert asyncio.run(run(csv(5, "0.3").replace(b"10001", b"10002"))).status == "completed"
    conflict_before = snapshot()
    assert asyncio.run(run(csv(5, "0.8", second="0.9"))).status == "failed"
    assert snapshot()[0] == conflict_before[0] and snapshot()[2] == conflict_before[2]
    with SessionLocal() as session:
        assert (
            load_current_epss(
                session, cve_id="CVE-2099-10001", source_code=code
            ).fact.score_date.day
            == 4
        )
    rollback_before = snapshot()
    rollback_body = csv(6, "0.6")
    ref = RawEvidenceStore().put(
        source_code=code, native_id="rollback", content=rollback_body, content_type="text/csv"
    )
    with SessionLocal() as session:
        record = SourceRecord(
            source_id=source_id,
            native_id="rollback",
            content_hash=ref.sha256,
            raw_object_uri=ref.uri,
            canonical_url="https://fixture.invalid/epss",
            content_type="text/csv",
        )
        session.add(record)
        session.flush()
        assert (
            upsert_epss_snapshot(session, rollback_body, record, include_ids=IDS)["advanced"] == 1
        )
        session.rollback()
    assert snapshot() == rollback_before
    print(
        "PASS EPSS: raw/processed/cursor/history/zero/date/model/Outbox; PG two-transactions busy/release; same-day conflict retained without cursor advance"
    )
