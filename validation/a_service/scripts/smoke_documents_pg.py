"""One-shot document pipeline + authenticated HTTP in isolated PG/raw volumes.

Synthetic fixture in the isolated stack only; no upstream request or C indexing.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from sqlalchemy import select, text

from app.collectors.arxiv import ArxivCollector, ArxivFetcher
from app.config import get_settings, require_isolated_test_database
from app.db import SessionLocal
from app.ingestion.documents import ArxivSourceParser
from app.models import Document, Source, SourceCheckpoint, SourceRecord
from app.storage.raw_store import RawEvidenceStore
from pipeline.alert_log import query_alert_logs, record_source_alerts, render_alert_logs
from pipeline.collect import validate_session
from pipeline.cycle import run_cycle
from pipeline.cycle_recovery import RecoveryPermit, release_cycle_lease
from pipeline.cycle_review import inspect_cycle, prepare_recovery_plan
from pipeline.monitoring import source_snapshot
from pipeline.monitoring_alerts import source_alert_preview
from pipeline.persistence.base import Base
from pipeline.persistence.runner import IngestionRunResult
from pipeline.quarantine_review import inspect_quarantine, prepare_quarantine_plan
from pipeline.sources.legacy.factory import SourcePipeline
from pipeline.storage import EvidenceStore
from scripts.smoke_delivery_pg import _fixture_request, _request
from scripts.smoke_epss_pg import verify_epss
from scripts.smoke_quarantine_pg import verify_replay
from scripts.smoke_text_documents_pg import verify_text_sources


def feed(version: int = 1) -> bytes:
    return f"""<feed xmlns="http://www.w3.org/2005/Atom"
        xmlns:o="http://a9.com/-/spec/opensearch/1.1/">
        <o:totalResults>1</o:totalResults><o:startIndex>0</o:startIndex>
        <entry><id>http://arxiv.org/abs/2601.12345v{version}</id>
        <title>Synthetic paper, not a real security finding</title>
        <summary>Synthetic prompt injection against LLMs, version {version}.</summary>
        <published>2026-01-01T00:00:00Z</published>
        <updated>2026-10-0{version}T00:00:00Z</updated>
        <author><name>Synthetic Author</name></author><category term="cs.CR"/>
        </entry></feed>""".encode()


def main() -> int:
    require_isolated_test_database()
    code = "mvp_fixture_documents_" + uuid.uuid4().hex[:10]
    # Isolated test role only, never alter an existing application role.
    role = "a_processing_" + uuid.uuid4().hex
    with SessionLocal.begin() as session:
        database = session.scalar(text("SELECT current_database()"))
        session.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
        # Permission-only C-shaped fixture; not C contract/schema acceptance.
        assert session.scalar(text("SELECT to_regclass('public.sources')")) is None
        session.execute(text("CREATE TABLE public.sources (synthetic_marker text)"))
        session.execute(text(f'GRANT UPDATE (synthetic_marker) ON public.sources TO "{role}"'))
        for table in Base.metadata.sorted_tables:
            session.execute(
                text(f'GRANT SELECT, INSERT, UPDATE, DELETE ON "{table.name}" TO "{role}"')
            )
        session.add(
            Source(
                code=code,
                name="Synthetic paper fixture",
                category="test_fixture",
                adapter="arxiv_atom",
                enabled=True,
                config={
                    "test_data": True,
                    "implementation_status": "ready",
                    "verification_status": "sample_validated",
                },
            )
        )

    with SessionLocal() as session:
        session.execute(text(f'SET ROLE "{role}"'))
        try:
            try:
                validate_session(session, database=database, role=role)
            except PermissionError as exc:
                assert "C columns" in str(exc)
            else:
                raise AssertionError("column-only C write privilege was accepted")
        finally:
            session.rollback()
            session.execute(text("RESET ROLE"))
            session.execute(
                text(f'REVOKE UPDATE (synthetic_marker) ON public.sources FROM "{role}"')
            )
            session.commit()

    async def ingest(content: bytes, expected_status: str = "completed"):
        collector = ArxivCollector(
            "https://export.arxiv.org/api/query",
            query="fixture",
            source_code=code,
            transport=lambda _: content,
        )
        with SessionLocal() as session:
            session.execute(text(f'SET ROLE "{role}"'))
            try:
                validate_session(session, database=database, role=role)
                receipt, relative, digest = await run_cycle(
                    session,
                    source_code=code,
                    batch="pg-cycle-" + uuid.uuid4().hex,
                    target_sha256=hashlib.sha256(f"{database}:{role}".encode()).hexdigest(),
                    store=EvidenceStore(Path.cwd()),
                    raw_store=RawEvidenceStore(),
                    repo_root="data/repo",
                    live=True,
                    write_local=True,
                    include_test_data=True,
                    components=SourcePipeline(
                        collector, ArxivFetcher(collector), ArxivSourceParser()
                    ),
                )
                # Cycle retry audit metadata is not part of the runner DTO.
                # Check it explicitly instead of silently discarding extra keys.
                result_values = dict(receipt["result"])
                attempts = result_values.pop("collection_attempts")
                assert isinstance(attempts, list) and 1 <= len(attempts) <= 3
                assert all(isinstance(value, str) and value for value in attempts)
                assert attempts[-1] == (result_values["error_type"] or result_values["status"])
                result = IngestionRunResult(**result_values)
                assert (
                    json.loads(EvidenceStore(Path.cwd()).read_review(relative, digest)) == receipt
                )
                assert receipt["result"]["status"] == expected_status
                assert receipt["outcome"] == "A_TRANSACTION_COMMITTED"
                if expected_status == "completed":
                    assert receipt["references_complete"]
                else:
                    assert receipt["result"]["records_failed"] > 0
                snapshot = inspect_cycle(
                    session,
                    source_code=code,
                    batch=receipt["batch"],
                    target_sha256=receipt["target_sha256"],
                    store=EvidenceStore(Path.cwd()),
                    raw_store=RawEvidenceStore(),
                    include_test_data=True,
                )
                assert snapshot["state"] == (
                    "TERMINAL_COMPLETED" if expected_status == "completed" else "CONFLICT"
                )
                assert not snapshot["database_written"] and not snapshot["lease_released"]
                plan_paths = prepare_recovery_plan(
                    snapshot,
                    request="pg-review-" + uuid.uuid4().hex,
                    store=EvidenceStore(Path.cwd()),
                )
                plan = json.loads(
                    EvidenceStore(Path.cwd()).read_review(
                        plan_paths["plan"],
                        plan_paths["plan_sha256"],
                    )
                )
                assert plan["state"] == "REVIEW_ONLY" and not plan["replay_authorized"]
            finally:
                session.rollback()
                session.execute(text("RESET ROLE"))
                session.commit()
            assert result.status == expected_status, result
            return result

    first = asyncio.run(ingest(feed()))
    with SessionLocal() as session:
        source = session.scalar(select(Source).where(Source.code == code))
        document = session.scalar(select(Document).where(Document.source_id == source.id))
        logical_id = str(document.logical_id)
    path = f"/api/v1/documents/{logical_id}/content"
    try:
        _request(path)
    except HTTPError as exc:
        assert exc.code == 404
    else:
        raise AssertionError("fixture content leaked through default detail")
    assert logical_id not in {
        r["logical_id"] for r in _request("/api/v1/documents/content?relevance=all")["items"]
    }
    detail = _fixture_request(path)
    assert detail["version"] == 1 and detail["body_kind"] == "abstract"
    assert detail["doc_type"] == "paper" and detail["parser_version"] == "arxiv-atom-v1"
    assert hashlib.sha256(detail["body_text"].encode()).hexdigest() == detail["body_sha256"]
    key = get_settings().service_api_key.get_secret_value()
    raw_path = (
        f"http://api:8000/api/v1/evidence/{detail['source_record_id']}/raw?include_test_data=true"
    )
    with urlopen(Request(raw_path, headers={"X-API-Key": key}), timeout=10) as response:
        assert response.read() == feed()
    # Same auth/validation dependency as existing APIs, tested over actual HTTP.
    for invalid_path, headers, expected in (
        (path, {}, 401),
        (path, {"X-API-Key": "wrong"}, 401),
        (path + "?version=0", {"X-API-Key": key}, 422),
        ("/api/v1/documents/content?relevance=unsupported", {"X-API-Key": key}, 422),
    ):
        try:
            with urlopen(Request("http://api:8000" + invalid_path, headers=headers), timeout=10):
                raise AssertionError("invalid document request accepted")
        except HTTPError as exc:
            assert exc.code == expected
    assert asyncio.run(ingest(feed())).successful_noop
    asyncio.run(ingest(feed(2)))
    asyncio.run(ingest(feed()))  # old arriving late does not regress current version
    assert _fixture_request(path)["version"] == 2
    assert _fixture_request(path + "?version=1")["body_text"] == detail["body_text"]
    events_path = f"/api/v1/consumers/c/events?entity_id={logical_id}"
    assert _request(events_path)["items"] == []
    events = _fixture_request(events_path)["items"]
    assert sorted(e["entity_version"] for e in events) == [1, 2]
    _fixture_request("/api/v1/consumers/c/acks", {"event_ids": [e["event_id"] for e in events]})
    assert _fixture_request(events_path)["items"] == []
    with SessionLocal() as session:
        checkpoint = session.scalar(
            select(SourceCheckpoint).where(SourceCheckpoint.source_id == source.id)
        )
        records = session.scalars(
            select(SourceRecord).where(SourceRecord.source_id == source.id)
        ).all()
        assert checkpoint.committed_cursor == checkpoint.observed_cursor
        assert len(records) == 2 and all(r.processed for r in records)
        previous_cursor = checkpoint.committed_cursor
    # Only a new synthetic object, not any previous raw/SourceRecord evidence.
    # Simulate a damaged file at the expected content address; preserve it and
    # verify raw failure cannot be reported as a successful processed/cursor step.
    damaged = RawEvidenceStore().put(
        source_code=code,
        native_id="search-snapshot",
        content=feed(3),
        content_type="application/atom+xml",
    )
    Path(damaged.uri).write_bytes(b"synthetic raw-integrity failure fixture")
    rejected = asyncio.run(ingest(feed(3), expected_status="failed"))
    assert rejected.records_failed == 1 and rejected.records_quarantined == 0
    with SessionLocal() as session:
        checkpoint = session.scalar(
            select(SourceCheckpoint).where(SourceCheckpoint.source_id == source.id)
        )
        assert checkpoint.committed_cursor == previous_cursor
        assert (
            len(
                session.scalars(
                    select(SourceRecord).where(SourceRecord.source_id == source.id)
                ).all()
            )
            == 2
        )
    assert _fixture_request(path)["version"] == 2
    assert Path(damaged.uri).read_bytes() == b"synthetic raw-integrity failure fixture"
    # Independent synthetic source: transient failure leaves a complete failed
    # receipt. Two read-only PG transactions compete for one retained lease.
    recovery_code = code + "_recovery"
    recovery_batch = "pg-recovery-" + uuid.uuid4().hex
    target = hashlib.sha256(f"{database}:{role}".encode()).hexdigest()
    store = EvidenceStore(Path.cwd())
    with SessionLocal.begin() as session:
        session.add(
            Source(
                code=recovery_code,
                name="Synthetic maintenance recovery",
                category="test_fixture",
                adapter="arxiv_atom",
                enabled=True,
                config={
                    "test_data": True,
                    "implementation_status": "ready",
                    "verification_status": "sample_validated",
                },
            )
        )

    class TransientParser:
        def parse_and_upsert(self, *args):
            raise RuntimeError("synthetic transient recovery test")

    collector = ArxivCollector(
        "https://export.arxiv.org/api/query",
        query="fixture",
        source_code=recovery_code,
        transport=lambda _: feed(),
    )
    with SessionLocal() as session:
        session.execute(text(f'SET ROLE "{role}"'))
        try:
            failed_receipt, _, _ = asyncio.run(
                run_cycle(
                    session,
                    source_code=recovery_code,
                    batch=recovery_batch,
                    target_sha256=target,
                    store=store,
                    raw_store=RawEvidenceStore(),
                    repo_root="data/repo",
                    live=True,
                    write_local=True,
                    include_test_data=True,
                    components=SourcePipeline(
                        collector, ArxivFetcher(collector), TransientParser()
                    ),
                )
            )
            assert failed_receipt["result"]["status"] == "failed"
            stop_time = datetime.now(UTC)
            snapshot = inspect_cycle(
                session,
                source_code=recovery_code,
                batch=recovery_batch,
                target_sha256=target,
                store=store,
                raw_store=RawEvidenceStore(),
                include_test_data=True,
            )
            assert snapshot["state"] == "TERMINAL_FAILED" and snapshot["findings"] == []
        finally:
            session.rollback()
            session.execute(text("RESET ROLE"))
            session.commit()
    maintenance = store.write_json(
        f"cycle-recovery/{recovery_batch}.maintenance.json",
        {
            "source_code": recovery_code,
            "target_sha256": target,
            "operator": "synthetic-pg",
            "checked_at": stop_time.isoformat(),
            "all_collectors_stopped": True,
            "all_entrypoints_blocked": True,
        },
    )
    plans = prepare_recovery_plan(snapshot, request=recovery_batch, store=store)
    barrier = Barrier(2)

    def compete(index):
        now = datetime.now(UTC)
        permit = RecoveryPermit(
            request=recovery_batch + str(index),
            source_code=recovery_code,
            batch=recovery_batch,
            target_sha256=target,
            action="release_lease",
            approved=True,
            issued_at=now,
            expires_at=now + timedelta(seconds=120),
            plan=plans["plan"],
            plan_sha256=plans["plan_sha256"],
            maintenance=maintenance.relative_to(store.review_root).as_posix(),
            maintenance_sha256=hashlib.sha256(maintenance.read_bytes()).hexdigest(),
        )
        with SessionLocal() as session:
            session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
            session.execute(text(f'SET LOCAL ROLE "{role}"'))
            validate_session(session, database=database, role=role)
            barrier.wait(timeout=10)
            try:
                return release_cycle_lease(
                    session,
                    permit=permit,
                    source_code=recovery_code,
                    batch=recovery_batch,
                    target_sha256=target,
                    raw_store=RawEvidenceStore(),
                    store=store,
                    release_local=True,
                    include_test_data=True,
                )["state"]
            except (FileExistsError, ValueError):
                return "REFUSED"

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(compete, index) for index in (1, 2)]
        assert sorted(future.result(timeout=20) for future in futures) == [
            "LEASE_RELEASED",
            "REFUSED",
        ]
    with SessionLocal() as session:
        after = inspect_cycle(
            session,
            source_code=recovery_code,
            batch=recovery_batch,
            target_sha256=target,
            store=store,
            raw_store=RawEvidenceStore(),
            include_test_data=True,
        )
        assert not after["lease_present"] and after["state"] == "TERMINAL_FAILED"
        assert after["checkpoints"] == snapshot["checkpoints"]
        assert after["journal_sha256"]["completed"] == snapshot["journal_sha256"]["completed"]
    # Independent SELECT-only role, consistent PG transaction; no business writes.
    monitor_role = "a_monitor_" + uuid.uuid4().hex
    quarantine_code = code + "_quarantine"
    quarantine_id = uuid.uuid4()
    quarantine_raw = RawEvidenceStore().put(
        source_code=quarantine_code,
        native_id="synthetic-quarantine",
        content=b"synthetic invalid payload",
        content_type="application/json",
    )
    with SessionLocal.begin() as session:
        quarantine_source = Source(
            code=quarantine_code,
            name="Synthetic quarantine fixture",
            category="test_fixture",
            adapter="arxiv_atom",
            enabled=True,
            config={
                "test_data": True,
                "implementation_status": "ready",
                "verification_status": "sample_validated",
            },
        )
        session.add(quarantine_source)
        session.flush()
        session.add(
            SourceRecord(
                id=quarantine_id,
                source_id=quarantine_source.id,
                native_id="synthetic-quarantine",
                content_hash=quarantine_raw.sha256,
                raw_object_uri=quarantine_raw.uri,
                content_type="application/json",
                status="quarantined",
                processed=True,
                quarantined_at=datetime.now(UTC),
                processing_error_type="DataCollectorError",
                processing_error_message="synthetic private error",
            )
        )
        session.execute(text(f'CREATE ROLE "{monitor_role}" NOLOGIN'))
        for table in Base.metadata.sorted_tables:
            session.execute(text(f'GRANT SELECT ON "{table.name}" TO "{monitor_role}"'))
    with SessionLocal() as session:
        session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
        session.execute(text(f'SET ROLE "{monitor_role}"'))
        try:
            validate_session(session, database=database, role=monitor_role)
            assert session.scalar(text("SHOW transaction_read_only")) == "on"
            assert session.scalar(text("SHOW transaction_isolation")) == "repeatable read"
            try:
                source_snapshot(session, source_code=recovery_code)
            except ValueError:
                pass
            else:
                raise AssertionError("monitor exposed synthetic data without opt-in")
            diagnosis = source_snapshot(session, source_code=recovery_code, include_test_data=True)
            assert diagnosis["health"] == "degraded"
            assert diagnosis["runs"]["failed"] == 1
            assert not diagnosis["process_liveness_verified"]
            assert diagnosis["consumer_backlog"] is None
            alert_preview = source_alert_preview(
                session, source_code=recovery_code, include_test_data=True
            )
            assert "latest_task_failed" in {item["code"] for item in alert_preview["candidates"]}
            assert not alert_preview["notifications_sent"]
            assert not alert_preview["recovery_requested"]
            assert not alert_preview["source_down_verified"]
            log_store = EvidenceStore(Path.cwd())
            logged = record_source_alerts(
                session,
                store=log_store,
                request=uuid.uuid4().hex,
                source_code=recovery_code,
                target_sha256=target,
                record_local=True,
                include_test_data=True,
            )
            assert logged["database_written"] is False and logged["notifications_sent"] is False
            assert query_alert_logs(log_store)["items"] == []
            history = query_alert_logs(
                log_store,
                source_code=recovery_code,
                severity="warning",
                target_sha256=target,
                include_test_data=True,
            )
            assert history["items"][0]["record"] == logged["record"]
            assert "最近一次采集任务失败" in render_alert_logs(history)
            assert "synthetic private error" not in json.dumps(history)
            quarantine = inspect_quarantine(
                session,
                source_code=quarantine_code,
                record_id=quarantine_id,
                target_sha256=target,
                raw_store=RawEvidenceStore(),
                include_test_data=True,
            )
            assert quarantine["state"] == "REVIEW_CANDIDATE" and quarantine["raw_verified"]
            assert quarantine["historical_parser_version"] is None
            assert not quarantine["replay_authorized"] and not quarantine["database_written"]
            prepare_quarantine_plan(quarantine, request=uuid.uuid4().hex, store=store)
            repeated = inspect_quarantine(
                session,
                source_code=quarantine_code,
                record_id=quarantine_id,
                target_sha256=target,
                raw_store=RawEvidenceStore(),
                include_test_data=True,
            )
            assert repeated["record_sha256"] == quarantine["record_sha256"]
            unchanged = inspect_cycle(
                session,
                source_code=recovery_code,
                batch=recovery_batch,
                target_sha256=target,
                store=store,
                raw_store=RawEvidenceStore(),
                include_test_data=True,
            )
            assert unchanged["checkpoints"] == after["checkpoints"]
            assert unchanged["journal_sha256"] == after["journal_sha256"]
            assert not session.new and not session.dirty and not session.deleted
        finally:
            session.rollback()
            session.execute(text("RESET ROLE"))
            session.commit()
    verify_replay(feed())
    verify_text_sources()
    verify_epss()
    print(
        json.dumps(
            {
                "status": "PASS",
                "fixture_source": code,
                "logical_id": logical_id,
                "first_run": first.run_id,
                "versions": [1, 2],
                "raw_corruption_fail_closed": True,
                "scope": "A pipeline/HTTP only; NOT C index or real data",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
