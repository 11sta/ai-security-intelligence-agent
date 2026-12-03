"""Synthetic replay on disposable E2E PostgreSQL; never invoke against business DB."""

from __future__ import annotations

import hashlib
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier, Event

from sqlalchemy import event, func, select, text
from sqlalchemy.exc import DBAPIError

from app.config import require_isolated_test_database
from app.db import SessionLocal
from pipeline.collect import validate_session
from pipeline.persistence.base import Base
from pipeline.persistence.models import (
    Document,
    OutboxEvent,
    QuarantineReplayAttempt,
    Source,
    SourceCheckpoint,
    SourceRecord,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.write_gate import IngestionBusyError
from pipeline.quarantine_execution import ReplayPermit, parser_fingerprint, replay_quarantine
from pipeline.quarantine_review import inspect_quarantine, prepare_quarantine_plan
from pipeline.sources.errors import DataCollectorError
from pipeline.storage import EvidenceStore


def verify_replay(content: bytes) -> None:
    require_isolated_test_database()
    code = "mvp_fixture_replay_" + uuid.uuid4().hex[:10]
    role = "a_replay_" + uuid.uuid4().hex
    record_id = uuid.uuid4()
    raw = RawEvidenceStore()
    ref = raw.put(
        source_code=code,
        native_id="synthetic-paper",
        content=content,
        content_type="application/atom+xml",
    )
    store = EvidenceStore(Path("data/test-tmp/replay-pg-" + uuid.uuid4().hex))
    target = hashlib.sha256(f"{code}:{role}".encode()).hexdigest()
    with SessionLocal.begin() as session:
        database = session.scalar(text("SELECT current_database()"))
        source = Source(
            code=code,
            name="Synthetic replay",
            category="test_fixture",
            adapter="arxiv_atom",
            enabled=True,
            config={
                "test_data": True,
                "implementation_status": "ready",
                "verification_status": "sample_validated",
            },
        )
        session.add(source)
        session.flush()
        source_id = source.id
        session.add(
            SourceRecord(
                id=record_id,
                source_id=source_id,
                native_id="synthetic-paper",
                raw_object_uri=ref.uri,
                content_hash=ref.sha256,
                content_type=ref.content_type,
                status="quarantined",
                processed=True,
                processing_error_type="DataCollectorError",
                processing_error_message="retained synthetic reason",
                quarantined_at=datetime.now(UTC),
            )
        )
        session.add(
            SourceCheckpoint(
                source_id=source_id,
                cursor_type="synthetic",
                observed_cursor="head",
                committed_cursor="head",
                last_success_at=datetime.now(UTC),
            )
        )
        session.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
        for table in Base.metadata.sorted_tables:
            grants = (
                "SELECT, INSERT"
                if table.name == "a_quarantine_replay_attempts"
                else "SELECT, INSERT, UPDATE"
            )
            session.execute(text(f'GRANT {grants} ON "{table.name}" TO "{role}"'))
    with SessionLocal() as session:
        session.execute(text(f'SET LOCAL ROLE "{role}"'))
        validate_session(session, database=database, role=role)
        snapshot = inspect_quarantine(
            session,
            source_code=code,
            record_id=record_id,
            target_sha256=target,
            raw_store=raw,
            include_test_data=True,
        )
    stop = store.write_json(
        "maintenance.json",
        {
            "source_code": code,
            "target_sha256": target,
            "operator": "synthetic-operator",
            "checked_at": snapshot["checked_at"],
            "all_collectors_stopped": True,
            "all_entrypoints_blocked": True,
        },
    )
    paths = prepare_quarantine_plan(snapshot, request="pg-replay", store=store)
    now = datetime.now(UTC)
    permit = ReplayPermit(
        request="pg-replay",
        source_code=code,
        record_id=record_id,
        target_sha256=target,
        action="replay_quarantine",
        approved=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
        plan=paths["plan"],
        plan_sha256=paths["plan_sha256"],
        maintenance="maintenance.json",
        maintenance_sha256=hashlib.sha256(stop.read_bytes()).hexdigest(),
        parser_sha256=parser_fingerprint(),
        parser_version="arxiv-atom-v1",
    )
    barrier, contention = Barrier(2), Event()

    def compete():
        with SessionLocal() as session:
            session.execute(text(f'SET LOCAL ROLE "{role}"'))
            validate_session(session, database=database, role=role)
            barrier.wait(timeout=10)
            try:
                result = replay_quarantine(
                    session,
                    permit=permit,
                    source_code=code,
                    record_id=record_id,
                    target_sha256=target,
                    raw_store=raw,
                    store=store,
                    write_local=True,
                    include_test_data=True,
                )
            except IngestionBusyError:
                contention.set()
                session.rollback()
                return "BUSY"
            assert result["outcome"] == "succeeded"
            assert contention.wait(timeout=10)
            session.commit()
            return "COMMITTED"

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(compete) for _ in range(2)]
        assert sorted(future.result(timeout=25) for future in futures) == ["BUSY", "COMMITTED"]
    with SessionLocal() as session:
        attempt = session.get(QuarantineReplayAttempt, "pg-replay")
        assert attempt.outcome == "succeeded" and attempt.source_record_id == record_id
        record = session.get(SourceRecord, record_id)
        assert (
            record.status == "processed"
            and record.processing_error_message == "retained synthetic reason"
        )
        checkpoint = session.scalar(
            select(SourceCheckpoint).where(SourceCheckpoint.source_id == source_id)
        )
        assert checkpoint.committed_cursor == checkpoint.observed_cursor == "head"
        assert checkpoint.last_success_at is not None
        assert (
            session.scalar(
                select(func.count()).select_from(Document).where(Document.source_id == source_id)
            )
            == 1
        )
    # Exercise SAVEPOINT and outer rollback on real PG with the actual parser.
    # Inject after the actual Outbox INSERT so partial SQL writes have occurred.
    changed = (
        content.replace(b"v1", b"v2")
        .replace(b"2026-10-01", b"2026-10-02")
        .replace(b"version 1", b"version 2")
    )
    for label, failure in (
        ("deterministic", DataCollectorError),
        ("unknown", RuntimeError),
        ("outer", None),
    ):
        request = "pg-replay-" + label
        selected_id = uuid.uuid4()
        selected_ref = raw.put(
            source_code=code,
            native_id=request,
            content=changed,
            content_type="application/atom+xml",
        )
        with SessionLocal.begin() as session:
            baseline_events = session.scalar(select(func.count()).select_from(OutboxEvent))
            session.add(
                SourceRecord(
                    id=selected_id,
                    source_id=source_id,
                    native_id=request,
                    content_hash=selected_ref.sha256,
                    content_type=selected_ref.content_type,
                    raw_object_uri=selected_ref.uri,
                    processed=True,
                    status="quarantined",
                    quarantined_at=datetime.now(UTC),
                    processing_error_type="DataCollectorError",
                    processing_error_message="retained synthetic reason",
                )
            )
        with SessionLocal() as session:
            selected_snapshot = inspect_quarantine(
                session,
                source_code=code,
                record_id=selected_id,
                target_sha256=target,
                raw_store=raw,
                include_test_data=True,
            )
        selected_stop = store.write_json(
            request + ".maintenance.json",
            {
                "source_code": code,
                "target_sha256": target,
                "operator": "synthetic-operator",
                "checked_at": selected_snapshot["checked_at"],
                "all_collectors_stopped": True,
                "all_entrypoints_blocked": True,
            },
        )
        selected_paths = prepare_quarantine_plan(selected_snapshot, request=request, store=store)
        selected_now = datetime.now(UTC)
        selected_permit = permit.model_copy(
            update={
                "request": request,
                "record_id": selected_id,
                "plan": selected_paths["plan"],
                "plan_sha256": selected_paths["plan_sha256"],
                "maintenance": request + ".maintenance.json",
                "maintenance_sha256": hashlib.sha256(selected_stop.read_bytes()).hexdigest(),
                "issued_at": selected_now,
                "expires_at": selected_now + timedelta(seconds=120),
            }
        )

        def inject(mapper, connection, target, failure=failure):
            assert failure is not None
            raise failure("synthetic post-insert error; must not leak")

        if failure is not None:
            event.listen(OutboxEvent, "after_insert", inject)
        try:
            with SessionLocal() as session:
                session.execute(text(f'SET LOCAL ROLE "{role}"'))
                validate_session(session, database=database, role=role)
                outcome = replay_quarantine(
                    session,
                    permit=selected_permit,
                    source_code=code,
                    record_id=selected_id,
                    target_sha256=target,
                    raw_store=raw,
                    store=store,
                    write_local=True,
                    include_test_data=True,
                )
                if failure is None:
                    assert outcome["outcome"] == "succeeded"
                    session.rollback()
                else:
                    assert outcome["outcome"] == (
                        "parse_failed" if failure is DataCollectorError else "unknown_failed"
                    )
                    session.commit()
        finally:
            if failure is not None:
                event.remove(OutboxEvent, "after_insert", inject)
        with SessionLocal() as session:
            assert session.get(SourceRecord, selected_id).status == "quarantined"
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(Document)
                    .where(Document.source_id == source_id)
                )
                == 1
            )
            assert session.scalar(select(func.count()).select_from(OutboxEvent)) == baseline_events
            saved_attempt = session.get(QuarantineReplayAttempt, request)
            if failure is None:
                assert saved_attempt is None
            else:
                assert saved_attempt.outcome == outcome["outcome"]
                assert saved_attempt.error_type == failure.__name__
        assert (store.review_root / f"quarantine-replay/{request}.claim.json").exists()
    # Even an administrative fixture connection cannot overwrite/truncate audit.
    for statement in (
        "UPDATE a_quarantine_replay_attempts SET outcome='parse_failed' WHERE request='pg-replay'",
        "DELETE FROM a_quarantine_replay_attempts WHERE request='pg-replay'",
        "TRUNCATE a_quarantine_replay_attempts",
    ):
        with SessionLocal() as session:
            try:
                session.execute(text(statement))
            except DBAPIError:
                session.rollback()
            else:
                raise AssertionError("append-only audit protection absent")
    print(
        "PASS quarantine replay: real PG two transactions, exactly one commit, SAVEPOINT/outer rollback, unchanged cursor, append-only audit"
    )
