"""Opt-in fresh A-only PostgreSQL two-transaction version review proof."""

import os
import time

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from pipeline.persistence.models import OutboxEvent, Source, SourceRecord, Vulnerability
from pipeline.persistence.version_review import retain_version_review, version_review_for_record
from pipeline.persistence.write_gate import IngestionBusyError, acquire_write_gate
from tests.test_cna_ssvc_pg import isolated_engine as isolated_engine
from tests.unit.test_cna_version_review import encoded, payload

pytestmark = pytest.mark.skipif(
    not os.environ.get("SSVC_PG_DATABASE_URL"), reason="explicit fresh A-only PostgreSQL fixture required"
)


def test_version_review_real_pg_lock_rollback_commit_and_replay(
    isolated_engine, tmp_path, monkeypatch, capsys
):
    import hashlib

    engine = isolated_engine
    raw = encoded(payload())
    with Session(engine) as seed:
        source = Source(code="synthetic", name="Synthetic", adapter="cve_git", category="cve")
        seed.add(source)
        seed.flush()
        record = SourceRecord(
            source_id=source.id,
            native_id="CVE-2026-12345",
            content_type="application/json",
            content_hash=hashlib.sha256(raw).hexdigest(),
            raw_object_uri="raw://synthetic/version.json",
            canonical_url="https://fixture.invalid/cve",
            processed=False,
            status="stored",
        )
        seed.add(record)
        seed.commit()
        record_id = record.id

    def assert_state(events, status):
        with Session(engine) as observer:
            assert observer.scalar(select(func.count()).select_from(OutboxEvent)) == events
            assert observer.scalar(select(func.count()).select_from(Vulnerability)) == 0
            record = observer.get(SourceRecord, record_id)
            assert record.processed is False and record.status == status

    with Session(engine) as writer, Session(engine) as competitor:
        acquire_write_gate(writer)
        assert writer.scalar(text("SELECT pg_backend_pid()")) != competitor.scalar(
            text("SELECT pg_backend_pid()")
        )
        record = writer.get(SourceRecord, record_id)
        retain_version_review(
            writer, record=record, raw=raw, review=version_review_for_record(writer, record, raw)
        )
        record.status = "review_required"
        writer.flush()
        started = time.monotonic()
        with pytest.raises(IngestionBusyError):
            acquire_write_gate(competitor)
        assert time.monotonic() - started < 2
        competitor.rollback()
        assert_state(0, "stored")
        writer.rollback()
    assert_state(0, "stored")
    with Session(engine) as writer:
        acquire_write_gate(writer)
        record = writer.get(SourceRecord, record_id)
        retain_version_review(
            writer, record=record, raw=raw, review=version_review_for_record(writer, record, raw)
        )
        record.status = "review_required"
        writer.commit()
    assert_state(1, "review_required")
    with Session(engine) as replay:
        acquire_write_gate(replay)
        record = replay.get(SourceRecord, record_id)
        retain_version_review(
            replay, record=record, raw=raw, review=version_review_for_record(replay, record, raw)
        )
        replay.commit()
    assert_state(1, "review_required")
    _controlled_recovery_checks(engine, tmp_path, monkeypatch, capsys)


def _controlled_recovery_checks(engine, tmp_path, monkeypatch, capsys):
    """Same fresh stack: exact permit, READ ONLY, rollback and actual CLI recovery."""
    import json
    from datetime import UTC, datetime, timedelta

    from sqlalchemy.exc import DBAPIError

    import pipeline.retained_intake_cli as cli
    from pipeline.kev_reprocessing import _json, digest
    from pipeline.storage import EvidenceStore
    from pipeline.version_review_recovery import VersionReviewPermit
    from tests.unit.test_version_review_recovery import apply, recovery_case, verify

    with Session(engine) as seed:
        sample = recovery_case(seed, tmp_path / "data")
    with Session(engine) as readonly:
        readonly.execute(text("SET TRANSACTION READ ONLY"))
        with pytest.raises(DBAPIError) as caught:
            apply(readonly, sample)
        assert caught.value.orig.sqlstate == "25006"
        readonly.rollback()
    with Session(engine) as writer, Session(engine) as competitor:
        assert apply(writer, sample)["state"] == "PENDING_COMMIT"
        with pytest.raises(IngestionBusyError):
            apply(competitor, sample)
        competitor.rollback()
        with Session(engine) as observer:
            assert observer.scalar(select(func.count()).select_from(SourceRecord)) == 1
        writer.rollback()
    with Session(engine) as writer:
        assert apply(writer, sample)["state"] == "PENDING_COMMIT"
        writer.commit()
    with Session(engine) as observer:
        assert verify(observer, sample)["delivery_allowed"] is False
        assert observer.scalar(select(func.count()).select_from(SourceRecord)) == 2
        assert observer.scalar(select(func.count()).select_from(OutboxEvent)) == 3
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("A_PIPELINE_DATABASE_URL", engine.url.render_as_string(hide_password=False))
    item, raw, _, _ = sample
    common = [
        "--review-version-fields",
        "--database",
        engine.url.database,
        "--role",
        "a_proc",
        "--raw-root",
        str(raw.root),
        "--include-test-data",
    ]
    assert (
        cli.main(
            [
                "--prepare",
                *common,
                "--source-code",
                item.source_code,
                "--cve-id",
                item.cve_id,
                "--raw-file",
                item.raw_uri,
                "--raw-sha256",
                item.raw_sha256,
            ]
        )
        == 0
    )
    prepared = json.loads(capsys.readouterr().out)
    store = EvidenceStore(tmp_path)
    plan = json.loads(store.read_review(prepared["plan"], prepared["plan_sha256"]))
    now = datetime.now(UTC)
    permit = VersionReviewPermit(
        request="cli-version-review",
        action="retain_cna_version_review",
        target_sha256=plan["target_sha256"],
        plan_sha256=digest(plan),
        operator="synthetic",
        approved=True,
        maintenance_confirmed=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    permit_path = "version-review-recovery/cli.permit.json"
    value = permit.model_dump(mode="json")
    store.write_new(permit_path, _json(value).encode())
    args = [
        *common,
        "--plan-sha256",
        permit.plan_sha256,
        "--permit",
        permit_path,
        "--permit-sha256",
        digest(value),
    ]
    original = cli.verify_version_review_recovery

    def unavailable(*a, **kw):
        raise RuntimeError("synthetic post-commit readback unavailable")

    monkeypatch.setattr(cli, "verify_version_review_recovery", unavailable)
    assert cli.main(["--write-local", *args]) == 1
    assert json.loads(capsys.readouterr().out)["state"] == "UNKNOWN_COMMIT_OR_RECEIPT"
    monkeypatch.setattr(cli, "verify_version_review_recovery", original)
    assert cli.main(["--recover-uncertain", *args]) == 0
    recovered = json.loads(capsys.readouterr().out)
    assert recovered["state"] == "VERIFIED" and recovered["database_written"] is False
    with Session(engine) as observer:
        assert observer.scalar(select(func.count()).select_from(SourceRecord)) == 2
        assert observer.scalar(select(func.count()).select_from(OutboxEvent)) == 4
