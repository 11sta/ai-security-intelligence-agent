"""Fresh A-only PG proof; never reuse a business database or C service."""

import json
import os
import time
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.orm import Session

import pipeline.retained_intake as intake
import pipeline.retained_intake_cli as cli
from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob, recompute_quality_report
from pipeline.ingest import SourceFact
from pipeline.kev_reprocessing import _json, digest
from pipeline.persistence.models import (
    FieldAssertion,
    OutboxEvent,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.write_gate import IngestionBusyError
from pipeline.storage import EvidenceStore
from tests.test_cna_ssvc_pg import isolated_engine as isolated_engine
from tests.unit.test_field_review_chain import STAMP, content
from tests.unit.test_retained_intake import apply, case

pytestmark = pytest.mark.skipif(
    not os.environ.get("SSVC_PG_DATABASE_URL"),
    reason="explicit fresh A-only PostgreSQL fixture required",
)


def test_retained_pg_transactions(isolated_engine, tmp_path, monkeypatch, capsys):
    engine = isolated_engine
    workspace = tmp_path.parent
    with Session(engine) as db:
        sample = case(db, workspace / "data" / "synthetic", delivery=True)
    item, raw, plan, permit = sample
    checks = []

    def empty():
        with Session(engine) as observer:
            for model in (SourceRecord, Vulnerability, FieldAssertion, OutboxEvent):
                assert observer.scalar(select(func.count()).select_from(model)) == 0
            checkpoint = observer.scalar(select(SourceCheckpoint))
            assert (checkpoint.observed_cursor, checkpoint.committed_cursor) == ("observed", "committed")

    with Session(engine) as reader:
        reader.execute(text("SET TRANSACTION READ ONLY"))
        assert intake.prepare_retained_intake(reader, item=item, raw_store=raw) == plan
        with pytest.raises(DBAPIError) as caught:
            apply(reader, sample)
        assert caught.value.orig.sqlstate == "25006"
        reader.rollback()
    empty()
    checks.append("real_readonly_enforced")
    with Session(engine) as writer, Session(engine) as competitor:
        assert apply(writer, sample)["state"] == "PENDING_COMMIT"
        assert writer.scalar(text("SELECT pg_backend_pid()")) != competitor.scalar(
            text("SELECT pg_backend_pid()")
        )
        start = time.monotonic()
        with pytest.raises(IngestionBusyError):
            apply(competitor, sample)
        assert time.monotonic() - start < 2
        competitor.rollback()
        empty()
        writer.rollback()
    empty()
    checks.extend(["two_distinct_pg_transactions_busy", "uncommitted_invisible", "outer_rollback"])
    original = intake._result_digest

    def fail_after_flush(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("synthetic failure after facts flush")

    with monkeypatch.context() as patch:
        patch.setattr(intake, "_result_digest", fail_after_flush)
        with Session(engine) as writer:
            with pytest.raises(RuntimeError, match="after facts flush"):
                apply(writer, sample)
            assert writer.scalar(select(func.count()).select_from(SourceRecord)) == 0
            writer.rollback()
    empty()
    checks.append("post_flush_savepoint_rollback")
    store = EvidenceStore(workspace)
    now = datetime.now(UTC)
    permit = permit.model_copy(update={"issued_at": now, "expires_at": now + timedelta(seconds=120)})
    value = permit.model_dump(mode="json")
    path = "retained-intake/synthetic-pg.permit.json"
    store.write_new(path, _json(value).encode())
    base = ["--database", engine.url.database, "--role", "a_proc", "--raw-root", str(raw.root)]
    execute = [*base, "--plan-sha256", digest(plan), "--permit", path, "--permit-sha256", digest(value)]
    with monkeypatch.context() as patch:
        patch.chdir(workspace)
        patch.setenv("A_PIPELINE_DATABASE_URL", os.environ["SSVC_PG_DATABASE_URL"])
        assert (
            cli.main(
                [
                    "--prepare",
                    *base,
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
        assert json.loads(capsys.readouterr().out)["plan_sha256"] == digest(plan)
        verify = cli.verify_retained_intake

        def unavailable(*args, **kwargs):
            verify(*args, **kwargs)
            raise RuntimeError("synthetic postcommit readback interruption")

        patch.setattr(cli, "verify_retained_intake", unavailable)
        assert cli.main(["--write-local", *execute]) == 1
        assert json.loads(capsys.readouterr().out)["state"] == "UNKNOWN_COMMIT_OR_RECEIPT"
        patch.setattr(cli, "verify_retained_intake", verify)
        assert cli.main(["--recover-uncertain", *execute]) == 0
        assert json.loads(capsys.readouterr().out)["state"] == "VERIFIED"
        assert cli.main(["--write-local", *execute]) == 1
        capsys.readouterr()
    checks.extend(
        [
            "production_cli_prepare",
            "commit_survives_readback_interruption",
            "read_only_uncertain_recovery",
            "duplicate_cli_write_refused",
        ]
    )
    with Session(engine) as reader:
        reader.execute(text("SET TRANSACTION READ ONLY"))
        receipt = intake.verify_retained_intake(reader, plan=plan, permit=permit, raw_store=raw)
        assert reader.scalar(select(func.count()).select_from(SourceRecord)) == 1
        assert (
            reader.scalar(
                select(func.count()).select_from(OutboxEvent).where(OutboxEvent.event_type == intake.AUDIT)
            )
            == 1
        )
        job_path, sha = prepare_cves(
            reader,
            source=SourceFact(
                id="cve_project",
                name="Synthetic PG only",
                kind="api",
                category="cve",
                base_url="https://github.com/CVEProject/cvelistV5.git",
            ),
            source_record_ids=(UUID(receipt["record_id"]),),
            raw_store=raw,
            store=store,
            require_quality=True,
            include_source_documents=True,
        )
    job = DeliveryJob.model_validate_json(store.read_review(job_path, sha))
    report = recompute_quality_report(store, job)
    assert report["state"] == "AUTOMATED_READY"
    assert report["a_retained_intake"]["records"] == 1
    checks.append("readonly_checked_provenance_and_raw_verified")
    newer = raw.put(
        source_code=item.source_code,
        native_id=item.cve_id,
        content=content("cna", score=9.8, when=STAMP + timedelta(days=1)),
        content_type="application/json",
    )
    newer_item = item.model_copy(update={"raw_uri": newer.uri, "raw_sha256": newer.sha256})
    with Session(engine) as reader:
        newer_plan = intake.prepare_retained_intake(reader, item=newer_item, raw_store=raw)
    now = datetime.now(UTC)
    newer_permit = permit.model_copy(
        update={
            "request": "synthetic-pg-newer",
            "plan_sha256": digest(newer_plan),
            "issued_at": now,
            "expires_at": now + timedelta(seconds=120),
        }
    )
    with Session(engine) as blocker, Session(engine) as writer:
        blocker.scalar(select(Vulnerability).with_for_update())
        start = time.monotonic()
        with pytest.raises(OperationalError) as caught:
            apply(writer, (newer_item, raw, newer_plan, newer_permit))
        assert caught.value.orig.sqlstate == "55P03" and time.monotonic() - start < 2
        writer.rollback()
        blocker.rollback()
    checks.append("existing_entity_nowait_and_release")
    with Session(engine) as reader:
        assert reader.scalar(select(func.count()).select_from(SourceRecord)) == 1
        checkpoint = reader.scalar(select(SourceCheckpoint))
        assert (checkpoint.observed_cursor, checkpoint.committed_cursor) == ("observed", "committed")
    checks.append("checkpoint_unchanged")
    (tmp_path / "checks.json").write_text(json.dumps(checks, indent=2), encoding="utf-8")
